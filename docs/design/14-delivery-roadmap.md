# 14 · Delivery Roadmap and Work Breakdown

Status: Draft for review · Depends on: all design documents (`00`–`15`), `contracts/`, and the ADR set

> **Solo-maintainer right-sizing ([ADR-0012](../adr/0012-solo-maintainer-gates.md), 2026-12-23):**
> OwnMesh v1.0 is built and released by one solo maintainer (Win11 + DevEco Studio, one
> Ubuntu Docker/KVM host, one single-host public VPS, GitHub Actions public CI — no
> dedicated self-hosted runners, 24 h soak VM, second VPS, secondary NS, or
> multi-maintainer team). ADR-0012 preserves all 9 security invariants and supersedes
> excessive enterprise gates below (`soak-24h` runner, permanent HarmonyOS/WFP self-hosted
> runners, second VPS/NS, real 7/30/180-day waits, M0.5 mobile-hardware/download-stream
> gates, `arm64` server images, 4-machine simultaneous desktop matrix, quarterly restore
> calendar, and Sigstore/SLSA/full SBOM/lazy-consensus requirements).

This roadmap turns the design into verifiable increments. Each milestone has a demoable
outcome, explicit exit criteria, and tests that run from a clean checkout. Work is split
into workstreams with disjoint directory ownership so parallel contributors/subagents can
work without merge conflicts.

## 1. Workstreams and ownership

| Workstream | Owns | Primary outputs |
|---|---|---|
| WS0 Foundation | root files, `contracts/`, `.github/`, `tools/` | repo baseline, license/governance, tokens, contracts, CI skeleton, version sync, release-signing handoff tooling |
| WS1 Control plane | `services/control-plane/`, `packages/policy/` | FastAPI service, DB schema/migrations, auth, API, portal, traffic, tests |
| WS2 Deployment | `deploy/`, `services/egress-proxy/`, `services/egress-ctl/`, image files | single-host + split Compose with overlay-only admin, public-portal-only routing, Caddy `admin off` with explicit `protocols h1 h2` and public `hs` allowlist, overlay address adoption, per-service UID/GID/mount matrix (`egress-proxy` 10002/`egress-ctl` 10003), egress split with per-UID firewall, UDS peer-UID auth (`auth.sock`/`gost-auth.sock`, optional `proxy-stats.sock` auxiliary/diagnostic only) and loopback-only stats APIs `127.0.0.1:21090`/`:21091`, public HY2 `0.0.0.0:443/udp` and overlay SOCKS/traffic/metrics, egress pending/register and TLS issuance/renewal/pin staging (old-pair fallback/reload), sealed issued-bundle blob backup/restore-quarantine erasure, host-side backup helper/freeze/Headscale quiesce with read-only `ops.token` and host-path backup signing key and backup/restore/offline verification scripts, smoke tests, quickstart |
| WS3 Web/Desktop UI | `apps/web/` | routed, tokenized, bilingual React UI with Tauri-only remote/files gating; perf fixes; Vitest/Playwright |
| WS4 Desktop core/hosts | `apps/desktop/`, `services/host-agent/` | Rust workspace/core, runtime config, Rust-owned VncAuth WebSocket bridge, packaged pinned upstream noVNC + narrow first-party patch under `apps/desktop/third_party/novnc/` with MPL-2.0 notices/patch/build script and real wire trace, shared Go host-agent (Windows/Linux adapters: in-process SSH, RFB guard including validated SetPixelFormat/allowed encodings, monotonic policy lease on `GetTickCount64`/resume-close fallback, G3-03 host-policy verification and durable host-key pins, host-owned `ownmesh-transfer` begin/resume/write/commit/abort subsystem, SFTP/file ops), packaging |
| WS5 Shared Go engine | `packages/remote-go/` | split internal packages, C ABI/JNI exports, cross-language golden vectors (Python/Rust/Go/Kotlin/ArkTS/TS), G3-02 catch-up/canonical decoder format vectors, host transfer client flows, race/fuzz tests |
| WS6 HarmonyOS | `apps/harmony/` | restructured ArkTS, bilingual resources, generalized bootstrap, physical-network portal fetch, build scripts, HAP checks; release-tag HAP build mandatory on self-hosted Windows runner/designated build machine, PR static/logic checks only (`harmony-static`), optional nightly smoke builds distinct and never a release exemption |
| WS7 Android | `apps/android/` | Compose app, pinned-source libbox VpnService, JNI engine, i18n, tests, APK build |
| WS8 Assurance & docs | `docs/`, `tests/`, `CHANGELOG.md`, reviews | translations, acceptance, benchmarks, review gates (G3 closure evidence), patched noVNC MPL source/notice audit, release-signing handoff, release notes |
| WS9 Guards | `packages/guards/`, `docs/design/15-guards.md` | WFP/nftables policy generators, signed short-lived recovery tickets, unit tests, isolated namespace/Windows kernel tests, docs |

Rules:

- A workstream may add files to its own directories and request contract changes in
  `contracts/`; contract changes require WS0 review and synchronized consumers.
- Cross-cutting refactors use one owner; other workstreams rebase after the owner lands the
  interface change.
- Every milestone ends with `tools/check.sh` (or PowerShell equivalent) passing for all
  toolchains available on the host, plus a recorded verification table.

### 1.1 1.0 cut-line and resourcing (R2-18)

The 1.0 scope is fixed to the existing product capabilities plus the security, packaging,
and bilingual foundations in this design set; new interaction ideas are explicitly
separable so the release is not held hostage by polish:

| Bucket | Items | Rule |
|---|---|---|
| **1.0 must — existing capability parity** | Four clients with existing capability parity (Web/desktop admin, remote desktop/files on desktop/HarmonyOS/Android; HarmonyOS VPN/remote/files; Android M1–M3 in 09 §8); runtime bootstrap with sealed issued-bundle storage/lookup/erasure + per-subject signed inventory with signed authority status/content_digest, G3-02 catch-up and MUST dual-sign (304) + Rust VncAuth WebSocket bridge + pinned/patched noVNC with real wire trace + shared host-agent with monotonic lease (`GetTickCount64`/resume-close), persisted host-key pins, RFB SetPixelFormat/allowed-encoding guard, and host-owned transfer; Fresh/step-up with local 403/429 errors, bundle/reset-enrollment lifecycle, dual-role, verifier writable migration, restore quarantine, `covered_ms`, guards with existing capabilities (G1-20 tests, disabled by default); single-host and split Compose with real pinned Headscale, Caddy `admin off` with `protocols h1 h2`, public hs allowlist, per-service UID/mounts (`egress-proxy` 10002/`egress-ctl` 10003), egress split/firewall/UDS auth, pending/register/TLS renewal/old-pair fallback, public HY2 UDP 443 coexistence, host-side backup helper/freeze/quiesce (including sealed bundles), read-only `ops.token` and sole `maintenance_in_progress`, clean split startup; bilingual UI catalogs and complete EN/zh-CN docs; CI/test/performance/security gates including M0.5 G2 focused and six G3 closure evidence and the pre-1.0 continuous 24 h soak on the self-hosted soak runner + ledger | Unverified → release blocked; removing/deferring an existing capability or mandatory gate requires an owner-recorded scope reduction (ADR where it changes scope), never a silent pass |
| **1.0 should — new polish (may ship in 1.0.x)** | New interaction polish not present in the legacy capability set: command palette (`Ctrl/Cmd+K`), extra keyboard/gamification polish, animated visual snapshots, signed Windows builds beyond the minimum, extra locale scaffolding, shell completions, haptics beyond selection/drop | Drop from 1.0 release notes without ADR; tracked in CHANGELOG/issues; not a reason to delay parity |
| **Post-1.0** | Lossy/hardware RFB codecs, per-app split tunneling, native iOS/macOS, Android home-screen widgets, multi-user/multi-tenant, plugin ecosystem, extra locales beyond en/zh-CN | Must not block 1.0; design hooks only |

Resourcing assumption (G1-21): one founder maintainer coordinating specialist contributors
and agents per workstream; each workstream has a single owner and reviews contract changes
through WS0. Dates are expressed as milestone gates, not calendar promises; at the M3 and
M5 entry reviews the maintainer re-checks remaining **1.0 must** items and moves any
unverified **should** item to 1.0.x. No item moves from must to should without an ADR or
owner-approved reduction recorded in the release review; missing environment evidence is
BLOCKED (§1.2), never recorded as passed.

### 1.2 Mandatory evidence rule (G1-21)

There is no "where runners/environment allow" waiver. The following are required 1.0
evidence and must be produced on the named runners/build machines:

- **M0.5 vertical slice** (§2, before parallel client implementation): pinned Headscale +
  single-host and split clean-start Compose (host network + Unix socket, Caddy `admin off`
  and `protocols h1 h2`, per-service UID/mounts, egress proxy/ctl split and pending/register,
  egress TLS renewal/old-pair fallback), sealed issued-bundle storage/lookup/erasure across
  restart and authority/master rotation, two clients per-subject dual-signed inventory/304
  with signed status/`content_digest` and G3-02 catch-up, host-agent SSH/RFB guard/
  SetPixelFormat/monotonic lease (`GetTickCount64`/resume-close)/host-owned transfer with
  persisted host-key pins, two profile bootstraps (IPv4/IPv6), actual packaged patched noVNC
  wire trace, Caddy+HY2 UDP coexistence, host-side backup helper/freeze/Headscale quiesce +
  composite manifest and restore quarantine (including sealed bundle blobs), read-only
  `ops.token`/sole `maintenance_in_progress`, Fresh step-up 403/429, reset-enrollment, the
  G2 six focused examples (retired authority appended signatures, clock-skew lease,
  inventory refresh digest/session, adjacent-container Caddy admin denial, disabled
  lifecycle proxy_only/reset-enrollment, SetPixelFormat + host transfer upload/resume), and
  the six G3 closure cases (locator persistence, missed rotation, host rotation restart,
  egress firewall, real desktop negotiation, UDP coexistence).
- **HarmonyOS HAP build (right-sized per ADR-0012):** local unsigned HAP build on the
  Windows 11 DevEco Studio workstation via `apps/harmony/tools/build-hap.ps1` (recording
  commit, DevEco version, and `SHA256SUMS` for release tags); PRs run static checks only
  (`harmony-static`); `.github/workflows/harmony-hap.yml` stays as a dormant reference
  workflow.
- **Android build**, Windows and Linux host integration (1 Win11 + 1 Linux pair; 4-machine
  simultaneous matrix dropped per ADR-0012), and real pinned Headscale/Compose acceptance
  (single-host public VPS ACME/GHCR + two-guest KVM split acceptance; no second VPS or
  secondary NS required per ADR-0012).
- **Guards kernel tests** (Linux nftables namespace tests stay on hosted CI; permanent
  privileged Windows WFP nightly runner dropped per ADR-0012 — guards stay disabled by
  default and manual elevated Win11 testing is required before ever enabling WFP by
  default); **pre-1.0 soak** (one-shot manual 4–6 h hosted OR 12–24 h local Ubuntu host
  run once before the 1.0 tag with saved metrics and `SHA256SUMS`, replacing the permanent
  `soak` runner per ADR-0012); **backup/restore quarantine** (1 pre-1.0 drill) and
  **Fresh** evidence; **G2-01..G2-15** and **G3-01..G3-09** evidence as right-sized by
  ADR-0012 (including logical-time boundary tests + KVM `±1 s` clock skew, `TestRealHostGuard`
  + `rfbfixture` traces for M0.5, R11 default-masquerade QUIC 404 caveat,
  GetTickCount64/resume-close, read-only `ops.token`/sole `maintenance_in_progress`, and
  patched noVNC MPL/source/patch checks).

If a required v1.0 environment or check is missing, the result is **BLOCKED** — never
written as passed, skipped, or waived.

### 1.3 Launch governance and signing (G1-21; right-sized per ADR-0012)

The initial open-source launch has one human maintainer/founder; release manager and
security officer roles are held by that person. Release signing is performed offline with a
single key/token (build → offline sign → publish verify unchanged, ADR-0010); the
two-person custody clause stays dormant until a second maintainer is appointed. Under
ADR-0012, the founder makes ADR decisions immediately (7-day lazy consensus, multi-role
approvals, and review SLAs are dropped while solo). The release checklist keeps one
classification/custody rule per artifact and stage (`12` §6, `13` §5, ADR-0010; G2-15).

### 1.4 G2 acceptance evidence matrix

| Finding | Required focused evidence | Gate / milestone |
|---|---|---|
| G2-01 retired authority | Appended invalid and valid signatures by a retired key ignored; `verify_only→active` rejected; stripped signatures; forward `next→active→retiring→verify_only→retired`; bundle seed; expiry-only refresh digest unchanged and sessions preserved; six language runners | M0.5 focused example; M1 vectors/tests |
| G2-02 Caddy admin off | From actual Headscale/egress host-network containers, config read/write/load/stop all fail; no admin listener; health via HTTPS vhosts/`meshctl status` | M0.5; M2 |
| G2-03 wire encoding | JSON object envelopes, host-policy payload, ticket, bundle, `bootstrap_id` 32 lowercase hex, `content_digest` exact-byte vectors pass in Python/Rust/Go/Kotlin/ArkTS/TS | M0.5; M1; contracts CI |
| G2-04 monotonic lease | Host clock ±300 s/backward step/delayed response/partition 120/300 s/suspend past expiry with open channel forced closed; deadline = `fetch_start + signed duration` | M0.5 focused example; M1/M2 |
| G2-05 public hs allowlist | Public `hs` returns 404 for gRPC management/api/metrics/debug/swagger/unknown; real pinned client joins and uses DERP | M0.5; M2 |
| G2-06 prefixes/phases | Join link-only `169.254.0.0/16` routeless; final adopted IPv4/IPv6 inside overlay prefixes; IPv6 pairs in `fd7a:115c:a1e0::/48`; invalid prefixes (`fd00:64` etc.) rejected | M0.5; M2; M4/M5 |
| G2-07 pending egress/single identity | Clean split control starts pending without egress URL; join/adopt/register sets active/pin/`subscription_rev`; failure/restart preserves; single-host one identity; `egress_available:false→true` | M0.5; M2 |
| G2-08 backup helper | Host-side helper, freeze/thaw/Headscale quiesce, parallel joins/key rotation/timeout/process death, manifest ciphertext hash/size, split composite backup, restore quarantine | M0.5; M2; M6 |
| G2-09 per-service UID/mounts/TLS | Real UID/mount matrix under read-only rootfs; cross-secret isolation; Caddy only DNS secret; egress TLS issuance/renewal/pin staging/reload/failure old pair active; backup signing key not in API | M0.5; M2 |
| G2-10 lifecycle | Proxy-only disable→enable; valid overlay enable; invalid-node 409→reset-enrollment→pending→enroll; revoked terminal; UI no dead end | M0.5 focused example; M1; M3/M4/M5 |
| G2-11 host transfer | Real begin/resume/write/commit/abort; malicious peer other transfer_id/temp/raw SFTP temp rejected; crash/expiry cleanup; client-local download temp | M0.5 focused example; M2; M3/M4/M5 |
| G2-12 SetPixelFormat | Legal fixed format accepted and hostile pixel formats/encodings rejected; complete handshake→SetPixelFormat→SetEncodings→first-frame trace with actual packaged patched noVNC/mobile decoders | M0.5 focused example; M2; M3/M4/M5 |
| G2-13 step-up locality | Wrong password/wrong or replayed TOTP/rate limit → 403 `step_up_failed` or 429 preserving session/CSRF/draft; success retry; only 401 `session_invalid` global logout; Web/Tauri/mobile | M1; M3/M4/M5 |
| G2-14 soak (ADR-0012) | One-shot manual run once before 1.0 tag (4–6 h GitHub-hosted Linux OR 12–24 h local Ubuntu host) with saved metrics/logs/`SHA256SUMS`; permanent `[self-hosted, linux, soak]` runner & weekly 24 h cadence dropped | M6; 1.0 RC gate |
| G2-15 gate/custody | Lab LCP single classification; one release-checklist classification/custody rule; mobile signing cites 13/ADR-0010 launch/second-maintainer rule | M6; release checklist |

### 1.5 G3 acceptance evidence matrix

| Finding | Required focused evidence | Gate / milestone |
|---|---|---|
| G3-01 sealed bundle/locator | `bootstrap_bundles` sealed columns/key/AAD/epoch; issue → close console → lookup → restart gives identical bytes/fingerprint; reauth/proxy-only (no membership key); authority rotation while issued unchanged; master rotation supersedes/erases same transaction; consume/expire/supersede/revoke/reset-enrollment/restore-quarantine erase → uniform 404; disable 404 while disabled; AAD/ciphertext tamper fails closed; 8 KiB bound; real Caddy route; portal allowlist (`/api/v1/bootstrap` reachable on portal `mesh`, unreachable on admin/internal/ops/hs `8003`/egress `8002`); backup includes sealed blobs+master key and restore quarantine erases restored blobs | M0.5 closure case 1; M1; M2/M6 |
| G3-02 trust catch-up/MUST dual-sign | Only K0 known; skip K1 announcement; return during overlap with K1 active/K0 retiring; accept K1 and reissued certs; later K0-only rejected; verify_only/retired tombstone cannot resurrect; K1 introduced by witness or payload with no pre-existing eligible signer rejected; overlap all active+retiring MUST dual-sign conformance (missing-signature rules per 02/04); existing promotion/tombstone vectors retained; six language runners | M0.5 closure case 2; M1; M3/M4/M5 |
| G3-03 host verification/durable pins | Old-only host overlap learning; full process/OS restart after old signer stops uses persisted pins, fresh lease, no new bundle, no stale grants; missing state vs corrupt state; installation pins never roll back learned state; unknown witness ignored; malformed signature/duplicate kid rejected; payload pinned to old key after retirement rejected; host/ticket verification rules; Windows/Linux paths and temp+fsync+atomic write tests | M0.5 closure case 3; M2; M3/M4/M5 |
| G3-04 egress split/firewall | Real production UIDs/firewall in single-host and split: registration/TLS staging and public HY2 auth succeed; proxy requests to loopback/private/control 8002/8003/overlay/metadata/link-local/CGNAT/multicast rejected; ctl reaches only narrow allowlist (loopback 8002, loopback stats 21090/21091, or overlay 443/DNS 53); UDS peer-UID check (`auth.sock`/`gost-auth.sock`, optional `proxy-stats.sock`); TLS renewal old-pair fallback/reload; socket ownership via `ps`/`ss`; two services/UIDs 10002/10003 | M0.5 closure case 4; M2; nightly |
| G3-05 patched noVNC/wire trace | Actual packaged patched noVNC through Rust bridge + real host guard + real TightVNC/TigerVNC: exact SetPixelFormat bytes shifts 16/8/0; exact SetEncodings allowed list; no Continuous Updates/`EnableContinuousUpdates`; colored first frame correct RGB; request pacing 60/30/15 requested; clipboard gating; release WebView; deterministic patch apply vs pinned upstream; MPL notices/source/source bundle; mobile decoders share format/encoding tests | M0.5 closure case 5; M3; M4/M5; nightly/release |
| G3-06 Caddy+HY2 coexistence | Caddy `protocols h1 h2` only/no HTTP3/UDP 443; UDP socket ownership via `ss`/process; real external HY2 connection authenticates through UDS/ctl/control; Caddy HTTPS h1/h2 works; SOCKS/traffic/metrics overlay-only in single-host and split; HY2 public `0.0.0.0:443/udp` | M0.5 closure case 6; M2; nightly |
| G3-07 monotonic clock | `GetTickCount64` suspend-inclusive lease behavior + resume-close/refresh fallback tests; open channel closes at deadline across suspend; no `QueryUnbiasedInterruptTime` suspend-inclusive residue in docs/code/tests | M1/M2; PR/nightly |
| G3-08 maintenance contract | `ops.token` only in read-only immutable secrets root `secrets.dir/ops.token`; host helper actual path reads host secrets path/volume; freeze/thaw response codes and contract snapshot use sole `maintenance_in_progress` (503), no `maintenance_freeze` API error; DB setting name may remain | M0.5/M1/M2; PR/nightly |
| G3-09 Harmony release build (ADR-0012) | Local unsigned HAP build via `apps/harmony/tools/build-hap.ps1` on Win11 DevEco Studio, recording commit/DevEco version/`SHA256SUMS` for release tags; PR static/logic only (`harmony-static`); `.github/workflows/harmony-hap.yml` kept as dormant reference; permanent self-hosted runner & nightly smoke dropped | Release checklist/CI; M0.5/M6 |

## 2. Milestones

### M0 · Foundation and clean baseline

Deliverables:

- **M0 may start under the GPT-6-Astra xhigh Round 3 conditional approval** (repository,
  licensing, translation scaffolding, and CI setup). Before the affected M0.5
  implementations start, the affected contracts are frozen to the G3 decisions:
  sealed issued-bundle storage/key/AAD/erasure (`bootstrap_bundles`, 02/04/13/14),
  authenticated trust catch-up + overlap MUST dual-sign, durable host-pin state,
  `egress-proxy`/`egress-ctl` split with UIDs 10002/10003/UDS/firewall/listeners, Caddy
  `protocols h1 h2` (no HTTP/3/UDP 443), pinned upstream noVNC + narrow patch under
  `apps/desktop/third_party/novnc/`, `GetTickCount64`/resume-close lease clock, read-only
  `ops.token`, and sole `maintenance_in_progress`. Old schema, old single-egress service
  name, old maintenance error code, old `QueryUnbiasedInterruptTime` usage, and old
  unpatched-noVNC assumptions are removed before freeze.
- New Git repository initialized with GPL-3.0-or-later `LICENSE`, README stubs (EN/ZH),
  `VERSION=1.0.0`, `.gitignore`, `.gitattributes`, `.editorconfig`, governance files.
- Repository layout per `01-system-architecture.md`; placeholders are avoided — directories
  appear when workstreams land code.
- `contracts/`: `contracts/design/tokens.json` (after visual direction selection),
  `contracts/bootstrap/`, `contracts/config/`, `contracts/protocol/` with
  `contracts/protocol/vectors/` (G3-02 catch-up/MUST-dual-sign, G3-03 host verification,
  sealed bundle store key/AAD, patched-noVNC wire fixtures), i18n glossary, version schema
  including the pinned noVNC upstream version and service-name/UID matrix
  (`egress-proxy` 10002/`egress-ctl` 10003); generator/check scripts.
- Bilingual scaffolding: `docs/zh-CN/` mirror tree with `translation_of`/`source_rev`
  front matter, `contracts/i18n/glossary.json`, EN/zh-CN catalog skeletons, and
  parity/staleness checks; same-PR bilingual policy for UI strings and user-facing docs and
  the 10-working-day mirror policy for design docs and ADRs are recorded in `docs/README.md`.
- `tools/`: `sync_version`, `check_i18n`, `check_tokens`, `check_personal_data`,
  `check_licenses` (or documented equivalents), `meshctl` skeleton.
- CI workflow skeleton with contracts/python/web/desktop/remote-go/host-agent/android/
  harmony-static/novnc-patch/license-secret-scan/guards jobs (jobs skip cleanly until their
  project exists, then become required; `novnc-patch` verifies the pinned noVNC
  version/patch/MPL source; guards kernel tests remain nightly/self-hosted).

Exit criteria:

- Fresh clone passes contract checks, bilingual scaffold checks, and i18n parity checks.
- No personal identifiers in tracked files or fixtures.
- License and governance files linked from both READMEs; bilingual entry docs carry
  translation metadata.
- G3-01..G3-08 decisions are encoded in the M0 contracts/CI skeleton and no old schema,
  old single-egress service name, old maintenance error code, old clock API example, or
  old unpatched-noVNC assumption remains; rounds 1–3 review records are linked.

### M0.5 · Vertical slice gate (before parallel client implementation)

This is a mandatory integration gate, not a design-only demo, and it MUST pass before any
parallel client workstream (M3, M4, M5) is assigned (G1-21). It uses a thin vertical slice
of the shared contracts, control plane, host agent, and single-host plus split clean-start
deployment, and it MUST record the G2 focused examples (G2-01..G2-15) and the six G3
closure cases (G3-01..G3-09).

Deliverables:

- Pinned Headscale + single-host and split clean-start Compose using `network_mode: host`,
  Caddy public vhosts with `admin off`, explicit `protocols h1 h2` (no HTTP/3/QUIC, no
  UDP 443) and the pinned-version public `hs` allowlist, control-plane on
  `/run/ownmesh/control/app.sock`, per-service UID/GID/mount matrix under read-only rootfs
  (control-plane `10001`, caddy `20001`, headscale `20002`, `egress-proxy` `10002`,
  `egress-ctl` `10003`, overlay-client `20003`), shared `/run/ownmesh/egress` (`0750`
  `10003:ownmesh-egress`, sockets `0660`), writable `egress-tls` (proxy-readable `hy2/` key
  `0440`, ctl-only `metrics/` key `0400`), `egress-proxy`/`egress-ctl` split with
  production-UID firewall (proxy public-Internet-only and loopback stats APIs 127.0.0.1:21090/21091 inbound-only with proxy-owned secrets; ctl narrow allowlist loopback 8002,
  loopback stats 21090/21091, or overlay 443/DNS 53), public HY2 `0.0.0.0:443/udp` and overlay-only SOCKS/traffic/metrics,
  host-path backup signing key `/etc/ownmesh/backup-signing-<kid>.key`, and ops
  `/ops/v1/maintenance/freeze|thaw` bearer `secrets.dir/ops.token` (read-only immutable
  secrets root, `0400`, `10001:10001`; sole error code `maintenance_in_progress`); pinned
  Headscale version and toolchain/base-image digests recorded.
- Thin control slice: bootstrap (`bootstrap_id` 32 lowercase hex) with sealed
  `bootstrap_bundles` storage/key/AAD/key-epoch columns, create bundle → sign → seal →
  same-transaction durable insert → return locator, public portal lookup (decrypt+hash/
  length verify, uniform 404, `no-store`, real Caddy route and portal allowlist), authority
  rotation while issued, master rotation supersede/erase, lifecycle/terminal erasure and
  backup/restore-quarantine erasure; per-subject signed inventory with content `revision`,
  issuance `sequence`, signed `authority_keys.status`, `content_digest`, dual-signed
  overlap envelopes plus G3-02 catch-up (pre-existing eligible signer introduces unseen
  kids, tombstones permanent, overlap all active+retiring MUST sign), ETag
  `"rev-<revision>-seq-<sequence>"` /304 and no global invalidation; host-policy/ticket
  JSON object envelopes (active + every retiring key MUST sign) and host-policy monotonic
  lease (15 s poll/max 30 s, TTL 120 s default/300 s max, deadline `fetch_start + signed
  duration`, `GetTickCount64` on Windows); Fresh `fresh_until` + step-up 403/429 semantics;
  bundle consumption and `reset-enrollment`; egress `pending→active` registration
  (`POST /internal/v1/egress/register`) with `subscription_rev` and `egress_available`;
  egress TLS pin staging (`POST /internal/v1/egress/tls`); backup metadata/restore
  quarantine path including sealed blobs and master key.
- Thin shared `services/host-agent` slice (Windows and Linux adapters): in-process SSH on
  overlay `:22380`, allowlisted `sftp`/`ownmesh-rfb`/`ownmesh-transfer`/fixed exec
  channels, RFB policy guard including legal fixed 32-bpp SetPixelFormat/allowed encodings
  and hostile pixel-format/encoding rejection, monotonic policy-lease handling
  (suspend-inclusive clock on Linux `CLOCK_BOOTTIME` and Windows `GetTickCount64` with
  resume-close fallback, close all channels on expiry even with an open channel),
  G3-02 authority catch-up, G3-03 pre-existing-pin host-policy/ticket verification and
  durable host pin state (Linux `policy-keys.json` `0600`/`0700`; Windows
  `%ProgramData%\OwnMesh\host-agent\policy-keys.json` ACL; temp+fsync+atomic rename, no
  stale installation pin fallback, grants memory-only, fresh lease after restart),
  host-owned transfer begin/resume/write/commit/abort with host temp records, expiry
  cleanup and cross-principal rejection, raw VNC loopback-only, no
  `authorized_keys`/OpenSSH/direct-tcpip/shell/forwarding.
- Thin packaged patched noVNC slice: pinned upstream noVNC + first-party narrow patch under
  `apps/desktop/third_party/novnc/` with MPL-2.0 notices, patch file, build script, and
  patched-source/source-bundle manifest, used only by the packaged app; actual packaged
  noVNC through the Rust loopback WebSocket bridge and real host guard against real
  TightVNC/TigerVNC with exact SetPixelFormat bytes (shifts 16/8/0), exact SetEncodings
  allowlist, no Continuous Updates/`EnableContinuousUpdates`, correct-RGB first frame,
  60/30/15 requested pacing, clipboard gating, and release-WebView integration; mobile
  decoders share the same format/encoding vectors.
- Host-side backup helper slice (`meshctl backup`): maintenance freeze/thaw with the
  helper's actual read-only `secrets.dir/ops.token` path and sole `maintenance_in_progress`
  response code, Headscale quiesce, `control.db` checkpoint, secrets/roots, egress TLS and
  sealed issued-bundle blobs + master key snapshot, ciphertext hash/size manifest signed
  with the host-side backup key, split composite backup sharing `backup_id`, restore
  quarantine erasing restored issued blobs under a new master epoch.
- Two independent client harnesses (or two minimal clients) that fetch the join profile
  (route-less link-only 169.254/16 TUN) through the protected public portal, register with
  Headscale, adopt IPv4/IPv6 addresses inside the configured overlay prefixes, poll and
  switch to the final profile, handle `egress_available:false→true`, and
  verify/persist signed inventory per subject (immutable key bindings/status/trust state and
  content_digest), including K0-only missed-announcement catch-up and tombstone behavior.

Exit criteria (all recorded as scripted evidence under `tests/e2e/` or the release ticket):

1. Empty-host single-host bootstrap against real pinned Headscale adopts actual overlay
   addresses and admits both clients to the overlay-only admin origin through the join →
   final profile sequence (≤ 60 s poll, atomic switch, no second node identity, IPv6 pair
   inside `fd7a:115c:a1e0::/48`, invalid `fd00:64::/48` rejected). Clean split startup:
   control starts with `egress.phase=pending` and no egress metrics URL/pin, renders
   `egress_available:false`/stable ETag and no collector; `egress-ctl` joins/adopts/registers
   via `POST /internal/v1/egress/register`, control stores address/pin, phase active,
   `subscription_rev` bumped, profiles `egress_available:true`; registration failure and
   restart preserve/retry; single-host uses one overlay identity; Caddy `protocols h1 h2`
   and public HY2 `0.0.0.0:443/udp` coexist without UDP 443 conflict.
2. Two clients poll inventory across >2 TTLs and through a relevant content change:
   bounded per-subject issuance (≤5 sequences per subject for the no-change 60 min run),
   stable 304s, no unrelated invalidations, no unrelated remote disconnect, and no
   re-signing of one subject caused by another subject's refresh. G2-01/G2-03 focused
   example: expiry-only refresh (higher sequence, same revision, changed issued_at/expires)
   keeps `content_digest` unchanged and sessions preserved; appended invalid signature by
   a retired key ignored; appended valid signature by a retired key ignored;
   `verify_only→active` rejected; stripped legitimate signatures rejected; forward
   `next→active→retiring→verify_only→retired` accepted; bundle seed accepted; exact-byte
   vectors pass in all six runners.
3. A malicious-but-authorized raw SSH/RFB client cannot turn `view` into `control`, use
   denied clipboard, open `direct-tcpip`/`shell`/forwarding, reach raw VNC, or keep a
   channel/relay past monotonic lease expiry; G2-04 focused example: host clock ±300 s,
   backward step, delayed response, partition at 120/300 s, and suspend past expiry with
   an open channel force-close before further I/O; revoke/disable closes channels within
   30 s while online; an offline host returning within the 7-day overlap verifies the
   dual-signed response with its old key and learns the new key; past overlap requires
   re-enrollment. G3-07: Windows `GetTickCount64` suspend-inclusive behavior plus
   resume-close/refresh fallback, with no `QueryUnbiasedInterruptTime` residue. G2-12
   focused example: legal fixed 32-bpp SetPixelFormat/allowed encodings are admitted and an
   invalid pixel format/encoding closes the relay; full handshake→SetPixelFormat→
   SetEncodings→first-frame trace with the actual packaged patched noVNC through the Rust
   bridge/host guard against real TightVNC/TigerVNC (exact offers, RGB, 60/30/15 pacing,
   clipboard gating) and mobile decoders. G2-11 focused example: real
   begin/resume/write/commit/abort upload and resume with commit readback SHA-256; a
   malicious peer cannot address another principal's transfer_id/temp or raw SFTP temp.
   G3-03 focused: old-only host learns new keys during overlap; complete process/OS restart
   after old signer stops uses persisted pins, fresh lease, no new bundle, no stale grants;
   missing/corrupt state fails closed; unknown witness ignored; malformed/duplicate kid
   rejected; payload pinned to retired old key rejected.
4. Host-side backup helper with freeze/thaw/Headscale quiesce records `inventory_rev`,
   per-subject high-water map, ciphertext manifest hash/size, and a consistent snapshot;
   parallel joins/key rotation during freeze, timeout/process death, and split composite
   backup sharing `backup_id` are tested. The helper's actual `ops.token` file path and
   freeze/thaw response contract (sole `maintenance_in_progress`, HTTP 503, no
   `maintenance_freeze` API error) are tested. Sealed issued-bundle blobs + master key are
   backed up; restoring a pre-revocation backup enters quarantine, restores sealed blobs
   under a new epoch and erases them all on `meshctl restore --quarantine` (forcing fresh
   enrollment bundles): existing clients and hosts fail closed on unknown keys, revoked
   access stays denied, and re-authorization/re-enrollment is required; a power-loss test
   preserves acknowledged revocations and issued sequences (`synchronous=FULL`).
5. Fresh gate: every sensitive operation returns `403 fresh_login_required` from a
   trusted-key-only or expired-freshness session; step-up with password+TOTP succeeds,
   preserves the session id/cookie, CSRF basis and UI draft, and the retried operation
   succeeds; wrong password/wrong or replayed TOTP returns `403 step_up_failed`, rate limit
   returns `429 rate_limited`, neither logs out or discards drafts, and only
   `401 session_invalid` triggers global expiry; ordinary operations need no Fresh;
   Web/Tauri/mobile dispatchers test this.
6. Permissions/identity: real service UID/mount matrix under read-only rootfs
   (`egress-proxy` 10002/`egress-ctl` 10003, UDS peer-UID checks, socket ownership via
   `ps`/`ss`); each service cannot read another's secrets; Caddy reads only its DNS secret;
   egress TLS issuance/renewal/pin staging (`POST /internal/v1/egress/tls`)/reload/old-pair
   fallback/failure with old pair active; `ops.token` only in read-only immutable secrets
   root; backup signing key is not in the API process. G2-02 focused example: from actual
   Headscale and egress-proxy/egress-ctl host-network containers, Caddy admin config
   read/write/load/stop all fail (no admin listener); health does not depend on the admin
   API. G2-05: public `hs` returns 404 for gRPC management/api/metrics/debug/swagger/unknown
   and a real pinned client joins and uses DERP. G3-04/G3-06: production UIDs/firewall in
   single-host and split; registration/TLS staging + public HY2 auth succeed; proxy requests
   to private/loopback/control 8002/8003/overlay/metadata/link-local/CGNAT/multicast are
   rejected; ctl reaches only narrow destinations; Caddy+HY2 coexistence with `ss`/process
   UDP 443 ownership, Caddy HTTPS h1/h2, real external HY2 auth, overlay-only SOCKS/traffic/metrics.
7. G2-10 focused example: proxy-only disable→enable; valid overlay node enable; invalid
   node enable returns 409 with recovery reset-enrollment → pending → enroll; revoked is
   terminal; the UI offers the recovery path and no dead end.
8. Six G3 closure cases (in addition to the G2 focused examples): (1) locator persistence
   across restart and authority rotation with terminal erasure and real Caddy route;
   (2) missed-announcement catch-up with a K0-only client (accept K1 plus reissued certs,
   later reject K0-only, tombstone non-resurrection, witness-only introduction rejected);
   (3) host rotation restart with persisted pins and a fresh lease (no new bundle, no stale
   grants); (4) egress firewall with production UIDs/rules, public proxy auth, and rejection
   of private/overlay/metadata destinations; (5) actual packaged patched noVNC through the
   Rust bridge/host guard with exact wire offers, correct colors, and request-based pacing;
   (6) Caddy+HY2 coexistence with UDP socket ownership and public HY2 reachability while
   internal listeners stay overlay-only. Also record GetTickCount64/resume-close testing,
   maintenance helper path/sole error-code tests, patched noVNC reproducibility/MPL source
   checks, and HAP release-tag gate/PR static/optional-nightly wording in release checks.
9. The evidence (commands, environment, pinned versions, results, G2 focused outputs, G3
   closure outputs) is recorded in `docs/reviews/` or the release ticket. A missing
   runner/build machine/environment makes this gate BLOCKED; client workstreams are not
   assigned until the gate passes.

### M1 · Control plane MVP

Deliverables:

- FastAPI app with config loader, SQLite engine (`journal_mode=WAL`, `synchronous=FULL`),
  Alembic initial revision and all core tables, structured logging, health/readiness;
  `admin.verifier`/`admin.totp` in the writable `/var/lib/ownmesh/secrets/` volume
  (`10001:10001`, `0700`/`0400`) with atomic scrypt→Argon2id migration, verifier-digest
  reconciliation/`verifier_rev`, and fail-closed `503 verifier_upgrade_failed` on write
  failure (rootfs read-only, tests as UID 10001).
- Password + TOTP login, session/CSRF/rate limits, trusted-device pairing/challenges
  (exact `OwnMesh v1` bytes from 04/contracts, including the `register` suffix),
  session management, trusted-key management. Fresh authorization: `fresh_until`
  (default 300 s, 60–900 s) is password+TOTP-minted only; trusted-key-only sessions are
  never Fresh; `POST /api/v1/session/step-up` preserves session id/cookie and re-extends
  freshness; operation-level auth table returns `403 fresh_login_required` for every
  sensitive action; step-up is rate limited like login and rejects TOTP replay. Step-up
  failures never return 401 for an existing session: wrong password or wrong/replayed
  TOTP → `403 step_up_failed`, rate limit → `429 rate_limited`, session/CSRF/draft
  preserved; only invalid/expired session → `401 session_invalid` (G2-13).
- Sealed issued-bundle storage (G3-01): `bootstrap_bundles` adds `bundle_ciphertext`
  (AES-256-GCM of exact canonical signed bytes, stored once), `bundle_nonce` (12),
  `bundle_aead='aes-256-gcm'`, `bundle_key_epoch`, `bundle_sha256` (32), `bundle_bytes`
  (≤8192), `erased_at`; storage key = HKDF-SHA256(instance master key, salt `OwnMesh
  bootstrap-store v1`, info `instance_id || "\n" || bootstrap_id`), 96-bit CSPRNG nonce,
  AAD bound to version/instance/bootstrap/device/purpose/expiry/SHA-256 hex, derived in
  memory from read-only `master.key`. Issuance: create bundle → sign → seal → insert
  row+sealed record in the same `BEGIN IMMEDIATE` transaction → commit durably → return
  bundle/locator; no `issued` row without valid sealed blob. Public portal lookup
  `GET /api/v1/bootstrap/{bootstrap_id}` (only on `mesh` portal vhost; complete portal
  allowlist `/sub/*`, `/usage/*`, `GET /api/v1/well-known/mesh`, this route) decrypts with
  current epoch, verifies SHA-256/length, returns stored bytes verbatim, 200 `no-store` only
  for issued ∧ unerased ∧ unexpired ∧ device status in `{pending, active}`, otherwise
  uniform 404; never consumes/mutates; ordinary `/sub` stays digest-only. Terminal erasure
  (first `/sub` consumption, supersede, expiry reaper, revoke/reset-enrollment, restore
  quarantine) atomically sets `erased_at`, NULLs ciphertext, keeps audit metadata, and
  becomes uniform 404; disable returns 404 while disabled and need not erase. Master-key
  rotation erases/supersedes all old-epoch issued blobs in the same transaction;
  authority-key rotation leaves stored bytes/fingerprint unchanged. Backup includes sealed
  blobs + master key; restore quarantine erases all restored issued blobs.
- Overview/devices/actions endpoints, access rules, target certificates (monotonic
  per-target `revision` + 32-hex `certificate_id`, reissue ordering), host-policy signing
  with overlap where the active key and every retiring key MUST sign during overlap and key
  announcement (host-policy/password-ticket), signed
  policy lease (TTL 120 s default, max 300 s), desktop-password authorization,
  well-known bootstrap metadata, dual-role eligibility (`kind ∈ {client,target}` + active
  `targets` row; `enroll-target`/`rotate-host-key` allowed on active client/target,
  source eligibility preserved), and the signed inventory endpoint
  `GET /api/v1/inventory` (Session auth, overlay-only admin vhost) with per-subject
  `inventory_documents(subject_device_id, sequence)`, `revision`, dual-signed target-
  authority overlap where every active+retiring key MUST sign and issuance is always
  dual-signed, retired verify-only key retention until signed certificates expire
  (max 180 d), ETag `"rev-<revision>-seq-<sequence>"`/304, and no global invalidation on
  another subject's refresh; `/devices` remains display-only. Trust documents use the
  unified JSON object envelopes/exact bytes (`payload` object + `signatures`, RFC8785,
  prefixes) including host-policy payload, desktop-password ticket envelope, signed
  `authority_keys[].status` schema/trust state, G3-02 catch-up (pre-existing eligible signer
  may introduce unseen kids with immutable bindings/permanent tombstones), bundle seed,
  `content_digest` excluding `{sequence, issued_at, expires}` (expiry-only refresh keeps
  digest/sessions), `bootstrap_id` exactly 32 lowercase hex, and six-language exact-byte
  vectors (G2-01/G2-03/G3-02/G3-03). Device lifecycle: explicit Fresh `reset-enrollment` from disabled
  invalid-node overlay devices (not revoked) → pending → enroll; `enable` for proxy-only or
  valid-node overlay devices issues `reauth`; invalid node returns `409
  device_state_invalid` with `recovery:"reset-enrollment"` (G2-10). Egress state
  `egress.phase ∈ {pending, active, degraded}`: clean control starts pending with
  `egress_available:false` and no egress endpoint/polling; authenticated
  `POST /internal/v1/egress/register` called by `egress-ctl` (one-time join token + service
  token, join tokens issued via `POST /ops/v1/egress/join-tokens` bearer
  `secrets.dir/ops.token` from the read-only immutable secrets root) stores address/pin,
  sets active, bumps `subscription_rev`, and renders `egress_available:true`; failure
  retries and restart preserves state (G2-07). Egress TLS pin staging/retire uses
  `POST /internal/v1/egress/tls` (G2-09).
- Subscription/usage portal with derived credentials, cache/ETag, fake and HTTP egress
  adapters; traffic collector/rollups/query/SSE using seeded fixtures, including
  `covered_ms` per width, `min_bucket_coverage` (default 0.90, range 0.50–1.00), null
  partial buckets, exact observed-byte totals, and tests for missing intervals, one failed
  source, restart, and post-retention queries. Profile phases `join`/`final` with pending
  first-fetch `X-OwnMesh-Bootstrap` consumption (atomic, replay `409 bootstrap_consumed`,
  missing header/expiry rejected), `reauth` bundle, `rotate-credential` metadata-only
  response, `disable` 404 / `enable` conditional (`409 device_state_invalid` or `reauth`),
  `reset-enrollment` from disabled invalid-node → pending → new bundle, `bootstrap_id` 32
  lowercase hex, and pending-egress profile rendering (`egress_available:false` with stable
  ETag until active/pin/`subscription_rev`).
- Durable backup/restore semantics: security mutations and signed-inventory/counter updates
  commit before ack/signature/SSE/outbox; maintenance freeze/thaw control endpoints
  (`POST /ops/v1/maintenance/freeze|thaw` on `127.0.0.1:8003`, bearer
  `secrets.dir/ops.token` from the read-only immutable secrets root `0400`/`10001:10001`,
  never the writable verifier store; freeze fields `freeze_id`, `expires_at`,
  `inventory_rev`, per-subject high-water snapshot; all maintenance failures use sole code
  `maintenance_in_progress` (HTTP 503; no `maintenance_freeze` API error); auto-expire/
  restart clear with audit); backup metadata
  (control DB checkpoint, Headscale quiesce, keys/secrets/outbox, egress TLS, sealed issued-
  bundle blobs + master key) and manifest ciphertext hash/size schema signed by host-side
  backup key; restore enters quarantine, erases restored issued-bundle blobs under a new
  master epoch, and requires key rotation + re-enrollment/re-authorization +
  session/challenge revocation before lifting; tests for power loss after
  revocation/issuance, restoring a pre-revocation backup, and sealed blob erasure.
- Ported unit/integration tests with synthetic data, including A-04/A-05/A-12 coverage:
  uniform subscription `404`, traffic API/SSE contract, cache/ETag/304 and `no-store`
  behavior, and per-subject signed-inventory issuance/rollback/dual-sign tests; OpenAPI
  snapshot; migration tests.

Exit criteria:

- API test suite passes with temp DB and fake adapters; no handler invokes external
  commands synchronously.
- OpenAPI snapshot committed; TS types generated; contract checks pass.
- Replaying old traffic fixtures preserves gap semantics and device attribution.
- Security tests cover login/CSRF/pairing/grants/token hashing/credential derivation,
  Fresh negative tests for every sensitive action (trusted-key-only/expired freshness →
  403), successful step-up + retry preserving session/CSRF/drafts, wrong password/wrong or
  replayed TOTP → 403 `step_up_failed`, rate limit → 429 `rate_limited`, only 401
  `session_invalid` global expiry (Web/Tauri/mobile dispatcher tests in M3–M5), and
  ordinary operations needing no Fresh; verifier migration as UID 10001 with read-only
  rootfs and write-failure 503; dual-role migration/eligibility; reset-enrollment state
  transitions and revoked terminal.
- Signed inventory tests cover canonical signature, subject binding, expiry, per-subject
  `sequence`/`revision`, A refresh/TTL expiry leaving B's bytes/ETag/SSE unchanged and
  emitting no global invalidation, 304 stability, expiry re-sign with a higher sequence,
  rejection of lower sequence/equal sequence different bytes/equal revision different
  signed content, dual-signed authority overlap, retired verify-only certificate
  validation, revocation, and untrusted display names; ETag/304 behavior is tested.
  G2-01/G2-03 vectors pass for inventory/host-policy/ticket/bundle JSON object envelopes,
  signed status transitions (`next→active→retiring→verify_only→retired`), appended
  invalid/valid retired-key signatures ignored, `verify_only→active` rejected, stripped
  signatures, bundle seed, expiry-only refresh digest unchanged and sessions preserved,
  `content_digest` formula, `bootstrap_id` 32 lowercase hex, ticket envelope; all six
  language runners match exact bytes. G3-02 catch-up tests: K0-only client accepts K1
  active/K0 retiring and reissued certificates, later K0-only rejected, tombstone
  non-resurrection, witness-only/no-pre-existing-signer introduction rejected, overlap
  issuance carries every active+retiring signature; G3-03 host-policy/password-ticket
  overlap responses include active+every retiring signer; unique vectors for G3-02/G3-03
  frozen under `contracts/protocol/vectors/`.
- Sealed bundle/locator tests (G3-01): issue → close console → lookup → restart returns
  identical bytes/fingerprint; reauth/proxy-only (no membership key); authority rotation
  while issued unchanged; master rotation supersedes/erases old epoch; consume/expire/
  supersede/revoke/reset-enrollment/restore-quarantine erase → uniform 404; disable 404
  while disabled (blob may remain); AAD/ciphertext tamper fails closed; 8 KiB limit; real
  Caddy route and portal allowlist (`/api/v1/bootstrap` reachable on portal `mesh`,
  unreachable on admin/internal/ops/hs `8003`/egress `8002`, all other public API paths
  404); backup/restore quarantine erases restored issued blobs.
- Maintenance contract tests (G3-08): helper reads `secrets.dir/ops.token` only from the
  read-only immutable secrets root (`0400`/`10001:10001`); freeze/thaw responses and
  `errors.json`/OpenAPI contract snapshot assert sole `maintenance_in_progress` (503) and no
  `maintenance_freeze` API error code.
- Subscription tests assert uniform `404` for unknown, revoked, disabled, and expired
  tokens on `/sub/*` and `/usage/*` (never 401/403/410), immediate invalidation of old
  tokens on rotation, no token in logs, `private, no-cache` + ETag/304 versus `no-store`
  for secret-bearing responses, and bundle lifecycle (first header consumption, duplicate
  409, missing header, expiry, reauth, rotate-credential without token, disable 404/enable
  conditions/revoked/reset-enrollment, pending-egress profile/`egress_available` toggle
  and `subscription_rev` bump).
- Traffic API/SSE tests assert the canonical query names, `range=live` shape, events
  `traffic`/`invalidate`/`reset`, heartbeat 15 s, `retry: 3000`, `traffic.max_streams=12`,
  queue depth 4, slow-consumer disconnect with a final error event, and `covered_ms`
  completeness: partial minute/hour buckets return `null`, cross-source/device coverage
  is not shared, restart and retention pruning preserve gaps, and totals remain exact.
- Restore/quarantine tests pass: a pre-revocation backup restored into quarantine leaves
  existing clients/hosts failing closed on unknown keys, does not revive revoked access,
  restores sealed issued-bundle blobs under a new master epoch and erases them all during
  `meshctl restore --quarantine` (forcing fresh enrollment bundles), and requires
  reconciliation/re-enrollment before quarantine lifts; the power-loss fixture preserves
  acknowledged security mutations and issued sequences with `synchronous=FULL`.
- Defaults verified against the decisions: inventory refresh 15 s / stale 45 s; server
  live snapshot stale after 8 s; subscription refresh default 1 h (minimum 15 min,
  maximum 24 h); host-policy/password-ticket key overlap ≥7 days; target-authority
  overlap 30 days; signed-inventory document TTL 15 min per subject; host-policy lease
  TTL 120 s default / 300 s max, poll 15 s (max 30 s), monotonic deadline
  `fetch_start + (expires_at - issued_at)` not wall-clock expiry.

### M2 · Deployment and egress integration

Deliverables:

- Multi-stage Dockerfiles for control plane and the egress image providing the two
  services `egress-proxy` and `egress-ctl`; Compose profiles for single-host and split
  using **host network + Unix socket** (G1-07): server containers run with
  `network_mode: host`; Caddy owns public `:80/:443` and vhost routing and explicitly
  configures `protocols h1 h2` on every server (HTTP/2 over TLS; no HTTP/3/QUIC, no UDP
  443); the control plane has no Caddy-facing TCP port and is proxied via
  `/run/ownmesh/control/app.sock` (dir `0750`, `10001:ownmesh-http`), with loopback
  `127.0.0.1:8002` (egress auth, bearer-only) and `127.0.0.1:8003` (ops `/healthz`,
  `/readyz`, `/metrics`, `/ops/v1/maintenance/freeze|thaw` with sole error code
  `maintenance_in_progress`, `/ops/v1/egress/join-tokens` with bearer
  `secrets.dir/ops.token` from the read-only immutable secrets root `0400`/
  `10001:10001`); Headscale binds loopback `127.0.0.1:8080`/`:50443` and STUN `3478/udp`;
  Caddy runs with **`admin off`** (no `127.0.0.1:2019` listener/API; config validated with
  `caddy validate`, atomically replaced, then Caddy restarted; health uses public/overlay
  HTTPS vhosts and `meshctl status`); Caddy public portal `mesh.<domain>` serves exactly
  `/sub/*`, `/usage/*`, `GET /api/v1/well-known/mesh`, exact `GET
  /api/v1/bootstrap/<32 lowercase hex>`, and ACME (public `/` and all other `/api/*`
  return 404; bootstrap absent/404 on admin/internal/hs `8003`/egress `8002`); public
  `hs.<domain>` exposes only the pinned-version Headscale node-control/Noise/DERP HTTP
  allowlist and returns 404 for management gRPC (`/headscale.v1.HeadscaleService/*`),
  `/api/v1`, `/metrics`, `/debug`, `/swagger`, and unknown paths; overlay-only `admin`
  (admin UI + `/api/v1/*` except well-known) and `internal` vhosts have no public DNS
  record; `server.socket_path`, `server.egress_auth_bind`, and `server.ops_bind` replace
  removed `bind`/`behind_proxy`/`trusted_proxies` keys. Egress split: single-host and split
  each define both `egress-proxy` (UID/GID `10002:10002`, HY2/GOST only, no control/metrics
  tokens or control credentials) and `egress-ctl` (UID/GID `10003:10003`, group
  `ownmesh-egress`; auth adapter, traffic/metrics/health/TLS manager, registration/pin staging, TLS
  renewal), with shared `/run/ownmesh/egress` (`0750` `10003:ownmesh-egress`,
  `auth.sock`/`gost-auth.sock` (+ optional `proxy-stats.sock` auxiliary/diagnostic only,
  not the sole stats source) `0660`; ctl accepts only peer UID 10002, proxy never
  exposes these sockets to clients); proxy binds loopback-only stats APIs
  `127.0.0.1:21090/tcp`/`127.0.0.1:21091/tcp` with proxy-owned secrets. Firewall/cgroup: `egress-proxy` outbound denies all
  loopback, RFC1918 private, link-local, CGNAT/overlay, multicast, metadata
  (`169.254.169.254`/`169.254.0.0/16`) and host-local destinations and allows public
  Internet only (no client outbound loopback exception); `egress-ctl` outbound allowlist is only loopback `127.0.0.1:8002` (or
  `[::1]:8002`), loopback `127.0.0.1:21090`/`127.0.0.1:21091`, overlay internal `:443`, and resolver `:53`; ctl inbound only adopted
  overlay `:9100/tcp` + local UDS, never public. Listeners: HY2 public/wildcard
  `0.0.0.0:443/udp` default owned by `egress-proxy` (independent of the adopted overlay
  identity), SOCKS `:21080/tcp` and relay `:21100-21199/udp` on the adopted overlay
  address owned by proxy, traffic/metrics/health HTTPS `:9100/tcp` on the adopted overlay address
  (`/traffic` JSON collector, `/metrics` Prometheus text, `/healthz`; Bearer `egress.metrics_token` constant-time, `no-store`) with pinned SPKI owned by ctl. `egress-tls` is owned by
  `egress-ctl` (`0750` `10003:ownmesh-egress`, group includes proxy UID 10002; `hy2/`
  cert+key readable by proxy group with key `0440` `root/10003`, `metrics/` readable only
  by ctl with key `0400`); renewal stages new pins via `POST /internal/v1/egress/tls`,
  waits for pin/subscription propagation, atomically replaces cert/key, signals proxy
  reload over UDS, retires old pin, and keeps the old pair active on failure. Per-service
  UID/GID/mount matrix (control-plane `10001:10001`, caddy `20001:20001` with only its own
  DNS secret, headscale `20002:20002`, `egress-proxy` `10002:10002`, `egress-ctl`
  `10003:10003` with writable `egress-tls`/`egress-state`, overlay-client `20003:20003`);
  healthchecks.
- **Headscale-authoritative addressing and two-phase profiles (G1-05/G1-06):** remove
  `overlay.control_address`, `overlay.egress_address`, and device `address_index`; adopt
  the exact IPv4/IPv6 assigned by the pinned Headscale after node registration, verify
  prefix/range and uniqueness, quarantine conflicts, and render DNS rules/endpoints from
  discovered infrastructure addresses. IPv4 prefix stays within `100.64.0.0/10` (default
  `100.64.0.0/16`, /16–/24); IPv6 prefix is a /48–/64 within `fd7a:115c:a1e0::/48`;
  invalid prefixes such as `fd00:64::/48` are rejected at config validation (G2-06).
  Single-host uses ONE overlay identity: egress is co-located and binds SOCKS/relay and
  metrics on the control host's adopted address (HY2 remains a public wildcard
  `0.0.0.0:443/udp` bind owned by `egress-proxy`) and does not join a second identity;
  split uses distinct control/egress identities. Subscription rendering is two-phase: a minimal
  `phase=join` profile (Tailscale endpoint using `bundle.headscale_url`, one-time auth key,
  persistent state directory, route-less bootstrap TUN, link-only addresses in
  `169.254.0.0/16` with no overlay/managed/egress/LAN/default routes) is fetched
  over the protected public portal to register the node; once the node is active the
  client polls the subscription endpoint with backoff until `phase=final` (≤60 s),
  validates the final profile (assigned overlay addresses, full routes/TLS pins, same
  state directory, no new node identity), and atomically switches to it; existing nodes
  fetch the final profile directly and proxy-only devices receive one-phase final
  profiles. Validation is phase-specific: final adopted addresses are required inside the
  overlay prefix and are not rejected as overlap; conflict/mismatch is rejected.
- Egress split services (G3-04/G3-06): `egress-proxy` runs pinned Hysteria 2 + GOST
  versions only (no auth adapter, metrics exporter, control tokens, or credentials);
  `egress-ctl` runs the auth adapter calling control over loopback `:8002` (single-host) or
  overlay-only `internal.<domain>` `:443` (split) with a bearer service token (ignores
  forwarded headers), traffic/metrics/health exporter with pinned-SPKI TLS on the adopted overlay
  address (`GET /traffic` JSON `{at, generation, counters, clock, cycle, earlier[]}` for the collector, `GET /metrics` Prometheus text, `GET /healthz`; every request Bearer `egress.metrics_token` constant-time, `no-store`; `egress.metrics_url = https://<adopted-egress-overlay-address>:9100/traffic`), loopback-only proxy stats polling `127.0.0.1:21090`/`:21091` with proxy-owned secrets, interface stats (vnStat or equivalent), registration/
  pin staging, and TLS key/cert generation in the writable `egress-tls` directory
  (temp+fsync+atomic rename, 0750 dirs/0440 HY2 key/0400 metrics key, immutable roots
  unchanged). Clean control starts `egress.phase=pending` with `features.egress=true`, no
  metrics URL/pin/SOCKS required, profiles omitting the egress endpoint with
  `egress_available:false` and stable ETag, and no collector polling; after the egress node
  joins and adopts its address, `egress-ctl` calls `POST /internal/v1/egress/register`
  (one-time join token + service identity) with addresses, TLS SPKI/cert, metrics port,
  node id; control verifies the address belongs to the egress Headscale node, atomically
  stores endpoint/pin, sets `phase=active`, bumps `subscription_rev`, renders
  `egress_available:true`, and starts collection; failure leaves pending and retries safely
  with no invented placeholder. Join tokens are issued by `POST /ops/v1/egress/join-tokens`
  (bearer `secrets.dir/ops.token` read-only root). TLS renewal (owned by `egress-ctl`)
  stages the new HY2/metrics SPKI pins via `POST /internal/v1/egress/tls`; control adds
  pins, bumps `subscription_rev`, renders profiles; after pin set/subscription propagation
  (`≥ refresh interval or operator confirmation`) ctl atomically replaces cert/key and
  signals `egress-proxy` reload over UDS, then retires the old pin; pending/failed staging
  leaves the old pair active. `egress-proxy` authenticates HY2 clients through the command
  helper on `/run/ownmesh/egress/auth.sock` (`/auth/hy2`) and GOST clients through the gRPC
  plugin on `/run/ownmesh/egress/gost-auth.sock` (peer UID checks) and binds loopback-only
  stats APIs `127.0.0.1:21090`/`:21091` with proxy-owned secrets (optional `proxy-stats.sock`
  auxiliary/diagnostic only, not the sole stats source); public HY2 `0.0.0.0:443/udp` coexists with Caddy
  `protocols h1 h2` (no HTTP/3/UDP 443).
- `meshctl` packaging per `10-deployment-and-operations.md` §2.3: self-contained Python
  3.12 zipapp/wheel plus `meshctl.pyz`, `SHA256SUMS`, and detached release signature;
  prerequisites are Python 3.12, curl, OpenSSL, Docker Engine 27+/Compose v2.29+;
  `meshctl bootstrap` generating config/secrets/env from `deployment.toml` per the
  per-service UID/GID matrix (not a blanket `10001:10001`; Caddy DNS secret `20001`,
  `egress-proxy` `10002`, `egress-ctl` `10003` owning `egress-state`/`egress-tls` with
  proxy-group-readable `hy2/` key `0440` and ctl-only `metrics/` key `0400`, shared
  `/run/ownmesh/egress` `0750` `10003:ownmesh-egress` sockets `0660`, control auth
  `10001`; `ops.token` only in read-only immutable secrets root `secrets.dir/ops.token`
  `0400` `10001:10001`); host-side backup helper (not the control API) running
  as root/operator with explicit local-volume access: calls
  `POST /ops/v1/maintenance/freeze|thaw` on loopback `127.0.0.1:8003` with bearer
  `secrets.dir/ops.token` read from the host secrets path/volume, uses/asserts sole
  `maintenance_in_progress` (503) error code (no `maintenance_freeze` API error), snapshots
  `control.db` (checkpoint/SQLite backup), quiesces
  Headscale (stop/copy or documented SQLite backup), snapshots secrets/auth-secrets/
  immutable roots/outbox, egress TLS state, and sealed issued-bundle blobs + master key,
  records `inventory_rev` and per-subject
  high-water map; artifact encrypted first then hashed; detached manifest includes
  `backup_id`, `created_at`, `format_version`, `schema_version`, `inventory_rev`, high-water
  map, Headscale snapshot metadata, artifact name/size/ciphertext SHA-256, signed by the
  host-side backup key `/etc/ownmesh/backup-signing-<kid>.key` (`0400`, root/backup UID;
  never in the API process; public half pinned offline); split profiles produce a composite
  backup sharing `backup_id`; audit archive key is control-plane read-only
  `signing/audit-archive-<kid>.key` (purpose `audit_archive`); restore,
  `meshctl restore --quarantine` reconciliation (rotate target-authority/host-policy/
  password-ticket keys, force re-enrollment/re-authorization, reconcile Headscale nodes
  against the intended active list, rotate instance master, erase all restored issued
  bundle blobs under the new epoch, revoke sessions/challenges
  before lifting quarantine), doctor, upgrade/rollback commands; idempotent tests; secrets
  have per-service ownership (`0400` files in `0700` dirs, app.sock dir `0750`
  `10001:ownmesh-http`, socket `0660`).
- Offline backup verification and restore-drill scripts: nightly verification checks the
  signed backup manifest and encrypted blob SHA-256/size without decryption; the
  quarterly restore drill decrypts only on an offline workstation holding the age identity
  (never on the server).
- Development Compose profile with fake Headscale/egress and seeded demo data for unit/dev
  convenience only; clean-host quickstart/dry-run checklist per
  `10-deployment-and-operations.md` §2.1/§2.4 with **real pinned Headscale** acceptance:
  download `meshctl.pyz` + `SHA256SUMS` + detached signature + `release-key.pub`, verify
  the release-key SHA-256 fingerprint from the documented independent channel, verify the
  signed checksum with OpenSSL/minisign, then bootstrap and onboard a clean client through
  join → final profile to the overlay-only admin origin.
- **Unified host-agent (G1-02/G1-03/G1-04):** implement `services/host-agent/` as one
  shared Go codebase with Windows and Linux platform adapters (no personal names/paths).
  It listens on the host's adopted overlay address `:22380` with an in-process SSH server
  (publickey-only, host-agent-generated host key), exposes only allowlisted `sftp`
  (path-confined), `ownmesh-rfb`, `ownmesh-transfer` (binary/framed
  begin/resume/write/commit/abort/status; host-allocated opaque `transfer_id` and temp,
  principal/destination-bound records, host readback SHA-256, atomic no-replace commit,
  expiry cleanup; G2-11), and fixed `file-op`/clipboard/password-rotation exec channels;
  enforces the RFB policy guard per authenticated principal (post-auth allowlist includes
  canonical fixed 32-bpp SetPixelFormat, SetEncodings limited to Raw/CopyRect/Hextile/Tight
  filters 0–4/DesktopSize/ExtendedDesktopSize/Fence and gated text, FramebufferUpdateRequest,
  Fence, gated input; hostile pixel formats or non-allowlisted encodings close; no
  Continuous Updates/`EnableContinuousUpdates`; G2-12/G3-05) and the signed
  policy lease (poll every 15 s, max 30 s; TTL 120 s default/max 300 s; deadline
  `fetch_start + signed duration` on a suspend-inclusive monotonic clock (Linux
  `CLOCK_BOOTTIME`, Windows `GetTickCount64`; resume-close/refresh fallback where no
  suspend-inclusive clock exists; no `QueryUnbiasedInterruptTime`); clock steps/
  suspend/delayed response/failed refresh close all channels/relays immediately when
  expired; G2-04/G3-07). It verifies inventory authority catch-up (G3-02: pre-existing
  eligible signer may introduce unseen kids; tombstones permanent; overlap MUST dual-sign)
  and host-policy/password-ticket responses under the G3-03 rule (at least one valid
  signature under a persisted pre-existing pinned key; unknown/unpinned witness signatures
  ignored; malformed signature/duplicate kid/unknown field/invalid key/payload-pin mismatch
  fail closed; server includes active + every retiring key during overlap). Durable pin
  state (`policy-keys.json`, immutable bindings, status/retirement/tombstone records)
  uses Linux `/var/lib/ownmesh/host-agent/policy-keys.json` (`0600`, dir `0700`, service
  UID) and Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json` (ACL restricted to
  host-agent service identity/SYSTEM/administrators), written temp+fsync+atomic rename+dir
  fsync; installation pins apply only on first boot when no persisted state exists; missing
  state with stale install pins and corrupt state fail closed (re-enrollment required);
  upgrades preserve pins and restart never rolls back to installation pins; grants/peers/
  leases stay memory-only and a restart fetches a fresh lease before any SSH authorization
  (no stale grant reuse). No `authorized_keys`, no system
  OpenSSH, no `shell`/arbitrary exec/`direct-tcpip`/agent/X11/remote/Unix forwarding; raw
  VNC (parameterized UltraVNC or X0tigervnc) stays loopback-only and reachable only by the
  agent service identity; password-host uses a loopback pipe with a distinct
  password-ticket key; install/uninstall documentation and rollback.

Exit criteria:

- `docker compose config` and generated-config tests pass in CI, and the Linux host-network/
  Unix-socket Compose matrix passes an integration test of the actual listeners: Caddy
  public `mesh`/`hs` routes (`mesh` portal serve set `/sub/*`, `/usage/*`,
  `/api/v1/well-known/mesh`, exact `GET /api/v1/bootstrap/<32 hex>`; bootstrap absent/404 on
  admin/internal/hs `8003`/egress `8002`), Caddy `protocols h1 h2` (no HTTP/3/QUIC, no
  Caddy UDP 443), control only via `app.sock`, loopback-only `8002`/`8003` with Caddy
  `admin off` (no `2019` listener), public `hs` 404 for gRPC management/api/metrics/debug/
  swagger/unknown with real pinned client join/DERP success, Headscale loopback
  operator-only, overlay-only `admin`/`internal`; egress-proxy/egress-ctl two process
  services with UIDs 10002/10003, socket ownership via `ss`/`ps` (HY2 public
  `0.0.0.0:443/udp` + overlay `:21080/tcp`/`:21100-21199/udp` owned by proxy; overlay
  `:9100/tcp` owned by ctl), UDS peer-UID restriction, and no public path to `/internal/*`,
  raw VNC, Headscale metrics/admin/debug, or control loopback ports.
- Real pinned Headscale + Compose acceptance (single-host and split clean start) passes on
  a clean host: bootstrap → address adoption/conflict quarantine → first bundle → two-phase
  join/final profile (≤60 s, atomic switch, same node identity; IPv4/IPv6 addresses inside
  supported prefixes including `fd7a:115c:a1e0::/48`; invalid `fd00:64::/48` rejected) →
  overlay-only admin login; smoke verifies public portal-only routing (`/sub/*`, `/usage/*`,
  `/api/v1/well-known/mesh`, exact bootstrap lookup; public `/` and other `/api/*` plus
  `/healthz` return 404), subscription fetch/304 and uniform 404, per-subject inventory/304
  and dual-sign/status/`content_digest`/G3-02 catch-up verification, egress auth allow/deny
  through loopback `:8002`, traffic sample ingestion/query with `covered_ms`, and SSE.
  Clean split: control starts `egress.phase=pending` without egress URL/pin and renders
  `egress_available:false`; `egress-ctl` joins/adopts/`POST /internal/v1/egress/register`
  sets active/pin/subscription_rev and `egress_available:true`; registration failure/restart
  preserve/retry; single-host uses one identity. Public `hs` negative gRPC/unknown 404 and
  real client join/DERP both pass (G2-05). From actual Headscale and egress-proxy/
  egress-ctl host-network containers, Caddy admin config read/write/load/stop all fail (no
  admin listener) and health does not depend on the admin API (G2-02). G3-04/G3-06: with
  production UIDs/firewall in single-host and split, registration/TLS staging and a public
  HY2 authentication succeed; `egress-proxy` public egress works while loopback/private/
  control `8002`/`8003`/overlay internal/admin/metadata/link-local/CGNAT/multicast requests
  are rejected; `egress-ctl` reaches only loopback 8002, loopback stats 21090/21091, or overlay 443/DNS 53; UDS peer UID
  enforced (`auth.sock`/`gost-auth.sock`, optional `proxy-stats.sock` auxiliary/diagnostic only); Caddy+HY2 coexist with real external HY2 auth through UDS/ctl/control, Caddy
  HTTPS h1/h2 success, and overlay-only SOCKS/traffic/metrics; TLS renewal tests old-pair fallback
  and reload.
- Backup/restore/migration drill passes in an isolated temp directory: host-side helper
  freeze/thaw (`POST /ops/v1/maintenance/freeze|thaw`, bearer `secrets.dir/ops.token` from
  read-only immutable root, helper actual path, sole `maintenance_in_progress` 503 code),
  Headscale quiesce, split composite backup shared `backup_id`, manifest ciphertext
  hash/size, freeze auto-expiry/restart and timeout/process-death/parallel-join/key-rotation
  tests pass; backup includes sealed issued-bundle blobs + master key, restore enters
  quarantine, erases restored issued blobs under a new epoch, existing clients/hosts fail
  closed, and `meshctl restore --quarantine` reconciliation (key rotation, re-enrollment/
  re-authorization, Headscale node reconciliation, master rotation, session/challenge
  revocation) is required before service. Per-service identity tests pass under read-only
  rootfs and real UIDs: each service cannot read others' secrets, Caddy reads only its DNS
  secret, egress TLS issuance/renewal/pin staging (`POST /internal/v1/egress/tls`)/reload/
  old-pair fallback/failure leaves old pair active, `egress-proxy` has no control/metrics
  tokens, `egress-ctl` owns writable `egress-tls` (proxy-group-readable `hy2/` key 0440,
  ctl-only `metrics/` key 0400), `ops.token` only read-only immutable root, backup signing
  key `/etc/ownmesh/backup-signing-<kid>.key` is host-side/not in API; files are `0400` in
  `0700` dirs, never printed; the backup signing key public half is pinned offline, and
  offline verify plus restore-drill scripts pass without decrypting on the server.
- Clean-host quickstart validation reaches a logged-in admin console after independent
  release-key fingerprint verification and signed `SHA256SUMS` verification; the quickstart
  dry-run checklist passes.
- Host-agent suites pass on ubuntu and windows-latest (shared Go tests with `-race`, Windows
  path corpus, Linux units): malicious raw SSH/RFB clients cannot escalate view→control,
  use denied clipboard, open `direct-tcpip`/`shell`/forwarding, or reach raw VNC; a
  scripted policy poll + grant downgrade/revocation/disable closes an active channel within
  30 s and monotonic lease expiry closes all channels and denies new auth (clock ±300 s,
  backward step, delayed response, suspend past expiry with an open channel, Windows
  `GetTickCount64` + resume-close fallback, no `QueryUnbiasedInterruptTime` residue);
  1 hour of unchanged grants survives renewals without state rewrites; G3-03: old-only host
  returns during overlap and learns new keys; complete process/OS restart after old signer
  stops uses persisted pins, fresh lease, no new bundle, no stale grants; missing state
  with stale install pins and corrupt state fail closed; installation pins never roll back;
  unknown witness ignored; malformed signature/duplicate kid rejected; old-key payload after
  retirement rejected; Windows/Linux pin paths and atomic writes tested; G3-02 catch-up
  vectors pass; legal SetPixelFormat and allowlisted encodings are admitted and hostile
  pixel formats/encodings close the relay, with a full actual packaged patched noVNC/real
  TightVNC/TigerVNC and mobile first-frame trace (exact wire offers, RGB, pacing, clipboard,
  release WebView; M3 exit); host-owned transfer begin/resume/write/commit/
  abort passes with cross-principal temp/transfer_id rejection; no password-authentication
  path, `authorized_keys`, or OpenSSH dependency exists.

### M3 · Web and desktop UI MVP

Deliverables:

- `apps/web` restructured per `08-web-and-desktop-architecture.md` into
  app/pages/features/components/platform/i18n/styles; tokens generated to CSS;
  Radix/React Aria primitives where applicable; i18next en + zh-CN with same-PR bilingual
  UI updates and logical-key/placeholder plural parity (G1-24: English `_one`/`_other`,
  Chinese `_other`, zero/one/many fixtures).
- Routes for overview/devices/traffic/security in the Web build; remote/files routes are
  registered only in the Tauri build/capability and are never registered in Web or
  included in its entry graph/chunks. Query layer, live-traffic store, SSE with backoff,
  desktop polling adapter; static asset caching/compression server-side. Fresh/step-up
  dialog preserves drafts and retries the failed sensitive operation once after step-up;
  step-up errors dispatch by endpoint/stable code: `403 step_up_failed` and `429
  rate_limited` stay inline with session/CSRF/draft preserved, only `401 session_invalid`
  expires globally; disabled-device UI offers proxy-only enable or valid overlay enable,
  and an invalid-node overlay device shows "Reset enrollment" → pending → enroll (no dead
  end; revoked terminal; G2-10/G2-13). Source/target pickers include dual-role devices (a
  desktop can be both source and managed target) and permissions remain directional and
  deny-by-default.
- Visual direction from `05-brand-identity-and-voice.md`, `06-design-system.md`, and
  `07-ux-and-interaction.md` applied across light/dark and responsive layouts.
- Vitest + Playwright offline suites including build-graph assertions and E2E checks that
  Web direct remote/files paths are unavailable; size budgets; axe scan; visual snapshots
  optional.
- `apps/desktop` ported to runtime-configured control origin/target authority; no compiled
  personal peers; Rust core split (`mesh-core`, `mesh-platform`) with commands wired to the
  new UI; single-instance, logging, and package scripts sanitized.
- Desktop credential path is Rust-owned (hard deliverable): native prompt, credential
  derivation and OS vault in Rust, VncAuth terminating in Rust, a loopback-only
  **WebSocket** RFB bridge for noVNC with a single-use 256-bit token (30 s redemption,
  redacted from logs), strict `Host`/`Origin` validation against Tauri app origins, single
  client, immediate close on disconnect/policy change, and release CSP `connect-src`
  allowing only `'self' ipc: http://ipc.localhost ws://127.0.0.1:*`; no credential in IPC
  schemas/logs/crash data, and zeroization tests (04 §4.7, ADR-0009, G1-16). Desktop SSH
  uses in-process `russh` with a `Signer` backed by OS vault/CNG non-exportable P-256
  keys (no system OpenSSH, no temporary key files, G1-15). RFB post-auth uses the canonical
  fixed 32-bpp SetPixelFormat and real decoder trace (G2-12). The packaged app ships only a
  pinned upstream noVNC release plus the first-party narrow patch under
  `apps/desktop/third_party/novnc/` (exact version in `contracts/version.json`, MPL-2.0
  notices, patch file, build script, patched-source/source-bundle manifest; upstream
  unmodified noVNC is not shipped). The patch emits exact canonical SetPixelFormat bytes
  (shifts 16/8/0), offers only the guard-allowed SetEncodings (Raw/CopyRect/Hextile/Tight
  filters 0–4/DesktopSize/ExtendedDesktopSize/Fence; text only when clipboard granted),
  never offers/enables Continuous Updates/`EnableContinuousUpdates`, preserves request
  pacing 60/30/15 requested, and fixes RGB decoding; VncAuth stays terminated in Rust and
  no credential crosses IPC (G3-05).
- File workspace uses the host-owned `ownmesh-transfer` subsystem client
  (begin/resume/write/commit/abort/status; opaque host `transfer_id`s, never client-sent
  `.ownmesh-part-*`/`.ownmesh-trash*` paths; client-local download temp only) with journal
  encrypted locators and root registries (G1-17/G2-11):
  restart resolves roots, verifies size/mtime/binding/prefix hashes, and presents a
  re-selection flow (`needs_reselect`) when a folder/URI grant is missing or expired;
  orphan cleanup touches only client-local temp names in journal-referenced roots.
- Clients verify signed inventory (`GET /api/v1/inventory`: signature, subject binding,
  expiry, per-subject highest `sequence` and `revision`, rollback/equal-sequence-different-
  bytes/same-revision-different-content rejection, signed `authority_keys[].status`
  forward transitions plus G3-02 catch-up with witness signatures never deriving trust,
  bundle seed, `content_digest` stability across expiry-only refresh with sessions
  preserved, retired verify-only keys, revocation, target certificates with strictly higher
  `revision` and `certificate_id`; display names untrusted) before remote/files or other
  grant-gated actions; `/devices` is used only for display; G3-03 host-policy/ticket
  verification uses any persisted pre-existing pinned signer.

Exit criteria:

- Web first-load JS ≤ 110 KiB gzip, entry contains no `@tauri-apps` strings; size gate
  passes; offline E2E covers both widths and themes and asserts Web direct remote/files
  routes are unavailable, no remote/files chunk loads, and Web registers no remote/files
  route.
- Desktop builds and tests pass on Windows and Linux (both required; missing runner =
  BLOCKED); `cargo test --locked` passes without private files.
- Rust-owned VncAuth bridge tests pass in release Tauri WebViews on Windows and Linux with
  the production CSP: native prompt/derivation/vault, VncAuth terminates in Rust,
  loopback-only WebSocket bridge with single-use 256-bit token, 30 s redemption, wrong-
  origin/Host/token and second-client rejection, navigation attempts rejected, immediate
  close on disconnect/policy change, no credential crossing IPC/logs/crash data, IPC schema
  has no credential read-back, zeroization tests pass; in-process `russh` with vault/CNG
  `Signer` connects with a non-exportable P-256 key and no temporary key files/OpenSSH.
- Patched noVNC acceptance (G3-05): the actual packaged patched noVNC through the Rust
  loopback WebSocket bridge and real host-agent guard against real TightVNC and TigerVNC
  asserts exact SetPixelFormat bytes (shifts 16/8/0), exact SetEncodings allowed list, no
  Continuous Updates/`EnableContinuousUpdates`, colored first frame with correct RGB,
  request pacing at 60/30/15 requested updates/s, clipboard gating, and release-WebView
  integration (Windows WebView2 and Linux WebKitGTK, production CSP); patch apply/compare
  against the pinned upstream tag is deterministic; MPL-2.0 notices, patch/build script,
  patched source, and release source-bundle inclusion are verified; mobile decoders pass
  the shared format/encoding tests.
- Remote/file loopback fixtures and Rust/Go protocol tests pass.
- Step-up and lifecycle tests pass on Web (Playwright) and Tauri adapters: wrong password/
  TOTP/rate limit → 403 `step_up_failed`/429 keeping session, CSRF and draft; successful
  retry; only 401 `session_invalid` logs out; reset-enrollment UI recovery path works with
  no dead end.
- Desktop↔host integration on Windows and Linux reaches remote desktop and file workspace
  through the shared host-agent overlay endpoint `:22380` (no `:22`/OpenSSH path), passes
  the RFB view/control/clipboard guard (canonical SetPixelFormat and full handshake→
  SetPixelFormat→SetEncodings→first-frame trace with the actual packaged patched noVNC and
  mobile decoders against real TightVNC/TigerVNC; exact wire offers/colors/pacing; hostile
  pixel formats/encodings rejected) and monotonic policy lease (fetch_start deadline,
  suspend/clock step behavior, persisted pins), completes host transfer
  begin/resume/write/commit/abort with readback
  verification and client-local download temp, rotates a host key / revokes a grant, and
  observes session termination within 30 s with the distinct password-ticket key flow; an
  inactive/expired lease denies new sessions.
- Signed-inventory verification tests pass (tampered signature, wrong subject, expiry,
  A-refresh isolation, 304 stability, rollback, equal-sequence/equal-revision violations,
  sequence expiry re-sign, signed status transitions with appended retired valid/invalid
  signatures ignored and `verify_only→active` rejected, stripped signatures, bundle seed,
  `content_digest` unchanged/session preserved on expiry-only refresh, dual-signed
  authority overlap with all active+retiring signatures, G3-02 K0-only catch-up/tombstone
  non-resurrection/witness-only rejection vectors, retired verify-only certificate
  validation, revocation, untrusted display name); security decisions use verified
  inventory, not `/devices`; Fresh/step-up
  retry preserves drafts; dual-role pickers expose both directions; journal
  locator/needs_reselect and wrong-file reselect tests pass.
- Desktop budgets are the `11-performance-engineering.md` §4.1/§4.3 values (cold start to
  usable login/overview ≤2.0 s warm cache; remote in-session resume ≤2 s once transport is
  available; Web JS/CSS gates); UI catalogs are bilingual in the same PR with logical-key
  plural parity.
- Client cadence and caching match the decisions: signed inventory refresh 15 s (stale
  45 s), subscription/profile refresh default 1 h (minimum 15 min, maximum 24 h), live
  state never treated as fresh beyond 10 s, and conditional GET/304 with `no-store` for
  secret-bearing responses.

### M4 · Shared Go engine and HarmonyOS

Deliverables:

- `packages/remote-go` extracted from the legacy module, internal packages split, personal
  constants removed, generated peer files replaced by runtime/bootstrap data, VncAuth
  handshake implemented/verified, C ABI exports for HarmonyOS; fd ABI frozen: the engine
  borrows and duplicates (`dup`/`F_DUPFD_CLOEXEC`) caller fds and never closes them;
  journal schema with encrypted locators/root registries/prefix hashes/`needs_reselect`
  and bounded orphan cleanup; host-owned `ownmesh-transfer` client flows
  (begin/resume/write/commit/abort, opaque host transfer_id, client-local download temp, no
  client-supplied hidden temp paths); dual-signed JSON object envelopes with signed
  `authority_keys.status`/trust-state verification, G3-02 authenticated catch-up
  (pre-existing eligible signer may introduce unseen kids; immutable bindings/permanent
  tombstones; witness-only/no-pre-existing-signer introduction rejected; overlap MUST
  dual-sign active+retiring), `content_digest` expiry-refresh
  stability, `bootstrap_id` 32 lowercase hex, and target-certificate
  `revision`/`certificate_id` verification; canonical fixed 32-bpp SetPixelFormat
  (shifts 16/8/0) and allowed-encoding allowlist shared by mobile native decoders (Raw,
  CopyRect, Hextile, Tight filters 0–4, DesktopSize, ExtendedDesktopSize, Fence; no
  Continuous Updates, Tight JPEG/PNG, QualityLevel/CompressLevel, ZRLE, TRLE) with
  cross-language format/encoding tests; 1.x request-cadence pacing (60/30/15 requested
  updates/s) with Continuous Updates not negotiated (G1-23/G2-12/G3-05).
- `apps/harmony` restructured into logical layers, bilingual resources, runtime bootstrap
  validation (canonical 04/`contracts/bootstrap` schema), no fixed domain/IP/node names,
  physical-network portal/profile fetch before VPN connect or update: two-phase join
  profile (route-less link-only 169.254/16 TUN) → Headscale registration → adopted
  IPv4/IPv6 (inside `100.64.0.0/10` and `fd7a:115c:a1e0::/48` prefixes) → poll final
  profile (≤60 s) → atomic switch with the persistent Tailscale state directory; bundle
  lifecycle (`X-OwnMesh-Bootstrap` first consumption, reauth after disable→enable/404,
  reset-enrollment recovery from disabled invalid-node device) and Fresh/step-up preserving
  drafts with 403 `step_up_failed`/429 local errors (only 401 `session_invalid` logs out);
  per-subject signed-inventory verification (revision/sequence, signed status transitions,
  content_digest, bundle seed, dual-sign overlap, G3-02 catch-up/tombstones, retired
  verify-only keys, certificate
  revision), uniform-404 handling, status freshness ≤10 s, reconnect ≤3 attempts/5 min,
  pending-egress profile `egress_available:false→true`; journal
  locator/`needs_reselect`, fd borrow/dup ABI at the NAPI boundary, host-owned transfer
  upload/resume/download with client-local temp, canonical SetPixelFormat and allowed
  encoding decoder (shared format/encoding vectors), no Continuous Updates;
  Canvas/state/polling performance fixes.
- Env-driven build scripts (no hard-coded absolute host paths); arm64 release / x86_64 debug split;
  content checker updated; license rawfiles cover all direct dependencies; CI produces an
  unsigned HAP with SHA-256 hashes, CycloneDX SBOM, notices, and corresponding-source
  manifest; PRs run `harmony-static` only while the mandatory release-tag `harmony-build`
  job runs on a self-hosted Windows/designated build machine (missing = BLOCKED); optional
  nightly smoke builds are distinct and never a release exemption (G3-09); official
  signing uses the offline/HSM handoff, never CI.
- Node logic tests, Go unit/race tests (including signed-inventory negative cases and
  G3-02 catch-up vectors, physical-network portal fetch while the VPN is down or rebuilding,
  dual-sign/status/content_digest verification, Fresh step-up 403/429 semantics,
  bundle/reset-enrollment lifecycle, host transfer, SetPixelFormat/allowed encodings, fd
  error/cancel/reuse, journal reselect), HAP content checks, emulator/device acceptance
  runs, real patched noVNC/mobile decoder first-frame traces.

Exit criteria:

- Go engine tests pass with `-race`; exact-byte vectors match across Python/Rust/Go/
  Kotlin/ArkTS/TS, including JSON object envelopes, signed
  status transitions, G3-02 catch-up/tombstone/MUST-dual-sign, content_digest, certificate
  ordering, retired-key verification, and no Continuous Updates negotiation; fd borrow/dup/
  close tests pass on the NAPI/C ABI boundary; host transfer and SetPixelFormat tests pass
  with the shared mobile decoder format/encoding tests and real patched noVNC/mobile
  first-frame trace.
- Harmony static checks pass from a clean clone; the mandatory `harmony-build` tag job
  produces the unsigned HAP on its self-hosted Windows/designated build machine and the
  HAP contains no personal strings; PR static checks and optional nightly smoke builds are
  distinct and never a release exemption (G3-09); device acceptance/smoke evidence is
  recorded (missing runner/device = BLOCKED).
- Mobile budgets are the `11-performance-engineering.md` §4.3 values (HAP size, VPN memory,
  cold start, frame rate, input latency, battery — hardware-sensitive rows tracked on the
  named device); status freshness ≤10 s; reconnect ≤3 attempts/5 min; signed inventory
  refresh 15 s (stale 45 s); subscription refresh defaults to 1 h; two-phase join/final
  profile refresh succeeds before connect/update and while the tunnel is down/rebuilding
  over the physical network; signed-inventory negative tests, dual-sign/status overlap,
  G3-02 catch-up, mobile decoder format/encoding tests,
  Fresh step-up local 403/429, bundle/reauth/reset-enrollment, journal reselect, host
  transfer, SetPixelFormat/allowed encodings, and HAP content checks (no signing keys) pass.

### M5 · Native Android client and guards

Deliverables:

- Gradle project with version catalog and modules (`app`, `core:*`, `feature:*`); Compose
  design system consuming generated tokens; adaptive phone/tablet navigation; en + zh-CN
  with same-PR bilingual UI updates.
- Admin login/trusted device (Keystore P-256), devices/overview/traffic/security screens;
  per-subject signed-inventory verification (revision/sequence, signed `authority_keys`
  status forward transitions, G3-02 catch-up and tombstone non-resurrection, with witness
  signatures never expanding trust, `content_digest`
  expiry-refresh stability, bundle seed, dual-sign overlap where every active+retiring key
  must sign, retired verify-only keys, certificate revision) with negative tests; Fresh/step-up dialog preserving
  session/CSRF/drafts with 403 `step_up_failed`/429 local errors (only 401
  `session_invalid` logs out) and retrying the sensitive action; reset-enrollment recovery
  UI from disabled invalid-node devices (no dead end); dual-role-aware device pickers.
- Android `libbox` built from a pinned sing-box source tag with fixed Go/NDK/gomobile
  toolchains in a reproducible CI job; source tag, toolchain versions/digests, patches,
  SHA-256, CycloneDX SBOM, checksums, notices, and corresponding source recorded; no
  official prebuilt AAR is assumed.
- VpnService lifecycle with a VPN `specialUse` foreground service/notification as the only
  FGS, bootstrap/onboarding with two-phase join/final profiles (poll ≤60 s, atomic switch,
  same state directory; join route-less link-only 169.254/16 TUN; final adopted IPv4/IPv6
  inside `100.64.0.0/10` and `fd7a:115c:a1e0::/48`; pending-egress profile
  `egress_available:false→true`), bundle lifecycle (`X-OwnMesh-Bootstrap` first
  consumption, reauth after disable→enable/404, `rotate-credential` metadata refresh,
  reset-enrollment→pending→enroll), Fresh/step-up local semantics, subscription
  refresh/rollback with uniform-404 re-bootstrap, and protected
  physical-network bootstrap/subscription/profile fetch via `VpnService.protect()`; no
  dataSync service or permission, background transfers pause after the current chunk and
  resume on return; no location permission.
- JNI bridge to `packages/remote-go` implementing the borrowed/duplicated fd ABI (shim
  detaches `ParcelFileDescriptor`, engine duplicates, shim closes the detached original in
  `finally`; engine errors/cancel never close caller fds); file workspace (SAF,
  upload/download/resume through host-owned `ownmesh-transfer` begin/resume/write/commit/
  abort with client-local download temp; no client-supplied hidden temp paths) with
  encrypted journal locators, `needs_reselect` when a SAF grant is missing/expired,
  prefix/binding hash verification, bounded orphan cleanup; remote desktop surface + input
  + clipboard (explicit action, 64 KiB) with canonical fixed 32-bpp SetPixelFormat
  (shifts 16/8/0) and the shared allowed-encoding decoder list, request-cadence pacing
  only, and no Continuous Updates negotiation (G1-23/G2-11/G2-12/G3-05).
- WS9 Guards: WFP/nftables policy generators in `packages/guards/`, signed short-lived
  recovery tickets bound to a policy hash, unit tests, isolated Linux network-namespace
  and Windows WFP kernel tests, and `docs/design/15-guards.md`; the CI `guards` job remains
  required (unit tests on PR; kernel tests nightly/self-hosted). G1-20 behavior: WFP objects
  persisted/installed in a transaction with dynamic sessions only for recovery; nft
  inbound-reply exemption only on `ct direction reply`; the rescue endpoint allowed only
  via a signed grant; recovery-created connections torn down via TCP teardown / ct-mark
  drop when the grant/allow expires;
  guards are not enabled by default.
- JUnit/Compose tests, JNI loopback tests, emulator smoke instructions, APK content/size
  checks, CI job.

Exit criteria:

- `./gradlew testDebugUnitTest assembleDebug` passes in CI; release build scripts documented
  and the required tag build produces unsigned APK hashes/SBOM for the offline signing
  handoff; missing SDK/build machine = BLOCKED.
- Device/emulator acceptance records cover VPN connect/disconnect, login, overview,
  traffic, permissions, host transfer (resume/reselect), remote view, two-phase profile
  switch (IPv4/IPv6, pending egress), Fresh step-up local retry, reauth after
  disable→enable, reset-enrollment; known limitations documented
  honestly; missing device = BLOCKED.
- Mobile budgets are the `11-performance-engineering.md` §4.3 values (APK size, cold start,
  VPN memory, frame rate, input latency, battery — hardware-sensitive rows tracked on the
  named device); status freshness ≤10 s; reconnect ≤3 attempts/5 min; subscription refresh
  default 1 h; signed inventory refresh 15 s (stale 45 s); profile refresh (join/final)
  succeeds while the tunnel is down/rebuilding over the protected physical socket; manifest
  declares only the VPN `specialUse` FGS and no dataSync service/permission; uniform 404
  stops polling and requires a new/`reauth` bundle; signed-inventory negative tests,
  dual-sign/status/content_digest, G3-02 catch-up, certificate revision ordering, host
  transfer, SetPixelFormat/allowed-encoding decoder trace, JNI fd error/cancel/reuse tests,
  and journal reselect tests pass.
- Guards exit (G1-20): WFP/nftables policy/generator unit tests pass on PR; Linux namespace
  and Windows WFP kernel tests pass nightly/self-hosted; persistent-object transaction,
  installer-exit/crash/reboot/tunnel-loss, recovery connection kept past expiry, rescue
  signed-grant, and `ct direction reply` tests pass; recovery-ticket signature, expiry,
  single-use, and policy-hash binding tests pass; guards are disabled by default;
  `docs/design/15-guards.md` is complete; CI `guards` job is required.

### M6 · Assurance, docs, and release candidate

Deliverables:

- Complete English + zh-CN mirrors for design docs (`00`–`15`), ADRs,
  user/self-hosting/development docs, troubleshooting, SECURITY/CONTRIBUTING/COC/CHANGELOG,
  third-party notices, and SBOM; UI catalogs remain bilingual in the same PR, and CI blocks
  missing or stale mirrors (design/ADR mirrors under the 10-working-day policy). Creating
  and reviewing the `docs/zh-CN/` mirrors is an explicit execution item and remains a
  release gate until complete (G1-24 / C-04).
- Cross-platform CI green; secret/personal-data/brand/license scans clean; performance
  ledger with measured results vs `11-performance-engineering.md`, including mobile
  budgets and one complete pre-1.0 **continuous 24 h soak** result from the self-hosted
  Linux `soak` runner/VM (or externally supervised VM; `runs-on: [self-hosted, linux,
  soak]`, timeout 1620 min) with uploaded durable metrics/logs/SHA-256 checksums/timestamps
  and verified cleanup (stack/volumes destroyed or recycled, temporary credentials rotated,
  no residual containers/volumes). A hosted workflow only dispatches/collects; missing
  runner/evidence/cleanup is BLOCKED and never replaced by several fresh 6 h hosted runs.
- Release gates recorded: self-review, GPT-6-Astra xhigh design-review rounds,
  threat-model verification, automated security tests, and the **M0.5 vertical slice**
  all complete with every blocking finding closed; G2-01..G2-15 focused acceptance
  evidence (including clean split startup, backup helper/freeze/Headscale quiesce,
  per-service UID/TLS renewal, retired-authority vectors, monotonic lease, Caddy admin off,
  public hs allowlist, lifecycle recovery, SetPixelFormat, host transfer) and
  G3-01..G3-09 closure evidence (six G3 closure cases, GetTickCount64/resume-close,
  maintenance helper actual path/sole `maintenance_in_progress`, patched noVNC wire/MPL/
  source/patch checks, HarmonyOS HAP tag-gate/PR-static/optional-nightly wording) is
  recorded. An independent third-party penetration test is recommended before exposing an instance
  to untrusted networks; it is not a 1.0 release blocker and its absence is recorded as
  residual risk.
- Release signing handoff (build → offline sign → publish verify): CI produces unsigned
  artifacts with SHA-256 hashes, SBOM, provenance, notices, and corresponding source; the
  offline release-signing environment or organization HSM/hardware token signs the Ed25519
  release manifest plus Windows Authenticode, APK, and HAP — with the **single maintainer
  operating the offline hardware token at launch**, and **two-person custody mandatory once
  a second maintainer is appointed** (G1-21, ADR-0010; do not claim dual control at
  launch). The release checklist has one classification/custody rule per artifact and stage
  (`12` §6, `13` §5/§6, ADR-0010; G2-15): mobile signing uses this same
  launch-second-maintainer custody branch with no separate rule; the lab LCP budget in
  `11` §4.1 is a deterministic CI gate while hardware-sensitive metrics stay tracked
  (ADR-0007). The CI release/publish job verifies signatures, checksums, provenance, and
  the signed manifest before publishing. Container images use keyless Sigstore/OIDC signing
  and provenance. The release source bundle contains the pinned upstream noVNC tag,
  `apps/desktop/third_party/novnc/` patch/build script/patched files, and MPL-2.0 notices;
  the release job verifies `novnc-patch`, license checks, and patched source/notice
  inclusion.
- Release candidate artifacts built for **all required platforms** (Windows, Linux, Android,
  HarmonyOS HAP via the mandatory release-tag self-hosted build — PR static checks and
  optional nightly smoke builds distinct, never a release exemption, server images,
  `meshctl`) plus the release source bundle, with
  verification instructions and a reproducible rebuild comparison; missing platform
  evidence is BLOCKED, not skipped.

Exit criteria:

- All budgets in `11-performance-engineering.md` pass or have approved, documented
  exceptions; the pre-1.0 continuous 24 h soak on the self-hosted `soak` runner/VM +
  benchmark ledger with durable evidence/cleanup is recorded (G1-22/G2-14).
- Clean-clone quickstart reaches a working single-host deployment against the **real pinned
  Headscale** and the split profile acceptance passes, including independent release-key
  fingerprint verification, signed `SHA256SUMS` verification, and release artifact
  signature verification; a missing runner/environment is BLOCKED, never recorded as
  passed.
- No open S0/S1 defects; release checklist in `12-quality-testing-release.md` complete.
- Self-review, GPT-6-Astra xhigh rounds, threat-model verification, and automated security
  tests are recorded with all blocking findings closed; third-party penetration-test status
  (performed or residual risk) is recorded.
- All zh-CN mirrors are complete, the UI same-PR bilingual gate is green, and no
  user-facing translation is stale.
- Release artifacts are signed through the offline/HSM handoff and verified by the publish
  job; no signing material exists in CI; the signing handoff and backup/restore quarantine
  rehearsal are recorded; G2 focused acceptance, six G3 closure cases, and exact-byte
  trust-document vectors (including G3-02 catch-up/G3-03 pins) across six runners are
  recorded; patched noVNC MPL-2.0 notices/source/patch and release source-bundle
  inclusion are verified; GetTickCount64/resume-close and maintenance helper path/sole-code
  checks are recorded; launch maintainer/custodian staffing and the required platform
  evidence (HarmonyOS HAP mandatory tag build with PR static/optional nightly smoke wording
  distinct, Android build, Windows/Linux host integration, real pinned Headscale + Compose,
  guards kernel tests, self-hosted soak evidence/cleanup) are named or recorded as BLOCKED
  with an owner-approved scope reduction.

## 3. Sequencing and dependencies

```mermaid
flowchart LR
    M0["M0 Foundation"] --> M1["M1 Control plane"]
    M0 --> M2["M2 Deployment"]
    M1 --> M2
    M1 --> M05["M0.5 Vertical slice gate"]
    M2 --> M05
    M05 --> M3["M3 Web/Desktop UI"]
    M05 --> M4["M4 remote-go + Harmony"]
    M05 --> M5["M5 Android + Guards"]
    M2 --> M6["M6 Release candidate"]
    M3 --> M6
    M4 --> M5
    M5 --> M6
```

Parallelism rules:

- M0 may start under the conditional approval; affected M0 contracts are frozen to the G3
  decisions before their M0.5 implementations start. M1/M2 first build the thin shared
  slice (pinned Headscale + host-network/Unix-socket single-host and split clean-start
  Compose, Caddy `admin off` with `protocols h1 h2`, per-service UID/TLS, sealed bundle
  storage/lookup/erasure, trust catch-up/MUST dual-sign, host persisted pins, egress
  proxy/ctl split with firewall/UDS/public HY2 UDP 443, egress pending/register, per-subject
  dual-signed inventory/status/content_digest/304, host-agent SSH/RFB guard/SetPixelFormat/
  monotonic lease/`GetTickCount64`/host-owned transfer, patched noVNC wire trace, Fresh
  step-up 403/429, bundle/reset-enrollment, read-only ops.token/sole maintenance code,
  host-side backup helper/freeze and restore quarantine).
  **M0.5 must pass with the G2 focused examples plus the six G3 closure cases and its
  evidence be recorded before M3, M4, or M5 client implementation is assigned**; after that
  gate, clients proceed in parallel against frozen OpenAPI/contracts/fixtures. A missing
  runner or build machine blocks M0.5.
- M4 must land `packages/remote-go` before M5's JNI integration; M5 can build UI/VPN after
  M0.5 passes.
- M5 also lands WS9 Guards; guard unit tests can start after M0, while kernel tests need
  self-hosted Linux/Windows runners (missing runner = BLOCKED evidence, G1-20 tests still
  required).
- M3's Rust-owned VncAuth bridge is a hard deliverable and is never deferred or marked
  optional; it uses the loopback WebSocket bridge/CSP contract (G1-16), and M3 exit blocks
  M6.
- M2 egress integration depends on M1 internal endpoints and credential derivation.
- M6 starts only when all platform release criteria are met, including M0.5, the mandatory
  HarmonyOS HAP tag build, Android/Windows/Linux host integration, real pinned Headscale/
  Compose, guards kernel tests, and the pre-1.0 continuous 24 h soak on the self-hosted
  `soak` runner/VM + ledger/evidence/cleanup; any missing environment is BLOCKED and any
  scope reduction is owner-recorded.

## 4. Risk register

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Rewriting control plane breaks subtle security behavior | Medium | High | Port behavior tests first; add new negative tests; keep old repo as reference/rollback; feature flag fake adapters |
| Android build environment unavailable on contributor machine | Medium | Medium | CI job with SDK and pinned Go/NDK/gomobile toolchains for libbox; local setup documented; commit Gradle wrapper; pin JDK 17/21 toolchain; required tag build evidence, missing runner = BLOCKED |
| HarmonyOS HAP build needs Windows/DevEco and external forks | High | Medium | Env-driven scripts; PR runs static/logic checks only (`harmony-static`); mandatory release-tag build on self-hosted Windows/designated build machine; optional nightly smoke builds are distinct and never a release exemption; document external checkouts/digests; no false claim of local build; missing build machine = BLOCKED |
| Required runner/device/build machine/soak environment unavailable at a gate | Medium | High | Mandatory evidence rule (§1.2): record BLOCKED with owner; provide environment or owner-approved scope reduction/deferral in release review; never report skipped/untested as passed; a missing `soak` runner/evidence is never replaced by several fresh 6 h hosted runs |
| Patched noVNC diverges from pinned upstream or MPL source/notice obligations are missed | Medium | High | Pin exact upstream version in `contracts/version.json`; `novnc-patch` deterministically applies/compares the patch vs pinned upstream on every PR; real packaged noVNC wire trace against TightVNC/TigerVNC; MPL-2.0 notices/patch/patched source/release source bundle verified by `license-secret-scan`/`release`; version bump requires regenerated patch + trace |
| Personal data or brand/affiliation leakage into new repo via copied tests/fixtures | Medium | High | `check_personal_data` + brand/name scan CI gate with denylist patterns; manual review of every ported file; synthetic fixtures only |
| Scope explosion across four clients | High | High | Milestones with hard exit criteria; M0.5 vertical slice before parallel clients; existing parity = must, new polish = should (§1.1); Android phased M5; defer non-goals; use shared contracts/engines |
| Design docs diverge from implementation | Medium | Medium | Docs updated in same PR; traceability matrix; review gates at each milestone |
| GPL compliance gaps in mobile artifacts | Medium | High | Third-party notices + SBOM + rawfile license checks; corresponding source manifests; legal review recommended before public release |
| Performance regressions during restructuring | Medium | Medium | Budgets from M0; benchmark fixtures; measure before/after; track ledger |
| Key management usability for non-expert users | Medium | Medium | Bootstrap generates keys and shows fingerprints; backup/restore commands; docs with copy-paste examples; no secret printing |
| Bilingual mirrors lag behind design or UI changes | Medium | Medium | M0 scaffolding and `docs` job stale labels; same-PR UI gate; 10-working-day design/ADR SLA; `docs/zh-CN` mirror creation is an explicit P1 execution item and 1.0 release gate until complete; M6 blocks incomplete pairs |
| Release signing handoff stalls or signing material is mishandled | Medium | High | Single maintainer with offline hardware token at launch; two-person custody mandatory after a second maintainer (no dual-control claim at launch); dedicated backup signing key with offline-pinned public half; rehearse build → offline sign → publish verify in M6 |
| Guards kernel tests unavailable on hosted CI | Medium | Medium | Policy/generator unit tests required on PR; nftables namespace and WFP tests run nightly on isolated self-hosted runners; missing runner = BLOCKED; no fake pass |
| Self-hosted soak runner unavailable or evidence/cleanup missing | Medium | High | Dedicated trusted Linux runner/VM labeled `soak` (or externally supervised VM); continuous 24 h one-stack workload, durable metrics/logs/checksums/timestamps upload, mandatory cleanup/credential rotation; weekly runs surface gaps early; missing runner/evidence/cleanup = BLOCKED, never several fresh 6 h hosted runs |
| Third-party penetration test not performed before 1.0 | Medium | Medium | Recommended before untrusted exposure; residual risk recorded explicitly; self-review, GPT-6-Astra xhigh, threat-model verification, and automated security tests remain release gates |

## 5. Change control

- Design changes discovered during implementation are recorded as ADR amendments or new
  ADRs, with affected docs updated before merge.
- Blocking review findings (self-review or GPT-6-Astra xhigh) must be resolved with a
  linked resolution note in `docs/reviews/`; unresolved non-blocking suggestions are
  tracked as issues with milestone labels.
- Milestone exits are recorded in `CHANGELOG.md` and a short verification note with
  commands, environment, and results.
