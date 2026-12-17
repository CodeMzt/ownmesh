# M1 Control Plane MVP Review

**Status: M1 exit criteria E1–E11 have recorded evidence; maintainer review/sign-off
pending. M0.5 gate remains OPEN — not passed.** The authority is
[design 14 §2 M1](../design/14-delivery-roadmap.md) deliverables D1–D10 and its 11 exit
criteria in order (referred to below as E1–E11). Conditions are unchanged. Each row names one
accountable workstream from design 14 §1 and an executable verification command; existing
evidence and remaining work are separated. Recorded historical CI baseline: `3d8fef1`
passed all 13 job instances. Public repository baseline `2342551`; public CI run
`50071404176` completed **13/13 all jobs successful**, resolving the earlier
`50066592088` `driver_pacing_window` and prior `driver_frame` failures. The desktop GUI
E2E step passed with `PASS: desktop_gui_e2e first-frame RGB and wire trace assertions
passed`: packaged patched noVNC → Rust loopback WebSocket bridge → real Go host-agent RFB
guard → real Xvfb/Xtigervnc with exact canonical SetPixelFormat bytes, exact allowed
SetEncodings list, no Continuous Updates/EnableContinuousUpdates, clipboard messages 0,
first-frame RGB `#102030`, request-based pacing 60/30/15 per-tier request-window evidence,
and revocation cleanup in the same session. Host-agent Tight parsing/Fill/persistent zlib
streams are in pushed `9dd049c`; noVNC Tight RGB→canonical color and renderQ
double-canonicalize fixes are in pushed `2342551` with regenerated patch/patched tree/dist
hashes and 21/21 behavior tests (`node build.mjs --check` passed). All jobs passed,
including Egress agent, host-agent Ubuntu/Windows, control-plane, meshctl/Caddy loopback,
Android, Web, HarmonyOS and Contracts. M0.5 gate remains OPEN — do not claim M0.5 pass.
No machine names or local paths are recorded here.

## Current evidence

- `3ee9a08` pushed client certificate/subject-binding and remembered-sequence vectors/tests
  (Python, Rust, Go, Kotlin, ArkTS) and the shared `inventory-history.json`; `test_certificate_replay.py`
  covers strict certificate/subject binding and sequence history.
- `dc435ce` accepted the real-HTTP Web + FastAPI temporary-SQLite + FakeHeadscale end-to-end
  lifecycle (#7): Web baseline 156 tests, with new Fresh draft-preservation tests counted
  separately (160 with them).
- `ff2e4da` protects active enrollment from concurrent orphan-key cleanup;
  `test_enrollment_outbox_race.py` covers the race/failure cases.
- `93d1034` adds dual-client real-network long-test scripts. The local Windows real-clock run
  (Python/FastAPI temporary SQLite, **ASGI in-process, not a real network**) ran 3623.563 s
  (TTL 900 s, 15 s poll): A 242 rounds/span 3615 s with 237/241 conditional 304s, B 241
  rounds/span 3600 s with 236/240 conditional 304s, each 5 issuances at `rev=1, seq=1..5`,
  483 isolation checks, max gap 15.078 s, no unrelated writes/invalidations; A-only grant then
  revoke produced A `rev=2,3, seq=6,7` and B unchanged. The Linux 3-TUN/Caddy HTTPS/real
  Headscale short run (35 s) passed 3 rounds/2 conditional 304s/1 issuance per client and
  2 rounds each for grant/revoke.
- `a782af4` adds CI coverage for enrollment recovery and Android dependency retry.
- TypeScript trust-vector entry (`tools/vectors/trust_vectors.test.mjs`) passes 7 tests /
  4,029 assertions: inventory 13 vectors, inventory history 9 steps, host-policy 8 vectors,
  desktop-password 5 vectors, target-certificate 2 vectors, and bootstrap 2 bundles / 25
  locators.
- Real isolated Linux split restore passed at the `17b5f52` stage from the 188-file manifest
  `23970608a28b5afe` (includes this round's restore workspace; not a clean new HEAD) with
  `OWNMESH_SMOKE_RESTORE=1 OWNMESH_SMOKE_SPLIT_RESTORE=1 OWNMESH_SMOKE_DATAPLANE=1
  OWNMESH_SMOKE_TUN=1 OWNMESH_SMOKE_SOAK_SECONDS=35`: real Headscale stop/restart, split
  control/egress snapshots, composite verification, quarantine restore, clone restart,
  fault re-entry keeping both markers locked, single release clearing both markers, and
  quarantine rejection of token issuance/registration. The earlier live
  `/var/lib/headscale/headscale.sock` socket was moved to a separate tmpfs. This is split
  backup/restore, not split fresh-machine deployment.
- Real Linux isolated V4.0 tool snapshot ran as UID 10001:10001 in
  `--network none --read-only --cap-drop ALL --security-opt no-new-privileges` with only
  `/tmp` tmpfs (Python 3.12.16): the scrypt-upgrade/restart and actual write-failure 503
  tests passed, and pairing exact-byte and related checks passed (17 items). The upstream
  Caddy 2.10.2 Linux binary loopback TLS/routing test passed; public CI run `50071404176`
  is 13/13 and `python-meshctl` job passed; its workflow definition extracts the pinned
  Caddy image then runs full pytest with `OWNMESH_CADDY_BIN` (covering
  `test_caddy_runtime.py::test_caddy_loopback_tls_and_routing`; CI fails if the binary is
  missing). The desktop GUI E2E step also passed with first-frame RGB/wire trace assertions
  after host-agent Tight fixes in pushed `9dd049c` and noVNC RGB/renderQ fixes in pushed
  `2342551` (21/21 noVNC behavior tests).
- Latest local mobile checks: Android Linux 157 JVM tests passed with 0 skipped plus
  `assembleDebug`; HarmonyOS 59/59 Node tests and 13 project checks passed. Kotlin and ArkTS
  add host-policy 8 and desktop-password ticket 5 exact-vector, tamper and cross-domain
  tests; these are client-role envelope/primitive checks, with no mobile host policy/pin
  state-machine claim.
- At public commit `80901e8`, recorded an isolated Ubuntu 22.04 real-network run with real
  Headscale 0.27.0, three TUN Tailscale 1.88.1 clients and Caddy HTTPS on a real-time 3600 s
  clock: stable phase A/B each 241 polls, conditional requests 240 each, 304s 236 each
  (472/482 total), issuance 5 each, `max_gap=15.0`; grant and revoke phases A/B each 2 polls
  with target changed and non-target unchanged; PASS. This is separate from the earlier
  Windows ASGI run and the 3601 s dual-TUN restore run, and is not a 24 h soak.
- Public commit `80901e8` also includes injectable `EgressMetricsAdapter` wiring and the
  sanitized synthetic `legacy_traffic.json` replay fixture (reconstructed from old test
  traffic cases, not historical user traffic); traffic API conditional cached 304 behavior
  is covered.
- M1 E8 `/usage/*` parity is closed by `services/control-plane/tests/test_usage_parity.py`:
  5 tests cover uniform 404 with no token leak for unknown/revoked token/revoked device/
  disabled/expired/rotated-old/unactivated tokens, `private, no-cache` + ETag/304/HEAD vs
  secret-bearing `no-store`, immediate rotation invalidation, and real structured logging
  with no token/query/header/exception text; no production app changes were made. Local
  `ruff` passed and full control-plane pytest passed with 2 skipped.
- Supporting host-agent/Rust changes in the pushed change set (local Windows `go vet ./...`,
  `go test ./... -count=1`, and `cargo test --locked -p ownmesh-trust` passed) strengthen
  lease deadline/partition/fallback-resume enforcement, wall-clock skew non-extension,
  persisted-pin/fresh-lease/no-stale-grant reboot proof, and production-source rejection of
  `QueryUnbiasedInterruptTime` (comments excluded). Real Windows suspend/resume-close and
  complete host-agent binary OS restart remain M0.5 #3/#8.3 items, not M1 exit evidence.
- Structured logging is implemented in `app/logging.py` with safe JSON/text access logs and
  real dynamic route templates; raw paths/queries/headers/bodies/exception text are excluded,
  covered by canary tests in `test_structured_logs.py`. The latest local Windows M1 run at
  `5df6307` passed 332 control-plane tests (including the Fresh matrix and process-exit test),
  and Ruff passed
  for the control-plane tree. `test_fresh_matrix.py` covers 19 sensitive operations under both
  negative session matrices (42 checks total).
- `test_power_loss.py` uses a real controlled child process and `os._exit` after committing a
  revocation and signed inventory sequence, then reopens to verify committed state, no
  sequence rollback, no revocation resurrection, `synchronous=FULL` on the real write
  connection, and uncommitted-transaction rollback. **This is process-crash/reopen, not a
  physical power-loss test.**

## M1 exit criteria

| # | Criterion (design 14 §2 M1, unchanged) | Owner | Executable verification command | Evidence already | Remaining |
|---|---|---|---|---|---|
| E1 | API test suite passes with temp DB and fake adapters; no handler invokes external commands synchronously. | WS1 | `cd services/control-plane && python -m ruff check app tests && python -m pytest`; `cd services/control-plane && python -m pytest tests/test_traffic.py tests/test_traffic_transport.py tests/test_traffic_api.py -q` | Temp-DB/FastAPI harness, fake Headscale, no synchronous external-command calls in handlers; Fresh 42-check matrix, structured logging with real dynamic templates/no raw request text, enrollment race tests, inventory continuity/replay and process-exit fixture exist; recorded `5df6307` control-plane snapshot passed 332 tests and Ruff passed. Public `80901e8` adds `EgressMetricsAdapter` protocol, `HttpEgressMetricsAdapter` and `FakeEgressMetricsAdapter`; `Runtime.egress_metrics` is injected and `traffic.poll_once` calls the adapter instead of monkeypatching `traffic_transport.fetch`; tests inject fake/HTTP adapters. | None known for E1; injectable metrics adapter and test conversion are present. |
| E2 | OpenAPI snapshot committed; TS types generated; contract checks pass. | WS0 | `python tools/export_openapi.py --check && python tools/check_contracts.py`; `cd apps/web && npm run check:api` | Committed `contracts/api/openapi*.json`, `tools/export_openapi.py --check`, generated Web API types, `npm run check:api` / `check:api-wire`, and OpenAPI behavioral tests (`tests/test_openapi.py`) exist; CI runs these checks. | None known for this exit criterion. |
| E3 | Replaying old traffic fixtures preserves gap semantics and device attribution. | WS1 | `cd services/control-plane && python -m pytest tests/test_traffic.py tests/test_traffic_api.py -q` | Committed `services/control-plane/tests/fixtures/legacy_traffic.json` is a sanitized synthetic fixture translated field-for-field from old test traffic cases with reserved synthetic names/addresses and no deployment values or private configuration; it is **not historical user traffic**. Replay tests cover combined rollup/device attribution, resets/gaps/partial source, delayed batch once/future rejection, and device removal without byte reassignment; traffic API tests cover cached conditional 304 (`If-None-Match` returns 304 with empty body; different source returns 200). | None known for E3; synthetic replay fixture and cached 304 behavior are covered, not a historical user traffic corpus. |
| E4 | Security tests cover login/CSRF/pairing/grants/token hashing/credential derivation; Fresh negative tests for every sensitive action; step-up success/retry preserving session/CSRF/drafts; wrong/replayed TOTP/rate limit; only 401 global expiry; ordinary ops no Fresh; verifier migration as UID 10001 on read-only rootfs with write-failure 503; dual-role; reset-enrollment; revoked terminal. | WS1 | `cd services/control-plane && python -m pytest tests/test_fresh_matrix.py tests/test_auth.py tests/test_device_lifecycle.py tests/test_enrollment_outbox_race.py tests/test_structured_logs.py tests/test_pairing_exact_bytes.py -q`; read-only UID 10001 container: `python -m pytest -q tests/test_verifier_uid.py`; `cd apps/web && npm test` | `test_fresh_matrix.py` covers 19 sensitive action routes on both trusted-key-only and expired-password matrices (38 negative cases plus positive/control checks = 42 checks, no DB/Headscale/SSE side effects); step-up retry/session/cookie/CSRF preservation, wrong/replayed TOTP and 429 behavior, ordinary writes, login/CSRF/pairing/token/credential tests exist; dual-role/reset-enrollment/revoked-terminal tests and `ff2e4da` enrollment race tests exist; Web/desktop/HarmonyOS/Android dispatcher tests cover 403/429/401/draft behavior; Web real-HTTP lifecycle E2E accepted (`dc435ce`). Real Linux isolated V4.0 snapshot as UID `10001:10001` in `--network none --read-only --cap-drop ALL --security-opt no-new-privileges` with only `/tmp` tmpfs (Python 3.12.16) passed the verifier scrypt-upgrade/restart and actual write-failure 503 tests; pairing exact-byte/related 17-item checks passed. Public `80901e8` commits the read-only UID 10001 container step in CI; public CI run `50071404176` is 13/13 and `python-control-plane` job passed (job definition includes that UID 10001 read-only-rootfs step), with the separate desktop GUI E2E step also green after the Tight fixes. | None known for E4; the real UID/read-only-rootfs and full pairing exact-byte gaps are now covered. |
| E5 | Signed inventory tests: canonical signature, subject binding, expiry, sequence/revision, A refresh/TTL leaves B bytes/ETag/SSE unchanged and no global invalidation, 304, expiry re-sign, rollback/equal-sequence/equal-revision rejection, dual-sign overlap, retired verify-only certificate validation, revocation, untrusted display names, ETag/304; G2-01/G2-03 exact-byte vectors for inventory/host-policy/ticket/bundle envelopes, status transitions, retired signatures, stripped/verify-only-active rejection, bundle seed, `content_digest`, 32-hex `bootstrap_id`; all six runners; G3-02 catch-up/tombstone/witness/overlap dual-sign; G3-03 host-policy/ticket overlap; unique vectors under `contracts/protocol/vectors/`. | WS0 | `python tools/vectors/build_vectors.py --check && python tools/check_contracts.py`; `node --experimental-strip-types --import ./tools/vectors/register.mjs --test tools/vectors/trust_vectors.test.mjs`; `cd services/control-plane && python -m pytest tests/test_inventory_continuity.py tests/test_certificate_replay.py tests/test_devices_inventory.py tests/test_hostpolicy.py tests/test_vectors.py -q`; language component tests | Control-plane inventory tests, G2-01/G2-03/G3-02/G3-03 tests, `inventory-history.json`, and `3ee9a08` certificate/subject-binding and remembered-sequence vectors/tests cover Python, Rust, Go, Kotlin and ArkTS; the TypeScript exact-byte entry passes 7 tests / 4,029 assertions across inventory 13, history 9 steps, host-policy 8, desktop-password 5, target-certificate 2, bootstrap 2 bundles / 25 locators. Kotlin and ArkTS add host-policy 8 and desktop-password ticket 5 exact-vector, tamper and cross-domain tests; these verify client-role envelope/primitive rules only and do not claim a mobile host policy/pin state machine. Android Linux 157 JVM tests (0 skipped) + `assembleDebug` and HarmonyOS 59/59 Node + 13 project checks passed. Public `80901e8` records the Ubuntu 22.04 real-time 3600 s three-TUN/real-Headscale/Caddy run under M0.5 #2; earlier Windows ASGI and 3601 s two-TUN restore runs remain separate. | None known for E5 six-runner vector coverage; the role-limited Kotlin/ArkTS checks are client-side verification only. |
| E6 | Sealed bundle/locator tests (G3-01): issue→close console→lookup→restart identical bytes/fingerprint; reauth/proxy-only; authority rotation; master rotation supersedes/erases old epoch; consume/expire/supersede/revoke/reset-enrollment/restore-quarantine erase→uniform 404; disable 404; AAD/ciphertext tamper fails closed; 8 KiB cap; real Caddy route and portal allowlist; backup/restore quarantine erases restored blobs. | WS0 | `cd services/control-plane && python -m pytest tests/test_bootstrap_portal.py tests/test_routing_quarantine.py -q`; `cd tools/meshctl && python -m pytest tests/test_restore_quarantine.py tests/test_backup.py -q`; `cd tools/meshctl && OWNMESH_CADDY_BIN="$(command -v caddy)" python -m pytest tests/test_caddy_runtime.py::test_caddy_loopback_tls_and_routing -q` | Control tests cover bundle lifecycle, uniform 404, tamper, restart/authority rotation, master rotation/erasure, disable/revoke/reset/expiry; renderer/routing tests cover portal allowlist; backup/restore tests cover sealed-blob erasure; reports 3/4 and the Linux 3-TUN/Caddy HTTPS/real-Headscale runs cover isolated Caddy routes. The upstream Caddy 2.10.2 Linux binary loopback TLS/routing test actually passed. Public `80901e8` commits the pinned-Caddy extraction and loopback test step in CI; confirm the python-meshctl job definition executes it (extract pinned image, full pytest with `OWNMESH_CADDY_BIN`, CI fails if binary missing). Public CI run `50071404176` is 13/13 and `python-meshctl` job passed. | No remaining E6 exit-criterion gap known. Public CI run `50071404176` is 13/13; `python-meshctl` passed including the Caddy loopback step, and the separate Linux desktop GUI E2E step passed with first-frame RGB/wire trace assertions. |
| E7 | Maintenance contract tests (G3-08): helper reads `secrets.dir/ops.token` only from read-only immutable secrets root (`0400`/`10001:10001`); freeze/thaw responses and contract snapshot assert sole `maintenance_in_progress` (503) and no `maintenance_freeze` API error code. | WS1 | `cd services/control-plane && python -m pytest tests/test_openapi.py tests/test_egress_ops.py -q`; `cd tools/meshctl && python -m pytest tests/test_backup.py -q` | Maintenance client/path/error-code tests, control-plane 503 tests and OpenAPI/error snapshot assertions exist (`maintenance_in_progress`, no `maintenance_freeze`). | None known for this exit criterion. |
| E8 | Subscription tests: uniform 404 for unknown/revoked/disabled/expired tokens on `/sub/*` and `/usage/*` (never 401/403/410); immediate invalidation of old tokens on rotation; no token in logs; `private, no-cache` + ETag/304 vs `no-store`; bundle lifecycle; pending-egress profile/`egress_available`/`subscription_rev`. | WS1 | `cd services/control-plane && python -m pytest tests/test_usage_parity.py tests/test_traffic_api.py tests/test_bootstrap_portal.py tests/test_egress_ops.py tests/test_routing_quarantine.py -q` | `services/control-plane/tests/test_usage_parity.py` adds 5 tests (no production app changes): uniform 404 with no token leak across unknown, revoked token, revoked device, disabled, expired, rotated-old and unactivated tokens; `private, no-cache` + strong ETag/304/HEAD vs secret-bearing `no-store`; immediate old-token invalidation on rotation; real structured logging with no token/query/header/exception text; error cache semantics and quarantine/rate-limit behavior. Local `ruff` passed; full control-plane pytest passed with 2 skipped; public CI run `50071404176` 13/13 includes the passing `python-control-plane` suite. `/sub/*` existing lifecycle/header tests remain. | None known for E8; `/usage/*` parity gaps are closed by `test_usage_parity.py`. |
| E9 | Traffic API/SSE tests: canonical query names, `range=live` shape, events `traffic`/`invalidate`/`reset`, heartbeat 15 s, `retry: 3000`, `traffic.max_streams=12`, queue depth 4, slow-consumer disconnect with final error event, `covered_ms` completeness with null partial buckets, non-shared cross-source/device coverage, restart/retention gaps preserved, exact totals. | WS1 | `cd services/control-plane && python -m pytest tests/test_traffic.py tests/test_traffic_api.py tests/test_traffic_transport.py -q` | Existing traffic/SSE/transport tests cover query/response shapes, events, heartbeat/retry, stream limits/queue/slow consumer, covered/null gaps, restart/retention and exact totals; TLS pin/framing/timeout tests pass against local TLS sockets. | None known for this exit criterion (legacy fixture replay is E3). |
| E10 | Restore/quarantine tests pass: pre-revocation backup restored into quarantine leaves clients/hosts failing closed on unknown keys, does not revive revoked access, restores sealed issued-bundle blobs under new master epoch and erases all during `meshctl restore --quarantine` (fresh enrollment), requires reconciliation/re-enrollment before lifting; power-loss fixture preserves acknowledged security mutations/issued sequences with `synchronous=FULL`. | WS1 | `cd services/control-plane && python -m pytest tests/test_power_loss.py tests/test_routing_quarantine.py -q`; `cd tools/meshctl && OWNMESH_CONTROL_PYTHON="$(command -v python)" python -m pytest tests/test_restore_quarantine.py tests/test_backup.py -q` | Restore/quarantine tests cover pre-revocation restore, unknown-key/revoked fail-closed, sealed-blob restore/erase under new epoch, reconciliation/re-enrollment; isolated Linux restore drill recorded in `docs/reviews/restore-drill.md`; `test_power_loss.py` uses a real child process `os._exit` and reopen to verify committed revocation + inventory sequence, no rollback/resurrection, `synchronous=FULL` on real write connection, and uncommitted rollback. Real split restore passed with Headscale stop/restart, composite verification, clone restart, fault re-entry retaining both markers locked, single release clearing both markers, and token/registration quarantine rejection. | No remaining process-crash fixture gap; explicitly **not** physical power-loss/hardware-failure evidence. Do not describe it as a physical power-cut test. Split backup/restore is not split fresh-machine deployment. |
| E11 | Defaults verified against decisions: inventory refresh 15 s / stale 45 s; server live snapshot stale after 8 s; subscription refresh default 1 h (15 min–24 h); host-policy/password-ticket overlap ≥7 d; target-authority overlap 30 d; inventory TTL 15 min; host-policy lease 120 s default/300 s max, poll 15 s/max 30 s, monotonic deadline `fetch_start + (expires_at - issued_at)` not wall-clock expiry. | WS1 | `cd services/control-plane && python -m pytest tests/test_config.py tests/test_inventory_continuity.py -q`; `cd services/host-agent && go test ./... -count=1`; `cd packages/remote-go && go test ./... -count=1`; `cd apps/desktop && cargo test --locked -p ownmesh-trust` | Config tests, inventory TTL/continuity tests, key overlap tests, host-agent/remote-go lease/clock tests cover the decision defaults; `GetTickCount64`/resume-close code rejects `QueryUnbiasedInterruptTime`. In the pushed change set, `lease_run_test.go`, `clock_contract_test.go`, `clock_source_test.go` and Rust `source_scan.rs`/`lease.rs` add deadline/partition/fallback-resume channel closure, wall-skew non-extension, and production-source rejection of `QueryUnbiasedInterruptTime` (comments excluded); local Windows Go vet/test and Rust trust tests passed. | None known for this exit criterion; real Windows suspend/resume-close runtime and complete host-agent binary OS restart evidence remain tracked under M0.5 criterion 8/G3-07/G3-03, not a new M1 default value. |

## Open work summary (by owner)

- **Exit status:** M1 exit criteria E1–E11 now have recorded evidence in the table above;
  maintainer review/sign-off is pending. This is not an M0.5 pass and does not relax M0.5
  gate OPEN status or authorize parallel client workstreams.
- **WS1:** E8 `/usage/*` parity is closed by `test_usage_parity.py` (5 tests; no production
  app changes; local ruff and full control-plane pytest passed with 2 skipped). No open M1
  exit-criterion work remains in the table.
- **WS0:** public CI run `50071404176` on baseline `2342551` passed all **13/13** jobs,
  including `python-meshctl` pinned Caddy loopback, `python-control-plane`, host-agent
  Ubuntu/Windows, Egress agent, Android, Web, HarmonyOS, Contracts and Linux desktop GUI
  E2E with first-frame RGB/wire trace assertions; E6 has no remaining exit-criterion gap.
  M0.5 gate remains OPEN and is not promoted by this CI run.
- **WS2/WS4/WS5/WS6/WS7:** no M1 exit-criterion gap remains; keep frozen vectors and
  evidence current. Real Windows suspend/resume-close, complete host-agent binary OS restart,
  and split fresh-machine deployment remain M0.5/later gates, not M1 exit evidence.
- **WS8:** maintain this evidence index and the M0.5 review; do not promote M0.5. Formal
  release signing, SBOM/provenance, 24 h soak and mobile hardware are later gates, not M1
  exit conditions.
