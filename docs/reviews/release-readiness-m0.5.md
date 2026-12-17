# OwnMesh release readiness · M0.5

## 1. Verdict on 2026-12-15 UTC

**Engineering preview. The release gate remains open.** A passing test applies only to the
environment and revision described in the linked evidence. Snapshot test totals in this
record and [client-integration.md](client-integration.md) are point-in-time values taken
while tests are still being added; they are not final counts or release criteria.

| Area | Current evidence | Outstanding |
|---|---|---|
| Design | Bilingual 00–15 and 11 ADRs. Four review rounds and the G4-01 socket-ownership correction support a conditional freeze. | Revisit material implementation deviations with the same review discipline. |
| Server and egress | [Linux report 4](linux-integration-report-4.md) covers the isolated Linux runs with real Headscale 0.27.0, Caddy, two Tailscale 1.88.1 TUN clients, Hysteria 2.14.0/GOST 3.3.3, nftables, metrics TLS, traffic/SSE, a short `fa83d6a` smoke, device-write idempotency over Caddy/overlay and same-round encrypted restore. A 2-TUN synthetic one-hour run based on the `3d8fef1` 172-file byte-identical manifest completed 3601 s, 1802 samples, 325 rounds, max gap 2 s; HY2/SOCKS/UDP p50/p95/max 2.08/5.36/7.99 ms, 4.39/5.11/5.98 ms, 4.90/5.41/6.05 ms, with same-round restore. A **real split restore** run at the `17b5f52` stage from the 188-file manifest `23970608a28b5afe` (includes this round's restore workspace; not a clean new HEAD) with `OWNMESH_SMOKE_RESTORE=1 OWNMESH_SMOKE_SPLIT_RESTORE=1 OWNMESH_SMOKE_DATAPLANE=1 OWNMESH_SMOKE_TUN=1 OWNMESH_SMOKE_SOAK_SECONDS=35` passed real Headscale stop/restart, split control/egress snapshots, composite verification, quarantine restore, clone restart, fault re-entry retaining both markers locked, single release clearing both markers, and token/registration quarantine rejection; the earlier live Headscale socket was moved into a separate tmpfs. At public commit `80901e8`, a separate isolated Ubuntu 22.04 real-network run with real Headscale 0.27.0, three TUN Tailscale 1.88.1 clients and Caddy HTTPS on a real-time 3600 s clock passed inventory continuity: stable A/B 241 polls each, 240 conditional requests each, 236 304s each (472/482), 5 issuances each, `max_gap=15.0`; grant/revoke phases A/B each 2 polls with target changed and non-target unchanged. It closes M0.5 #2 and is distinct from the Windows ASGI run and the 3601 s dual-TUN restore run; it is not a 24 h soak. This closes M0.5 #4 split backup/restore evidence but is not split fresh-machine deployment. Guards: `9bbb381` CI built and passed `scripts/Dockerfile.nft` on GitHub Linux `7.0.0-1020-azure` / nftables `1.0.6` ([job 152550094651](https://github.com/CodeMzt/ownmesh/actions/runs/49546800600/job/152550094651)); earlier local isolated runs passed Linux `6.8.0-149-generic`/nftables `1.0.6` and `6.8.0-155-generic`/nftables `1.0.9`. | Clean-host generated host-network templates and systemd startup, split fresh-machine deployment, public DNS/ACME, live TLS rotation, IPv6 data, continuous 24 h self-hosted soak with benchmark ledger. Guards application socket forced close, reboot persistence and Windows WFP remain unverified; public CI run `50071404176` is 13/13, while socket-level and platform-specific (WFP/reboot) results remain unverified. |
| Disaster recovery | The same-round encrypted restore in [Linux report 4](linux-integration-report-4.md) (including the one-hour manifest run: restored DB stayed isolated across restart, 2 copied nodes cleaned, key epoch advanced once, reconciliation restored control plane, quarantine rejected unrecovered credential issuance/registration) and the [restore drill](restore-drill.md) cover signature verification, decryption, quarantine, key rotation, reconciliation resume, cleanup and independent node deletion. Real split restore with real Headscale stop/restart, split snapshots/composite verification, quarantine restore, clone restart, fault re-entry markers locked/released once/cleared and token/registration quarantine rejection passed; see the manifest-scoped run in the Server and egress row. | Offline/external production recovery medium, cross-machine disaster recovery, full D-12/D-38 acceptance, and split fresh-machine deployment (not implied by split backup/restore). |
| Apps | Current snapshots are recorded in [client-integration.md](client-integration.md): Web real-HTTP lifecycle #7 accepted (Web 156; Fresh draft tests counted separately as 160), API wire checks and visual self-check; latest Android Linux 157 JVM tests passed with no skips plus `assembleDebug`; HarmonyOS latest 59/59 Node tests and 13 project checks, i18n 595 logical strings, real unsigned HAP build passed (unsigned only, not release signing); Kotlin/ArkTS add host-policy 8 + desktop-password ticket 5 exact-vector/tamper/cross-domain tests as client-role checks with no mobile host policy/pin state-machine claim; Rust workspace 128 passed/1 ignored. | Installed signed workflows, live OS vaults, mobile network/power/hardware acceptance, HarmonyOS runtime, endpoint WFP/kernel and full interoperability; public CI run `50071404176` is 13/13 including passing desktop GUI E2E, while mobile decoder real/shared evidence and release source-bundle/desktop installer packaging remain open. |
| Verification | Recorded control-plane snapshot at `5df6307`: 332 tests passed (including the Fresh matrix and process-exit test); Ruff passed; structured logging uses real dynamic route templates with no raw path/query/header/body/exception text. Public commit `80901e8` adds an injectable egress metrics adapter (fake/HTTP adapters in `Runtime`, no monkeypatch of `traffic_transport.fetch`) and a sanitized synthetic legacy-traffic replay fixture reconstructed from old test cases (**not historical user traffic**); traffic API cached conditional 304 is covered. Real Linux isolated V4.0 tool snapshot as UID `10001:10001` in `--network none --read-only --cap-drop ALL --security-opt no-new-privileges` with only `/tmp` tmpfs (Python 3.12.16) passed the verifier scrypt-upgrade/restart and actual write-failure 503 tests, plus 17 pairing exact-byte/related checks. Actual upstream Caddy 2.10.2 Linux binary loopback TLS/routing test passed; public CI run `50071404176` is **13/13 all jobs successful** on baseline `2342551`, including meshctl/Caddy loopback, control-plane, host-agent Ubuntu/Windows, Egress agent, Android, Web, HarmonyOS, Contracts and Linux desktop GUI E2E (`PASS: desktop_gui_e2e first-frame RGB and wire trace assertions passed` after host-agent Tight fix `9dd049c` and noVNC RGB/renderQ fix `2342551`, 21/21 noVNC tests). Client/desktop snapshots are recorded in [client-integration.md](client-integration.md) and are not repeated here. Tests are still being added, so these totals are not final. | Re-run the final tree; clean-host, hardware, production-network and release-signing gates remain open. |
| Release | Source contains test fixtures, packaging checks and unsigned engineering builds only. | Resolve synthetic image locks, complete license/source inventory, generate SBOM/provenance, enroll offline release keys, sign and verify installers and updates. |

Related evidence:
[original Linux investigation](linux-integration-report.md),
[second run](linux-integration-report-2.md),
[Headscale/Caddy integration](linux-integration-report-3.md),
[Linux report 4](linux-integration-report-4.md),
[encrypted restore drill](restore-drill.md),
[client integration record](client-integration.md).
Earlier 2026-12-14 local matrix and hygiene details remain historical input in those reports
and commit history; their older counts are not current test totals.

## 2. Device write retry boundary

`POST /api/v1/devices`, `POST /api/v1/devices/{device}/actions` and
`DELETE /api/v1/devices/{device}` require one `Idempotency-Key` (8–128 URL-safe
characters). Receipts are scoped to the calling source admin device across login
refreshes; the effective retention is `retention.idempotency_hours` (default 24 h,
range 1–168 h). The same method, decoded path, `If-Match` and canonical body replay the
stored outcome with `Idempotent-Replayed: true`; different input or uncertain external
issuance returns `409 idempotency_conflict`; concurrent work returns
`409 idempotency_in_progress`; a stale pending reservation returns
`409 idempotency_conflict` for the remainder of retention and is not automatically
reissued. One-time `enroll`/`rotate-token` secrets are never persisted in a replay
receipt; replay returns `replay_secret_omitted: true`, and a replacement must be
requested explicitly with a fresh key after checking device state.

Clients keep unresolved keys in memory only, scoped to the authenticated session/device
identity, operation, target and confirmed request fields. The same confirmed intent
reuses its key on retry; editing a draft or request field creates a new intent key and
does not clear all other saved keys. Cleanup differs by client: Web clears unresolved
dialog/scope keys on close, navigation, target change, account switch or sign-out and
drops late responses; Desktop shares the Web renderer lifecycle while Rust stores no
keys and never retries HTTP itself; HarmonyOS clears all intents on session/device
identity switch, sign-out, 401 expiry or Preview toggle, while close/reopen or device
switch only invalidates an in-flight attempt; Android clears all keys on new session
login, 401 expiry, logout or forget-local, while dismissing a dialog does not clear all
keys. Per-client details are in [client-integration.md](client-integration.md).
The current isolated Caddy/dual-TUN/Headscale run verified create replay and altered-input
conflict, `enroll` replay returning only the non-secret receipt, DELETE replay returning
the original response and restoring the pre-test active-device list, and same-round
encrypted restore; see [Linux report 4](linux-integration-report-4.md).

## 3. Open gates

- **Linux deployment.** Isolated Caddy/dual-TUN/Headscale smoke, the `3d8fef1`-manifest
  one-hour dual-TUN/HY2/GOST run, same-round encrypted restore, the `17b5f52`-stage
  188-file manifest `23970608a28b5afe` real split restore, and the public-`80901e8`
  isolated Ubuntu 22.04 real-time 3600 s three-TUN/real-Headscale/Caddy HTTPS inventory
  run are recorded in [Linux report 4](linux-integration-report-4.md) and the tables above.
  The 3-TUN run closes M0.5 #2 but is one hour, not a 24 h soak; the one-hour 2-TUN run
  alone is non-split/online-SQLite/no-quiesce-hook dev-container evidence; the split
  restore run covers split backup/restore with real Headscale stop/restart and closes
  M0.5 #4 backup/restore evidence, but is not split fresh-machine deployment. Exercise generated host-network templates on
  clean hosts, validate real systemd socket activation and boot ordering, and test split
  topology, public DNS/ACME, IPv6, live key rotation, failover and DNS changes. Require
  the full continuous 24 h run on the self-hosted soak runner with a benchmark ledger.
  Guards kernel fixture CI passed on the recorded GitHub Linux/nftables runner and
  earlier local kernels; application socket forced close, reboot persistence and
  Windows WFP still need verification.
- **Recovery.** Same-round encrypted restore (persistent quarantine across restart, 2 copied
  nodes cleaned, single key-epoch advance, reconciliation recovery, rejection of unrecovered
  credential issuance/registration), the second-project restore drill, and the real split
  restore with Headscale stop/restart, composite verification, clone restart and fault
  re-entry marker handling passed. Still verify counters independently, test offline/external
  production media, cross-machine disaster recovery, split fresh-machine deployment, revoked
  credentials, stale devices and full re-enrollment. The AES-GCM backup key must remain
  locally readable; D-12 is not closed.
- **Applications.** Snapshot acceptance of Web, Android, HarmonyOS and desktop flows is
  local/unsigned engineering evidence, not release acceptance; public CI run `50071404176`
  is 13/13 including desktop GUI E2E pass, while installed desktop builds, mobile
  decoder/hardware and release packaging remain open. Test installed desktop builds on
  real Windows/Linux displays and WebView2/GTK, remove remaining IPC limits, exercise real
  OS vaults, reconnect and transfer recovery; test Android/HarmonyOS on hardware,
  including routed overlay login/handover, network switching, power and the 16 KiB kernel.
  Keep endpoint firewall/WFP tests separate from server nftables tests.
- **Packaging and governance.** Image lock digests are synthetic, `security/release-keys.json`
  has no trusted publishing keys, and no release manifest/SBOM/provenance exists. Complete
  full-package notices, corresponding source, SBOM, provenance, offline signing,
  installer verification, upgrade and rollback before publication.

## 4. How to verify the current revision

Run repository checks, vector regeneration check and OpenAPI drift check from the root,
then run component suites in their pinned environments (control-plane pytest, Web `npm
test` with `OWNMESH_CONTROL_PYTHON` set, desktop/mobile/guard suites). Tests are still
being added; record the current snapshot counts in [client-integration.md](client-integration.md)
and the control-plane snapshot above as point-in-time evidence, not fixed release totals.
Use [the Linux instructions](linux-integration-report-4.md) with
`OWNMESH_SMOKE_RESTORE=1 OWNMESH_SMOKE_DATAPLANE=1 OWNMESH_SMOKE_TUN=1 OWNMESH_SMOKE_SOAK_SECONDS=3600`
for the recorded one-hour disposable full-stack exercise on
the `3d8fef1` 172-file byte-identical manifest (dev-container isolated network, online
SQLite without Headscale quiesce hook, no real host firewall and non-split), or with
`OWNMESH_SMOKE_RESTORE=1 OWNMESH_SMOKE_SPLIT_RESTORE=1 OWNMESH_SMOKE_DATAPLANE=1 OWNMESH_SMOKE_TUN=1 OWNMESH_SMOKE_SOAK_SECONDS=35`
for the `17b5f52`-stage 188-file manifest `23970608a28b5afe` split restore run (split
backup/restore evidence, not split fresh-machine deployment). The separate public-`80901e8`
isolated Ubuntu 22.04 real-time 3600 s three-TUN/Caddy HTTPS/Headscale inventory run is
tracked under M0.5 #2; it is distinct from the 3601 s 2-TUN restore run and the earlier
Windows ASGI run, and none of these one-hour results replaces the 24 h soak runner.
Guards kernel evidence is the CI job
and local runs above; do not treat unverified socket-close, reboot-persistence or Windows
WFP behavior as passed. A local build or a green CI job cannot close clean-host, hardware,
production-network or release-signing gates.
