# OwnMesh release readiness · M0.5

## 1. Verdict on 2026-12-23 UTC

**CLOSED (right-sized per [ADR-0012](../adr/0012-solo-maintainer-gates.md)) — 2026-12-23 UTC.**
M0.5 closes on source baseline `3891ad4` (public CI run `51276766366` **success**),
backed by [R15 three-guest isolated KVM split GHCR acceptance](r15-split-ghcr-kvm-evidence.md)
(30/30 `SHA256SUMS` verified) and [R16 M0.5 closure evidence](r16-m05-closure-evidence.md)
(10/10 `SHA256SUMS` verified). **M1 `E1–E11`** is signed off in
[m1-control-plane.md](m1-control-plane.md) (2026-12-23 UTC). Remaining post-M0.5 items
are explicitly tracked in their owning milestones: `G2-11` download streaming pipeline
(`PARTIAL`, M3/M4), Win11 desktop↔host run (M3), mobile real SSH / emulator-to-host-agent
E2E / optional real devices & WFP (M4/M5), `G2-14` one-shot soak (`BLOCKED`, M6 before
`1.0` tag), and `G2-15` release checklist / offline Ed25519 manifest / GPL+MPL source
bundle (`OPEN`, M6). A passing test applies only to the environment and revision
described in the linked evidence. Snapshot test totals in this record and
[client-integration.md](client-integration.md) are point-in-time values taken while tests
are still being added; they are not final counts or release criteria.

> **Historical provenance note:** Paragraphs below that mention earlier "OPEN",
> "not passed", or "pending maintainer review" states reflect point-in-time records
> captured prior to R15, R16, and ADR-0012 closure on 2026-12-23 UTC.
The recorded code CI baseline remains `1080dc4` with public CI run `50115584042`
(**13/13 all jobs successful**); `e8430d4` run `50119068907`, `05e32e7` run
`50120661070` and `fab61c2` run `50122989248` all completed **13/13 all jobs
successful**. `aaf19a2` run `50285940251` is **12/13** (sole failure: Linux desktop GUI E2E `pacing_rate_exceeded`; 12 other jobs successful; the flake root cause is an overly tight test arrival-jitter threshold); `a55e2b3` run `50288633860` completed **13/13 all jobs successful**; `2117c8e` desktop GUI E2E validator tolerance has no separate run id recorded here (superseded by later green runs); `c67e78d` first-boot preflight `FB015`/`FB016` run `50291859652` was cancelled (local meshctl full tests and `check_repo`/`check_contracts` passed); `6adaac2` Windows pin-store restricted DACL/write-through run `50292067217` was cancelled (`e4e5675` run `50293399773` and `3199af7` run `50294325972` cancelled); later Windows-latest CI `1cf9d67`/`b02005a` ran store ACL/reparse/owner/workspace/final-path tests (13/13 all jobs successful); `1cf9d67` run `50294912224` and `b02005a` run `50297278757` completed **13/13 all jobs successful**; `237fdcb` run `50299437562` is **12/13** (sole meshctl outdated COPY assertions, fixed in `ed1dd1a`); `db33b5a` run `50302083131` cancelled; `854c37d` run `50305543620`, `2f4ca22` run `50307703396`, `d23d947` run `50353762287`, `c34ada3` run `50355956426`, `c4ccd4a` run `50360876457`, `7a99b90` run `50362963955`, `c2340fc` run `50370337461` and `de9e736` run `50380362030` (unsigned GHCR workflow; subsequently dispatched in [R14](r14-ghcr-cold-start-evidence.md)) completed **success** (`ce79a32` run `50313103179` and `8ef0ad7` run `50369483259` cancelled; `7170d84` run `50351396162` failure, races fixed in `d23d947`). Post-R13 CI: `359f54e` run `51262118351` **success** (13/13 on attempt 2), `release-images.yml` run `51266297476` on `359f54e02186` **success** (8m48s, `unsigned-m0.5`), `4a655fc` run `51266375133` / `626b547` run `51269461662` / `36471ce` run `51270402279` / `be98caf` run `51272802303` **cancelled**, and `a1b7303` run `51273574828` **success** (13/13; includes `def308d` G2-11 cleanup hardening, `ed03975` R12 finding 3 drop-in emitter, and `TestRealHostGuard` shared Go engine → real `host-agent` RFB guard → `Xtigervnc 1.13.1` PASS in 0.79s).
The [R9 evidence](r9-offline-images-firstboot-evidence.md) records run7 offline production-image build and run8 isolated KVM/veth full split first-boot PASS (real preflight `FB015`/`FB016` passed under explicit guest prerequisites, control-plane UID 10001 and real Caddy UID 20001 healthy, `migrate` exit 0, egress join phase1 `overlay_ready`; not host-network/systemd production acceptance, egress active/firewall proof not combined, phase-0 cold start only, local unsigned isolated lock `status=isolated-r9-unsigned`, #1b/G2-07 not closed). The [R10 real evidence](windows-suspend-r10-real-evidence.md) records the real Windows suspend/resume run PASS (run `suspend`, user-triggered S0 Modern Standby, 393.2 s suspend gap, lease expiry closed the old channel, new lease/new session accepted, offline re-analysis 8/8 PASS; G3-07 CLOSED within the single-Windows-11 user-mode Modern Standby boundary), and the [R10 selftest](windows-suspend-r10-selftest-evidence.md) remains the non-suspend control PASS 16/16; #3b/#8.7 remain PARTIAL/BLOCKED for their other remaining items. The [R11 evidence](r11-public-hy2-evidence.md) records the single-host public VPS acceptance PASS on fixed R9 digests (real external HY2 authentication/egress, wrong/revoked denial, external port probes, Caddy h1/h2, systemd firewall socket+nft, restart retest; internal CA only at R11, no ACME, unsigned local build, single-host not split; Hysteria default-masquerade QUIC 404 design-layer fact; R11 follow-ups 1/2/3/5 later handled by task F `c34ada3`). The [R12 evidence](r12-split-reboot-evidence.md) records isolated KVM two-guest split-profile reboot/outage acceptance **PASS (bounded)** on `ce79a32d` (egress join/registration active with nft `inet ownmesh_egress` and firewall socket active; egress-only/control-only/both-guest reboots with same nodekeys/IPs/registered_at/pin, nft restored, no new join token consumed and audit unchanged; T1 egress-ctl stop/restart degraded→active; T2 control-plane outage with egress-ctl preserved healthy; `subscription_rev` 4→6→10→12→13/14 from `services/traffic.py:_health`; boundaries: isolated KVM/private L2 link, no NAT/Internet, internal CA/no ACME, external HY2 client over eth1 not run, split external HY2/SOCKS path open, hard power loss incidental, T2 did not exercise pending→retry→active/fresh registration under outage, no production host-network/systemd, no split Caddy h1 h2+public HY2 coexistence, no split full deny matrix; R12 §5 findings 1/2/4 fixed in `d23d947`/`8ef0ad7`, finding 3 fixed in `ed03975` (live split re-verification pending), and 6 (`BOOT013`) documented in `d23d947`/`7a99b90`, finding 5 optional/unchanged). The [R13 evidence](r13-public-acme-evidence.md) records single-host public VPS ACME DNS-01 (RFC 2136) acceptance **PASS (bounded)** on 2026-12-18 UTC: real Let's Encrypt production wildcard for `*.om.maziteng.cn` (issuer LE YE1, serial `06A4EEE8B8898D7E333BCE10B747EFD50DAC`, notAfter 2027-03-18; staging + production, only wildcard, one production issuance), Knot DNS 3.3.4 on the same VPS with TSIG signed-TXT-only `_acme-challenge` ACL and recursion REFUSED/AXFR failing (`admin`/`internal` not published), default-system-trust public TLS/vhosts, bootstrap/first-boot 4/4 core healthy, egress join active/doctor 14/14, default-trust subscription with matching SPKI pin, external Linux hysteria 2.x client over public UDP 443, and public VPS reboot #1 fail-closed/#2 persistent (65 s, 6/6 healthy, registration active, 0 failed units, same cert serial, same `registered_at`, 10 audit entries; `/etc/nftables.conf` include without `flush ruleset` + `nftables.service`). Boundaries: single-host only; split profile public ACME untested; R9 unsigned local images via one-time loopback registry (not GHCR/signed release); one production issuance/no automatic renewal test; DNS same VPS/no secondary NS/shared failure domain; external HY2 client Linux hysteria 2.x only/no UDP probes beyond 443; deployment remains running; findings 1–4 subsequently fixed by task H `7a99b90` (CI `50362963955` success) and hardened by task I `8ef0ad7`/`c2340fc` (CI `50370337461` success; live re-verification pending), and task J `de9e736` (CI `50380362030` success) added the unsigned GHCR image release workflow (dispatched in [R14](r14-ghcr-cold-start-evidence.md): `release-images.yml` run `51266297476` on `359f54e02186` **success** 8m48s, `ma-work` 5/5 MATCH, single-host `om-vps` cold start 6/6 healthy and `doctor --security` 14 ok/1 skip/0 fail; unsigned M0.5, LE prod cert preserved/renewal untested, reboot/HY2 client not re-run in R14). #6/#8.4/#8.6 and G3-06 stay PARTIAL/BLOCKED for split production host-network/systemd, split external HY2/Caddy coexistence, split full deny matrix, overlay SOCKS/UDP relay, split public ACME, ACME renewal, DNS redundancy/independent failure domain, split VPS reboot/tmpfiles boot ordering and signed release; G3-04 stays PARTIAL/BLOCKED with R11 as a single-host production firewall/public-port supplement, R12 as isolated-KVM split bounded evidence and R13 as single-host ACME/public-reboot/external-HY2 sub-item evidence; #1b stays OPEN (R12 adds isolated split active+firewall/reboot/outage bounded PASS; clean split pending→register failure/retry, production host-network/systemd, Compose ordering/reboot in production and split Caddy h1h2+public HY2 coexistence remain open); M0.5 stays OPEN and M1 E1–E11 remains pending maintainer review. #1a PARTIAL/#1b OPEN and #8.5a PASS/#8.5b PARTIAL remain; mobile RFB decoder/JNI/NAPI/scripted fixture+emulator first-frame evidence is recorded in [mobile RFB emulator evidence](mobile-rfb-emulator-evidence.md), with G2-12/G3-05/8.5b still PARTIAL pending the real host-guard/TightVNC trace.

### Release checks required by M0.5 #8.7

- **G3-09 — solo-maintainer HAP build gate (right-sized per [ADR-0012](../adr/0012-solo-maintainer-gates.md)).**
  For v1.0, the permanent `[self-hosted, windows, harmony]` runner and nightly HAP
  smoke builds are removed. Release-tag unsigned HAP builds run locally on the Windows 11
  workstation with DevEco Studio via `apps/harmony/tools/build-hap.ps1`, recording the
  commit, DevEco Studio version, build result, and `SHA256SUMS`. The dormant
  [tag workflow](../../.github/workflows/harmony-hap.yml) remains in-tree so
  `tools/check_repo.py` checks stay green; PRs run
  [static and logic checks](../../.github/workflows/ci.yml) (`harmony-static`).
  [R16](r16-m05-closure-evidence.md) records the local unsigned HAP build
  (`BUILD SUCCESSFUL in 18 s 466 ms`, `2534911` bytes, SHA-256
  `2bf12ea13b83741b34b355d22ee7e9e11b5fb9d4a6a3410fc86b8f41fa5e482a`), closing `G3-09`
  for M0.5 (release-tag commit/DevEco metadata still required at M6).
- **Patched noVNC.** Verify the archive, pristine and patched source, deterministic
  patch application, distributed tree, MPL-2.0 notices and source locations per
  the [distribution audit](m0.5-distribution-checks.md). Check the actual installer
  and corresponding-source bundle separately before release. Neither is proven
  by a successful local rebuild or WebView test.

| Area | Current evidence | Outstanding |
|---|---|---|
| Design | Bilingual 00–15 and 11 ADRs. Four review rounds and the G4-01 socket-ownership correction support a conditional freeze. | Revisit material implementation deviations with the same review discipline. |
| Server and egress | [Linux report 4](linux-integration-report-4.md) covers the isolated Linux runs with real Headscale 0.27.0, Caddy, two Tailscale 1.88.1 TUN clients, Hysteria 2.14.0/GOST 3.3.3, nftables, metrics TLS, traffic/SSE, a short `fa83d6a` smoke, device-write idempotency over Caddy/overlay and same-round encrypted restore. A 2-TUN synthetic one-hour run based on the `3d8fef1` 172-file byte-identical manifest completed 3601 s, 1802 samples, 325 rounds, max gap 2 s; HY2/SOCKS/UDP p50/p95/max 2.08/5.36/7.99 ms, 4.39/5.11/5.98 ms, 4.90/5.41/6.05 ms, with same-round restore. A **real split restore** run at the `17b5f52` stage from the 188-file manifest `23970608a28b5afe` (includes this round's restore workspace; not a clean new HEAD) with `OWNMESH_SMOKE_RESTORE=1 OWNMESH_SMOKE_SPLIT_RESTORE=1 OWNMESH_SMOKE_DATAPLANE=1 OWNMESH_SMOKE_TUN=1 OWNMESH_SMOKE_SOAK_SECONDS=35` passed real Headscale stop/restart, split control/egress snapshots, composite verification, quarantine restore, clone restart, fault re-entry retaining both markers locked, single release clearing both markers, and token/registration quarantine rejection; the earlier live Headscale socket was moved into a separate tmpfs. At public commit `80901e8`, a separate isolated Ubuntu 22.04 real-network run with real Headscale 0.27.0, three TUN Tailscale 1.88.1 clients and Caddy HTTPS on a real-time 3600 s clock passed inventory continuity: stable A/B 241 polls each, 240 conditional requests each, 236 304s each (472/482), 5 issuances each, `max_gap=15.0`; grant/revoke phases A/B each 2 polls with target changed and non-target unchanged. It closes M0.5 #2 and is distinct from the Windows ASGI run and the 3601 s dual-TUN restore run; it is not a 24 h soak. This closes M0.5 #4 split backup/restore evidence but is not split fresh-machine deployment. Guards: `9bbb381` CI built and passed `scripts/Dockerfile.nft` on GitHub Linux `7.0.0-1020-azure` / nftables `1.0.6` ([job 152550094651](https://github.com/CodeMzt/ownmesh/actions/runs/49546800600/job/152550094651)); earlier local isolated runs passed Linux `6.8.0-149-generic`/nftables `1.0.6` and `6.8.0-155-generic`/nftables `1.0.9`. Subsequent isolated live runs on the current line: the live locator run at HEAD `4bc7240` (disposable private Compose project; offline layered rebuild with cached base + current app and container Python 3.12; Compose 5.8.1, Docker 29.1.3, Headscale 0.27.0, Caddy 2.10.2 with `dns.providers.rfc2136`, isolated shared network namespace + Caddy internal CA; `OWNMESH_SMOKE_LOCATOR=1` master=1 and master=0 both exit 0; fixed PASS lines for issued-bundle HTTPS read, lookup identical after control-plane restart and authority overlap rotation, overlap-issued bundle, terminal erasure/uniform 404, master-rotation erasure/404, secondary-bundle erasure/404, and route boundaries) closes M0.5 #8.1 with an isolated-network/internal-CA/offline-image boundary; G3-01 remains PARTIAL/BLOCKED for the real host-network route matrix. The live isolated single-host host-network egress/TLS lifecycle run recorded at `4bc7240` with `de6b63c` fixes ([egress-host-network-renewal-evidence.md](egress-host-network-renewal-evidence.md)): outer privileged container only on private `--internal` bridge, no external network/host ports/real data; nested Docker daemon rebuilt images from source; Compose 5.8.1 `network_mode: host`; kernel `6.8.0-149-generic`; nftables 1.0.6 cached image; Headscale 0.27.0; Caddy 2.10.2; real Tailscale client join/adopt; production UID 10003/10002, GID 21002, read-only rootfs, `cap_drop: ALL`, no-new-privileges; root accept-loop in that run simulating systemd socket activation actually ran `egress-ctl --attest-firewall`/`nft -f`; complete nft plan installed and verifier attested; verifier socket `root:egress-gid` 0660; one-time join token via ops API; active registration/initial HY2 pin staging; metrics TLS 401/200; egress-proxy supervising HY2/GOST children with old HY2 pair active; real UDS peer-UID rejection (wrong UID rejected on proxy `control.sock` and closed on ctl `auth.sock`); runtime socket ownership 10002/10003:egress-gid 0660. Opt-in `tools/smoke_egress_renewal.py` live exit 0 (old+new pins coexist/old pair live, proxy reloads real children and retires old pin after switch, metrics same-key pin preserved/TLS reloaded, `subscription_rev 9 -> 10`) plus live failure drill restored old pair and compensated/retired the candidate. Firewall verifier bug fixed (`verify.go` normalizes only nftables 1.0.6 explicit equivalent ranges `224.0.0.0-255.255.255.255`/`ff00::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff` to `224.0.0.0/3`/`ff00::/8`; captured fixture and test accept equivalent, reject rule drift); smoke cert seconds truncation and monotonic `subscription_rev` interval; renewal smoke tests 12 passed, tools 143 passed, ruff and egress Go vet/test green; commit `de6b63c`. Boundaries of that earlier run: root accept-loop instead of systemd socket activation; nftables 1.0.6 instead of Jammy 1.0.2; private bridge only (no public external HY2/DNS/ACME/real external path); single-host only; failure drill not a script step. The later [R6 split systemd/nftables 1.0.2 verifier evidence](split-systemd-nft102-evidence.md) records native systemd socket activation and the Ubuntu Jammy nftables 1.0.2 firewall verifier in an isolated KVM guest (focused verifier supplement, not full two-host clean split/Compose ordering/real network/reboot/full systemd stack). The later `bd83d34` security-matrix run closed G2-02/G2-09 for isolated single-host scope and covered the deny matrix/narrow ctl allowlist/UDS/gost-auth.sock/socket ownership; G2-05 is CLOSED for the isolated single-host scope with the Tailscale 1.88.4 relay rerun ([relay-only verification](host-network-security-evidence.md#relay-only-verification)); external internet DERP/STUN remain open. G3-04/G3-06 remain partial for split/external boundaries. The live isolated single-host profiles drill on `de6b63c` source ([m0.5-profiles-live-evidence.md](m0.5-profiles-live-evidence.md)): private `0700` work directory, independent Compose project, offline cached images (cached Headscale 0.27.0/Caddy 2.10.2+dns/meshctl/Tailscale 1.88.1), three real TUN clients, no external network, clean removal of smoke containers/networks/volumes/images/work dir; `OWNMESH_SMOKE_PROFILES=1 OWNMESH_SMOKE_DATAPLANE=1 OWNMESH_SMOKE_INVENTORY_SECONDS=35 python3 -Bu tools/smoke_compose.py` exited 0 with 38 PASS lines for real two-client portal signature/one-time consume/replay, TUN profile join/identity binding/IPv4/IPv6 adoption, final profile atomic IPv4/IPv6 switch with admin overlay-only and stable pending ETag, wrong-prefix rejection, `egress_available false->true`/stable ETag/single node, 35 s inventory continuity and distinct-address/deletion checks; `meshctl` doctor widened-rejected+ok and missing/broader/foreign-namespace firewall refusal, egress registration/HY2 pin/TLS, HY2/GOST TCP/UDP/SSE and base route checks also passed; smoke-egress doctor config shadow export fix (`check_doctor` reads a disposable `work/doctor-config/egress` `0755`/`0644` shadow from a root `--network=none --read-only --cap-drop=ALL --cap-add=DAC_OVERRIDE` helper; production renderer and real state permissions unchanged, doctor checks not weakened) with offline regression, tools full tests 144 passed, ruff passed (landed in `bd83d34`). Boundaries: client profile application is actor-simulated (not Android/HarmonyOS/desktop), single-host Docker not clean split/systemd/systemd-networkd fresh host, 35 s inventory not a 24 h soak, offline cache not pinned-release-digest cold start; #1/G2-06/G2-07 remain PARTIAL/BLOCKED. The live isolated single-host host-network security-matrix run on `bd83d34` ([host-network-security-evidence.md](host-network-security-evidence.md)) closed G2-02 (actual-container Caddy admin 6/6 refused from Headscale and 6/6 timeout from egress, no 2019 LISTEN, admin-independent health/restart) and G2-09 (production UID/mount/read-only-rootfs/UDS/cross-secret isolation/backup-key-not-API) for isolated single-host scope, and recorded G2-05 public `hs` HTTP/1.1+HTTP/2 404 denylist + cached Tailscale 1.88.1 join/embedded DERP + Caddy-restart retest, G3-04 24/24 proxy deny matrix/nft drop counters/narrow ctl allowlist/UDS peer-UID/socket ownership, G3-06 `ss` UDP 443/Caddy HTTPS h1 h2/HY2+GOST client auth + Caddy-restart retest; G2-05 is CLOSED in the isolated single-host scope with the Tailscale 1.88.4 relay rerun ([relay-only verification](host-network-security-evidence.md#relay-only-verification)); external internet DERP/STUN remain open. G3-04/G3-06 for split production host-network and remaining split public ACME/ACME renewal/DNS redundancy/overlay-SOCKS/split-reboot/signed-release boundaries; the later [R11 evidence](r11-public-hy2-evidence.md) records single-host public HY2 acceptance (real subscription/HY2 auth/egress, wrong/revoked denial, external port probes, Caddy h1/h2, systemd firewall socket+nft, restart retest; internal CA only at R11, no ACME, unsigned variant, single-host boundary; Hysteria default-masquerade QUIC 404 design-layer fact; R11 defects 1/2/3/5 later handled by task F `c34ada3`). The later [R13 evidence](r13-public-acme-evidence.md) records single-host public ACME DNS-01 (Let's Encrypt production wildcard for `*.om.maziteng.cn`, issuer LE YE1, serial `06A4EEE8B8898D7E333BCE10B747EFD50DAC`, notAfter 2027-03-18; Knot 3.3.4 same VPS with TSIG signed-TXT-only `_acme-challenge` ACL, recursion REFUSED/AXFR failing; `admin`/`internal` not published), default-system-trust public TLS/vhosts, external HY2 over public TLS, and public VPS reboot #1 fail-closed/#2 persistent (65 s, 6/6 healthy, 0 failed units, same cert serial, same `registered_at`, 10 audit entries); boundaries are single-host only, split public ACME untested, R9 unsigned local images via one-time loopback registry (not GHCR/signed release), one issuance/no renewal test, DNS same VPS/no secondary NS/shared failure domain, external HY2 client Linux hysteria 2.x only/no UDP probes beyond 443, deployment remains running, findings 1–4 fixed by task H `7a99b90` (hardened by `8ef0ad7`/`c2340fc`; live re-verification pending). | Clean-host generated host-network templates with full production systemd boot ordering and full systemd stack deployment, clean split fresh-machine pending→register→active/restart retry, Compose ordering and real network/reboot, real pinned-release empty-host image, split public ACME/DNS-01, ACME renewal, DNS redundancy/independent failure domain (single-host public ACME DNS-01 is recorded by R13), split public external HY2 (single-host public HY2 is recorded by R11), split/real external Caddy `h1 h2`+HY2 coexistence (single-host isolated coexistence now recorded), overlay SOCKS/UDP relay, split VPS reboot/tmpfiles boot ordering (single-host fail-closed/persistent reboot is recorded by R13), signed release, external internet DERP/STUN, G3-04/G3-06 remaining split public ACME/ACME renewal/DNS redundancy/overlay-SOCKS/split-reboot/signed-release boundaries, IPv6 data, continuous 24 h self-hosted soak with benchmark ledger. The focused [R6 split systemd/nftables 1.0.2 verifier evidence](split-systemd-nft102-evidence.md) records native systemd socket activation and Ubuntu Jammy nftables 1.0.2 firewall verifier in isolated KVM; it does not replace full deployment/Compose/real network/reboot acceptance. G2-02/G2-09 are closed for isolated single-host scope and full deny matrix/narrow ctl allowlist/UDS peer-UID/socket ownership are recorded; guards application socket forced close, reboot persistence and Windows WFP remain unverified; public CI run `50087291693` on `bd83d34` is 13/13 all jobs successful, earlier `50075497044` on `4bc7240` and `50071404176` on `2342551` are 13/13, and the `de6b63c` run was cancelled and is not claimed, while socket-level and platform-specific (WFP/reboot) results remain unverified. |
| Disaster recovery | The same-round encrypted restore in [Linux report 4](linux-integration-report-4.md) (including the one-hour manifest run: restored DB stayed isolated across restart, 2 copied nodes cleaned, key epoch advanced once, reconciliation restored control plane, quarantine rejected unrecovered credential issuance/registration) and the [restore drill](restore-drill.md) cover signature verification, decryption, quarantine, key rotation, reconciliation resume, cleanup and independent node deletion. Real split restore with real Headscale stop/restart, split snapshots/composite verification, quarantine restore, clone restart, fault re-entry markers locked/released once/cleared and token/registration quarantine rejection passed; see the manifest-scoped run in the Server and egress row. | Offline/external production recovery medium, cross-machine disaster recovery, full D-12/D-38 acceptance, and split fresh-machine deployment (not implied by split backup/restore). |
| Apps | Current snapshots are recorded in [client-integration.md](client-integration.md): Web real-HTTP lifecycle #7 accepted (Web 156; Fresh draft tests counted separately as 160), API wire checks and visual self-check; latest Android post-merge `testDebugUnitTest` 23 XML suites, 162 tests, 0 failures (1 expected skip `MobileProfileContractTest`) plus `assembleDebug`; HarmonyOS latest 64 Node tests, 14 project checks, i18n/tokens checks current (596 logical strings, 2 plural families), real unsigned HAP build passed (unsigned only, not release signing); Kotlin/ArkTS add host-policy 8 + desktop-password ticket 5 exact-vector/tamper/cross-domain tests as client-role checks with no mobile host policy/pin state-machine claim; Rust workspace 128 passed/1 ignored. Mobile RFB: shared Go decoder wired via Android JNI and HarmonyOS NAPI, `rfb.open`/`rfb.close` registered only, unified `open`, frame sink/presenter/XComponent/ViewModel rendering; shared format/encoding vectors in `packages/remote-go/internal/rfb/testdata/vectors/`; Android API 35 x86_64 and HarmonyOS 6.1.1 API 24 x86_64 emulators render scripted `rfbfixture` Raw/Tight 64x48 first frame (CRC `7e97d53d`, center `102030ff`, exact shared SetPixelFormat/SetEncodings bytes, no clipboard/Continuous Updates); 8.5b/G2-12/G3-05 remain PARTIAL pending the real host-agent guard/TightVNC trace and real-device acceptance (see [mobile RFB emulator evidence](mobile-rfb-emulator-evidence.md)). | Installed signed workflows, live OS vaults, mobile network/power/hardware acceptance, HarmonyOS runtime, endpoint WFP/kernel and full interoperability; historical baseline `bd83d34` public CI run `50087291693` is 13/13 all jobs successful, earlier `50075497044` on `4bc7240` is 13/13 and prior `50071404176` on `2342551` is 13/13 including passing desktop GUI E2E on the prior noVNC revision, while the `de6b63c` run was cancelled and is not claimed; runs `50096036906` on `37648b1`, `50097542676` on `7a4404d` and `50104012070` on `14a9d5c` are 13/13; run `50100614277` on `84ff5ef` is 12/13 with the sole desktop GUI E2E failure `pacing_rate_exceeded` (Linux `TestOnlineTargetDrain` PASS, 15002/15005 ms), fixed in committed `7574d3c` and verified by run `50108850756` on `7574d3c` (13/13, including real Xvfb/WebKitGTK desktop GUI E2E); `6092a8e` host-key 7-day pre-announcement/overlap fix CI run `50111738052` was cancelled and is not claimed; its code is included in `1080dc4`, whose public CI run `50115584042` completed **13/13 all jobs successful** including G1-11 key pre-announcement, `7574d3c` noVNC pacing fix code and the desktop GUI E2E; mobile decoder JNI/NAPI wiring/frame rendering/real first-frame evidence (then device acceptance; shared RFB golden vectors may follow) and release source-bundle/desktop installer packaging remain open. |
| Verification | Recorded control-plane snapshot at `5df6307`: 332 tests passed (including the Fresh matrix and process-exit test); Ruff passed; structured logging uses real dynamic route templates with no raw path/query/header/body/exception text. Public commit `80901e8` adds an injectable egress metrics adapter (fake/HTTP adapters in `Runtime`, no monkeypatch of `traffic_transport.fetch`) and a sanitized synthetic legacy-traffic replay fixture reconstructed from old test cases (**not historical user traffic**); traffic API cached conditional 304 is covered. Real Linux isolated V4.0 tool snapshot as UID `10001:10001` in `--network none --read-only --cap-drop ALL --security-opt no-new-privileges` with only `/tmp` tmpfs (Python 3.12.16) passed the verifier scrypt-upgrade/restart and actual write-failure 503 tests, plus 17 pairing exact-byte/related checks. Actual upstream Caddy 2.10.2 Linux binary loopback TLS/routing test passed; public CI run `50071404176` is **13/13 all jobs successful** on baseline `2342551`, including meshctl/Caddy loopback, control-plane, host-agent Ubuntu/Windows, Egress agent, Android, Web, HarmonyOS, Contracts and Linux desktop GUI E2E (`PASS: desktop_gui_e2e first-frame RGB and wire trace assertions passed` after host-agent Tight fix `9dd049c` and noVNC RGB/renderQ fix `2342551` on the prior noVNC revision); the noVNC pacing fix committed in `7574d3c` (last-sent tracking, pending timer as sole scheduler, `setRequestPacing` re-anchor/reschedule, connect/disconnect/ServerInit reset; 60/30/15, allowlist, Continuous Updates and clipboard semantics unchanged) regenerated patch/patched-tree/dist hashes and passes **24/24** local tests (18 prior + 3 Tight + 3 pacing regressions), verified by public CI run `50108850756` on `7574d3c` (**13/13 all jobs successful**, including the real Xvfb/WebKitGTK desktop GUI E2E); public CI run `50087291693` on `bd83d34` is **13/13 all jobs successful**; earlier runs `50075497044` on `4bc7240` and `50071404176` on `2342551` are 13/13; the `de6b63c` run was cancelled and is not claimed as passing. Runs `50096036906` on `37648b1`, `50097542676` on `7a4404d` and `50104012070` on `14a9d5c` are 13/13; run `50100614277` on `84ff5ef` is 12/13 with the sole desktop GUI E2E failure `pacing_rate_exceeded` (Linux `TestOnlineTargetDrain` PASS, 15002/15005 ms), fixed in `7574d3c` and verified by `50108850756`; `6092a8e` run `50111738052` was cancelled and is not claimed; its code is included in `1080dc4`, whose public CI run `50115584042` completed **13/13 all jobs successful** including G1-11 key pre-announcement, `7574d3c` noVNC pacing fix code and the desktop GUI E2E. G1-11/G3-03 host-key 7-day pre-announcement/overlap logical-time window evidence on clean `14a9d5c` and issuer-side fix in `6092a8e` are recorded in [overlap window evidence](g3-03-overlap-window-evidence.md); post-fix R7 host-side evidence on clean `e8430d4` inputs (logical-time boundaries, KVM clock-skew ±1s follow-up pending/in progress, and clean `7574d3c` `0002`→`0003` migration) is in [host-key window R7 evidence](host-key-window-r7-evidence.md), and the `fab61c2` target-authority precondition fix with clean external re-verification passed on clean `fab61c2` (retained record `om-authority-r8check/RESULT.md` SHA-256 `f8cc1883…770c`, source trees `4b84429e…`/`3122ccf6…`/`196e532c…`; real 30/180-day waits and old-key destruction remain open) is in [authority overlap evidence](authority-overlap-evidence.md). Live isolated locator run (#8.1 closed with isolated shared-netns/internal-CA/offline-image boundary), live isolated single-host host-network egress/TLS lifecycle run with explicit boundaries, live isolated single-host host-network security-matrix run on `bd83d34` (G2-02/G2-09 closed isolated single-host; G2-05 closed isolated single-host with the Tailscale 1.88.4 relay rerun while external internet DERP/STUN remain open; G3-04/G3-06 partial), the live isolated single-host profiles drill with actor-simulated client profile application/35 s inventory boundary and the mobile RFB fixture/emulator evidence are recorded in [m0.5-exit.md](m0.5-exit.md), [m0.5-evidence-index.md](m0.5-evidence-index.md), [egress-host-network-renewal-evidence.md](egress-host-network-renewal-evidence.md), [host-network-security-evidence.md](host-network-security-evidence.md), [m0.5-profiles-live-evidence.md](m0.5-profiles-live-evidence.md) and [client-integration.md](client-integration.md); tools full tests now 144 passed (143 at `de6b63c`; the doctor config shadow regression landed in `bd83d34`), ruff passed, egress Go vet/test green; `de6b63c` also fixes nftables 1.0.6 firewall verifier interval equivalence with a captured fixture/test. Client/desktop snapshots are recorded in [client-integration.md](client-integration.md) and are not repeated here. Tests are still being added, so these totals are not final. | Re-run the final tree; clean-host real systemd/public-network, hardware, mobile decoder, production-network and release-signing gates remain open. |
| Release | Source contains test fixtures, packaging checks and unsigned engineering builds. The manual unsigned GHCR release workflow (`.github/workflows/release-images.yml`) ran in [R14](r14-ghcr-cold-start-evidence.md) (`51266297476` on `359f54e02186`, **success**, 8m48s, `unsigned-m0.5`, `signed: false`, `provenance: false`, `sbom: false`), passed independent `ma-work` 5/5 rebuild verification, and cold-started single-host on `om-vps` from public GHCR (`images.lock.toml` `status="release-unsigned"`, `resolved=true`, distinct `CFG092`). The checked-in repo example lock remains synthetic. | Complete license/source inventory, generate SBOM/provenance, enroll offline release keys, sign and verify installers and updates, and cover split production host-network/systemd, ACME renewal, DNS redundancy, real mobile emulator host-guard trace, and G2-11 download streaming pipeline. SBOM/provenance, optional nightly HAP/SBOM, release source-bundle/installer packaging and 24 h soak (G2-14) are M6 release gates and non-M0.5 blockers; mobile real host-guard/TightVNC trace and device acceptance remain required under #3a/#8.5b (decoder/JNI/NAPI/fixture/emulator evidence recorded in [mobile RFB emulator evidence](mobile-rfb-emulator-evidence.md); 8.5b/G2-12/G3-05 PARTIAL). |

Related evidence:
[original Linux investigation](linux-integration-report.md),
[second run](linux-integration-report-2.md),
[Headscale/Caddy integration](linux-integration-report-3.md),
[Linux report 4](linux-integration-report-4.md),
[encrypted restore drill](restore-drill.md),
[egress host-network renewal evidence](egress-host-network-renewal-evidence.md),
[host-network security evidence](host-network-security-evidence.md),
[profiles live evidence](m0.5-profiles-live-evidence.md),
[original containerboot evidence](m0.5-original-containerboot-evidence.md),
[clean split original-image evidence](m0.5-clean-split-original-images-evidence.md),
[split systemd/nftables 1.0.2 verifier evidence](split-systemd-nft102-evidence.md),
[R9 offline images and split first-boot evidence](r9-offline-images-firstboot-evidence.md),
[R10 Windows suspend real evidence](windows-suspend-r10-real-evidence.md),
[R10 Windows suspend selftest evidence](windows-suspend-r10-selftest-evidence.md),
[R11 public HY2 evidence](r11-public-hy2-evidence.md),
[R12 split reboot evidence](r12-split-reboot-evidence.md),
[R13 public ACME evidence](r13-public-acme-evidence.md),
[R14 unsigned GHCR release and cold-start evidence](r14-ghcr-cold-start-evidence.md),
[R15 three-guest isolated KVM split GHCR acceptance](r15-split-ghcr-kvm-evidence.md),
[R16 M0.5 closure evidence pack](r16-m05-closure-evidence.md),
[mobile RFB emulator evidence](mobile-rfb-emulator-evidence.md),
[client integration record](client-integration.md),
[host-key overlap window evidence](g3-03-overlap-window-evidence.md),
[host-key window R7 evidence](host-key-window-r7-evidence.md),
[authority overlap evidence](authority-overlap-evidence.md).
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

## 3. Open gates (historical pre-R15/R16 log; post-M0.5 roadmap tracked under ADR-0012)

- **Linux deployment.** Isolated Caddy/dual-TUN/Headscale smoke, the `3d8fef1`-manifest
  one-hour dual-TUN/HY2/GOST run, same-round encrypted restore, the `17b5f52`-stage
  188-file manifest `23970608a28b5afe` real split restore, and the public-`80901e8`
  isolated Ubuntu 22.04 real-time 3600 s three-TUN/real-Headscale/Caddy HTTPS inventory
  run are recorded in [Linux report 4](linux-integration-report-4.md) and the tables above.
  The 3-TUN run closes M0.5 #2 but is one hour, not a 24 h soak; the one-hour 2-TUN run
  alone is non-split/online-SQLite/no-quiesce-hook dev-container evidence; the split
  restore run covers split backup/restore with real Headscale stop/restart and closes
  M0.5 #4 backup/restore evidence, but is not split fresh-machine deployment. The live
  isolated locator run closes M0.5 #8.1 within its isolated shared-netns/Caddy
  internal-CA/offline-layered-image boundary, and the live isolated single-host
  host-network egress/TLS run recorded production UIDs/read-only rootfs, nft attestation
  via real `egress-ctl --attest-firewall`/`nft -f` under a root accept-loop simulating
  systemd socket activation, UDS peer-UID rejection, metrics TLS 401/200, opt-in renewal
  smoke exit 0 (`subscription_rev 9 -> 10`) and a live failure rollback drill
  ([egress-host-network-renewal-evidence.md](egress-host-network-renewal-evidence.md)).
  The later [R6 split systemd/nftables 1.0.2 verifier evidence](split-systemd-nft102-evidence.md)
  records native systemd socket activation and the Ubuntu Jammy nftables/libnftables1
  `1.0.2-1ubuntu3.1` firewall verifier with native `nftables.service` in an isolated
  non-root KVM guest (clean `1080dc4` inputs, real PID1 systemd `249.11-0ubuntu3.23`,
  original `.socket`/`@.service` and README split drop-in). That is a focused verifier
  supplement, not full two-host clean split deployment, Compose ordering, real
  network/reboot, full systemd stack deployment or external-network acceptance.
  The live isolated single-host host-network security-matrix run on `bd83d34`
  ([host-network-security-evidence.md](host-network-security-evidence.md)) closed G2-02
  (actual Headscale/egress containers failed Caddy admin 6/6 refused and 6/6 timeout, no
  2019 LISTEN, `"admin":{"disabled":true}`, admin-independent health/restart) and G2-09
  (production UID/mount/read-only-rootfs/UDS/cross-secret isolation/backup-key-not-API)
  for isolated single-host scope, and recorded public `hs` h1/h2 404 denylist + cached
  Tailscale 1.88.1 join/embedded DERP + Caddy-restart retest, G3-04 24/24 proxy deny
  matrix/nft drop counters/narrow ctl allowlist/UDS peer-UID/socket ownership, and G3-06
  `ss` UDP 443/Caddy HTTPS h1 h2/HY2+GOST client auth + Caddy-restart retest; G2-05 is
  CLOSED for the isolated single-host scope with the Tailscale 1.88.4 relay rerun
  ([relay-only verification](host-network-security-evidence.md#relay-only-verification))
  while external internet DERP/STUN remain open, and
  G3-04/G3-06 for split production host-network and remaining split public ACME/
  ACME renewal/DNS redundancy/overlay-SOCKS/split-reboot/signed-release boundaries.
  R11 records single-host public HY2 acceptance
  ([R11 evidence](r11-public-hy2-evidence.md)) with internal CA only at R11 (no
  ACME), unsigned local build and single-host boundaries. R12 records isolated KVM
  two-guest split-profile reboot/outage acceptance **PASS (bounded)**
  ([R12 evidence](r12-split-reboot-evidence.md)) with isolated-KVM/private-L2/
  internal-CA/no-external-HY2/no-production-host-network boundaries. R13 records
  single-host public ACME DNS-01 acceptance **PASS (bounded)**
  ([R13 evidence](r13-public-acme-evidence.md)): real Let's Encrypt production
  wildcard for `*.om.maziteng.cn` (issuer Let's Encrypt YE1, serial
  `06A4EEE8B8898D7E333BCE10B747EFD50DAC`, notAfter 2027-03-18; Knot 3.3.4 same
  VPS with TSIG signed-TXT-only `_acme-challenge` ACL; recursion REFUSED/AXFR
  failing; `admin`/`internal` not published), default-system-trust public TLS and
  vhosts, bootstrap/first-boot 4/4 core healthy, external HY2 over public TLS, and
  public VPS reboot #1 fail-closed/#2 persistent (65 s, 6/6 healthy, 0 failed
  units, same certificate serial, same `registered_at`, 10 audit entries).
  Boundaries: single-host only; split profile public ACME untested; R9 unsigned
  local images via one-time loopback registry (not GHCR/signed release); one
  production issuance/no renewal test; DNS same VPS/no secondary NS/shared failure
  domain; external HY2 client Linux hysteria 2.x only/no UDP probes beyond 443;
  deployment remains running; findings 1–4 fixed by task H `7a99b90` (hardened by
  `8ef0ad7`/`c2340fc`; live re-verification pending),
  re-confirmed R11 defects 1/2/3/5 handled by task F `c34ada3`. Split production
  host-network/systemd, split external HY2/Caddy coexistence, split full deny
  matrix, clean split pending→register failure/retry, split public ACME, ACME
  renewal, DNS redundancy/independent failure domain, overlay SOCKS/UDP relay,
  split VPS reboot/tmpfiles boot ordering and signed release remain open.
  The live isolated single-host profiles drill ([m0.5-profiles-live-evidence.md](m0.5-profiles-live-evidence.md))
  recorded real two-client portal join→final profile (≤60 s poll, atomic IPv4/IPv6
  switch, admin overlay-only, single node, wrong-prefix rejection), TUN join/adopt,
  `egress_available false->true` and 35 s inventory continuity, with actor-simulated
  client profile application and a single-host Docker/offline-cache boundary; #1/G2-06/G2-07
  remain PARTIAL/BLOCKED. The [R4/R5 official pinned OCI input and original containerboot
  evidence](m0.5-original-containerboot-evidence.md) verifies the official pinned
  Tailscale v1.88.4/Golang 1.26.12/Headscale 0.27.0 OCI inputs and the original four-file
  `14a9d5c` overlay Dockerfile built offline in non-root KVM (source 28 layers/output 10,
  real offline Docker build, real Headscale 0.27.0 TLS loopback, original process hashes,
  UID/capability/read-only-root/TUN checks, restart identity persistence); it eliminates
  the offline-equivalent `containerboot` wrapper gap at component level, but is not real
  host network/systemd/full Compose, Caddy/HY2/split or a digest-pinned unsigned release/digest cold start.
  The later [R8 clean split original-image evidence](m0.5-clean-split-original-images-evidence.md)
  records two fresh isolated Docker 29.1.3/Compose 5.8.1 engines pulling official
  Headscale 0.27.0 and the R5 original Tailscale 1.88.4 wrapper by digest; `run2`
  passed with `meshctl bootstrap` Compose byte-match, original `containerboot` on
  both split nodes (Running, UID 20003, only `NET_ADMIN`, internal-CA TLS), egress
  join phase1 `overlay_ready`, HMAC `EGH037`/wrong address `EGJ020`, TSMP IPv4/IPv6,
  force-recreate identity/IP preservation and an unused invalid auth file (`run1`
  was a Headscale CLI empty-DB `nodes list -o json` fixture assertion, isolated and
  not counted). Core-start stopped at `FB010` because production
  control-plane/Caddy/egress images did not exist at R8; the overlays were fixture-started
  separately and this is not the full first-boot order. The later
  [R9 evidence](r9-offline-images-firstboot-evidence.md) supersedes this isolated
  boundary with production images built offline by digest and an isolated KVM/veth
  full split first-boot PASS (real `FB015`/`FB016` preflight under explicit guest
  prerequisites, control-plane/caddy healthy, `migrate` exit 0, egress join
  `overlay_ready`); not host-network/systemd production acceptance and not a signed
  release (lock `status=isolated-r9-unsigned`, local builds). `aaf19a2` pins the official
  python/caddy/golang/debian base-image index digests and adds the 26-package
  control-plane `requirements.lock` with PyPI SHA-256 hashes (26 wheel hashes
  verified with bookworm/Python 3.12 platform tags; `check_repo.py`/
  `check_contracts.py` passed; CI run `50285940251` 12/13, sole Linux desktop GUI
  E2E `pacing_rate_exceeded`; 12 other jobs successful); `a55e2b3` makes image inputs
  offline-reproducible with digest-pinned Dockerfile syntax, override ARGs and an
  in-repo Caddy module build replacing xcaddy (CI run `50288633860` 13/13 all jobs
  successful); `c67e78d` adds first-boot preflight `FB015`/`FB016` after `_apply`
  state validation before writes/Compose (local meshctl full tests and
  `check_repo`/`check_contracts` passed; run `50291859652` cancelled). The later
  [R9 evidence](r9-offline-images-firstboot-evidence.md) records the production
  images built offline by digest and the isolated KVM/veth full split first-boot
  PASS (real `FB015`/`FB016` preflight under explicit guest prerequisites,
  control-plane/caddy healthy, `migrate` exit 0, egress join `overlay_ready`); it is
  not production host-network/systemd acceptance, did not combine egress
  active/firewall proof, is phase-0 cold start only, and its lock is
  `status=isolated-r9-unsigned` (local builds, not a signed release); the earlier
  Caddy xcaddy module prefetch/verification boundary is superseded. R12 later
  adds isolated KVM two-guest split active+firewall/reboot/outage bounded PASS
  ([R12 evidence](r12-split-reboot-evidence.md)); it still is not production
  host-network/systemd, not split external HY2/Caddy coexistence and not fresh
  registration under outage. Still required
  on clean hosts: owned-guest/systemd complete first boot with initramfs
  normalization (not a code exemption), clean split production
  host-network/systemd/Compose ordering across reboot (#1b OPEN), full clean-host generated
  host-network templates with production systemd boot ordering and full systemd
  stack deployment, split topology and Compose ordering, split public ACME/DNS-01,
  ACME renewal, DNS redundancy/independent failure domain and external internet
  DERP, split public HY2 (single-host public HY2 acceptance is recorded by
  [R11](r11-public-hy2-evidence.md)), split Caddy `h1 h2`+HY2 coexistence, overlay
  SOCKS/UDP relay, split VPS reboot/tmpfiles boot ordering, signed release, real
  network/reboot, failover and DNS changes, real host external routing/firewall,
  automated failure-rollback step and remaining boundary checks. IPv6 real data
  forwarding is a later release/hardware gate, not an M0.5 clause; the 24 h soak is
  G2-14/M6 and a non-M0.5 blocker. The focused
  [R6 evidence](split-systemd-nft102-evidence.md) already covers native systemd socket
  activation and the Jammy nftables 1.0.2 firewall verifier path in isolated KVM; it is
  not full deployment, Compose ordering or real network/reboot acceptance. Require the
  full continuous 24 h run on the self-hosted soak runner with a benchmark ledger.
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
  local/unsigned engineering evidence, not release acceptance; public CI run `50087291693`
  on `bd83d34` is 13/13, earlier runs `50075497044` on `4bc7240` and `50071404176` on
  `2342551` are 13/13 including desktop GUI E2E pass on the prior noVNC revision, and the
  `de6b63c` run was cancelled and is not claimed. Runs `50096036906` on `37648b1` and
  `50097542676` on `7a4404d` and `50104012070` on `14a9d5c` are 13/13; run
  `50100614277` on `84ff5ef` is 12/13 with the sole desktop GUI E2E failure
  `pacing_rate_exceeded` (Linux `TestOnlineTargetDrain` PASS, 15002/15005 ms), fixed in
  committed `7574d3c` and verified by run `50108850756` on `7574d3c` (**13/13**,
  including the real Xvfb/WebKitGTK desktop GUI E2E); `6092a8e` run `50111738052` was
  cancelled and is not claimed; its code is included in `1080dc4`, whose public CI
  run `50115584042` completed **13/13 all jobs successful** including G1-11 key
  pre-announcement, `7574d3c` noVNC pacing fix code and the real Xvfb/WebKitGTK
  desktop GUI E2E; `e8430d4` run `50119068907`, `05e32e7` run `50120661070` and
  `fab61c2` run `50122989248` all completed **13/13 all jobs successful**. Current CI: `aaf19a2` run `50285940251` 12/13 (sole Linux desktop GUI E2E
`pacing_rate_exceeded`; 12 other jobs successful); `a55e2b3` run `50288633860`
13/13 all jobs successful; `2117c8e` validator tolerance has no separate run id recorded here (superseded by later green runs); `c67e78d`
preflight run `50291859652` cancelled (local meshctl full and `check_repo`/`check_contracts` passed);
`6adaac2` run `50292067217` cancelled; later Windows-latest CI `1cf9d67`/`b02005a` ran store ACL/reparse/owner/workspace/final-path tests (13/13 all jobs successful); `1cf9d67` run `50294912224` and `b02005a` run `50297278757` completed **13/13 all jobs successful**; `237fdcb` run `50299437562` is **12/13** (sole meshctl outdated COPY assertions, fixed in `ed1dd1a`); `db33b5a` run `50302083131` cancelled; `854c37d` run `50305543620`, `2f4ca22` run `50307703396`, `d23d947` run `50353762287`, `c34ada3` run `50355956426`, `c4ccd4a` run `50360876457`, `7a99b90` run `50362963955`, `c2340fc` run `50370337461` and `de9e736` run `50380362030` (unsigned GHCR workflow; subsequently dispatched in [R14](r14-ghcr-cold-start-evidence.md)) completed **success** (`ce79a32` run `50313103179` and `8ef0ad7` run `50369483259` cancelled; `7170d84` run `50351396162` failure, races fixed in `d23d947`). Post-R13 CI: `359f54e` run `51262118351` **success** (13/13 on attempt 2), `release-images.yml` run `51266297476` on `359f54e02186` **success** (8m48s, `unsigned-m0.5`), `4a655fc` run `51266375133` / `626b547` run `51269461662` / `36471ce` run `51270402279` / `be98caf` run `51272802303` **cancelled**, and `a1b7303` run `51273574828` **success** (13/13; includes `def308d` G2-11 cleanup hardening, `ed03975` R12 finding 3 drop-in emitter, and `TestRealHostGuard` shared Go engine → real `host-agent` RFB guard → `Xtigervnc 1.13.1` PASS in 0.79s). R9 records offline production-image build and isolated KVM/veth full split first-boot PASS (not host-network/systemd production acceptance; #1b/G2-07 not closed); R10 records the real Windows suspend/resume run PASS (G3-07 CLOSED within the single-Windows-11 user-mode Modern Standby boundary; offline re-analysis 8/8 PASS) and the non-suspend selftest PASS 16/16. The committed noVNC pacing fix passes 24/24 local
  tests; installed desktop builds, mobile hardware/real-device acceptance and release
  packaging remain open. Mobile RFB fixture/emulator evidence is recorded in
  [mobile RFB emulator evidence](mobile-rfb-emulator-evidence.md): shared Go decoder
  wired via Android JNI and HarmonyOS NAPI, `rfb.open`/`rfb.close` registered only,
  unified `open`, frame sink/presenter rendering, shared vectors in
  `packages/remote-go/internal/rfb/testdata/vectors/`; Android API 35 x86_64 and
  HarmonyOS 6.1.1 API 24 x86_64 emulators render scripted `rfbfixture` Raw/Tight 64x48
  first frame (CRC `7e97d53d`, center `102030ff`, exact shared SetPixelFormat/
  SetEncodings bytes, no clipboard/Continuous Updates). Remaining: the mobile first-frame
  trace through the real host-agent RFB guard and real TightVNC/TigerVNC, real-device
  acceptance, real target SSH (`not_configured`; Android `ownmesh_no_ssh` and unchanged
  65 MiB gate), arm64 runtime, input/clipboard ops, Android emulator CI job and signed
  release/HAP tag build; 8.5b/G2-12/G3-05 remain PARTIAL. Test installed desktop builds on
  real Windows/Linux displays and WebView2/GTK, remove remaining IPC limits, exercise real
  OS vaults, reconnect and transfer recovery; test Android/HarmonyOS on hardware,
  including routed overlay login/handover, network switching, power and the 16 KiB kernel.
  Keep endpoint firewall/WFP tests separate from server nftables tests.
- **Host-key rotation (G1-11/G3-03/#3a/#3b/#3c).** The
  [overlap window evidence](g3-03-overlap-window-evidence.md) records pre-fix
  logical-time window host-side acceptance on a clean `14a9d5c` copy and the issuer-side
  seven-day pre-announcement/overlap enforcement fixed in `6092a8e`
  (`0003_host_key_overlap`, pending announced ≥7d and ≥2 host poll intervals,
  retiring overlap ≥7d, conservative legacy-row backfill, `meshctl` KEY202
  minimums, backup revision 3). The post-fix
  [host-key window R7 evidence](host-key-window-r7-evidence.md) records a host-side
  run on clean `e8430d4` inputs (no diff against `05e32e7`; full Windows
  `host-agent.exe` SHA-256 `e81b0e9c…d8328`): pending announcements for both
  purposes, logical-time rejects at 0/604799 s and accepts at 604800 s, 9 Windows
  service processes denying SSH before the first policy, 2 corrupt-state startup
  refusals, online/returning host learning, missed-window unchanged bytes, 5 real
  SFTP readbacks, 17 nonces, 3/3 stable SSH identifiers, Go ticket verification,
  inventory revisions 2→4→6→8 with `policy_rev=2`, and clean `7574d3c`
  `0002`→`0003` two-database migration. The target-authority transition defects
  found in the counterproof are fixed in `fab61c2`
  ([authority overlap evidence](authority-overlap-evidence.md)): 30-day
  `retiring` window, no active old-kid certificates before `verify_only`, no
  direct `retiring`→`retired`, all issued certificates expired before `retired`,
  atomic failures, conservative `0004_authority_overlap` backfill and current
  active-certificate-only inventory publication. Automated checks for `6092a8e`
  passed (control-plane Ruff+pytest with 2 skipped, meshctl pytest, tools **152
  passed**, repo **23477 checks OK**, contracts **5972 checks OK**, vectors up to
  date); local checks for `fab61c2` passed (control-plane Ruff+pytest with 2
  skipped, meshctl pytest, tools **152 passed**, repo **23514 checks OK**,
  contracts **5972 checks OK**, vectors up to date). `6092a8e` code is included in
  `1080dc4`, and public CI run `50115584042` completed **13/13 all jobs
  successful**; the `6092a8e` run `50111738052` was cancelled and is not claimed.
  Later CI: `e8430d4` run `50119068907` completed **13/13**; `05e32e7` run
  `50120661070` and `fab61c2` run `50122989248` both completed **13/13 all
  jobs successful**. Boundaries: the R7 window uses logical time rather than a real seven-day
  elapsed wait (KVM clock-skew ±1s follow-up evidence is pending/in progress and
  not recorded; real 30/180-day waits and old-key destruction remain open); it is
  not a system reboot, Windows ACL/durability test, installer in-place
  re-registration or real password change; Windows pin-store restricted-DACL/
  write-through code and tests landed in `6adaac2` with Windows runtime/CI evidence
  pending; the clean external target-authority re-verification on clean `fab61c2` has passed (six scenarios /
  11 expected rejections with unchanged full-table snapshots, 14 allowed operations
  with `inventory_rev` +1 and `policy_rev` unchanged, and the real
  `7574d3c`→`05e32e7`→`fab61c2` `0003`→`0004` migration chain with `inventory_rev`
  4→5, policy unchanged, control unchanged, idempotent and old ETag 200→new 304).
  Real 30-day/180-day wall-clock waits were not performed. `retire_host_key`
  updates DB state only and operators still destroy the old
  `secrets/signing/<purpose>-<kid>.key` file; `meshctl keys rotate` does not modify
  `control.db`. #8.3 focused restart stays CLOSED; full G3-03 and #3 (#3a/#3b/#3c)
  stay PARTIAL. `aaf19a2` run `50285940251` 12/13 (sole Linux desktop GUI E2E
  `pacing_rate_exceeded`; 12 other jobs successful); `a55e2b3` run `50288633860`
  13/13 all jobs successful; `2117c8e` has no separate run id recorded here and `c67e78d` run `50291859652` was cancelled (`c67e78d` local meshctl
  full and `check_repo`/`check_contracts` passed); `6adaac2` run `50292067217`
  was cancelled (later Windows-latest CI `1cf9d67`/`b02005a` 13/13 successful). `aaf19a2`/`a55e2b3` build inputs and `c67e78d` preflight are recorded
  under #1a/#1b.
- **Packaging and governance.** The checked-in image lock digests remain synthetic
  (`deploy/images.lock.example.toml`). The unsigned GHCR release workflow has now been
  dispatched and single-host cold-started in [R14](r14-ghcr-cold-start-evidence.md)
  (`release-images.yml` run `51266297476` on `359f54e02186`, **success**,
  `release-unsigned` lock with distinct `CFG092`, `unsigned-m0.5` manifest, `ma-work`
  5/5 rebuild match). `security/release-keys.json` has no trusted publishing keys, and
  no signed release manifest/SBOM/provenance exists. Complete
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
backup/restore evidence, not split fresh-machine deployment). For the live profiles drill
use `OWNMESH_SMOKE_PROFILES=1 OWNMESH_SMOKE_DATAPLANE=1 OWNMESH_SMOKE_INVENTORY_SECONDS=35 python3 -Bu tools/smoke_compose.py`
(isolated single-host Docker; actor-simulated client profile application; 35 s inventory,
not a soak). The separate public-`80901e8`
isolated Ubuntu 22.04 real-time 3600 s three-TUN/Caddy HTTPS/Headscale inventory run is
tracked under M0.5 #2; it is distinct from the 3601 s 2-TUN restore run and the earlier
Windows ASGI run, and none of these one-hour results replaces the 24 h soak runner.
Guards kernel evidence is the CI job
and local runs above; do not treat unverified socket-close, reboot-persistence or Windows
WFP behavior as passed. A local build or a green CI job cannot close clean-host, hardware,
production-network or release-signing gates.

## 简短中文索引

- **门禁状态：CLOSED（按 [ADR-0012](../adr/0012-solo-maintainer-gates.md) 适度裁剪后关闭，2026-12-23 UTC）。**
  基于源码基线 `3891ad4`（公开 CI `51276766366` **success**），并由
  [R15 三虚拟机隔离 KVM split GHCR 验收](r15-split-ghcr-kvm-evidence.md)（30/30
  `SHA256SUMS` 校验通过）与 [R16 M0.5 收尾证据包](r16-m05-closure-evidence.md)
  （10/10 `SHA256SUMS` 校验通过）补齐闭环。**M1 `E1–E11`** 已于 2026-12-23 UTC 在
  [m1-control-plane.md](m1-control-plane.md) 由单维护者签署。M0.5 之后保留项：
  `G2-11`（`PARTIAL`，下载流式管线移至 M3/M4）、`G2-14`（`BLOCKED`，M6 `1.0` tag 前
  一次性长跑）、`G2-15`（`OPEN`，M6/`1.0` 发布清单与离线 Ed25519 签名/GPL+MPL 源码包）。
  （以下历史条目保留 R15/R16 之前各时间点快照措辞。）
- **最终 CI 基线：** 记录代码基线仍为 `1080dc4`，公开 CI run `50115584042` 为
  **13/13 全部成功**（含 G1-11 key 预公告修复、`7574d3c` noVNC pacing 修复代码与
  真实 Xvfb/WebKitGTK 桌面 GUI E2E）。`6092a8e` 的 run `50111738052` 因 desktop job
  外部步骤卡住被取消，不宣称通过；其代码包含在 `1080dc4` 并由 `50115584042` 验证。
  `e8430d4` run `50119068907` 已完成 **13/13**；`05e32e7` run `50120661070`
  与 `fab61c2` run `50122989248` 均已完成 **13/13 全部成功**；`aaf19a2` run `50285940251` 为 **12/13**（唯一失败为 Linux desktop GUI E2E `pacing_rate_exceeded`，其余 12 job 成功；根因为测试到达抖动阈值过紧）；`a55e2b3` run `50288633860` 为 **13/13 全部成功**；`2117c8e` 桌面 GUI E2E validator 容忍抖动无独立 run id 记录（已被后续绿色运行替代）；`c67e78d` first-boot preflight `FB015`/`FB016` run `50291859652` 取消（本地 meshctl 全量及 `check_repo`/`check_contracts` 通过）；`6adaac2` run `50292067217` 取消，`e4e5675` run `50293399773` 与 `3199af7` run `50294325972` 取消，随后 Windows-latest CI `1cf9d67`/`b02005a` 已跑 store ACL/reparse/owner/workspace/final-path 测试（13/13 全部成功）；`db33b5a` run `50302083131` 取消；`854c37d` run `50305543620`、`2f4ca22` run `50307703396`、`d23d947` run `50353762287`、`c34ada3` run `50355956426`、`c4ccd4a` run `50360876457`、`7a99b90` run `50362963955`、`c2340fc` run `50370337461`、`de9e736` run `50380362030`（未签名 GHCR 镜像发布工作流，后续已在 [R14](r14-ghcr-cold-start-evidence.md) dispatch）、`359f54e` run `51262118351`、`release-images.yml` run `51266297476`（`359f54e02186`）与 `a1b7303` run `51273574828`（13/13）均 **success**（`ce79a32` run `50313103179`、`8ef0ad7` run `50369483259`、`4a655fc` run `51266375133`、`626b547` run `51269461662`、`36471ce` run `51270402279` 与 `be98caf` run `51272802303` 取消，`7170d84` run `50351396162` 失败且两处竞态已在 `d23d947` 修复）。 历史
  `14a9d5c`/`50104012070` 13/13、`7574d3c`/`50108850756` 13/13、`84ff5ef`/
  `50100614277` 12/13（desktop pacing，已由 `7574d3c` 修复验证）、`bd83d34`/
  `50087291693` 13/13、`37648b1`/`50096036906` 13/13、`7a4404d`/`50097542676` 13/13、
  `4bc7240`/`50075497044` 13/13、`2342551`/`50071404176` 13/13 等事实保留。
- **host-key/authority 证据：** 修复后主机侧 R7 实测见
  [host-key-window-r7-evidence.md](host-key-window-r7-evidence.md)（clean `e8430d4`
  输入，与 `05e32e7` 无 diff；逻辑时间边界非真实 7 天等待；含 clean `7574d3c`
  `0002→0003` 两库迁移）；目标权威转换缺陷反证与 `fab61c2` 修复见
  [authority-overlap-evidence.md](authority-overlap-evidence.md)（本地自动化通过，
  clean `fab61c2` 外部复验已通过：6 场景 11 次预期拒绝且全表快照前后相等、14 次允许
  操作 `inventory_rev` 恰 +1/`policy_rev` 不变、真实
  `7574d3c→05e32e7→fab61c2` `0003→0004` 迁移链通过且 `inventory_rev` 4→5、旧 ETag
  200→新 304；真实 30/180 天墙钟等待与旧私钥运维销毁仍未做；KVM 拨钟 ±1s 证据
  待/进行中（未记录）；Windows pin-store DACL/write-through 代码已在 `6adaac2` 落地，
  Windows-latest CI `1cf9d67`/`b02005a` 已跑 store ACL/reparse/owner/workspace/
  final-path 测试，13/13 全部成功；真实密码修改未做，Windows OS 重启/服务 ACL 未声明）。
  设计 02 英文/中文公告数组文字已统一
  为 announced pending + active + retiring（pending 仅在满 7 天且 ≥2 poll intervals
  后激活；retired 移出公告与签名者）。#8.3 聚焦重启保持 CLOSED，完整 G3-03 与 #3
  （#3a/#3b/#3c）保持 PARTIAL，M0.5 仍 OPEN，M1 E1–E11 待维护者复核。
- **R4/R5 原版 containerboot：** [m0.5-original-containerboot-evidence.md](m0.5-original-containerboot-evidence.md)
  记录官方固定 OCI 输入校验（Tailscale v1.88.4、Golang 1.26.12-bookworm、
  Headscale 0.27.0 的 index/amd64 manifest 与原始 `containerboot` SHA-256
  `1e870097…38fd`、16 件便携集 384,277,063 字节、28/28 层 `diff_id`）以及隔离 KVM 内
  原版 `14a9d5c` overlay Dockerfile 四文件上下文、真实离线 Docker 构建、原版
  containerboot 冷启/stop-start 健康与重启保持同 machine/node keys/地址、真实
  Headscale 0.27.0 TLS loopback、UID/CAP/只读 root/双栈 TUN、独立审计等仓库外只读证据。
  这消除了组件层“原版 containerboot/离线等价 wrapper”缺口，但 #1a PARTIAL、#1b OPEN
  （R9 后已构建正式镜像并完成隔离 KVM/veth first-boot，但非生产 host-network/systemd
  验收），G2-06/G2-07 仍 PARTIAL/BLOCKED：
  非真实宿主网络/systemd/完整 Compose、无 Caddy/HY2/跨 split、非 digest-pinned 未签名
  release/digest 冷启动；剩余为接入完整 clean split/生产 host-network/systemd/外部网络
  验收。后续 [R8 clean split 原版镜像证据](m0.5-clean-split-original-images-evidence.md)
  已在隔离 KVM 两套全新空 Docker 29.1.3/Compose 5.8.1 引擎中按 digest 拉取官方
  Headscale 0.27.0 与原版 Tailscale 1.88.4 wrapper；run2 PASS（bootstrap Compose
  逐字节一致、原版 containerboot 双节点 UID 20003/仅 `NET_ADMIN`/内部 CA TLS、
  egress join `overlay_ready`、`EGH037`/`EGJ020`、TSMP IPv4/IPv6、force-recreate
  保持身份/IP）；但 core-start 因正式 control-plane/Caddy/egress 镜像缺失停在
  `FB010`，overlay 为夹具单独启动，不是完整 first-boot 顺序（R8 当时边界）。`aaf19a2` 已固定基础
  镜像 index digest 与 26 包 `requirements.lock`（CI run `50285940251` 12/13，唯一失败
  Linux desktop GUI E2E `pacing_rate_exceeded`，其余 12 job 成功）；`a55e2b3` 离线可复现
  镜像输入（CI run `50288633860` 13/13 全部成功，仓库内固定 Caddy 模块构建替代
  xcaddy）；`c67e78d` 加 first-boot preflight FB015/FB016（本地 meshctl 全量及
  `check_repo`/`check_contracts` 通过，run `50291859652` 取消）；R9 已完成离线正式镜像构建与隔离
  KVM/veth 完整 split first-boot PASS（见 [R9 证据](r9-offline-images-firstboot-evidence.md)：
  四镜像按 digest 构建、真实 `FB015`/`FB016` preflight 通过、`migrate` exit 0、
  control-plane UID 10001/真实 Caddy UID 20001 healthy、egress join phase1
  `overlay_ready`、compose down/QEMU exit 0；lock `status=isolated-r9-unsigned`、
  本地构建非 signed release；非生产 host-network/systemd 验收、仅 phase-0 cold
  start、未合并 egress active/firewall proof（R12 后续记录隔离 KVM 双 guest split
  active+firewall/reboot/outage bounded PASS，仍非生产 host-network/systemd、未测
  split 外部 HY2/Caddy 共存与 outage 下全新注册）；仍缺 owned guest/systemd 完整首启，
  initramfs 归一化不是代码豁免）。后续 [R6 split systemd/nftables 1.0.2 verifier 证据](split-systemd-nft102-evidence.md)
  已在隔离 KVM 中记录原生 systemd socket activation 与 Ubuntu Jammy nftables 1.0.2
  firewall verifier 实跑通过（真实 PID1 systemd `249.11-0ubuntu3.23`、
  `nftables.service`、nftables/libnftables1 `1.0.2-1ubuntu3.1`、仓库原版
  `.socket`/`@.service` 与 README split drop-in，clean `1080dc4` 113/113 输入、原版
  `egress-ctl` SHA-256 `124befcd…21b76`，socket `root:21002` 0660 `Accept=yes`、
  `SO_PEERCRED` 1:0:0、`NAccepted` 0→19/journal 19 starts/4 次预期 exit 1、实际
  `nft -s -n` 摘要 `f9254178…f0f2a` 与现行等价归一化、`meshctl doctor` `NET003`
  7 ok rc0/4 fail rc3、真实 UID 10002/10003 与 `21090`/`8002` 回环/drop+1 检查，
  run2 guest/VM exit 0、清理 `PRIVATE_RUN_REMOVED`/`RECHECK_ABSENT`、离线审计通过）。
  该证据仅为聚焦 verifier 补证，不是完整两主机 clean split、Compose 排序、真实网络/
  重启、完整 systemd 全栈部署、split 公网 ACME、ACME 续期、DNS 冗余/独立故障域
  （单机公网 ACME DNS-01 已由 R13 记录）、split 公网 HY2、overlay SOCKS/UDP
  relay 或 digest-pinned 未签名 release/digest 冷启动；M0.5 仍 OPEN，M1 E1–E11
  证据待维护者复核。
- **R11 单机公网 HY2 验收：** [r11-public-hy2-evidence.md](r11-public-hy2-evidence.md)
  记录公网云 VPS 上固定 R9 digest 的 single-host **PASS（有边界/缺陷）**：真实设备
  订阅获取凭据、外部 HY2 认证与 VPS 公网 IP 出站、错误口令/撤销拒绝、外部
  2019/8002/8003/8080/9090/9100/21080/21090/21091 timeout、80/443 h1/h2 200、
  Caddy UID 20001 无 UDP/2019、UDP 443 属 egress-proxy/Hysteria UID 10002、systemd
  firewall socket + nft、Caddy/egress-proxy 重启复测。边界：R11 本轮仅 internal CA、
  ACME 未验证（R13 后续记录单机公网 ACME DNS-01，见下）、镜像未签名/本地构建、
  R11 未做 VPS 重启/tmpfiles boot ordering（R13 后续记录公网 VPS 重启 #1
  fail-closed/#2 persistent）、未验证外部 Tailscale/DERP/STUN、admin/internal 通配
  DNS A 记录未消除、overlay SOCKS/GOST 未验证、仅 single-host 非 split；Hysteria
  默认 masquerade 对 UDP 443 QUIC 探测返回 404 作为设计层事实记录（按现有设计/G3-06
  原文不违反，严格“无 QUIC 应答”口径则不满足）；R11 缺陷 1/2/3/5 后由任务 F
  `c34ada3` 处理。#6/#8.4/#8.6 与 G3-06 主状态保持 PARTIAL/BLOCKED，G3-04 保持
  PARTIAL/BLOCKED（R11 仅单主机 firewall 补证）；M0.5 仍 OPEN，M1 待维护者复核。
- **R12 隔离 KVM split 重启/故障验收：** [r12-split-reboot-evidence.md](r12-split-reboot-evidence.md)
  记录隔离 KVM 双 guest split-profile **PASS (bounded)**（源码 `ce79a32d`）：egress
  join/registration active（node 2、`registered_at 1797613579`、HY2 pin
  staged/active、nft `inet ownmesh_egress`、firewall socket active）；egress-only
  ~93 s、control-only ~93 s、双 guest +107 s reboot 后 nodekey/IP/registered_at/pin
  不变、nft 恢复、无新 join token 消耗、审计日志仍为原始 8 条事件；T1 停
  egress-ctl 后 control 40 s 内 degraded（`last_error=metrics_transport`）、重启后
  40 s 内 active；T2 停 control-plane 并重启 egress-ctl 时 egress-ctl 保持
  persisted state 健康且无需重新注册；`subscription_rev` 4→6→10→12→13/14 来自
  `services/traffic.py:_health` 的 active↔degraded 转换（finding 5 仅记录，语义
  未改）。边界：隔离 KVM 非生产硬件、私有 L2 无 NAT/互联网、仅 internal CA/无
  ACME（单机公网 ACME DNS-01 另由 R13 记录）、eth1 外部 HY2 客户端未跑（公网 HY2
  仅 R11 单机）、split 外部 HY2/SOCKS
  路径仍 open、硬断电仅偶然发生、T2 未走 pending→retry→active/outage 下全新注册、
  未覆盖生产 host-network/systemd、split Caddy h1 h2+公网 HY2 共存与 split 完整
  deny matrix；R12 §5 findings 1/2/4 已由 `d23d947`/`8ef0ad7` 修复、finding 3 已由 `ed03975` 修复（split 实机复验待做）、6（`BOOT013`）已由 `d23d947`/`7a99b90` 文档化（finding 5 可选/未改；实机复验待做）。**状态不变：** #1b OPEN、
  #6/#8.4/#8.6 与 G3-04/G3-06、G2-06/G2-07 仍 PARTIAL/BLOCKED，M0.5 仍 OPEN，
  M1 E1–E11 待维护者复核。
- **R13 单机公网 ACME DNS-01 验收：** [r13-public-acme-evidence.md](r13-public-acme-evidence.md)
  记录单机公网 VPS 上真实 Let's Encrypt DNS-01（RFC 2136）通配符证书
  `*.om.maziteng.cn`（issuer Let's Encrypt YE1、serial
  `06A4EEE8B8898D7E333BCE10B747EFD50DAC`、notAfter 2027-03-18；staging+production，
  仅 wildcard 单订单、一次 production 签发）、同机 Knot DNS 3.3.4（TSIG 仅允许签名
  TXT 更新 `_acme-challenge`；递归 REFUSED、AXFR 失败；`admin`/`internal` 不发布）、
  默认系统信任公网 TLS/vhost、bootstrap/first-boot 4/4 core healthy、默认信任订阅
  SPKI pin 匹配、外部 Linux hysteria 2.x 经公网 UDP 443，以及公网 VPS 重启 #1
  fail-closed（`firewall: invalid verifier reply`、UDP 443 无监听、registration
  `degraded`）/#2 persistent（65 s、6/6 healthy、registration active、0 failed
  units、同一证书 serial、同 `registered_at`、审计 10 条；`/etc/nftables.conf`
  include 且无 `flush ruleset` + `nftables.service`）。**边界：** 仅 single-host；
  split profile + public ACME 未测；R9 未签名本地镜像经一次性回环 registry（非
  GHCR/signed release）；仅一次 production 签发、未测自动续期；DNS 与服务同机共享
  故障域、无 secondary NS/DNS 冗余；外部 HY2 客户端仅 Linux hysteria 2.x、未探测
  UDP 443 之外端口；部署仍作为公网测试实例运行；发现 1–4 后续已由任务 H `7a99b90` 修复并由任务 I `8ef0ad7`/`c2340fc` 加固（实机复验待做），R11 缺陷 1/2/3/5 已由任务 F `c34ada3` 处理，任务 J `de9e736` 已新增未签名 GHCR 工作流，并已在 [R14](r14-ghcr-cold-start-evidence.md) 完成 dispatch（`51266297476` **success** 8m48s）、`ma-work` 5/5 复现重建与 `om-vps` 单机 digest-pinned 冷启动（6/6 healthy、`doctor --security` 14 ok/1 skip/0 fail；沿用 R13 证书未测续期、未重跑重启/外部 HY2；签名发布/split 生产/ACME 续期/DNS 冗余/移动端真 host-guard trace/G2-11 下载流式管线仍 open）。**状态不变：** #1b OPEN；
  #6/#8.4/#8.6 与 G3-04/G3-06、G2-06/G2-07 仍 PARTIAL/BLOCKED；G2-09 保持既有
  隔离单机 CLOSED scope；M0.5 OPEN，M1 E1–E11 待维护者复核。
- **仍开放：** 发布签名/SBOM/provenance、可选 nightly、24 h soak（G2-14/M6 非 M0.5
  阻塞）、硬件/移动端真实设备（8.5b 移动里程碑；decoder/JNI/NAPI/fixture/emulator 证据已记录，真实 host-guard/TightVNC trace 与设备验收仍属 M0.5 #3a/#8.5b，8.5b/G2-12/G3-05 保持 PARTIAL）、
  Windows OS 重启/服务 ACL（真实 Windows 挂起已由 R10 记录 PASS 并关闭 G3-07，边界
  为单台 Win11 用户态 Modern Standby；见 [R10 真实证据](windows-suspend-r10-real-evidence.md)
  与 [R10 selftest](windows-suspend-r10-selftest-evidence.md)）、WFP、桌面安装包
  notice/source 源码包（M6/非 M0.5 阻塞）及上述 clean-host 环境验收（其中单机公网
  HY2 已由 R11 记录，单机公网 ACME DNS-01/公网 VPS 重启/外部 HY2 public TLS 已由
  R13 记录；split 公网 ACME、ACME 续期、DNS 冗余/独立故障域、split overlay SOCKS、
  split VPS 重启与 signed release 仍 open）；保留此前 profiles/split/host-network
  security 等证据与边界。
