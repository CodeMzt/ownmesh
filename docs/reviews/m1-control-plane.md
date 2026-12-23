# M1 Control Plane MVP Review

**Status: M1 exit criteria E1–E11 SIGNED OFF by solo maintainer on 2026-12-23 UTC
(under [ADR-0012](../adr/0012-solo-maintainer-gates.md) for `E10` `os._exit`
process-crash scope and `E11` logical-time overlap scope; `E3` synthetic fixture note
retained honestly; latest public CI baseline `3891ad4` run `51276766366` 13/13 success).
M0.5 gate remains OPEN — not passed.** The authority is
[design 14 §2 M1](../design/14-delivery-roadmap.md) deliverables D1–D10 and its 11 exit
criteria in order (referred to below as E1–E11). Conditions are unchanged. Each row names one
accountable workstream from design 14 §1 and an executable verification command; existing
evidence and remaining work are separated. Recorded historical CI baseline: `3d8fef1`
passed all 13 job instances. Historical public repository baseline is `bd83d34`; public CI run
`50087291693` on `bd83d34` completed **13/13 all jobs successful**. Earlier public CI
runs `50075497044` on `4bc7240` and `50071404176` on `2342551` completed **13/13 all
jobs successful**, resolving the earlier `50066592088` `driver_pacing_window` and prior
`driver_frame` failures; the run for `de6b63c` was cancelled because a desktop job
external step was stuck and is not claimed as passing. Newer CI facts: run
`50100614277` on `84ff5ef` is **12/13** with the sole desktop GUI E2E failure
`pacing_rate_exceeded` (its Linux `TestOnlineTargetDrain` passed, 15002/15005 ms); the
pacing race is fixed in committed `7574d3c` and verified by public CI run `50108850756`
on `7574d3c` (**13/13 all jobs successful**, including the real Xvfb/WebKitGTK desktop
GUI E2E). Runs `50096036906` on `37648b1` and `50097542676` on `7a4404d` are 13/13;
run `50104012070` on `14a9d5c` is 13/13; run `50111738052` on `6092a8e` was
cancelled because a desktop job external step was stuck and is not claimed as
passing; its code is included in `1080dc4`, whose public CI run `50115584042`
completed **13/13 all jobs successful** including the desktop GUI E2E.
`e8430d4` run `50119068907` completed **13/13**; `05e32e7` run `50120661070` and
`fab61c2` run `50122989248` both completed **13/13 all jobs successful**.
M1 E1–E11 evidence still awaits maintainer
review. In run
`50071404176` the desktop GUI E2E step passed with
`PASS: desktop_gui_e2e first-frame RGB and wire trace assertions passed`: packaged patched
noVNC → Rust loopback WebSocket bridge → real Go host-agent RFB guard → real
Xvfb/Xtigervnc with exact canonical SetPixelFormat bytes, exact allowed
SetEncodings list, no Continuous Updates/EnableContinuousUpdates, clipboard messages 0,
first-frame RGB `#102030`, request-based pacing 60/30/15 per-tier request-window evidence,
and revocation cleanup in the same session. Host-agent Tight parsing/Fill/persistent zlib
streams are in pushed `9dd049c`; noVNC Tight RGB→canonical color and renderQ
double-canonicalize fixes are in pushed `2342551`; the `core/rfb.js` pacing fix
committed in `7574d3c` adds last-sent tracking, makes the pending timer the sole
scheduler, re-anchors/reschedules on `setRequestPacing` changes and resets pacing state on
connect/disconnect/ServerInit without changing 60/30/15, allowlist, Continuous Updates or
clipboard semantics; it regenerated patch/patched tree/dist hashes and the local suite is
24/24 with 3 pacing regressions (`node build.mjs --check` passed). Public CI run
`50071404176` validated the earlier noVNC revision; run `50108850756` on `7574d3c`
validated the committed pacing fix (13/13 including the desktop GUI E2E).
All jobs passed in
both completed runs, including Egress agent, host-agent Ubuntu/Windows, control-plane,
meshctl/Caddy loopback, Android, Web, HarmonyOS and Contracts. This round adds the live
isolated locator run (#8.1 closed with isolated shared-netns/internal-CA/offline-image
boundary), the live isolated host-network egress/TLS lifecycle evidence
([egress-host-network-renewal-evidence.md](egress-host-network-renewal-evidence.md), with
root accept-loop/systemd simulation/private-bridge/public-external boundaries), the live
isolated single-host host-network security-matrix run
([host-network-security-evidence.md](host-network-security-evidence.md): G2-02 closed,
G2-09 closed per its authority clause, G2-05 CLOSED for the isolated single-host
scope with the Tailscale 1.88.4 relay rerun while external internet DERP/STUN
remain open, G3-04/G3-06 still PARTIAL/BLOCKED for
split public ACME/ACME renewal/DNS redundancy/overlay-SOCKS/
split-reboot/signed-release/split boundaries; R11 records single-host public HY2
acceptance and R13 records single-host public ACME DNS-01, public VPS reboot
fail-closed/persistent and external HY2 over public TLS), the focused
[R6 split systemd/nftables 1.0.2 verifier evidence](split-systemd-nft102-evidence.md)
(native systemd socket activation and Ubuntu Jammy nftables 1.0.2 firewall verifier in
isolated KVM; the earlier accept-loop/1.0.6 verifier boundary is superseded at that
focused scope), the mobile RFB decoder/JNI/NAPI and scripted fixture/emulator
first-frame evidence
([mobile RFB emulator evidence](mobile-rfb-emulator-evidence.md); 8.5b/G2-12/G3-05
remain PARTIAL pending the real host-guard/TightVNC trace) and the
[R11 public HY2 evidence](r11-public-hy2-evidence.md) (single-host public cloud VPS
acceptance PASS on fixed R9 digests: real external HY2 auth/egress, wrong/revoked
denial, Caddy h1/h2, systemd firewall socket+nft, restart retest; internal CA only at
R11 (no ACME), unsigned variant, single-host not split, Hysteria default-masquerade
QUIC 404 design-layer fact, R11 defects 1/2/3/5 later handled by task F `c34ada3`).
The later
[R12 split reboot evidence](r12-split-reboot-evidence.md) records isolated KVM
two-guest split-profile reboot/outage **PASS (bounded)** on `ce79a32d`:
egress join/registration active with node 2, `registered_at 1797613579`, HY2 pin
staged/active, nft `inet ownmesh_egress` and firewall socket active; egress-only
(~93 s), control-only (~93 s) and both-guest (+107 s) reboots with same
nodekeys/IPs/registered_at/pin, nft restored, no new join token consumed and audit
unchanged (8 events); T1 egress-ctl stop/restart (`last_error=metrics_transport`);
T2 control-plane outage with egress-ctl persisted healthy and no re-registration;
`subscription_rev` 4→6→10→12→13/14 from `services/traffic.py:_health` (finding 5
recorded, semantics unchanged); R12 findings 1/2/4 were subsequently addressed in
`d23d947` (CI `50353762287` success; finding 4 cancellation hardened in
`8ef0ad7`/`c2340fc`) and finding 6 (`BOOT013`) documented in `d23d947`/`7a99b90`
(finding 3 manual split drop-in now fixed in `ed03975`, finding 5
optional/unchanged; live split re-verification pending). Boundaries are
isolated KVM/private L2 link, no production host-network/systemd, internal CA/no
ACME, external HY2 client over eth1 not run (R11 single-host public HY2 only),
split external HY2/SOCKS path open, hard power loss incidental, T2 did not
exercise pending→retry→active/fresh registration under outage, and no split
Caddy h1 h2 + public HY2 coexistence or split full deny matrix. The later
[R13 public ACME evidence](r13-public-acme-evidence.md) records single-host
public VPS ACME DNS-01 (RFC 2136) acceptance **PASS (bounded)** on 2026-12-18
UTC: real Let's Encrypt production wildcard for `*.om.maziteng.cn` (issuer LE
YE1, serial `06A4EEE8B8898D7E333BCE10B747EFD50DAC`, notAfter 2027-03-18; staging
+ production, only wildcard, one production issuance), Knot DNS 3.3.4 same VPS
with TSIG signed-TXT-only `_acme-challenge` ACL and recursion REFUSED/AXFR
failing (`admin`/`internal` not published), default-system-trust public
TLS/vhosts, bootstrap/first-boot 4/4 core healthy, egress join active/doctor
14/14, default-trust subscription with matching SPKI pin, external Linux
hysteria 2.x client over public UDP 443, and public VPS reboot #1 fail-closed/#2
persistent (65 s, 6/6 healthy, registration active, 0 failed units, same cert
serial, same `registered_at`, 10 audit entries; `/etc/nftables.conf` include
without `flush ruleset` + `nftables.service`). R13 boundaries: single-host only;
split profile public ACME untested; R9 unsigned local images via one-time
loopback registry (not GHCR/signed release); one production issuance/no renewal
test; DNS same VPS/no secondary NS/shared failure domain; external HY2 client
Linux hysteria 2.x only/no UDP probes beyond 443; deployment remains running;
findings 1–4 were subsequently fixed by task H `7a99b90` (CI `50362963955`
success) and hardened by task I `8ef0ad7`/`c2340fc` (CI `50370337461` success;
live re-verification pending), and task J `de9e736` (CI `50380362030` success)
added the unsigned GHCR image release workflow (subsequently dispatched in
[R14](r14-ghcr-cold-start-evidence.md): `release-images.yml` run `51266297476`
on `359f54e02186` **success** 8m48s, `ma-work` 5/5 MATCH, single-host `om-vps`
digest-pinned cold start 6/6 healthy, `doctor --security` 14 ok/1 skip/0 fail;
unsigned M0.5, LE prod cert preserved/renewal untested, reboot/HY2 client not
re-run in R14). Post-R13 commits `b6579a4..a1b7303`: `def308d` hardened G2-11
cleanup/download temp safety (download streaming pipeline remains open);
`359f54e` run `51262118351` **13/13 success** (attempt 2); `ed03975` fixed R12
finding 3; `4a655fc` run `51266375133`, `626b547` run `51269461662`, `36471ce`
run `51270402279` and `be98caf` run `51272802303` **cancelled**; `a1b7303` run
`51273574828` **13/13 success** (`TestRealHostGuard` shared Go engine → real
`host-agent` RFB guard → `Xtigervnc 1.13.1` PASS in 0.79s, 5 real bugs fixed;
real mobile emulator host-guard trace still missing); `3891ad4` run `51276766366`
**13/13 success**. **Statuses
unchanged:** #1b stays OPEN; #6/#8.4/#8.6 and G3-06 remain
PARTIAL/BLOCKED for production host-network/systemd, split external HY2/Caddy
coexistence, split full deny matrix, overlay SOCKS/UDP relay, split public ACME,
ACME renewal, DNS redundancy/independent failure domain, split VPS reboot/boot
ordering and signed release; G3-04 remains PARTIAL/BLOCKED
with R11 as a single-host firewall supplement, R12 as isolated-KVM split
bounded evidence and R13 as single-host ACME/public-reboot/external-HY2 sub-item
evidence; G2-06/G2-07 remain PARTIAL/BLOCKED. M0.5 gate remains OPEN — do not claim
M0.5 pass.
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
  on `2342551` is 13/13 and `python-meshctl` job passed; its workflow definition extracts the pinned
  Caddy image then runs full pytest with `OWNMESH_CADDY_BIN` (covering
  `test_caddy_runtime.py::test_caddy_loopback_tls_and_routing`; CI fails if the binary is
  missing). In run `50071404176` the desktop GUI E2E step also passed with first-frame
  RGB/wire trace assertions after host-agent Tight fixes in pushed `9dd049c` and noVNC
  RGB/renderQ fixes in pushed `2342551` (local noVNC suite now 24/24 with the pacing fix
  committed in `7574d3c`; that run validated the earlier version, while run `50108850756`
  on `7574d3c` validated the committed version). Public CI runs
  `50087291693` on `bd83d34`, `50075497044` on `4bc7240` and `50071404176` on
  `2342551` are 13/13 all jobs successful; the `de6b63c` run was cancelled because a
  desktop job external step was stuck and is not claimed. Newer runs `50096036906` on
  `37648b1`, `50097542676` on `7a4404d` and `50104012070` on `14a9d5c` are 13/13; run
  `50100614277` on `84ff5ef` is 12/13 with the sole desktop GUI E2E failure
  `pacing_rate_exceeded` (Linux `TestOnlineTargetDrain` PASS, 15002/15005 ms), fixed in
  `7574d3c` and verified by `50108850756`; `6092a8e` run `50111738052` was cancelled
  and is not claimed, while `1080dc4` run `50115584042` completed **13/13 all jobs
  successful** including the desktop GUI E2E.
- Live isolated Linux Docker locator run (M0.5 #8.1): HEAD `4bc7240` snapshot in a
  disposable private Compose project; offline layered rebuild (cached base + current app;
  container Python 3.12); Compose 5.8.1, Docker 29.1.3, Headscale 0.27.0, Caddy 2.10.2
  with `dns.providers.rfc2136`, isolated shared network namespace + Caddy internal CA.
  `OWNMESH_SMOKE_LOCATOR=1` (master=1) and `OWNMESH_SMOKE_LOCATOR_MASTER=0` both exited 0
  with fixed PASS lines for issued-bundle HTTPS read, lookup identical after control-plane
  restart and authority overlap rotation, overlap-issued bundle verified, terminal
  erasure/uniform 404, master rotation erasure/404, secondary-bundle terminal erasure/404,
  and route boundaries (`mesh.example.test` well-known 200 / users 404; `hs.example.test`
  `/key?v=100` 200 / `/api/v1/node` 404; `admin.example.test` devices 404;
  `internal.example.test` host-policy 404). Tool fixes in `de6b63c`:
  `tools/smoke_locator.py` helper `-i`, `tools/smoke_compose.py` disposable
  `work/host-config` shadow export, `tools/tests/test_smoke_runtime_contract.py` (7
  tests), tools full tests 143 passed, ruff passed. Boundary: isolated shared
  netns/internal CA/offline layered image, not public ACME/host-network; G3-01 remains
  PARTIAL/BLOCKED for the real host-network route matrix.
- Live isolated host-network egress/TLS lifecycle run ([egress-host-network-renewal-evidence.md](egress-host-network-renewal-evidence.md)):
  one disposable isolated Linux host: outer privileged container only on private
  `--internal` bridge, no external network/host ports/real data; nested Docker daemon
  rebuilt control/egress images from HEAD `4bc7240` source; Compose 5.8.1 `network_mode:
  host`; kernel `6.8.0-149-generic`; nftables 1.0.6 cached image; Headscale 0.27.0/Caddy
  2.10.2; real Tailscale client joined/adopted; production UID 10003/10002, GID 21002,
  read-only rootfs, `cap_drop: ALL`, no-new-privileges; root accept-loop simulating
  systemd socket activation actually executed `egress-ctl --attest-firewall`/`nft -f`;
  complete nft plan installed/attested; one-time join token via ops API; active
  registration/initial HY2 pin staging; metrics TLS 401/200; proxy supervising HY2/GOST
  children with old HY2 pair active; real UDS peer-UID rejection (wrong UID rejected on
  proxy `control.sock` / closed on ctl `auth.sock`); socket ownership 10002/10003:egress-gid
  0660 and verifier socket root:egress-gid 0660. Opt-in `tools/smoke_egress_renewal.py`
  (`OWNMESH_SMOKE_RENEWAL=1`) exited 0 with old+new pins coexisting/old pair live, real
  child reload/old pin retired after switch, metrics same-key pin preserved/TLS reloaded,
  `subscription_rev 9 -> 10`; live failure drill restored old pair and
  compensated/retired candidate. Firewall verifier bug fixed (only nftables 1.0.6
  explicit ranges normalized to exact equivalents) with captured fixture/test; renewal
  smoke cert seconds truncation and monotonic `subscription_rev` interval, renewal smoke
  tests 12 passed, tools 143 passed, ruff and egress `go vet`/`go test` green; commit
  `de6b63c`. Boundaries of this earlier run: root accept-loop instead of systemd
  socket activation, nftables 1.0.6 instead of Jammy 1.0.2, private bridge only (no
  public external HY2/DNS/ACME), single-host only, rollback drill not a script step.
  The later [R6 split systemd/nftables 1.0.2 verifier evidence](split-systemd-nft102-evidence.md)
  records native systemd socket activation and the Ubuntu Jammy nftables 1.0.2 firewall
  verifier in an isolated KVM guest (focused verifier supplement; full two-host clean
  split, Compose ordering, real network/reboot and full systemd stack deployment remain
  open). That run left #6/G2-09/G3-04 PARTIAL/BLOCKED, and the follow-up
  security-matrix run below later closed G2-09 for isolated single-host scope while
  #6/G3-04 remain PARTIAL/BLOCKED.
- Live isolated single-host host-network security-matrix run on `bd83d34`
  ([host-network-security-evidence.md](host-network-security-evidence.md)): actual
  Headscale/egress containers failed Caddy admin config read/write/load/stop (6/6
  refused from Headscale, 6/6 timeout from egress containers), no `2019` listener, Caddy
  `"admin":{"disabled":true}` and admin-independent health/restart; public `hs`
  HTTP/1.1/HTTP/2 `/key` 200, full 404 denylist, allowed DERP paths non-404, real cached
  Tailscale 1.88.1 TUN join with embedded DERP (`Nearest DERP: OwnMesh embedded DERP`)
  and post-Caddy-restart retest; G2-02 is CLOSED for the isolated single-host scope and
  G2-09 is CLOSED per its authority clause (no split-specific condition). G3-04 24/24
  fixed PASS with per-category nft drop counters, ctl allowlist 3/3 and final-drop
  denials, UDS peer-UID and socket/dir ownership; G3-06 `ss` ownership (Caddy TCP 80/443
  only, hysteria `0.0.0.0:443/udp`), real HY2/GOST client auth, Caddy HTTPS `h1 h2` 200
  and post-Caddy-restart HY2 retest. G2-05 is CLOSED in the isolated single-host
  scope with the Tailscale 1.88.4 relay rerun ([relay-only verification](host-network-security-evidence.md#relay-only-verification));
  external internet DERP/STUN remain open. G3-04/G3-06 stay
  PARTIAL/BLOCKED for split production host-network and remaining split public
  ACME/ACME renewal/DNS redundancy/overlay-SOCKS/split-reboot/signed-release
  boundaries; single-host public HY2 acceptance is recorded by
  [R11](r11-public-hy2-evidence.md), and single-host public ACME DNS-01, public VPS
  reboot fail-closed/persistent and external HY2 over public TLS by
  [R13](r13-public-acme-evidence.md); #6 remains PARTIAL/BLOCKED and M0.5 stays
  OPEN.
- [R11 public HY2 evidence](r11-public-hy2-evidence.md): single-host public cloud VPS
  acceptance **PASS with boundaries/defects** on fixed R9 offline digests
  (control-plane `b8e1085b…f07e`, Caddy `44718e8c…5012`, egress-dataplane
  `caf27aec…5bf28`, Headscale `9e3d3057…1fe0`, overlay `1ea8638a…3834`; source
  archive `854c37d`, functional code = `237fdcb`; lock
  `status=isolated-r9-unsigned-public-r11`, `resolved=false`, not a signed release).
  Bootstrap→first-boot→egress join active; systemd `ownmesh-firewall.socket` + nft
  `table inet ownmesh_egress`; Caddy UID 20001 only TCP 80/443 `h1 h2` (no UDP/2019);
  hysteria UID 10002 `0.0.0.0:443/udp`; gost/ctl/control overlay/loopback/UDS; real
  device subscription via Caddy HTTPS `/sub/<token>` with matching HY2 SPKI pin; two
  independent external public vantage points authenticated HY2 and egressed via the
  VPS public IP, wrong/revoked credentials rejected; external
  `2019/8002/8003/8080/9090/9100/21080/21090/21091` timeout, 80/443 h1/h2 200,
  external admin/internal/hs Caddy 404; Caddy/egress-proxy restart retest passed;
  cleanup left original listeners. Hysteria v2.14.0 default masquerade answers
  external UDP-443 HTTP/3 probes with a self-signed QUIC `404 page not found` (not
  Caddy): recorded as a design-layer fact/assessment (not a violation of current
  design 10/G3-06 wording; a strict "no QUIC response" criterion would not be met).
  Boundaries: R11 used internal CA only (no ACME; DNS-01 rfc2136 without DNS write
  service/TSIG; HTTP-01/TLS-ALPN disabled), unsigned local build, no VPS
  reboot/tmpfiles boot ordering, no external Tailscale/DERP/STUN, wildcard
  admin/internal DNS A records remain despite Caddy remote_ip 404, public data plane
  HY2 only (overlay SOCKS/GOST unverified), one vantage's H3 probe supplemented by
  the local Windows external point, old VPS services cleaned/stopped per
  authorization with old UFW rules retained, single-host not split, other M0.5 rows
  not covered. R11 follow-ups 1/2/3/5 in R11 §6 (proxy_only HY2 endpoint uses
  overlay IPv4/hard-coded 443; generic overlay/desktop final profile omits egress
  username/password; stale self-hosting/troubleshooting/meshctl egress-join docs;
  misleading CFG092 "synthetic placeholders" warning) were re-confirmed while
  preparing R13 and handled by task F `c34ada3`. R11 completes only the
  external public HY2/public-coexistence sub-item evidence; #6/#8.4/#8.6 and G3-06
  remain PARTIAL/BLOCKED for split production host-network/systemd, overlay
  SOCKS/UDP relay, split public ACME, ACME renewal, DNS redundancy/independent
  failure domain, split VPS reboot/boot ordering and signed release; G3-04
  remains PARTIAL/BLOCKED with R11 as a single-host firewall supplement. These are
  M0.5 items, not new M1 exit evidence.
- [R12 split reboot evidence](r12-split-reboot-evidence.md): isolated KVM
  two-guest split-profile reboot/outage **PASS (bounded)** on `ce79a32d`
  (source commit; evidence `RESULT.md` SHA-256 `ddd2d5b4…913b` 5,302 bytes,
  `SHA256SUMS` `2cc72a45…4209` 2,080 bytes, 24 manifest entries + manifest
  digest = 25/25 files, OCI tar hashes in `oci.sha256`). Non-root QEMU,
  `-nic none`, L2 socket link only, control `192.0.2.1`, egress `192.0.2.2` plus
  eth1 `198.51.100.2`, PID 1 systemd, persistent 8 GB ext4 disk per guest;
  control `bootstrap`→`first-boot`; egress join-token→join→adopt→join with split
  `ownmesh-firewall@.service.d/split.conf` drop-in. Six PASS: egress
  join/registration active (node 2, `registered_at` 1797613579, HY2 pin
  staged/active, nft `inet ownmesh_egress`, firewall socket active), egress-only
  reboot (~93 s, 3/3 healthy, same nodekey/IPs/registered_at/pin, nft restored,
  no new join token consumed), control-only reboot (~93 s, 4/4 healthy, same
  container IDs/nodekey/IPs, registration active), both-guest reboot (+107 s,
  control 4/4 + egress 3/3 healthy, same nodekeys/IPs/registered_at/pin, join
  tokens 3 issued/1 consumed), T1 egress-ctl stopped (control degraded
  `last_error=metrics_transport` within 40 s, active within 40 s of restart), T2
  control-plane stopped with egress-ctl restarted (egress-ctl healthy on
  persisted state, no re-registration; control restart → registration active,
  health fresh); audit log unchanged (8 events). `subscription_rev`
  4→6→10→12→13/14 from `services/traffic.py:_health` transitions (control boot
  +4 collector flap = finding 5, semantics unchanged); R12 §5 findings 1/2/4 were
  subsequently fixed in `d23d947`/`8ef0ad7` and 6 (`BOOT013`) documented in
  `d23d947`/`7a99b90` (finding 3 fixed in `ed03975`, finding 5 optional/unchanged). Boundaries: isolated KVM not production hardware; private L2 link, no
  NAT/Internet; internal CA/no ACME; external HY2 client over eth1 not run (R11
  single-host public HY2 only), split external HY2/SOCKS path open; hard power
  loss incidental; T2 did not exercise pending→retry→active/fresh registration
  under outage; no production host-network/systemd, no split Caddy h1 h2 +
  public HY2 coexistence, no split external HY2/full deny matrix or split
  overlay-only SOCKS/traffic/metrics verification. Status unchanged: #1b OPEN;
  #6/#8.4/#8.6 and G3-04/G3-06 PARTIAL/BLOCKED; G2-06/G2-07 PARTIAL/BLOCKED;
  M0.5 OPEN; M1 E1–E11 evidence awaits maintainer review. These are M0.5 items,
  not new M1 exit evidence.
- [R13 public ACME evidence](r13-public-acme-evidence.md): single-host public VPS
  ACME DNS-01 (RFC 2136) acceptance **PASS (bounded)** on 2026-12-18 UTC (source
  archive `854c37d`, functional code `237fdcb`; fixed R9 digests control-plane
  `b8e1085b…f07e`, Caddy `44718e8c…5012`, egress-dataplane `caf27aec…5bf28`,
  Headscale `9e3d3057…1fe0`, overlay `1ea8638a…3834`; R9 unsigned local images
  served once through a one-time loopback registry, not GHCR/signed release).
  `RESULT.md` 7,459 bytes SHA-256
  `5631214c16b36979daa2b5ca3735a27495c76c7613cf0ed9350e3c0060321c87`;
  `SHA256SUMS` 2,059 bytes SHA-256
  `f3554e50718d2244cc6630989321e4e78be8b56e207559cdb3b6d9633896b7eb` (22
  files, `sha256sum -c` all entries OK). Real Let's Encrypt staging `(STAGING)
  Baloney Bulgur YE2` and production wildcard `CN=*.om.maziteng.cn`, issuer Let's
  Encrypt YE1, serial `06A4EEE8B8898D7E333BCE10B747EFD50DAC`, notAfter
  2027-03-18, only wildcard/no per-host orders, one production issuance; Knot DNS
  3.3.4 same VPS with TSIG signed-TXT-only `_acme-challenge` ACL and recursion
  REFUSED/AXFR failing (`admin`/`internal` not published); default-system-trust
  public TLS/vhosts; bootstrap/first-boot 4/4 core healthy after moving the R11
  admin password out of `/etc/ownmesh`; egress join active/HY2 pin staged/doctor
  14/14; default-trust subscription with matching SPKI pin; external Linux
  hysteria 2.x client over public UDP 443 (wrong password `auth error, HTTP 404`
  and no SOCKS listener); external TCP only 22/53/80/443 open (no UDP probes
  beyond 443). Public VPS reboot #1 without persisted nft failed closed
  (`firewall: invalid verifier reply`, 18 restarts, UDP 443 unbound, registration
  `degraded`); with a no-`flush ruleset` include and `nftables.service`, reboot #2
  recovered in 65 s with 6/6 healthy, registration active, same cert serial,
  0 failed units, same `registered_at`, 10 audit entries. Boundaries: single-host
  only; split profile public ACME untested; split production host-network/systemd,
  split external HY2/SOCKS and split Caddy+HY2 coexistence unverified; R9 unsigned
  local images via one-time loopback registry (not GHCR/signed release); one
  issuance/no renewal test; DNS same VPS/no secondary NS/shared failure domain;
  external HY2 client Linux hysteria 2.x only/no UDP probes beyond 443; deployment
  remains running. Findings 1–4 were subsequently fixed by task H `7a99b90` (CI
  `50362963955` success) and hardened by task I `8ef0ad7`/`c2340fc` (CI
  `50370337461` success; live re-verification pending); re-confirmed
  R11 defects 1/2/3/5 handled by task F `c34ada3`. Status unchanged: #1b OPEN;
  #6/#8.4/#8.6 and G3-04/G3-06 PARTIAL/BLOCKED; G2-06/G2-07 PARTIAL/BLOCKED;
  G2-09 keeps its existing isolated-scope CLOSED (Caddy-only DNS secret `0400
  20001:20001` confirmation; renewal unexercised); M0.5 OPEN; M1 E1–E11 awaits
  maintainer review. These are M0.5 items, not new M1 exit evidence.
- Focused [R6 split systemd/nftables 1.0.2 verifier evidence](split-systemd-nft102-evidence.md):
  repository-external read-only isolated non-root QEMU 6.2.0 KVM guest (Linux
  `6.8.0-149-generic`, `-nic none`, only `lo`, no disk/host mounts; minimal root real
  PID1 systemd `249.11-0ubuntu3.23`; Ubuntu Jammy nftables/libnftables1
  `1.0.2-1ubuntu3.1` with native `nftables.service`). Clean `1080dc4` Git blobs
  113/113 (no diff vs `e8430d4`); unmodified `egress-ctl` built with Linux Go 1.24.5
  SHA-256 `124befcdf3ee85911439de737d43a18a78dd724557752dc4c585958516a21b76`;
  repository original `ownmesh-firewall.socket`/`@.service` plus README original split
  drop-in, synthetic dual-stack addresses/IDs, `meshctl` builders and `_egress_firewall`
  rendering; repository unmodified. Results: socket `root:21002` `0660` `Accept=yes`,
  `SO_PEERCRED` 1:0:0, verifier proof namespace and both raw config digests;
  `NAccepted` 0→19, 19 journal starts, four expected exit 1 (three policy drift, one
  missing split argument); actual `nft -s -n` listing SHA-256
  `f9254178c72838b5b2ef976f27ebf3f0ad112c1c463098099916e9cb271f0f2a` with
  explicit-range tail accepts the current equivalence normalization
  (`224.0.0.0-255.255.255.255`↔`224.0.0.0/3`, `ff00::-...`↔`ff00::/8`); Python
  3.12.11 + seven direct pins `meshctl doctor --profile egress` `NET003` 7 ok rc0
  (cold start, socket start/restart, restored rules/drop-in, `nftables.service`
  restart, counters) and 4 fail rc3 (stopped socket, client digest drift, one extra
  rule, missing split argument); Go `Require` UID 10002/10003 4 positive/6 negative;
  loopback TCP `21090`/`8002` root passes both, UID 10002 rejects both, UID 10003
  passes only `21090`, all rejections drop+1; run1/guest1 not counted (manager logs to
  console without journal starts), run2 changed log collection and asserted instances,
  package tests and guest/VM exit 0; cleanup `PRIVATE_RUN_REMOVED`/`RECHECK_ABSENT`;
  offline `python -I -B audit.py` passed; `run2/boot.log` SHA-256
  `85901f53feebc81312fbe59025c22cbcc1d09a0d44830079f4f59aa856bc10da`, 56-entry
  `SHA256SUMS` self-digest
  `edbd135363db94093b03020acb1ccf8096164f939c883a01472aafca03b5ad3e`. Boundaries:
  focused native systemd socket activation + nftables 1.0.2 firewall verifier
  supplement only; not full two-host clean split, Compose ordering, real
  network/service/reboot, full systemd stack deployment, external internet
  DERP/ACME/DNS or split public HY2 (single-host public HY2 is recorded by R11;
  single-host public ACME DNS-01, public VPS reboot fail-closed/persistent and
  external HY2 over public TLS by R13) or
  digest-pinned unsigned release/digest cold start; R12 later records isolated
  KVM two-guest split active+firewall/reboot/outage bounded PASS, still not
  production host-network/systemd, not split external HY2/Caddy coexistence and
  not split external HY2/full deny matrix; M0.5
  remains OPEN, #1a PARTIAL/#1b OPEN and #6/#8.4/G3-04 remain PARTIAL/BLOCKED, G2-09
  keeps its existing isolated-scope CLOSED status, and M1 E1–E11 keep recorded
  evidence with maintainer review pending. Current CI: `aaf19a2` run `50285940251` is **12/13** (sole failure: Linux desktop GUI E2E `pacing_rate_exceeded`; 12 other jobs successful; the flake root cause is an overly tight test arrival-jitter threshold); `a55e2b3` run `50288633860` completed **13/13 all jobs successful**; `2117c8e` has no separate run id recorded here and `c67e78d` run `50291859652` was cancelled (`c67e78d` local meshctl full tests and `check_repo`/`check_contracts` passed); `6adaac2` run `50292067217` was cancelled; later Windows-latest CI `1cf9d67` run `50294912224` and `b02005a` run `50297278757` completed **13/13 all jobs successful** covering store ACL/reparse/owner/workspace/final-path tests; `237fdcb` run `50299437562` is **12/13** (fixed in `ed1dd1a`); `db33b5a` run `50302083131` cancelled; `854c37d` run `50305543620`, `2f4ca22` run `50307703396`, `d23d947` run `50353762287`, `c34ada3` run `50355956426`, `c4ccd4a` run `50360876457`, `7a99b90` run `50362963955`, `c2340fc` run `50370337461` and `de9e736` run `50380362030` (unsigned GHCR workflow, later dispatched in [R14](r14-ghcr-cold-start-evidence.md)), `359f54e` run `51262118351`, `release-images.yml` run `51266297476` on `359f54e02186`, `a1b7303` run `51273574828` and `3891ad4` run `51276766366` completed **success** (`ce79a32` run `50313103179`, `8ef0ad7` run `50369483259`, `4a655fc` run `51266375133`, `626b547` run `51269461662`, `36471ce` run `51270402279` and `be98caf` run `51272802303` cancelled; `7170d84` run `50351396162` failure, races fixed in `d23d947`). Separate M0.5 evidence: [R9](r9-offline-images-firstboot-evidence.md) built the production images offline and completed isolated KVM/veth full split first-boot PASS (not host-network/systemd production acceptance; #1b/G2-06/G2-07 remain OPEN/PARTIAL/BLOCKED); [R10 real evidence](windows-suspend-r10-real-evidence.md) records the real Windows suspend/resume run PASS (run `suspend`, user-triggered S0 Modern Standby, offline re-analysis 8/8 PASS; G3-07 CLOSED for the single-Windows-11 user-mode Modern Standby boundary) and [R10 selftest](windows-suspend-r10-selftest-evidence.md) remains the non-suspend control PASS 16/16; #3b/#8.7 remain PARTIAL/BLOCKED for their remaining items. These are M0.5 items, not new M1 exit evidence.
- Latest merged-line local mobile checks: Android `testDebugUnitTest` 23 XML suites,
  162 tests, 0 failures (1 expected skip `MobileProfileContractTest`) plus
  `assembleDebug`; HarmonyOS 64 Node tests, 14 project checks, i18n/tokens checks passed
  (596 logical strings, 2 plural families). Kotlin and ArkTS add host-policy 8 and
  desktop-password ticket 5 exact-vector, tamper and cross-domain tests; these are
  client-role envelope/primitive checks, with no mobile host policy/pin state-machine
  claim. Mobile RFB decoder/JNI/NAPI and scripted fixture/emulator evidence is recorded
  in [mobile RFB emulator evidence](mobile-rfb-emulator-evidence.md): shared Go decoder
  `packages/remote-go/internal/rfb` is wired via Android JNI and HarmonyOS NAPI; Go
  `remoteops` registers `rfb.open`/`rfb.close` only (input/clipboard/quality ops remain
  unregistered) with the unified `open` path; frame sink/presenter/XComponent/ViewModel
  rendering works against the tag-gated loopback `rfbfixture` on Android API 35 x86_64
  and OpenHarmony 6.1.1 API 24 x86_64 emulators, with shared format/encoding vectors in
  `packages/remote-go/internal/rfb/testdata/vectors/`. Remaining: the mobile first-frame
  trace through the real host-agent RFB guard/real TightVNC/TigerVNC and real-device
  acceptance (emulator/scripted-fixture only; real target SSH `not_configured`, Android
  `ownmesh_no_ssh` keeps the 65 MiB gate unchanged; arm64 ELF checks only; input/clipboard
  ops unregistered; no Android emulator CI job; no signed release/HAP tag build).
  8.5b/G2-12/G3-05 remain PARTIAL; these mobile tests do not add M1 host-policy claims.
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
  `QueryUnbiasedInterruptTime` (comments excluded). R10 real Windows suspend/resume
  evidence ([R10 real evidence](windows-suspend-r10-real-evidence.md)) records run
  `suspend` PASS and closes G3-07 within the single-Windows-11 user-mode Modern
  Standby boundary; the [R10 selftest](windows-suspend-r10-selftest-evidence.md)
  PASS 16/16 remains the non-suspend control. The clean
  `14a9d5c` full-binary Linux KVM re-verification is
  recorded in [g3-03-reboot-evidence.md](g3-03-reboot-evidence.md), and full G3-03 remains
  PARTIAL for KVM clock-skew ±1s evidence, real 30/180-day waits/old-key
  destruction, real password change, and Windows OS restart/service ACL not
  declared; Windows pin-store restricted-DACL/write-through code landed in
  `6adaac2`, and Windows-latest CI `1cf9d67`/`b02005a` ran store
  ACL/reparse/owner/workspace/final-path tests (13/13 all jobs successful). Pushed `6092a8e` adds issuer-side 7-day
  host-key pre-announcement/retirement overlap enforcement (`pending_announced_at`/
  `retiring_since`, migration `0003_host_key_overlap` with conservative legacy backfill,
  announcement of pending+active+retiring canonical key objects, `meshctl` KEY202 minimum
  overlap, backup revision 3); its code is included in `1080dc4`, verified by
  public CI run `50115584042` (13/13 all jobs successful). Logical-time window
  host evidence (KVM clock-skew ±1s follow-up pending/in progress; real 30/180-day
  waits and old-key destruction remain open) and remaining boundaries are recorded in
  [g3-03-overlap-window-evidence.md](g3-03-overlap-window-evidence.md).
  These are M0.5 items, not M1 exit evidence.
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
| E4 | Security tests cover login/CSRF/pairing/grants/token hashing/credential derivation; Fresh negative tests for every sensitive action; step-up success/retry preserving session/CSRF/drafts; wrong/replayed TOTP/rate limit; only 401 global expiry; ordinary ops no Fresh; verifier migration as UID 10001 on read-only rootfs with write-failure 503; dual-role; reset-enrollment; revoked terminal. | WS1 | `cd services/control-plane && python -m pytest tests/test_fresh_matrix.py tests/test_auth.py tests/test_device_lifecycle.py tests/test_enrollment_outbox_race.py tests/test_structured_logs.py tests/test_pairing_exact_bytes.py -q`; read-only UID 10001 container: `python -m pytest -q tests/test_verifier_uid.py`; `cd apps/web && npm test` | `test_fresh_matrix.py` covers 19 sensitive action routes on both trusted-key-only and expired-password matrices (38 negative cases plus positive/control checks = 42 checks, no DB/Headscale/SSE side effects); step-up retry/session/cookie/CSRF preservation, wrong/replayed TOTP and 429 behavior, ordinary writes, login/CSRF/pairing/token/credential tests exist; dual-role/reset-enrollment/revoked-terminal tests and `ff2e4da` enrollment race tests exist; Web/desktop/HarmonyOS/Android dispatcher tests cover 403/429/401/draft behavior; Web real-HTTP lifecycle E2E accepted (`dc435ce`). Real Linux isolated V4.0 snapshot as UID `10001:10001` in `--network none --read-only --cap-drop ALL --security-opt no-new-privileges` with only `/tmp` tmpfs (Python 3.12.16) passed the verifier scrypt-upgrade/restart and actual write-failure 503 tests; pairing exact-byte/related 17-item checks passed. Public `80901e8` commits the read-only UID 10001 container step in CI; public CI run `50071404176` on `2342551` is 13/13 and `python-control-plane` job passed (job definition includes that UID 10001 read-only-rootfs step), with the separate desktop GUI E2E step also green after the Tight fixes; public CI runs `50087291693` on `bd83d34`, `50075497044` on `4bc7240` and `50071404176` on `2342551` are 13/13 all jobs successful; the `de6b63c` run was cancelled because a desktop job external step was stuck and is not claimed. | None known for E4; the real UID/read-only-rootfs and full pairing exact-byte gaps are now covered. |
| E5 | Signed inventory tests: canonical signature, subject binding, expiry, sequence/revision, A refresh/TTL leaves B bytes/ETag/SSE unchanged and no global invalidation, 304, expiry re-sign, rollback/equal-sequence/equal-revision rejection, dual-sign overlap, retired verify-only certificate validation, revocation, untrusted display names, ETag/304; G2-01/G2-03 exact-byte vectors for inventory/host-policy/ticket/bundle envelopes, status transitions, retired signatures, stripped/verify-only-active rejection, bundle seed, `content_digest`, 32-hex `bootstrap_id`; all six runners; G3-02 catch-up/tombstone/witness/overlap dual-sign; G3-03 host-policy/ticket overlap; unique vectors under `contracts/protocol/vectors/`. | WS0 | `python tools/vectors/build_vectors.py --check && python tools/check_contracts.py`; `node --experimental-strip-types --import ./tools/vectors/register.mjs --test tools/vectors/trust_vectors.test.mjs`; `cd services/control-plane && python -m pytest tests/test_inventory_continuity.py tests/test_certificate_replay.py tests/test_devices_inventory.py tests/test_hostpolicy.py tests/test_vectors.py -q`; language component tests | Control-plane inventory tests, G2-01/G2-03/G3-02/G3-03 tests, `inventory-history.json`, and `3ee9a08` certificate/subject-binding and remembered-sequence vectors/tests cover Python, Rust, Go, Kotlin and ArkTS; the TypeScript exact-byte entry passes 7 tests / 4,029 assertions across inventory 13, history 9 steps, host-policy 8, desktop-password 5, target-certificate 2, bootstrap 2 bundles / 25 locators. Kotlin and ArkTS add host-policy 8 and desktop-password ticket 5 exact-vector, tamper and cross-domain tests; these verify client-role envelope/primitive rules only and do not claim a mobile host policy/pin state machine. Android post-merge `testDebugUnitTest` 23 XML suites/162 tests, 0 failures (1 expected skip `MobileProfileContractTest`) + `assembleDebug`; HarmonyOS 64 Node + 14 project checks + i18n/tokens passed. Mobile RFB decoder/JNI/NAPI and scripted fixture/emulator first-frame evidence is recorded in [mobile RFB emulator evidence](mobile-rfb-emulator-evidence.md); 8.5b/G2-12/G3-05 remain PARTIAL pending the real host-guard trace (emulator/scripted-fixture only). Public `80901e8` records the Ubuntu 22.04 real-time 3600 s three-TUN/real-Headscale/Caddy run under M0.5 #2; earlier Windows ASGI and 3601 s two-TUN restore runs remain separate. | None known for E5 six-runner vector coverage; the role-limited Kotlin/ArkTS checks are client-side verification only. |
| E6 | Sealed bundle/locator tests (G3-01): issue→close console→lookup→restart identical bytes/fingerprint; reauth/proxy-only; authority rotation; master rotation supersedes/erases old epoch; consume/expire/supersede/revoke/reset-enrollment/restore-quarantine erase→uniform 404; disable 404; AAD/ciphertext tamper fails closed; 8 KiB cap; real Caddy route and portal allowlist; backup/restore quarantine erases restored blobs. | WS0 | `cd services/control-plane && python -m pytest tests/test_bootstrap_portal.py tests/test_routing_quarantine.py -q`; `cd tools/meshctl && python -m pytest tests/test_restore_quarantine.py tests/test_backup.py -q`; `cd tools/meshctl && OWNMESH_CADDY_BIN="$(command -v caddy)" python -m pytest tests/test_caddy_runtime.py::test_caddy_loopback_tls_and_routing -q` | Control tests cover bundle lifecycle, uniform 404, tamper, restart/authority rotation, master rotation/erasure, disable/revoke/reset/expiry; renderer/routing tests cover portal allowlist; backup/restore tests cover sealed-blob erasure; reports 3/4 and the Linux 3-TUN/Caddy HTTPS/real-Headscale runs cover isolated Caddy routes. The upstream Caddy 2.10.2 Linux binary loopback TLS/routing test actually passed. Public `80901e8` commits the pinned-Caddy extraction and loopback test step in CI; confirm the python-meshctl job definition executes it (extract pinned image, full pytest with `OWNMESH_CADDY_BIN`, CI fails if binary missing). Public CI run `50071404176` on `2342551` is 13/13 and `python-meshctl` job passed. **Live isolated Linux Docker locator run recorded** at HEAD `4bc7240` (see [m0.5-exit.md](m0.5-exit.md) #8.1): disposable private Compose project, offline layered rebuild (cached base + current app; container Python 3.12), Compose 5.8.1, Docker 29.1.3, Headscale 0.27.0, Caddy 2.10.2 with `dns.providers.rfc2136`, isolated shared network namespace + Caddy internal CA; `OWNMESH_SMOKE_LOCATOR=1` master=1 and `OWNMESH_SMOKE_LOCATOR_MASTER=0` both exit 0 with fixed PASS lines for issued-bundle HTTPS read, lookup identical after control-plane restart and authority overlap rotation, overlap-issued bundle verification, terminal erasure/uniform 404, master-rotation erasure/404, secondary-bundle terminal erasure/404 and route boundaries (`mesh.example.test` well-known 200/users 404; `hs.example.test` `/key?v=100` 200/node 404; admin 404; internal host-policy 404). Tool fixes `tools/smoke_locator.py` `-i` and `tools/smoke_compose.py` `work/host-config` shadow; `tools/tests/test_smoke_runtime_contract.py` 7 tests; tools full tests 143 passed at `de6b63c`, ruff passed; the follow-up doctor config shadow fix and tools full tests 144 landed in `bd83d34`. | No remaining E6 exit-criterion gap known. Public CI runs `50087291693` on `bd83d34`, `50075497044` on `4bc7240` and `50071404176` on `2342551` are 13/13 all jobs successful; the `de6b63c` run was cancelled and is not claimed; `python-meshctl` passed including the Caddy loopback step, and the separate Linux desktop GUI E2E step passed with first-frame RGB/wire trace assertions. Live locator boundary: isolated shared netns/Caddy internal CA/offline layered image, not public ACME/host-network; G3-01 still tracks the host-network route matrix under M0.5. |
| E7 | Maintenance contract tests (G3-08): helper reads `secrets.dir/ops.token` only from read-only immutable secrets root (`0400`/`10001:10001`); freeze/thaw responses and contract snapshot assert sole `maintenance_in_progress` (503) and no `maintenance_freeze` API error code. | WS1 | `cd services/control-plane && python -m pytest tests/test_openapi.py tests/test_egress_ops.py -q`; `cd tools/meshctl && python -m pytest tests/test_backup.py -q` | Maintenance client/path/error-code tests, control-plane 503 tests and OpenAPI/error snapshot assertions exist (`maintenance_in_progress`, no `maintenance_freeze`). | None known for this exit criterion. |
| E8 | Subscription tests: uniform 404 for unknown/revoked/disabled/expired tokens on `/sub/*` and `/usage/*` (never 401/403/410); immediate invalidation of old tokens on rotation; no token in logs; `private, no-cache` + ETag/304 vs `no-store`; bundle lifecycle; pending-egress profile/`egress_available`/`subscription_rev`. | WS1 | `cd services/control-plane && python -m pytest tests/test_usage_parity.py tests/test_traffic_api.py tests/test_bootstrap_portal.py tests/test_egress_ops.py tests/test_routing_quarantine.py -q` | `services/control-plane/tests/test_usage_parity.py` adds 5 tests (no production app changes): uniform 404 with no token leak across unknown, revoked token, revoked device, disabled, expired, rotated-old and unactivated tokens; `private, no-cache` + strong ETag/304/HEAD vs secret-bearing `no-store`; immediate old-token invalidation on rotation; real structured logging with no token/query/header/exception text; error cache semantics and quarantine/rate-limit behavior. Local `ruff` passed; full control-plane pytest passed with 2 skipped; public CI runs `50087291693` on `bd83d34`, `50075497044` on `4bc7240` and `50071404176` on `2342551` are 13/13 all jobs successful; the `de6b63c` run was cancelled and is not claimed. Live host-network egress/TLS run on `4bc7240` with `de6b63c` fixes also recorded monotonic `subscription_rev 9 -> 10` with the smoke's interval validation; see [egress-host-network-renewal-evidence.md](egress-host-network-renewal-evidence.md). `/sub/*` existing lifecycle/header tests remain. | None known for E8; `/usage/*` parity gaps are closed by `test_usage_parity.py`. |
| E9 | Traffic API/SSE tests: canonical query names, `range=live` shape, events `traffic`/`invalidate`/`reset`, heartbeat 15 s, `retry: 3000`, `traffic.max_streams=12`, queue depth 4, slow-consumer disconnect with final error event, `covered_ms` completeness with null partial buckets, non-shared cross-source/device coverage, restart/retention gaps preserved, exact totals. | WS1 | `cd services/control-plane && python -m pytest tests/test_traffic.py tests/test_traffic_api.py tests/test_traffic_transport.py -q` | Existing traffic/SSE/transport tests cover query/response shapes, events, heartbeat/retry, stream limits/queue/slow consumer, covered/null gaps, restart/retention and exact totals; TLS pin/framing/timeout tests pass against local TLS sockets. | None known for this exit criterion (legacy fixture replay is E3). |
| E10 | Restore/quarantine tests pass: pre-revocation backup restored into quarantine leaves clients/hosts failing closed on unknown keys, does not revive revoked access, restores sealed issued-bundle blobs under new master epoch and erases all during `meshctl restore --quarantine` (fresh enrollment), requires reconciliation/re-enrollment before lifting; power-loss fixture preserves acknowledged security mutations/issued sequences with `synchronous=FULL`. | WS1 | `cd services/control-plane && python -m pytest tests/test_power_loss.py tests/test_routing_quarantine.py -q`; `cd tools/meshctl && OWNMESH_CONTROL_PYTHON="$(command -v python)" python -m pytest tests/test_restore_quarantine.py tests/test_backup.py -q` | Restore/quarantine tests cover pre-revocation restore, unknown-key/revoked fail-closed, sealed-blob restore/erase under new epoch, reconciliation/re-enrollment; isolated Linux restore drill recorded in `docs/reviews/restore-drill.md`; `test_power_loss.py` uses a real child process `os._exit` and reopen to verify committed revocation + inventory sequence, no rollback/resurrection, `synchronous=FULL` on real write connection, and uncommitted rollback. Real split restore passed with Headscale stop/restart, composite verification, clone restart, fault re-entry retaining both markers locked, single release clearing both markers, and token/registration quarantine rejection. | Signed off 2026-12-23 UTC under [ADR-0012](../adr/0012-solo-maintainer-gates.md): `os._exit` process-crash/reopen scope satisfies `E10`. Explicitly **not** physical power-loss/hardware-failure evidence. Split backup/restore is not split fresh-machine deployment. |
| E11 | Defaults verified against decisions: inventory refresh 15 s / stale 45 s; server live snapshot stale after 8 s; subscription refresh default 1 h (15 min–24 h); host-policy/password-ticket overlap ≥7 d; target-authority overlap 30 d; inventory TTL 15 min; host-policy lease 120 s default/300 s max, poll 15 s/max 30 s, monotonic deadline `fetch_start + (expires_at - issued_at)` not wall-clock expiry. | WS1 | `cd services/control-plane && python -m pytest tests/test_config.py tests/test_inventory_continuity.py -q`; `cd services/host-agent && go test ./... -count=1`; `cd packages/remote-go && go test ./... -count=1`; `cd apps/desktop && cargo test --locked -p ownmesh-trust` | Config tests, inventory TTL/continuity tests, key overlap tests, host-agent/remote-go lease/clock tests cover the decision defaults; `GetTickCount64`/resume-close code rejects `QueryUnbiasedInterruptTime`. In the pushed change set, `lease_run_test.go`, `clock_contract_test.go`, `clock_source_test.go` and Rust `source_scan.rs`/`lease.rs` add deadline/partition/fallback-resume channel closure, wall-skew non-extension, and production-source rejection of `QueryUnbiasedInterruptTime` (comments excluded); local Windows Go vet/test and Rust trust tests passed. Pushed `6092a8e` enforces the >=7d host-policy/password-ticket pending announcement and >=7d retirement overlap (plus >=30d target-authority meshctl minimum) with tests and conservative migration backfill; see [overlap window evidence](g3-03-overlap-window-evidence.md). R10 real Windows suspend/resume PASS records the real run with G3-07 CLOSED within the single-Windows-11 user-mode Modern Standby boundary (offline re-analysis 8/8 PASS); R10 selftest PASS 16/16 remains the non-suspend control exercising the lease expiry/channel close/auth denial/new lease path with `host_policy_ttl_s=60s` and poll 15 s. | Signed off 2026-12-23 UTC under [ADR-0012](../adr/0012-solo-maintainer-gates.md): logical-time overlap enforcement satisfies `E11` (real calendar-day waits dropped; KVM `±1 s` clock-skew tracked separately under M0.5). Windows OS-restart/service-ACL and remaining M0.5 items stay tracked outside M1; G3-07 is CLOSED on the R10 real suspend evidence. |

## Open work summary (by owner)

- **Exit status:** M1 exit criteria E1–E11 are **signed off by the solo maintainer on
  2026-12-23 UTC** (citing [ADR-0012](../adr/0012-solo-maintainer-gates.md) for `E10`
  `os._exit` process-crash scope and `E11` logical-time overlap scope; `E3` synthetic
  replay fixture caveat retained honestly; latest public CI baseline `3891ad4` run
  `51276766366` 13/13 success). This is not an M0.5 pass and does not close any M0.5 row.
- **WS1:** E8 `/usage/*` parity is closed by `test_usage_parity.py` (5 tests; no production
  app changes; local ruff and full control-plane pytest passed with 2 skipped). No open M1
  exit-criterion work remains in the table.
- **WS0:** public CI run `50071404176` on `2342551` passed all **13/13** jobs, including
  `python-meshctl` pinned Caddy loopback, `python-control-plane`, host-agent
  Ubuntu/Windows, Egress agent, Android, Web, HarmonyOS, Contracts and Linux desktop GUI
  E2E with first-frame RGB/wire trace assertions; public CI run `50087291693` on `bd83d34`
  and earlier runs `50075497044` on `4bc7240` and `50071404176` on `2342551` passed all
  **13/13** jobs; the `de6b63c` run was cancelled and is not claimed. Runs `50096036906` on
  `37648b1`, `50097542676` on `7a4404d` and `50104012070` on `14a9d5c` are 13/13; run
  `50100614277` on `84ff5ef` is 12/13 with the sole desktop GUI E2E failure
  `pacing_rate_exceeded` (Linux `TestOnlineTargetDrain` PASS, 15002/15005 ms), fixed in
  `7574d3c` and verified by run `50108850756` at **13/13** including the desktop GUI E2E;
  run `50111738052` on `6092a8e` was cancelled and is not claimed; its code is
  included in `1080dc4`, whose public CI run `50115584042` completed **13/13 all
  jobs successful** including the desktop GUI E2E.
  The live isolated
  locator run (master=1 and master=0 exit 0) was also
  recorded under E6 with an isolated shared-netns/Caddy internal-CA/offline-layered-image
  boundary; E6 has no remaining exit-criterion gap. Mobile RFB decoder/JNI/NAPI and
  scripted fixture/emulator evidence ([mobile RFB emulator evidence](mobile-rfb-emulator-evidence.md);
  8.5b/G2-12/G3-05 PARTIAL pending real host-guard trace) do not change M1 vector coverage.
  M0.5 gate remains OPEN and is not promoted by these CI runs or evidence.
- **WS2/WS4/WS5/WS6/WS7:** no M1 exit-criterion gap remains; keep frozen vectors and
  evidence current. Complete host-agent binary Windows OS restart/service ACL and split
  fresh-machine deployment remain M0.5/later gates, not M1
  exit evidence; the clean `14a9d5c` Linux KVM full-binary re-verification is recorded in
  [g3-03-reboot-evidence.md](g3-03-reboot-evidence.md). M0.5 progress: the
  [R9 evidence](r9-offline-images-firstboot-evidence.md) records offline production
  images and isolated KVM/veth full split first-boot PASS (not host-network/systemd
  production acceptance; #1b stays OPEN and G2-06/G2-07 remain PARTIAL/BLOCKED), and
  the [R10 real Windows suspend evidence](windows-suspend-r10-real-evidence.md)
  records the real Windows suspend/resume run PASS (G3-07 CLOSED within the
  single-Windows-11 user-mode Modern Standby boundary), with the
  [R10 selftest](windows-suspend-r10-selftest-evidence.md) non-suspend control PASS
  16/16 retained (#3b/#8.7 remain PARTIAL/BLOCKED for their remaining items);
  [R11](r11-public-hy2-evidence.md) records single-host public HY2 acceptance PASS
  on fixed R9 digests (split public ACME, ACME renewal, DNS redundancy/independent
  failure domain, split production host-network, overlay SOCKS/UDP relay, split
  VPS reboot/boot ordering and signed release remain open; #6/#8.4/#8.6 and G3-06
  stay PARTIAL/BLOCKED, G3-04 single-host supplement);
  [R12](r12-split-reboot-evidence.md) adds isolated KVM two-guest split
  active+firewall/reboot/outage bounded PASS (not production host-network/systemd,
  no split external HY2/Caddy coexistence, no fresh registration under outage,
  findings 1/2/4 fixed in `d23d947`/`8ef0ad7`, finding 3 fixed in `ed03975` (live split re-verification pending), and 6 documented, finding 5 optional/unchanged), [R13](r13-public-acme-evidence.md) adds single-host
  public ACME DNS-01, public VPS reboot fail-closed/persistent and external HY2
  over public TLS evidence (single-host, R9 unsigned local images, one
  issuance/no renewal, DNS same VPS/no secondary NS; findings 1–4 fixed by task H
  `7a99b90` and hardened by `8ef0ad7`/`c2340fc`, live re-verification pending),
  and [R14](r14-ghcr-cold-start-evidence.md) adds unsigned GHCR publication
  (`51266297476` **success**), independent `ma-work` 5/5 rebuild match and
  single-host `om-vps` digest-pinned cold start (unsigned M0.5, single-host
  only, LE cert preserved/renewal untested, reboot/HY2 client not re-run),
  leaving #1b OPEN and #6/#8.4/#8.6/G2-06/G2-07/G3-04/G3-06
  PARTIAL/BLOCKED.
- **WS8:** maintain this evidence index and the M0.5 review; do not promote M0.5. Formal
  release signing, SBOM/provenance, 24 h soak and mobile hardware are later gates, not M1
  exit conditions.
