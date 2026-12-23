# Host-network security matrix evidence (isolated single host)

**Scope: isolated single-host Compose host-network live acceptance for G2-02,
G2-05, G2-09, G3-04 and G3-06.** This record adds the live security-matrix run on
public baseline `bd83d34` (no repository source changes during the run). It does
not promote M0.5: the gate remains OPEN. G2-02 and G2-09 are CLOSED for
this isolated single-host scope; a later `8691750` rerun closes G2-05 here.
G3-04 and G3-06 remain PARTIAL/BLOCKED. The later
[R12 split reboot evidence](r12-split-reboot-evidence.md) records isolated KVM
two-guest split active+firewall/reboot/outage PASS (bounded), but it does not
turn this isolated single-host matrix into production host-network/systemd
evidence and keeps G3-04/G3-06 PARTIAL/BLOCKED. M1 is unchanged. No machine names, local paths or task/agent
identifiers are recorded here. The detailed evidence JSON artifacts are retained
locally outside the repository; this document records the asserted matrix
results.

## 1. Environment and isolation boundary

The run used one disposable isolated Linux host. The outer privileged container
was attached only to a private `--internal` Docker bridge
`172.30.250.0/24`, with no external network, no host-port publishing and no real
user-data mounts. A nested Docker daemon ran on a private ext4 filesystem and
rebuilt the control-plane and egress images offline from the current `HEAD`
source. Inside the isolated host:

| Component | Recorded version / configuration |
|---|---|
| Baseline | `HEAD` `bd83d34`; control-plane and egress images rebuilt offline from current source; no repository file changes |
| Docker / Compose | nested Docker 29.1.3; Compose 5.8.1 with `network_mode: host` for the host-network services |
| Kernel / nftables | `6.8.0-149-generic`; nftables 1.0.6 |
| Headscale | 0.27.0 |
| Caddy | 2.10.2 with DNS provider, `protocols h1 h2`, admin disabled |
| Hysteria | 2.14.0 |
| GOST | 3.3.3-ownmesh.1 |
| Service identities | control 10001, egress-proxy 10002, egress-ctl 10003, Caddy 20001, Headscale 20002, GID 21002 |
| Container hardening | read-only rootfs, `cap_drop: ALL`, `no-new-privileges` |
| Public-side simulation | independent bridge netns container on the same private `--internal` bridge; HY2/GOST target is synthetic public fixture address `192.31.196.23` |
| Socket activation | root accept-loop simulating systemd socket activation in this run (the later [R6 evidence](split-systemd-nft102-evidence.md) records native systemd socket activation in isolated KVM) |
| Evidence retention | parsed result JSON retained locally outside the repository |

Because there is no external network, public inbound HY2, public DNS/ACME and
external internet DERP were not verified in this isolated run. The public-side
client was an independent bridge-netns container, not an external internet host.
The later [R11 public HY2 evidence](r11-public-hy2-evidence.md) records a
single-host public cloud VPS acceptance with real external HY2 authentication,
wrong/revoked credential denial, Caddy h1/h2, external port probes and
Caddy/egress-proxy restart retest (R11 used internal CA only; split public
ACME, ACME renewal, DNS redundancy/independent failure domain, split production
host-network, overlay SOCKS/UDP relay, split VPS reboot/tmpfiles boot ordering
and signed release remain open). [R13](r13-public-acme-evidence.md) later
records single-host public ACME DNS-01 (Let's Encrypt production wildcard for
`*.om.maziteng.cn`, Knot 3.3.4 same VPS with TSIG signed-TXT-only
`_acme-challenge` ACL and recursion REFUSED/AXFR failing, `admin`/`internal`
not published), default-system-trust public TLS/vhosts, external HY2 over
public TLS, and public VPS reboot #1 fail-closed/#2 persistent (65 s, 6/6
healthy, 0 failed units); R13 boundaries remain single-host only, R9 unsigned
local images via one-time loopback registry, one issuance/no renewal test, DNS
same VPS/no secondary NS/shared failure domain, external HY2 Linux hysteria 2.x
only/no UDP probes beyond 443, deployment remains running, findings 1–4 pending
task H (not fixed by R13 docs). Neither R11 nor R13 changes this run's isolated
boundary. R12 later records
isolated KVM two-guest split active+firewall/reboot/outage bounded PASS
([R12 evidence](r12-split-reboot-evidence.md)), still not production
host-network/systemd and without split external HY2/Caddy coexistence. The root
accept-loop in this run simulated systemd socket activation; the later
[R6 split systemd/nftables 1.0.2 verifier evidence](split-systemd-nft102-evidence.md)
records native systemd socket activation and the Ubuntu Jammy nftables 1.0.2
firewall verifier in an isolated KVM guest (focused supplement, not this
single-host Compose security matrix and not full two-host clean split, Compose
ordering or real network/reboot acceptance).

## 2. G2-02 — Caddy admin disabled and health independent

- From the actual `headscale` container (UID 20002), six Caddy admin request
  classes to `127.0.0.1:2019` — GET/PUT/PATCH/DELETE `/config/...`, POST `/load`
  and POST `/stop` — all returned `connection_refused` (6/6).
- From the actual `egress-proxy` (UID 10002) and `egress-ctl` (UID 10003)
  containers, the same six request classes all timed out (6/6), dropped by the
  UID nft rules.
- `ss` and `/proc/net/tcp*` showed no `2019` LISTEN socket.
- The rendered Caddy configuration contains `"admin":{"disabled":true}`;
  `caddy validate` exited 0.
- The Caddy health script and container restart reported healthy without relying
  on the admin API.

This meets the G2-02 clause from actual host-network Headscale/egress containers
within the isolated single-host scope; no admin listener exists and health is
independent of the admin API.

## 3. G2-05 — Public `hs` allowlist, client join and DERP

From an independent bridge-netns container through the Caddy public
`hs.example.test` virtual host:

- HTTP/1.1 and HTTP/2 `/key?v=100` both returned 200 (`ver=1.1` / `ver=2`).
- The following returned 404 on HTTP/1.1 and HTTP/2, including a gRPC POST:
  `/headscale.v1.HeadscaleService/ListUsers`, `/api/v1/node`, `/metrics`,
  `/debug/pprof/`, `/swagger`, `/swagger/index.html`, `/admin` and `/unknown`.
- Allowed paths were not 404: `/derp/probe` 200, `/derp/latency-check` 200,
  `/derp` 426, `/bootstrap-dns` 200.
- A real Tailscale 1.88.1 TUN client in an independent bridge-netns container
  joined through `https://hs.example.test`. `tailscale status` showed the two
  nodes `100.64.0.1` and `100.64.0.2`; `netcheck` reported
  `Nearest DERP: OwnMesh embedded DERP` and `DERP latency: home 100µs`.
- After restarting Caddy, the HTTP/1.1 and HTTP/2 checks, the 404 matrix and
  DERP continued to hold.

This first run used 1.88.1. It is not evidence for the contract pin.

### Contract-pinned rerun (source `8691750`, 2026-12-17 UTC)

Fresh isolated single-host base stack (no egress phase), same kernel, Docker,
Compose, Headscale and Caddy versions as §1. The public probe and TUN client
ran in independent network namespaces on a private Docker bridge. No host
ports were published. Both overlay nodes used the official Linux amd64
[Tailscale 1.88.4 archive](https://pkgs.tailscale.com/stable/tailscale_1.88.4_amd64.tgz).
Its SHA-256 matched the [upstream checksum](https://pkgs.tailscale.com/stable/tailscale_1.88.4_amd64.tgz.sha256):
`aab73c3dc6ded7b34b6aeb01e80ef99ce506bb525d6f7bf699b8bcf5972b4c8b`.
`tailscale version` and `tailscaled --version` both started with `1.88.4`
(commit `c18ddfa3d6f35e1f4fb5bbe9612dffacd73e30ee`). This verifies upstream
binaries, not a cold start from an OwnMesh release image digest.

After a client-address assertion error in the first attempt, the external
harness was corrected and the stack recreated. `python3 g2_05_check.py`
reported `G2_05_MATRIX passes=18 failures=0`, `G2_05_EXIT=0`. The retained
JSON has SHA-256 `2ad5ad91dabf57a6961d5c81584bfb0d250010127a6eea5b36e639999e515a10`.

- Before and after a real Caddy container restart, `curl --http1.1` and
  `curl --http2` with the test CA reproduced the eight 404s above and `/key`
  200. Recorded HTTP versions were `1.1` and `2` respectively, including `2`
  on the gRPC management POST (404). The four allowed-path results matched §3.
- The TUN client joined via the public `hs` vhost with a single-use preauth
  key and was adopted as active. Repeated `tailscale status --json` snapshots
  contained the same two nodes, `100.64.0.1` and `.2`, with IPv6 addresses
  `fd7a:115c:a1e0::1` and `::2` in the same prefix.
- `tailscale netcheck` reported `home` (embedded DERP, 100 µs) both times.
  `tailscale ping --c 2 100.64.0.1` used a **direct** bridge address. Neither
  the latency nor that pong proves relayed peer traffic. The contract version
  mismatch is resolved; actual relay use remains separate from this result.
- Cleanup reported no test containers, networks, temporary images, helper
  scripts or workspace; the verified release cache and pre-existing images
  were retained. The test had no access to an external internet DERP.

### Relay-only verification

A second isolated `8691750` stack reused a checksum-verified copy of the
archive above. This time the external `g2_05_check.py` also required the
negotiated protocol for each denial and tested actual peer traffic. Only the
disposable TUN client's network namespace suppressed direct UDP to the peer's
bridge address. No system firewall changes were made. The client ran:

```sh
tailscale --socket=/tmp/ts.sock up --auth-key=file:/auth --login-server=https://hs.example.test \
  --accept-dns=false --timeout=40s --hostname=om-public-client --netfilter-mode=off
tailscale --socket=/tmp/ts.sock ping --until-direct=false --c 3 --timeout=15s 100.64.0.1
tailscale --socket=/tmp/ts.sock status --json
```

| Observation | Before Caddy restart | After restart |
|---|---|---|
| `/key?v=100` | 200 on 1.1 and 2 | 200 on 1.1 and 2 |
| Eight denied paths plus management POST | 8×404/1.1, 8×404/2, POST 404/2 | Same, no protocol fallback |
| Forced peer probes | One initial timeout, two `via DERP(home)` pongs | Three `via DERP(home)` pongs |
| Peer status | Online and active, `Relay=home`, `CurAddr` empty | Same |

The raw pong lines, not the nearest-DERP field, establish relay use. Both
commands returned 0; **five replies out of six attempts** used the embedded
relay, none were direct during the forced probes. `G2_05_MATRIX passes=26
failures=0`, `G2_05_EXIT=0`, `ORCHESTRATE_DONE rc=0`. Cleanup confirmed no
test containers, images, networks, route or working directory, and unchanged
shared cache hashes. Retained outside the repository (SHA-256):

- Source snapshot: `8582a8f42d5f588dc5d71798572d8548b299f891c4a6b5b7dacaddd68de1723e`.
- `g2_05_check.py`: `f226578a51b5c4d71b691892db06acdd78fc9eca778c9539c6b37d310fb02fc7`.
- Result JSON: `22cac1574b86cb18b887bc2445deca11a275073908de5a58f884bf772c8749e5`.

This meets [design 14 §1.4 G2-05](../design/14-delivery-roadmap.md) for the
isolated public vhost, real pinned client and embedded relay. It does not
establish internet reachability, external HY2, split startup or all of #6; R11
later records single-host public external HY2 acceptance and R13 records
single-host public ACME DNS-01 (plus public VPS reboot and external HY2 over
public TLS), while split public ACME, ACME renewal, DNS redundancy/independent
failure domain, internet DERP, split startup and all of #6 remain open.

## 4. G3-06 — Caddy+HY2 coexistence, socket ownership and clients

`ss` ownership on the host-network stack:

- Caddy (UID 20001) listened only on TCP `*:80` and `*:443`; no UDP and no
  `2019`.
- `hysteria` (UID 10002) owned `0.0.0.0:443/udp` and `127.0.0.1:21090/tcp`.
- `gost` (UID 10002) owned `100.64.0.1:21080/tcp` and `127.0.0.1:21091/tcp`.
- `egress-ctl` (UID 10003) owned `100.64.0.1:9100/tcp`.
- `control` (UID 10001) listened only on `127.0.0.1:8002` and `127.0.0.1:8003`
  plus `/run/ownmesh/control/app.sock` (0660 `10001:21001`).
- Headscale (UID 20002) listened only on `127.0.0.1:8080` and `127.0.0.1:9090`
  plus UDP `*:3478`.

From the public-side container, connections to the bridge IP on ports `[2019,
8002, 8003, 8080, 9090, 50443, 21080, 9100, 21090, 21091]` all failed.

A real Hysteria client in an independent bridge-netns container authenticated to
`172.30.250.2:443/udp` (egress-ctl log `auth allowed`) and reached a synthetic
public target `192.31.196.23:18443` TCP echo through the proxy successfully. An
RFC1918 fixture target was rejected with SOCKS5 code 4. In the same round Caddy
HTTPS HTTP/1.1 and HTTP/2 still returned 200, and after restarting Caddy the HY2
retest succeeded. A real GOST client completed SOCKS5 authentication and UDP
ASSOCIATE; the dynamic relay `100.64.0.1:21158/udp` was bound by gost UID 10002
and forwarded to the synthetic public target.

Boundary: the "public" side is simulated on the same private `--internal` bridge
and the HY2/GOST target is a synthetic public fixture address, not the external
internet. The later [R11 public HY2 evidence](r11-public-hy2-evidence.md) records
single-host real external HY2 authentication/egress, Caddy h1/h2, external port
probes and the Hysteria default-masquerade QUIC 404 design-layer fact, with
internal-CA-only at R11, unsigned-build and single-host boundaries.
[R13](r13-public-acme-evidence.md) later records single-host public ACME DNS-01
(Let's Encrypt production wildcard for `*.om.maziteng.cn`, Knot 3.3.4 same VPS
with TSIG signed-TXT-only `_acme-challenge` ACL, `admin`/`internal` not
published), default-system-trust Caddy HTTPS/vhosts, external HY2 over public
TLS on UDP 443 and public VPS reboot #1 fail-closed/#2 persistent (65 s, 6/6
healthy, 0 failed units); boundaries remain single-host only, R9 unsigned local
images via one-time loopback registry (not GHCR/signed release), one
issuance/no renewal test, DNS same VPS/no secondary NS/shared failure domain,
external HY2 Linux hysteria 2.x only/no UDP probes beyond 443, deployment
remains running, findings 1–4 subsequently fixed by task H `7a99b90` and
hardened by `8ef0ad7`/`c2340fc`. R12 later records
isolated KVM split reboot/outage bounded PASS with healthy control Caddy
containers, egress HY2 pin staged/active and nft restored, but no split external
HY2 client/Caddy coexistence test. Split Caddy+HY2 topology (split external
HY2/Caddy coexistence), split production host-network/systemd, split
overlay-only SOCKS/traffic/metrics, split public ACME, ACME renewal, DNS
redundancy/independent failure domain, overlay SOCKS/UDP relay, split VPS
reboot/tmpfiles boot ordering and signed release remain unverified; G3-06 stays
PARTIAL/BLOCKED for split/remaining closure.

## 5. G3-04 — Proxy deny matrix, narrow ctl allowlist and UDS peer UID

The live run recorded 24/24 fixed PASS checks and 0 FAIL. Proxy UID 10002 was
allowed to reach the synthetic public target TCP+UDP echo (`192.31.196.23`;
independent fixture route, not host-local). Denied destinations failed and the
corresponding nft counters increased:

- loopback/control/Headscale/Caddy/overlay-local 9 targets: `oifname lo` drops
  +9;
- RFC1918/fixture/metadata/link-local/CGNAT/TEST-NET/reserved 9 targets:
  `ip daddr` drops +9;
- IPv6 ULA/link-local 2 targets: `ip6 daddr` drops +2;
- multicast 3 targets: fib/total drops +3;
- SMTP 25: `tcp dport` drops +1.

Ctl UID 10003 was allowed only `127.0.0.1:8002`, `127.0.0.1:21090` and
`127.0.0.1:21091` (3/3 ok); it was denied the remaining loopback/overlay-local 8
targets (ctl final drops +8) and public/private/metadata/link-local/CGNAT/IPv6/
multicast 10 targets (ctl final drops +10).

UDS peer-UID checks: `egress-proxy` `control.sock` accepted only UID 10003
(10001/10004 closed); `auth.sock` and `gost-auth.sock` accepted only UID 10002
(gost returned a 21-byte HTTP/2 frame; 10001/10004 closed).

Socket/directory ownership:

| Path | Mode / owner |
|---|---|
| egress state directory | 0750 `10003:21002` |
| proxy state directory | 0750 `10002:21002` |
| `auth.sock`, `gost-auth.sock`, `proxy-stats.sock`, `control.sock` | 0660 owner:21002 |
| verifier `check.sock` | 0660 `root:21002` |
| control `app.sock` | 0660 `10001:21001` |

Boundary: this is the complete deny matrix/narrow allowlist/UDS/socket evidence
for the isolated **single-host** Compose host-network deployment. Split
production host-network (including the split overlay 443/DNS 53 narrow allowlist)
and real external network
boundaries remain unverified; R12 later records isolated KVM split
active+firewall combined/reboot/outage bounded PASS, and R13 later records
single-host public ACME DNS-01, public TLS, external HY2 over public TLS and
public VPS reboot firewall fail-closed/persistent evidence, but production
host-network/systemd, split external HY2/public proxy auth, the split full deny
matrix, split public ACME, ACME renewal, DNS redundancy/independent failure
domain and signed release remain unverified; G3-04 stays PARTIAL/BLOCKED for
those clauses.

## 6. G2-09 — Per-service UID/mount, secret isolation and TLS lifecycle

The cross-secret read matrix (master key, ops.token, signing keys,
Headscale API key, egress tokens, join token, Caddy DNS secret, metrics/HY2 TLS
keys, control/Headscale databases and backup signing key) matched expectations:

- `egress-proxy` received EACCES for the metrics key and has no `/run/secrets`
  mount; `egress-ctl` could read only its own token/TLS material.
- `control-plane` could not read the Caddy DNS secret, join token or backup
  signing key.
- The backup signing key exists only on the host under `/etc/ownmesh` as root
  0400 and is not present in any container mount or API file descriptor.
- `ops.token` is host-owned 0400 `10001:10001` and is not in `auth-secrets`.
- Every container failed writes to `/etc` and to read-only secret mounts.

Egress TLS issuance, renewal, pin staging/reload and old-pair fallback/failure
with the old pair active are recorded in
[egress-host-network-renewal-evidence.md](egress-host-network-renewal-evidence.md)
on the same isolated single-host host-network line. This run additionally
verified the actual production UID/mount/read-only-rootfs/UDS/socket/secret
matrix and backup-key-not-in-API boundary live. The G2-09 authority clause has no
split-specific condition, so G2-09 is marked CLOSED for this isolated single-host
scope. The split production host-network live run remains unperformed and is
tracked under G3-04/G3-06 and M0.5 #6/#1, not as a G2-09 gap; R12 later adds
isolated KVM split reboot/outage bounded evidence, not production host-network.

## 7. Final CI baseline

Latest pushed baseline `1080dc4` completed public CI run `50115584042` with
**13/13 all jobs successful** (including G1-11 key pre-announcement, the
`7574d3c` noVNC pacing fix code and the real Xvfb/WebKitGTK desktop GUI E2E).
The `6092a8e` run `50111738052` was cancelled because a desktop job external
step was stuck and is not claimed as passing; its code is included in `1080dc4`.
Historical baseline `bd83d34` run `50087291693` completed **13/13 all jobs
successful**. Earlier public baselines also completed 13/13: run `50075497044`
on `4bc7240` and run `50071404176` on `2342551`; `14a9d5c` run `50104012070`,
`7574d3c` run `50108850756`, `37648b1` run `50096036906` and `7a4404d` run
`50097542676` are also 13/13; `84ff5ef` run `50100614277` is 12/13 with the sole
desktop GUI E2E failure `pacing_rate_exceeded`, fixed in `7574d3c` and verified
by `50108850756`. The run for `de6b63c` was cancelled because a desktop job
external step was stuck; it is not claimed as passing, and the subsequent
`bd83d34` run is all green. The recorded code CI baseline remains
`1080dc4` with public CI run `50115584042` (**13/13 all jobs successful**);
`e8430d4` run `50119068907`, `05e32e7` run `50120661070` and `fab61c2` run
`50122989248` all completed **13/13 all jobs successful**. Current CI: `aaf19a2` run `50285940251` is **12/13** (sole failure: Linux desktop GUI E2E `pacing_rate_exceeded`; 12 other jobs successful; the flake root cause is an overly tight test arrival-jitter threshold); `a55e2b3` run `50288633860` completed **13/13 all jobs successful**; `2117c8e` has no separate run id recorded here and `c67e78d` run `50291859652` was cancelled (`c67e78d` local meshctl full tests and `check_repo`/`check_contracts` passed); `6adaac2` run `50292067217` was cancelled; later Windows-latest CI `1cf9d67` run `50294912224` and `b02005a` run `50297278757` completed **13/13 all jobs successful** covering store ACL/reparse/owner/workspace/final-path tests; `237fdcb` run `50299437562` is **12/13** (fixed in `ed1dd1a`); `db33b5a` run `50302083131` cancelled; `854c37d` run `50305543620`, `2f4ca22` run `50307703396`, `d23d947` run `50353762287`, `c34ada3` run `50355956426`, `c4ccd4a` run `50360876457`, `7a99b90` run `50362963955`, `c2340fc` run `50370337461` and `de9e736` run `50380362030` (unsigned GHCR workflow, **not yet dispatched**) completed **success** (`ce79a32` run `50313103179` and `8ef0ad7` run `50369483259` cancelled; `7170d84` run `50351396162` failure, races fixed in `d23d947`). M0.5 progress: [R9](r9-offline-images-firstboot-evidence.md) built the production images offline and completed isolated KVM/veth full split first-boot PASS (not host-network/systemd production acceptance; #1b/G2-06/G2-07 remain OPEN/PARTIAL/BLOCKED); [R10 real evidence](windows-suspend-r10-real-evidence.md) records the real Windows suspend/resume run PASS (G3-07 CLOSED within the single-Windows-11 user-mode Modern Standby boundary; [R10 selftest](windows-suspend-r10-selftest-evidence.md) PASS 16/16 remains the non-suspend control; #3b/#8.7 remain PARTIAL/BLOCKED for their remaining items; R11 records single-host public HY2 acceptance PASS on fixed R9 digests (split public ACME, ACME renewal, DNS redundancy/independent failure domain, split production host-network, overlay SOCKS/UDP relay, split VPS reboot/boot ordering and signed release remain open); R12 records isolated KVM two-guest split active+firewall/reboot/outage bounded PASS on `ce79a32d` (isolated KVM/private L2/internal CA/no external HY2; production host-network/systemd, split external HY2/Caddy coexistence and split full deny matrix remain open; R12 §5 findings 1/2/4 fixed in `d23d947`/`8ef0ad7` and 6 documented, finding 3 open, finding 5 optional/unchanged); R13 records single-host public ACME DNS-01, public VPS reboot fail-closed/persistent and external HY2 over public TLS (single-host, R9 unsigned local images, one issuance/no renewal, DNS same VPS/no secondary NS; split public ACME, ACME renewal, DNS redundancy/independent failure domain, split production host-network/systemd, split external HY2/SOCKS, split Caddy+HY2 coexistence and signed release remain open; findings 1–4 fixed by task H `7a99b90` and hardened by `8ef0ad7`/`c2340fc`); #6/#8.4/#8.6 and G3-06 stay PARTIAL/BLOCKED, G3-04 gains R12 isolated-KVM split bounded evidence and R13 single-host ACME/public-reboot/external-HY2 sub-item evidence.

## 8. Status mapping and remaining boundaries

| Item | Status | Remaining |
|---|---|---|
| G2-02 Caddy admin off | CLOSED (isolated single-host scope) | None for the authority clause; scope is isolated single-host host-network, not split/external network |
| G2-05 public hs allowlist | CLOSED (isolated single-host scope) | Real 1.88.4 join, h1/h2 denials and embedded DERP peer traffic verified; not internet reachability |
| G2-09 per-service UID/mounts/TLS | CLOSED (isolated single-host scope) | None for the authority clause (no split-specific clause); split production host-network live run not done and remains tracked under G3-04/G3-06/#6/#1; R12 later adds isolated KVM split reboot/outage bounded evidence but not production host-network |
| G3-04 egress split/firewall | PARTIAL/BLOCKED | Split production host-network run (split overlay 443/DNS 53 narrow allowlist and clean split pending→register→active live run with firewall proof combined); the later [R9 record](r9-offline-images-firstboot-evidence.md) built production images offline by digest and completed isolated KVM/veth full split first-boot PASS to egress join phase1 `overlay_ready`, but did not combine egress active registration/firewall proof and is not host-network/systemd production acceptance; [R12](r12-split-reboot-evidence.md) adds isolated KVM two-guest split egress active+firewall combined/reboot/outage bounded PASS (not production host-network/systemd, no split external HY2/public proxy auth or split full deny matrix; R12 §5 findings 1/2/4 fixed in `d23d947`/`8ef0ad7` and 6 documented, finding 3 open, finding 5 optional/unchanged); real external network/host-firewall and digest-pinned unsigned release/digest boundaries; 24 h soak (G2-14/M6 non-M0.5 blocker), mobile app (8.5b mobile milestone) and IPv6 data forwarding (later release/hardware gate) are not #8.4 M0.5 clauses; native systemd socket activation and Jammy nftables 1.0.2 verifier are recorded by [R6](split-systemd-nft102-evidence.md) in isolated KVM, while full two-host clean split production host-network/systemd, Compose ordering and real network/reboot remain; the later [R11](r11-public-hy2-evidence.md) records single-host production firewall socket/nft/UID listener/public-port verification as a single-host supplement (split public ACME, ACME renewal, DNS redundancy/independent failure domain, overlay SOCKS/UDP relay, split VPS reboot/boot ordering, signed release and split production firewall remain open; [R13](r13-public-acme-evidence.md) later records single-host public ACME DNS-01, public TLS, external HY2 over public TLS and public VPS reboot firewall fail-closed/persistent evidence, still not split) |
| G3-06 Caddy+HY2 coexistence | PARTIAL/BLOCKED | Split production host-network/systemd, split external HY2/Caddy coexistence (split external coexistence remains unverified), split overlay-only SOCKS/traffic/metrics, split public ACME, ACME renewal, DNS redundancy/independent failure domain, overlay SOCKS/UDP relay, split VPS reboot/tmpfiles boot ordering and signed release remain open; [R12](r12-split-reboot-evidence.md) adds isolated KVM two-guest split reboot/outage bounded PASS with healthy control Caddy containers, egress HY2 pin staged/active and nft restored, but no split external HY2 client/Caddy coexistence test; single-host public HY2 acceptance is recorded by [R11](r11-public-hy2-evidence.md) (real external HY2 auth/egress, Caddy h1/h2 200, UDP 443 owned by egress-proxy/Hysteria UID 10002, Caddy no UDP/2019, Hysteria default-masquerade QUIC 404 design-layer caveat, internal CA only at R11/unsigned/single-host boundaries); [R13](r13-public-acme-evidence.md) later adds single-host production public ACME DNS-01, default-system-trust Caddy HTTPS/vhosts, external HY2 over public TLS on UDP 443 and public VPS reboot fail-closed/persistent evidence (single-host, R9 unsigned local images, one issuance/no renewal, DNS same VPS/no secondary NS; split external HY2/Caddy coexistence and split overlay-only SOCKS/traffic/metrics still lack evidence) |
| M0.5 #6 | PARTIAL/BLOCKED | Clean split production host-network/systemd remains OPEN (R8 stopped at `FB010`; R9 built the production images offline by digest and completed isolated KVM/veth full split first-boot PASS to `overlay_ready`, not host-network/systemd production acceptance and not combined with egress active/firewall proof; lock `status=isolated-r9-unsigned`, local builds; R12 adds isolated KVM two-guest split active+firewall/reboot/outage bounded PASS, still not production host-network/systemd, not split external HY2/full deny matrix and not split overlay-only SOCKS/traffic/metrics verification), not environment BLOCKED; `a55e2b3` supersedes the xcaddy prefetch boundary and `c67e78d` adds preflight `FB015`/`FB016` (passed in R9 under explicit guest prerequisites) with owned-guest/systemd full first boot still missing; public external HY2 is recorded single-host by [R11](r11-public-hy2-evidence.md) and public ACME DNS-01, public VPS reboot fail-closed/persistent and external HY2 over public TLS by [R13](r13-public-acme-evidence.md) (split public ACME, ACME renewal, DNS redundancy/independent failure domain, split production host-network/systemd, split external HY2/Caddy coexistence, overlay SOCKS/UDP relay, split VPS reboot/boot ordering and signed release remain open; R13 single-host/unsigned-local-image/one-issuance-no-renewal/DNS-same-VPS boundaries apply); public DERP, split public ACME/DNS and digest-pinned unsigned release digest cold start remain; native systemd socket activation and Jammy nftables 1.0.2 firewall verifier are recorded by [R6](split-systemd-nft102-evidence.md) in isolated KVM, while full two-host clean split, Compose ordering and real network/reboot remain |
| M0.5 #1 | PARTIAL (#1a) / OPEN (#1b) | R9 records offline production-image build and isolated KVM/veth full split first-boot PASS (real Caddy image UID 20001, control-plane UID 10001, `migrate` exit 0, egress join phase1 `overlay_ready`; not host-network/systemd production acceptance; lock `status=isolated-r9-unsigned`); [R12](r12-split-reboot-evidence.md) adds isolated KVM two-guest split active+firewall/reboot/outage bounded PASS (audit unchanged, no re-registration; not production host-network/systemd, no split external HY2/Caddy coexistence, no fresh registration under outage, R12 §5 findings 1/2/4 fixed in `d23d947`/`8ef0ad7` and 6 documented, finding 3 open, finding 5 optional/unchanged); still open: digest-pinned unsigned release empty-host image/digest cold start, owned-guest/systemd complete first boot (preflight `FB015`/`FB016` added by `c67e78d` and passed in R9; initramfs normalization is not a code exemption), full systemd stack deployment, Compose ordering across production reboot, clean split pending→register failure/retry, real network/reboot, non-simulated client profile application, split public HY2/Caddy coexistence, split public ACME, ACME renewal, DNS redundancy/independent failure domain and overlay SOCKS/UDP relay; single-host Caddy HTTPS `h1 h2` + HY2 UDP 443 coexistence has live evidence, [R11](r11-public-hy2-evidence.md) records single-host public external HY2 acceptance (unsigned variant, internal CA only at R11, single-host boundary) and [R13](r13-public-acme-evidence.md) records single-host public ACME DNS-01, public VPS reboot fail-closed/persistent and external HY2 over public TLS (single-host only, R9 unsigned local images, one issuance/no renewal, DNS same VPS/no secondary NS; split public ACME, ACME renewal, DNS redundancy and split production host-network/systemd remain open); the focused [R6 evidence](split-systemd-nft102-evidence.md) records native systemd socket activation and Jammy nftables 1.0.2 firewall verifier in isolated KVM; the R4/R5 [original containerboot evidence](m0.5-original-containerboot-evidence.md) eliminates the offline-equivalent `containerboot` wrapper gap at component level, but none is full host-network/split/external-network acceptance |
| M0.5 #8.4 / #8.6 | PARTIAL/BLOCKED | R9 isolated KVM/veth first-boot used the real Caddy image (healthy, read-only root, internal-CA TLS HTTP/1 management 404 + h2 ALPN) and reached egress join phase1 `overlay_ready`, but did not combine egress active/firewall proof and is not production host-network/systemd; [R12](r12-split-reboot-evidence.md) adds isolated KVM two-guest split active+firewall combined/reboot/outage bounded PASS with healthy control Caddy containers, egress HY2 pin staged/active and nft restored, but not production host-network/systemd, not split external HY2/Caddy coexistence, not split external HY2/public proxy auth or split full deny matrix; R8 stopped at `FB010`; split production host-network/systemd live run remains OPEN; single-host public HY2/public-port acceptance is recorded by [R11](r11-public-hy2-evidence.md) (internal CA only at R11, unsigned variant, single-host boundary; split public ACME, ACME renewal, DNS redundancy/independent failure domain, overlay SOCKS/UDP relay, split VPS reboot/boot ordering, signed release and split production firewall remain open); [R13](r13-public-acme-evidence.md) later adds single-host public ACME DNS-01, public TLS, external HY2 over public TLS and public VPS reboot firewall fail-closed/persistent evidence (single-host, R9 unsigned local images, one issuance/no renewal, DNS same VPS/no secondary NS; split public ACME, split production firewall/public proxy auth/full split deny matrix, split external HY2/SOCKS, ACME renewal, DNS redundancy/independent failure domain and signed release still lack evidence) |
| M0.5 #8.5a desktop / 8.5b mobile / G2-12 / G3-05 | PASS (8.5a desktop) / PARTIAL (8.5b mobile, G2-12, G3-05) | Desktop trace passes current public CI `50108850756` on `7574d3c` (13/13); `2117c8e` validator tolerance has no separate run id recorded here (superseded by later green runs through `de9e736` run `50380362030` success); mobile RFB decoder/JNI/NAPI/rfb.open-close/frame-sink/first-frame scripted-fixture+emulator evidence with shared vectors passes on Android API 35 x86_64 and HarmonyOS 6.1.1 API 24 x86_64 emulators (64x48 CRC `7e97d53d`, center `102030ff`, exact SetPixelFormat/SetEncodings bytes; [mobile RFB emulator evidence](mobile-rfb-emulator-evidence.md)), while the real host-agent guard/TightVNC mobile trace and real-device acceptance remain missing, so 8.5b/G2-12/G3-05 stay PARTIAL and #8.5 cannot close; release source-bundle/installer packaging is M6/non-M0.5 distribution work |
| M0.5 #8.7 | PARTIAL/BLOCKED | Windows suspend/resume-close subitem PASS via R10 real run ([R10 real evidence](windows-suspend-r10-real-evidence.md); G3-07 CLOSED, single Windows 11 user-mode Modern Standby boundary); [R10 selftest](windows-suspend-r10-selftest-evidence.md) non-suspend control PASS 16/16 retained; remaining: HAP release-tag runner/build environment BLOCKED and M6 non-M0.5 items; see [release checks](release-readiness-m0.5.md#release-checks-required-by-m05-87) |
| Later release gates | BLOCKED | Self-hosted 24 h soak (G2-14) and mandatory Windows HAP release-tag build lack runner evidence; G2-14 24 h soak, SBOM/provenance, optional nightly HAP/SBOM and release source-bundle/installer packaging are M6 release gates and non-M0.5 blockers; distinct from G3-09 wording |
| M1 | E1–E11 evidence recorded | Maintainer review/sign-off pending; unchanged |

Explicit boundaries for this run, not claimed as closed:

- Only isolated single-host Compose host-network was exercised; split production
  host-network was not run. A [separate isolated split run](m0.5-split-startup-evidence.md)
  verified registration and recovery but not the full split deny matrix; R12
  later records isolated KVM two-guest split active+firewall/reboot/outage
  bounded PASS ([R12 evidence](r12-split-reboot-evidence.md)), still not
  production host-network/systemd and not a split external HY2 or full deny
  matrix run.
- No external internet in this run: external DERP, public inbound HY2 and public
  DNS/ACME were not verified. The public side was simulated by an independent netns
  container on the same private `--internal` bridge, and HY2/GOST public targets
  used the synthetic fixture address `192.31.196.23`. The later
  [R11 evidence](r11-public-hy2-evidence.md) records single-host public HY2
  acceptance and [R13](r13-public-acme-evidence.md) records single-host public
  ACME DNS-01, public VPS reboot fail-closed/persistent and external HY2 over
  public TLS (single-host, R9 unsigned local images, one issuance/no renewal,
  DNS same VPS/no secondary NS; findings 1–4 subsequently fixed by task H `7a99b90` and hardened by `8ef0ad7`/`c2340fc`); R12 records
  isolated KVM split reboot/outage bounded PASS; external DERP, split public
  ACME, ACME renewal, DNS redundancy/independent failure domain, split
  production host-network/systemd, split external HY2/Caddy coexistence, overlay
  SOCKS/UDP relay, split VPS reboot/boot ordering and signed release remain
  open.
- This run used a root accept-loop in place of systemd socket activation. The
  later [R6 evidence](split-systemd-nft102-evidence.md) records native systemd
  socket activation and the Ubuntu Jammy nftables 1.0.2 firewall verifier in
  isolated KVM; full two-host clean split production host-network/systemd,
  Compose ordering and real network/reboot remain open (R12 adds isolated KVM
  split reboot/outage bounded PASS only).
- Real host external routing/firewall behavior and digest-pinned unsigned release
  image/digest cold start were not verified. IPv6 real data forwarding (later
  release/hardware gate), 24 h soak (G2-14/M6 non-M0.5 blocker) and real mobile
  apps (8.5b mobile milestone) were moved out of the #6/#8.4 remaining lists, not
  silently dropped. The later [R4/R5 record](m0.5-original-containerboot-evidence.md)
  verifies official pinned OCI inputs and the original `containerboot` component
  build/cold start/restart in isolated KVM, but not full host-network/systemd/
  split/external-network acceptance and not a digest-pinned unsigned release/digest
  cold start.
- Detailed result JSON evidence is retained locally outside the repository.
