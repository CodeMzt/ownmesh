# Host-network security matrix evidence (isolated single host)

**Scope: isolated single-host Compose host-network live acceptance for G2-02,
G2-05, G2-09, G3-04 and G3-06.** This record adds the live security-matrix run on
public baseline `bd83d34` (no repository source changes during the run). It does
not promote M0.5: the gate remains OPEN. G2-02 and G2-09 are marked CLOSED for
this isolated single-host scope; G2-05, G3-04 and G3-06 remain PARTIAL/BLOCKED
for the gaps in §8. M1 is unchanged. No machine names, local paths or task/agent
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
| Socket activation | root accept-loop simulating systemd socket activation (not real systemd startup/restart) |
| Evidence retention | parsed result JSON retained locally outside the repository |

Because there is no external network, public inbound HY2, public DNS/ACME and
external internet DERP were not verified. The public-side client was an
independent bridge-netns container, not an external internet host.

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

Boundary: only the Headscale embedded DERP through Caddy `/derp` was exercised;
with no external network, an external internet DERP was not verified. The cached
Tailscale client is 1.88.1 while `contracts/version.json` records 1.88.4, so the
version drift remains recorded and the client is not the contract-pinned
version. G2-05 therefore stays PARTIAL/BLOCKED for the contract-pinned client
join/use and external internet DERP.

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
internet. Split Caddy+HY2 topology and real external HY2/ACME/DERP remain
unverified; G3-06 stays PARTIAL/BLOCKED for split and external-network closure.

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
production host-network (including the split overlay 443/DNS 53 narrow allowlist
and clean split pending→register→active live run) and real external network
boundaries remain unverified; G3-04 stays PARTIAL/BLOCKED for those clauses.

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
tracked under G3-04/G3-06 and M0.5 #6/#1, not as a G2-09 gap.

## 7. Final CI baseline

Public baseline `bd83d34` is pushed. Public CI run `50087291693` completed
**13/13 all jobs successful**. Earlier public baselines also completed 13/13:
run `50075497044` on `4bc7240` and run `50071404176` on `2342551`. The run for
`de6b63c` was cancelled because a desktop job external step was stuck; it is not
claimed as passing, and the subsequent `bd83d34` run is all green.

## 8. Status mapping and remaining boundaries

| Item | Status | Remaining |
|---|---|---|
| G2-02 Caddy admin off | CLOSED (isolated single-host scope) | None for the authority clause; scope is isolated single-host host-network, not split/external network |
| G2-05 public hs allowlist | PARTIAL/BLOCKED | Contract-pinned Tailscale version (cached 1.88.1 vs contract 1.88.4) and real external internet DERP over a real external network; public 404 denylist and embedded DERP verified |
| G2-09 per-service UID/mounts/TLS | CLOSED (isolated single-host scope) | None for the authority clause (no split-specific clause); split production host-network live run not done and remains tracked under G3-04/G3-06/#6/#1 |
| G3-04 egress split/firewall | PARTIAL/BLOCKED | Split production host-network run (split overlay 443/DNS 53 narrow allowlist and clean split pending→register→active live run); real external network/systemd/host-firewall/IPv6 data-forwarding/24 h soak/mobile/pinned-release-digest boundaries |
| G3-06 Caddy+HY2 coexistence | PARTIAL/BLOCKED | Split deploy and real external network/ACME/DERP (public inbound HY2 over real external network) |
| M0.5 #6 | PARTIAL/BLOCKED | Clean split fresh host-network/systemd, real external network/DERP/ACME, pinned release digest cold start, real systemd startup/restart and remaining clean-host environment boundaries |
| M0.5 #1 | PARTIAL/BLOCKED | Clean split fresh-machine pending→register→active/restart retry, pinned release empty-host image, real systemd, non-simulated client profile application and real external public HY2; single-host Caddy HTTPS `h1 h2` + HY2 UDP 443 coexistence now has live evidence |
| M0.5 #8.4 / #8.6 | PARTIAL/BLOCKED | Only split live run and real external network boundaries remain as listed for G3-04/G3-06 |
| M0.5 #8.5 / G2-12 / G3-05 | PARTIAL/BLOCKED | Mobile decoder/first-frame evidence remains BLOCKED (desktop trace passed in CI); release source-bundle/installer packaging remains |
| M0.5 #8.7 | PARTIAL/BLOCKED | Real Windows suspend/resume-close runtime remains BLOCKED; consolidated release-check records incomplete |
| G2-14 / G3-09 | BLOCKED | Self-hosted 24 h soak runner/VM and self-hosted Windows HAP tag runner evidence remain missing |
| M1 | E1–E11 evidence recorded | Maintainer review/sign-off pending; unchanged |

Explicit boundaries for this run, not claimed as closed:

- Only isolated single-host Compose host-network was exercised; split production
  host-network was not run. Split overlay 443/DNS 53 narrow allowlist and clean
  split pending→register→active live run are still missing.
- No external internet: external DERP, public inbound HY2 and public DNS/ACME
  were not verified. The public side was simulated by an independent netns
  container on the same private `--internal` bridge, and HY2/GOST public targets
  used the synthetic fixture address `192.31.196.23`.
- The root accept-loop simulates systemd socket activation; it is not a real
  systemd startup/restart test.
- Real host external routing/firewall behavior, real IPv6 data forwarding, 24 h
  soak, real mobile apps and cold start from pinned release image digests were
  not verified.
- Detailed result JSON evidence is retained locally outside the repository.
