# Egress host-network TLS/renewal evidence

**Scope: isolated Linux host-network acceptance for M0.5 #6 / G2-09 / G3-04.**
This record adds the live host-network egress/TLS lifecycle run and the
locator/host-network acceptance fixes from public commit `de6b63c`. It does not
promote M0.5: the gate remains OPEN. At the time of this egress/TLS run #6, #8.4,
G2-09 and G3-04 were PARTIAL/BLOCKED for the specific gaps listed below; the
follow-up `bd83d34` security-matrix run later closed G2-09 for isolated single-host
scope while #6/#8.4/G3-04 remain PARTIAL/BLOCKED. The later
[R12 split reboot evidence](r12-split-reboot-evidence.md) records isolated KVM
two-guest split active+firewall/reboot/outage bounded PASS, but does not change
this single-host run's scope or those statuses. No machine names or local
paths are recorded here.

## 1. Environment and isolation boundary

The run used one disposable isolated Linux host. The outer privileged container
was attached only to a private `--internal` Docker bridge, with no external
network, no host-port publishing and no real user data. A nested Docker daemon
inside it rebuilt the control-plane and egress images from the current source
snapshot at public commit `4bc7240` (the fixes in `de6b63c` were made after and
for this live acceptance). Inside the isolated host:

| Component | Recorded version / configuration |
|---|---|
| Compose | 5.8.1, `network_mode: host` for the host-network services |
| Kernel | `6.8.0-149-generic` |
| nftables | 1.0.6 from a cached image |
| Headscale | 0.27.0 |
| Caddy | 2.10.2 |
| Tailscale | real client joined and adopted |
| Service identities | production egress-proxy UID `10002`, egress-ctl UID `10003`, GID `21002` |
| Container hardening | read-only rootfs, `cap_drop: ALL`, `no-new-privileges` |
| Socket activation | root accept-loop simulating systemd socket activation in this run, actually executing `egress-ctl --attest-firewall` and `nft -f`; the later [R6 evidence](split-systemd-nft102-evidence.md) records native systemd socket activation in isolated KVM |
| Materialized artifacts | internal CA / TLS pairs bootstrapped; complete nft plan rendered and installed |

This run's root accept-loop simulated systemd socket activation; it was **not** a real
systemd startup/restart test. The default host nftables 1.0.2 was not retested
in this run; the run used nftables 1.0.6. The private internal bridge has no
external network path, so public external HY2, public DNS/ACME and real external
network paths were not exercised in this run; the later
[R11 public HY2 evidence](r11-public-hy2-evidence.md) records single-host public
external HY2 acceptance (R11 used internal CA only; overlay SOCKS/UDP relay,
split production, split public ACME, ACME renewal, DNS redundancy/independent
failure domain, split VPS reboot/boot ordering and signed-release boundaries
remain), and [R13](r13-public-acme-evidence.md) later records single-host public
ACME DNS-01, public VPS reboot fail-closed/persistent and external HY2 over
public TLS (single-host only, R9 unsigned local images, one issuance/no renewal
test, DNS same VPS/no secondary NS/shared failure domain, external HY2 Linux
hysteria 2.x only/no UDP probes beyond 443; split public ACME, split production
host-network/systemd, split external HY2/SOCKS, ACME renewal, DNS
redundancy/independent failure domain and signed release remain open; findings
1–4 subsequently fixed by task H `7a99b90` and hardened by `8ef0ad7`/`c2340fc`). The later
[R6 split systemd/nftables 1.0.2 verifier evidence](split-systemd-nft102-evidence.md)
records native systemd socket activation and the Ubuntu Jammy nftables 1.0.2
firewall verifier in an isolated KVM guest, replacing this run's accept-loop and
nftables-1.0.6 boundaries at that focused verifier scope; full two-host clean
split deployment, Compose ordering, real network/reboot, full systemd stack
deployment and external-network gaps remain open. R12 later records isolated
KVM two-guest split active+firewall/reboot/outage bounded PASS
([R12 evidence](r12-split-reboot-evidence.md)); it is not production
host-network/systemd and does not exercise split external HY2/Caddy coexistence.

## 2. Recorded host-network pass checks

- bootstrap internal CA and TLS pairs; Headscale, migrate, control-plane and
  Caddy healthy; Caddy CA and Headscale virtual host configured.
- infra enroll/adopt; one-time join token issued via the ops API; complete nft
  plan rendered and installed; host firewall verifier attested.
- verifier socket owned by `root:egress-gid` mode `0660`; runtime sockets owned
  by UID `10002`/`10003` with `egress-gid` mode `0660`.
- egress-ctl active registration and initial HY2 pin staging; egress-proxy
  supervising HY2/GOST children with the old HY2 pair active.
- metrics TLS pin matched on the overlay listener with HTTP 401/200 checks.
- UID other than `10003` rejected on proxy `control.sock`; UID other than
  `10002` closed on ctl `auth.sock` (real UDS peer-UID rejection).
- host-network containers ran with production UIDs `10002`/`10003`, read-only
  rootfs, `cap_drop: ALL` and `no-new-privileges`.

## 3. Live TLS renewal smoke

`tools/smoke_egress_renewal.py` was run with explicit opt-in
`OWNMESH_SMOKE_RENEWAL=1` and exited 0. Fixed PASS lines:

```text
PASS egress renewal pre-switch old+new pins coexist and old pair remains live
PASS egress renewal proxy reloaded real children and retired old pin after switch
PASS egress renewal metrics same-key pin preserved and TLS reloaded
PASS egress renewal lifecycle complete: subscription_rev 9 -> 10
```

The run exercised staging, real child reload, old-pair liveness before switch,
retirement of the old pin after switch, same-key metrics certificate re-sign
with pin preservation and TLS reload, and monotonic subscription revision
advance.

A separate extended live failure drill stopped the proxy and injected a reload
failure:

```text
FAIL-DRILL PASS failed reload restored old pair, compensated/retired candidate, old pin active, fresh retry staged
```

This rollback drill is a live extended exercise, not an automatic step of the
smoke script.

## 4. Product and tool fixes from this round (`de6b63c`)

- **Firewall verifier equivalence only:** on Linux `6.8.0-149-generic` with
  nftables 1.0.6, real `nft` output printed the final interval of constant sets
  as an explicit range (`224.0.0.0-255.255.255.255` and
  `ff00::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff`) instead of the merged prefix
  emitted in the canonical plan. `--attest-firewall` failed
  `canonicalNFT`. `services/egress-agent/internal/firewall/verify.go` now
  normalizes only these two exact equivalent spellings to `224.0.0.0/3` and
  `ff00::/8`. Added the captured kernel fixture
  `services/egress-agent/internal/firewall/testdata/nft-1.0.6-interval-single-host.nft`
  and `TestFirewallKernelIntervalListing`: the equivalent output is accepted
  and any rule drift (action, UID or range end) is rejected.
- **Renewal smoke certificate time:** re-signed certificates truncate the
  issue time to whole seconds so the certificate matches X.509 `notAfter`
  exactly.
- **Renewal smoke subscription revision:** the baseline/pre-switch checks now
  use a monotonic interval rather than one exact global revision, because
  independent control-plane updates (for example traffic health) may bump the
  global `subscription_rev`; loss of a previously persisted revision is still
  rejected.
- **Tool contract regressions:** added
  `tools/tests/test_smoke_runtime_contract.py` (7 tests) covering the locator
  helper stdin handling and host-config shadow export, and extended
  `tools/tests/test_smoke_egress_renewal.py` (12 tests total in that suite).
- **Verification:** egress-agent `go vet ./...` and `go test ./... -count=1`
  passed; tools full tests 143 passed and ruff passed.

## 5. Locator acceptance fixes in the same commit

The same commit fixes the live locator smoke:
`tools/smoke_locator.py` helper containers now pass `-i` so stdin stays open
instead of hitting EOF/`invalid_payload`. `tools/smoke_compose.py` exports a
one-time disposable `work/host-config` shadow readable by the non-root host for
Compose/YAML reads after bootstrap hardens the original config tree; the
prepared state permissions are not weakened. The live isolated locator result
is recorded in [m0.5-exit.md](m0.5-exit.md) #8.1 and
[m0.5-evidence-index.md](m0.5-evidence-index.md).

## 6. Remaining gaps (not claimed)

- This run used a root accept-loop in place of systemd socket activation. The
  later [R6 evidence](split-systemd-nft102-evidence.md) records native systemd
  socket activation and the Jammy nftables 1.0.2 verifier in isolated KVM; full
  two-host clean split production deployment and Compose ordering remain open.
- No public external network path: public external HY2 auth, public DNS/ACME
  and real external reachability were unverified in this run; only the private
  `--internal` bridge was present. The later
  [R11 evidence](r11-public-hy2-evidence.md) records single-host public HY2
  acceptance and [R13](r13-public-acme-evidence.md) records single-host public
  ACME DNS-01, public VPS reboot fail-closed/persistent and external HY2 over
  public TLS (single-host, R9 unsigned local images, one issuance/no renewal,
  DNS same VPS/no secondary NS; findings 1–4 subsequently fixed by task H `7a99b90` and hardened by `8ef0ad7`/`c2340fc`); R12 later records
  isolated KVM two-guest split active+firewall/reboot/outage bounded PASS; split
  public ACME, ACME renewal, DNS redundancy/independent failure domain, split
  production host-network/systemd, split external HY2/Caddy coexistence, overlay
  SOCKS/UDP relay, split VPS reboot/boot ordering and signed release remain
  open.
- This run used nftables 1.0.6. The later R6 isolated KVM run exercises Ubuntu
  Jammy nftables/libnftables1 `1.0.2-1ubuntu3.1` with native `nftables.service`
  and the same explicit-range equivalence normalization; it is a focused verifier
  supplement, not full deployment evidence.
- No split production host-network run; only the single-host host-network
  environment was exercised in this run (R12 later records isolated KVM
  two-guest split active+firewall/reboot/outage bounded PASS, not production
  host-network/systemd, not split external HY2/public proxy auth or split full
  deny matrix; R12 §5 findings 1/2/4 fixed in `d23d947`/`8ef0ad7` and 6 documented, finding 3 open, finding 5 optional/unchanged).
- Complete proxy destination deny matrix (loopback/private/control
  8002/8003/overlay/metadata/link-local/CGNAT/multicast), narrow ctl allowlist,
  `gost-auth.sock` peer-UID, cross-secret isolation and backup signing key not
  in the API process in this real run are not recorded.
- G2-02 (Caddy admin read/write/load/stop denied from actual host-network
  Headscale/egress containers with independent health), G2-05 (public `hs`
  full 404 denylist and real pinned client join/DERP) and G3-06 (host-network
  `ss`/process UDP 443 ownership, Caddy HTTPS `h1 h2` + public HY2 coexistence,
  external HY2 auth, overlay-only SOCKS/traffic/metrics in single/split) were
  unclosed by this run; the later security-matrix run closed G2-02 and G2-09 for
  isolated single-host scope (and G2-05 subsequently closed for isolated single-host scope with the Tailscale 1.88.4 relay rerun; external internet DERP/STUN remain open), while G3-04/G3-06 remain partial.
- The failure rollback drill was run manually as an extended live exercise, not
  as an automated smoke step.

Follow-up live isolated single-host host-network security-matrix evidence on
`bd83d34` (G2-02, G2-05, G2-09, G3-04, G3-06) is recorded in
[host-network-security-evidence.md](host-network-security-evidence.md). It closes
G2-02, G2-05 and G2-09 for the isolated single-host scope (G2-05 with the Tailscale 1.88.4 relay rerun; external internet DERP/STUN remain open), while G3-04 and G3-06
remain PARTIAL/BLOCKED for split production host-network and remaining split
public ACME/ACME renewal/DNS redundancy/overlay-SOCKS/split-reboot/signed-release
boundaries; the later
[R11 evidence](r11-public-hy2-evidence.md) records single-host public HY2
acceptance (R11 internal CA only; split public ACME, ACME renewal, DNS
redundancy/independent failure domain, split production, overlay SOCKS/UDP
relay, split VPS reboot/boot ordering and signed release remain open), and
[R13](r13-public-acme-evidence.md) records single-host public ACME DNS-01,
public VPS reboot fail-closed/persistent and external HY2 over public TLS
(single-host, R9 unsigned local images, one issuance/no renewal, DNS same
VPS/no secondary NS); M0.5 #6 stays PARTIAL/BLOCKED
and the M0.5 gate remains OPEN.
The later [R6 split systemd/nftables 1.0.2 verifier evidence](split-systemd-nft102-evidence.md)
supplements the native systemd socket activation and Jammy nftables 1.0.2
verifier boundaries in isolated KVM; full two-host clean split production
deployment, Compose ordering, real network/reboot and external-network gaps
remain open; R12 adds isolated KVM split reboot/outage bounded PASS, still not
production host-network/systemd. The earlier gaps listed above remain the scope limits of this
egress/TLS run.

R11 subsequently records a single-host public cloud VPS acceptance PASS on fixed
R9 digests ([R11 public HY2 evidence](r11-public-hy2-evidence.md)): real external
HY2 authentication/egress, wrong/revoked credential denial, Caddy h1/h2, external
port probes, systemd firewall socket + nft, production UIDs and Caddy/egress-proxy
restart retest. R11 keeps the point-in-time boundaries internal CA only (no
ACME in R11), unsigned local build, no VPS reboot/tmpfiles boot ordering, no
external Tailscale/DERP/STUN, overlay SOCKS/GOST unverified from an overlay
client, wildcard admin/internal DNS records not removed and single-host only;
#6/#8.4/#8.6 and G3-06 remain PARTIAL/BLOCKED. R12 subsequently records isolated
KVM two-guest split active+firewall/reboot/outage PASS (bounded) on `ce79a32d`
with audit unchanged and no re-registration, but not production
host-network/systemd, not split external HY2/Caddy coexistence and with findings
1–6 status: 1/2/4 fixed in `d23d947`/`8ef0ad7` and 6 documented, 3 open, 5 optional/unchanged. R13 subsequently records single-host public ACME DNS-01 (Let's
Encrypt production wildcard for `*.om.maziteng.cn`, Knot 3.3.4 same VPS with
TSIG signed-TXT-only `_acme-challenge` ACL, recursion REFUSED/AXFR failing,
`admin`/`internal` not published), default-system-trust public TLS/vhosts,
external HY2 over public TLS and public VPS reboot #1 fail-closed/#2 persistent
(65 s, 6/6 healthy, 0 failed units, same certificate serial, same
`registered_at`, 10 audit entries). R13 boundaries: single-host only; split
profile public ACME untested; R9 unsigned local images via one-time loopback
registry (not GHCR/signed release); one production issuance/no renewal test; DNS
same VPS/no secondary NS/shared failure domain; external HY2 client Linux
hysteria 2.x only/no UDP probes beyond 443; deployment remains running; findings
1–4 subsequently fixed by task H `7a99b90` and hardened by task I `8ef0ad7`/`c2340fc` (live re-verification pending), re-confirmed R11 defects 1/2/3/5
handled by task F `c34ada3`. Split public ACME, ACME renewal, DNS
redundancy/independent failure domain, split production host-network/systemd,
split external HY2/Caddy coexistence, overlay SOCKS/UDP relay, split VPS
reboot/boot ordering and signed release remain open; #6/#8.4/#8.6 and G3-06
stay PARTIAL/BLOCKED.
