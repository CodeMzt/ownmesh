# OwnMesh egress per-UID firewall reference plans

These files are **generated reference renderings** from
`deploy/egress-ctl.example.toml` (single-host, DNS resolver `1.1.1.1:53`):

```
cd services/egress-agent
go run ./cmd/egress-ctl --config deploy/egress-ctl.example.toml \
  --print-firewall-plan nft --dns-resolver 1.1.1.1:53 > firewall/nftables-single-host.conf
go run ./cmd/egress-ctl --config deploy/egress-ctl.example.toml \
  --print-firewall-plan iptables --dns-resolver 1.1.1.1:53 > firewall/iptables-single-host.sh
```

`internal/firewall` tests compare the committed files with a fresh rendering
and assert rule ordering/scope. Split deployments are produced from the split
ctl config (for example `profile = "split"`, `control.base_url =
"https://internal.<domain>"`) with `--dns-resolver <resolver>:53`; in split mode
the ctl chain allows overlay TCP 443 inside the adopted overlay prefixes
instead of loopback `8002`.

## Matrix enforced by the generator

* **egress-proxy (UID 10002)** — `egress_proxy_out` / `OWNMESH-PROXY-OUT`:
  1. drop IPv4 `0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
     169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24,
     192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24,
     203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4`;
  2. drop IPv6 `::/128, ::1/128, ::ffff:0:0/96, 64:ff9b::/96, 64:ff9b:1::/48,
     100::/64, 2001:db8::/32, fc00::/7, fe80::/10, ff00::/8`;
  3. drop TCP and UDP destination ports `25, 465, 587` (configurable
     `blocked_ports`);
  4. accept everything else (public Internet only).
  There is **no loopback exception**: `egress-proxy` reaches `egress-ctl` only
  over Unix sockets and never connects to `127.0.0.1` stats APIs.
* **egress-ctl (UID 10003)** — `egress_ctl_out` / `OWNMESH-CTL-OUT`:
  1. configured DNS resolver(s), UDP+TCP port 53 only;
  2. `127.0.0.1` TCP ports `21090` (HY2 trafficStats) and `21091` (GOST
     metrics) — the only loopback ports allowed;
  3. single-host: loopback TCP `8002` on `127.0.0.1` and `::1`; split:
     TCP 443 inside the adopted overlay prefixes (no `8002` rule);
  4. default drop for everything else (all other loopback, private, public,
     metadata, multicast).

## Not verified here

The generator and tests were executed on Windows; no `nft`, `iptables`,
Linux UID 10002/10003 processes or kernel netfilter were available. Do **not**
treat these files as evidence of enforcement. M0.5 on Linux must install the
plan, assert rejection of loopback/RFC1918/link-local/CGNAT-overlay/metadata/
multicast/host-local/SMTP ports for proxy TCP+UDP and of all ctl destinations
outside its allowlist, and confirm `HY2` public auth, registration and TLS
renewal keep working under the real UIDs. `nft`/`iptables` syntax was written
against the documented rule syntax but has not been parsed by the real tools
either.
