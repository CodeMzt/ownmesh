# Architecture and requirements

English · [简体中文](../zh-CN/self-hosting/architecture-and-requirements.md)

This page states the target server architecture, the resources and network openings it needs,
and which of those requirements are verified by repository tests. Normative sources:
[design 10 §1, §4, §6](../design/10-deployment-and-operations.md),
[ADR-0004](../adr/0004-deployment-profiles.md), and
[ADR-0003](../adr/0003-runtime-configuration-and-trust.md).

## Host and tooling requirements

| Item | Requirement |
|---|---|
| Host | Linux x86_64 or arm64 VPS, Ubuntu 24.04 LTS or Debian 12+; public IPv4, no CGNAT; root or sudo |
| Capacity | Minimum 2 vCPU, 2 GB RAM, 20 GB SSD; recommended with egress 2 vCPU, 4 GB RAM, 40 GB SSD. Keep at least 20% free and copy backups off-host |
| Tooling | Python 3.12 (runs `meshctl`), curl, OpenSSL 3.x, Docker Engine 27+ and Compose v2.29+; `minisign` optional if OpenSSL verifies the checksum signature |
| Domain | Apex such as `example.test`; public `A`/`AAAA` for `mesh`, `hs`, and `egress`; DNS API or RFC 2136 credentials for wildcard DNS-01 (`*.<domain>`) |
| Public inbound | `80/tcp` and `443/tcp` TCP only for Caddy; `443/udp` for Hysteria 2 (only with egress); optional `3478/udp` STUN for embedded DERP. No management, control, metrics, or registry port is public |
| Outbound | HTTPS for image pulls and ACME, DNS, NTP. No cloud provider API, Kubernetes, external database, mail server, or GitHub account is required at runtime |
| State filesystem | Local filesystem, absolute paths, no symlinks; NFS/SMB is unsupported |

The current repository environment has no Docker daemon and no Linux firewall, so none of the
container, listener, or ownership requirements below has been executed end to end. They are
rendered and asserted by tests only. Treat every "verified" item as **unit/render-level
evidence**, not runtime evidence.

## Public DNS and overlay names

| Name | Public DNS | Overlay resolution | Notes |
|---|---|---|---|
| `mesh.<domain>` | `A`/`AAAA` to the control host | Normal public resolution | `/sub/*`, `/usage/*`, `GET /api/v1/well-known/mesh`, exact `GET /api/v1/bootstrap/<32 lowercase hex>`; everything else 404 |
| `hs.<domain>` | `A`/`AAAA` to the control host | Normal public resolution | Rendered Headscale node-control/Noise/DERP allowlist only; no management gRPC/API/metrics/debug/swagger routes |
| `egress.<domain>` | `A`/`AAAA` to the egress public address | Normal public resolution | Hysteria 2 server name and certificate SAN; needed for HY2, optional for SOCKS5-only use |
| `admin.<domain>` | **None** | Signed profile DNS rule to the control node's adopted overlay address | A public record is a security defect |
| `internal.<domain>` | **None** | Signed profile DNS rule to the control node's adopted overlay address; managed hosts get a scoped resolver entry at enrollment | Used by egress nodes in split mode and by managed hosts for host-policy |
| `*.<magic_dns_suffix>` (`*.mesh.internal`) | None | Headscale MagicDNS | Device names, never the admin endpoint |

No wildcard public `A`/`AAAA` records; `AAAA` records, when present, must be reachable end to
end. Apex-level infrastructure addresses are **never configured**: Headscale assigns them and
the control plane adopts them after each node joins. `overlay.ipv4_cidr` must be `/16`–`/24`
inside `100.64.0.0/10` (default `100.64.0.0/16`) and `overlay.ipv6_cidr` `/48`–`/64` inside
`fd7a:115c:a1e0::/48` (default and required; arbitrary ULA prefixes such as `fd00:64::/48` are
rejected).

## Target service topology (single-host)

| Service | Image | Listeners | Notes |
|---|---|---|---|
| `caddy` | `ownmesh/caddy` | Public `:80/tcp`, `:443/tcp`; `admin off`; explicit `protocols h1 h2` | Only public TLS terminator; proxies `mesh`/`admin`/`internal` vhosts to `/run/ownmesh/control/app.sock`, `hs.<domain>` to `127.0.0.1:8080` |
| `headscale` | Pinned upstream Headscale | Loopback `127.0.0.1:8080` HTTP API/DERP, operator-private or disabled `127.0.0.1:50443` gRPC, optional `3478/udp` STUN | Single authoritative address allocator; sequential allocation |
| `control-plane` | `ownmesh/control-plane` | `/run/ownmesh/control/app.sock`, loopback `127.0.0.1:8002` (egress auth), loopback `127.0.0.1:8003` (ops/health/metrics) | No Caddy-facing TCP port; single replica (SQLite) |
| `migrate` | `ownmesh/control-plane` (one-shot) | None | Schema migration before services |
| `egress-proxy` (Compose profile `egress`) | `ownmesh/egress` (proxy entrypoint) | Public wildcard `0.0.0.0:443/udp` (HY2); adopted overlay address `:21080/tcp`, `:21100-21199/udp`; loopback stats `127.0.0.1:21090/tcp` and `127.0.0.1:21091/tcp`; UDS clients | No tokens or control credentials; no writable state volume |
| `egress-ctl` (Compose profile `egress`) | `ownmesh/egress` (ctl entrypoint) | Adopted overlay address `:9100/tcp` HTTPS (`/traffic`, `/metrics`, `/healthz`); UDS provider `auth.sock`, `gost-auth.sock`, optional `proxy-stats.sock`; client of `proxy/control.sock` | Only holder of egress service/metrics tokens; writable `egress-state` and `egress-tls` |
| `overlay-client` | Pinned Tailscale client or native client | No public listeners; host network, `/dev/net/tun`, `NET_ADMIN` | Config-managed; persistent state; no compiled identity |

Split profile: the control node runs `headscale`, `migrate`, `control-plane`, `overlay-client`,
`caddy`; the egress node runs `overlay-client`, `egress-proxy`, `egress-ctl`. Control starts
with `egress.phase=pending` and no egress metrics URL/pin until `egress-ctl` registers.

## Identity, UID/GID, directory and mount matrix

| Service | UID:GID (+ group) | PID/state expectations |
|---|---|---|
| `control-plane` | `10001:10001` | Read-only rootfs; mounts only its immutable roots, `auth-secrets` rw, `control-data` rw, socket dir rw, non-secret config ro |
| `caddy` | `20001:20001` + `ownmesh-http` | Mounts only its DNS secret and the socket dir; no Docker socket |
| `headscale` | `20002:20002` | Config/keys `20002:20002`; `headscale-data` rw |
| `egress-proxy` | `10002:10002` + `ownmesh-egress` | Mounts config, `egress-tls/hy2` ro, stats secret, shared runtime dir; no tokens, no writable state |
| `egress-ctl` | `10003:10003` + `ownmesh-egress` | Mounts egress service/metrics tokens ro, `egress-state` rw, `egress-tls` rw, config ro, shared runtime dir rw |
| `overlay-client` | `20003:20003` | `overlay-state` rw, generated join config ro |

| Path | Mode / owner | Purpose |
|---|---|---|
| `/run/ownmesh/control` | `0750` `10001:ownmesh-http` | Shared socket dir; `app.sock` `0660`, only control-plane and Caddy mount it |
| `/run/ownmesh/egress` | `0750` `10003:ownmesh-egress` | Egress runtime dir; `auth.sock`, `gost-auth.sock`, optional `proxy-stats.sock` `0660` (peer UID 10002 only) |
| `/run/ownmesh/egress/proxy` | `0750` `10002:ownmesh-egress` | Created by bootstrap/host prep only; proxy creates/rebinds `control.sock` `0660` (peer UID 10003 only); ctl traverses through the group |
| `/var/lib/ownmesh/egress-tls` (host `<state_root>/egress-tls`) | `0750` `10003:ownmesh-egress` | `hy2/` cert `0644` + key `0440` group-readable by proxy; `metrics/` dir `0700` `10003:10003`, key `0400` ctl-only |
| `<state_root>/secrets` | `0700`, files `0400`, per-service ownership | Immutable roots: `master.key`, `signing/*`, `ops.token`, tokens, `headscale.api_key`, `caddy/acme-dns.env` (`20001:20001`), `overlay/control_url` (`20003:20003`) |
| `<state_root>/volumes/auth-secrets` | `0700`, files `0400`, `10001:10001` | Writable `admin.verifier`, optional `admin.totp` |
| `/etc/ownmesh` (host-side only) | `0400` | Backup signing key and `backup-encryption.key`; never mounted into the control-plane API |

The immutable roots and runtime directory modes are asserted by `meshctl` tests; POSIX
ownership/modes were not verified on a Linux host under real UIDs. On Windows/non-root test
paths, modes and chown are best-effort and reported as limitations by `meshctl bootstrap`.

## Listener and exposure matrix

| Listener | Exposure | Service | Required |
|---|---|---|---|
| `80/tcp`, `443/tcp` | Public | Caddy (`h1 h2` only, no HTTP/3, no UDP 443) | Yes |
| `3478/udp` | Public | Headscale STUN | Optional (embedded DERP) |
| `443/udp` | Public wildcard, default `0.0.0.0:443/udp` | `egress-proxy` Hysteria 2 | Only with egress |
| `21080/tcp`, `21100-21199/udp` | Overlay only (adopted overlay address) | `egress-proxy` GOST SOCKS5 / UDP relay | Only with egress |
| `9100/tcp` | Overlay only (adopted overlay address) | `egress-ctl` HTTPS `/traffic`, `/metrics`, `/healthz` (Bearer metrics token, P-256 pin) | Only with egress |
| `127.0.0.1:21090/tcp`, `127.0.0.1:21091/tcp` | Loopback only | `egress-proxy` HY2 trafficStats and GOST API/metrics with independent secrets | Only with egress |
| `127.0.0.1:8080` | Loopback only | Headscale HTTP API/DERP | Yes |
| `127.0.0.1:50443` | Loopback, operator-private or disabled | Headscale gRPC | No |
| `127.0.0.1:8002` | Loopback only | control-plane egress auth (bearer service token only) | Yes |
| `127.0.0.1:8003` | Loopback only | control-plane ops/health/readiness/metrics/freeze/join-tokens (`ops.token`) | Yes |
| `127.0.0.1:2019` | **Not present** | Caddy `admin off` | — |
| `/run/ownmesh/control/app.sock`, egress UDS sockets | Local UDS only | Control-plane and egress split | Yes / with egress |
| `22380/tcp` | Overlay only | Managed-host `host-agent` SSH endpoint | With managed hosts |
| `5900/tcp` or Unix socket | Loopback / agent identity only | Raw VNC on managed hosts | With remote desktop |

Publicly forbidden: VNC ports (`5900`, `5901`), databases, metrics ports, control/ops
listeners, and host gates. Inbound `22/tcp` SSH should be key-only and source-restricted.

## Egress firewall model (target)

Host firewall or cgroup-v2/eBPF socket rules keyed to the real UIDs are mandatory:

- `egress-proxy` (UID 10002): public Internet destinations only. It **denies** loopback,
  RFC1918 private, link-local, CGNAT/overlay, multicast, metadata (`169.254.169.254`,
  `169.254.0.0/16`), host-local destinations, and SMTP ports `25/465/587`. There is no
  loopback allow in the proxy chain; its only route to `egress-ctl` is local UDS.
- `egress-ctl` (UID 10003): allows configured DNS resolver UDP/TCP 53, loopback
  `127.0.0.1:21090`/`21091`, and either loopback `127.0.0.1:8002`/`[::1]:8002` (single-host)
  or overlay `internal.<domain>` TCP 443 (split); everything else denied. UDS only for local
  auth/stats/reload sockets.

`meshctl config render` produces `egress/firewall-matrix.json` and `egress/firewall.nft`;
`egress-ctl --print-firewall-plan nft|iptables` renders a plan without installing it. Installing
and enforcing these rules (and failing startup when rules are missing) is **not verified** and
remains an M0.5 gate; neither service can currently inspect the host ruleset itself. Never add
loopback/private/overlay exceptions to "fix" egress; private targets failing is by design.

## Verification status of this page

| Claim | Evidence today |
|---|---|
| Config schema/prefix/origin/port/path checks | `meshctl config validate` tests; example config validates with warnings |
| Compose host-network/no-ports/UID/mount/socket invariants | `meshctl` tests parse and assert the generated YAML; `docker compose config --quiet` is skipped with `CFG090` when Docker is absent |
| Caddy `admin off`, `protocols h1 h2`, no UDP 443, allowlists | Rendered JSON self-checks in `meshctl`; real `caddy validate`/ACME with the pinned DNS module not run |
| Real UID/GID sockets, `SO_PEERCRED` across 10002/10003, nftables/iptables enforcement | **Not run** — needs a Linux host with Docker and the real binaries |
| Real Headscale/Tailscale join, DERP, HY2/GOST proxies | **Not run** — control plane uses a fake Headscale adapter; egress image is a stub |
