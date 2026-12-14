# Egress image (skeleton) — adding pinned Hysteria 2 and GOST binaries

The egress image is a **stub**: `hysteria` and `gost` binaries are not vendored in this
repository, so the image builds only placeholder entrypoints that exit `70` with a clear
message. This is intentional and must not be mistaken for a working egress runtime.

Pinned upstream versions (`contracts/version.json`):

| Component | Version / tag | Runs in | Role |
|---|---|---|---|
| Hysteria 2 | `app/v2.14.0` (2.14.0) | `egress-proxy` (UID 10002) | Public wildcard UDP listener (default `0.0.0.0:443/udp`) with local auth over `/run/ownmesh/egress/auth.sock`; trafficStats on loopback `127.0.0.1:21090/tcp` |
| GOST | `v3.3.3` | `egress-proxy` (UID 10002) | SOCKS5 + UDP relay bound to the adopted overlay address; API/metrics on loopback `127.0.0.1:21091/tcp`; auth over `/run/ownmesh/egress/gost-auth.sock` |
| DNS provider module | `github.com/caddy-dns/rfc2136` (pinned tag/commit build-arg) | `ownmesh/caddy` image | ACME DNS-01 for the wildcard certificate |

## How to add the pinned binaries (release/integration step, not yet done)

1. Build or download from the pinned upstream tags on a trusted build host:
   - Hysteria 2 `app/v2.14.0` for the target architecture (linux/amd64, linux/arm64).
   - GOST `v3.3.3` for the target architecture.
2. Record source commit, toolchain versions, artifact SHA-256 and SBOM entries in the release
   manifest / image lock (`contracts/version.json` upstream lock notes).
3. Vendor the artifacts into the build context (for example `deploy/images/egress/vendor/`),
   and extend this Dockerfile to verify each SHA-256 with `sha256sum -c` before copying to
   `/usr/local/libexec/ownmesh/`. Never download mutable tags at build time and never use
   `:latest`.
4. The real egress-ctl/egress-proxy adapters and entrypoints are provided by the egress
   workstream; they must implement the matrix rendered by `meshctl config render`:
   - `egress-proxy` config `/etc/ownmesh/egress/egress-proxy.toml`: HY2 public wildcard UDP,
     SOCKS5/relay on adopted overlay address, `control.sock` at `/run/ownmesh/egress/proxy/control.sock`
     (directory 0750 `10002:ownmesh-egress`, socket 0660, peer UID 10003), stats APIs bound to loopback
     `127.0.0.1:21090` and `127.0.0.1:21091` with the independent stats secret, no control
     credentials/tokens.
   - `egress-ctl` config `/etc/ownmesh/egress/egress-ctl.toml`: UDS providers `auth.sock`,
     `gost-auth.sock`, optional `proxy-stats.sock` in `/run/ownmesh/egress` (0750
     `10003:ownmesh-egress`, sockets 0660, peer UID 10002), client of `/run/ownmesh/egress/proxy/control.sock`,
     metrics/health HTTPS on adopted overlay `:9100`, egress-auth via loopback
     `127.0.0.1:8002` (single-host) or overlay `internal.<domain>` TCP 443 (split), registrar of
     TLS pins, narrow outbound allowlist that additionally permits local stats ports
     `127.0.0.1:21090` and `127.0.0.1:21091` plus the configured DNS resolver 53.

## Status

- Dockerfile syntax has been reviewed by inspection only; **no Docker build was executed**
  (Docker is not available in the development environment). Treat the image as unverified
  until built on Linux and tested with real pinned binaries and production UIDs.
