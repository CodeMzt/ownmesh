# OwnMesh self-hosting guide

English · [简体中文](../zh-CN/self-hosting/README.md)

This guide is for the person who runs the OwnMesh server: the control node and, optionally, an
egress node. The target architecture and operating model are defined by
[design 10 · Deployment and operations](../design/10-deployment-and-operations.md) and
[ADR-0004 · Deployment profiles](../adr/0004-deployment-profiles.md). This guide maps that
target onto the tools that actually exist in this repository and marks what is still a
skeleton.

> **Read this first — current status (2026-12).** The deployment tree is implemented in large
> part, but it is not yet a signed production installer:
>
> - `meshctl` implements configuration validation/rendering, dry-run and `--apply` bootstrap,
>   first-boot, key status/rotation plans, the host-side backup helper, restore-quarantine
>   reconciliation, host-agent pin helpers, `egress join-token`, `egress adopt`, the split
>   `egress join` bundle/identity flow, and `doctor`. `meshctl egress register|status`,
>   `meshctl device ...`, and `meshctl target ...` remain explicit exit-4 placeholders
>   ([tools/meshctl/README.md](../../tools/meshctl/README.md)).
> - Production images, including Caddy with the pinned DNS module and the egress image with
>   Hysteria 2/GOST, are reproducibly built offline (R9). Single-host public deployment (R11)
>   and an isolated-KVM split reboot/outage run (R12) have bounded evidence records under
>   [docs/reviews](../reviews/m0.5-evidence-index.md); production clean-host acceptance remains
>   open.
> - `deploy/images.lock.example.toml` still contains **synthetic placeholder digests**
>   (`status = "synthetic-example-unresolved"`, `resolved = false`, warning `CFG092`); real
>   isolated digest locks are deployment evidence, not a signed release manifest. Release
>   signing and the clean-host gate remain open.
> - The control plane includes Headscale and egress-collector adapters exercised by the R11/R12
>   records; unverified production environments must not be presented as production-ready.
> - The M0.5 integration gate has **not** passed. Missing runners or environments are BLOCKED
>   evidence, never waived ([design 14 §1.2](../design/14-delivery-roadmap.md)).
>
> Do not expose an unverified deployment to the public Internet as a production install. Use
> the recorded evidence boundaries and the M0.5 ledger to decide readiness.

## Deployment profiles

| Profile | What runs where | When to use |
|---|---|---|
| **Single-host** (default) | One Linux host runs Caddy, Headscale, control-plane, and (optionally) the two egress services `egress-proxy` + `egress-ctl` under the Compose profile `egress`, plus an overlay client. The host has one overlay identity (the `control` infrastructure device) | Personal instance on one VPS |
| **Split** | The control node runs Caddy, Headscale, control-plane, and its overlay client. The egress node runs `overlay-client`, `egress-proxy`, and `egress-ctl` with its own overlay identity | Isolate the public UDP/HTTPS egress role on a second host |

All server containers use `network_mode: host`; there are no Docker bridge networks and no
`ports:` mappings. Caddy is the only public TLS terminator (`admin off`, `protocols h1 h2` on
every server, no HTTP/3/QUIC, no UDP 443). The control plane is reached by Caddy only through
the Unix socket `/run/ownmesh/control/app.sock`; its only TCP listeners are loopback
`127.0.0.1:8002` (egress auth) and `127.0.0.1:8003` (ops). Egress is split into
`egress-proxy` (UID 10002, public Hysteria 2 on UDP 443, SOCKS5 on the adopted overlay
address, no tokens) and `egress-ctl` (UID 10003, auth adapter, registration, TLS/pin staging,
traffic/metrics/health on the adopted overlay address, and the only holder of egress tokens).

DNS exposes only three public names: `mesh.<domain>` (subscription/usage portal and the
non-consuming bootstrap lookup), `hs.<domain>` (Headscale node-control/Noise/DERP allowlist),
and `egress.<domain>` (Hysteria 2 server name). `admin.<domain>` and `internal.<domain>` have
no public DNS records and resolve only through signed overlay DNS rules.

## Guide map

| Page | Content |
|---|---|
| [Architecture and requirements](architecture-and-requirements.md) | Target topology, host sizing, DNS, ports, UID/GID and mount matrix, firewall model, what is verified vs not |
| [Configuration](configuration.md) | `deployment.toml`, `meshctl config init/validate/render`, rendered files, DNS/ACME/internal CA, egress TLS and the image lock |
| [Install and bootstrap](install-and-bootstrap.md) | Host preparation, state tree, dry-run and `--apply` bootstrap, starting the stack (target flow), egress join/registration (target flow), `doctor`, clean-host checklist |
| [Operations](operations.md) | Health/logs/metrics, maintenance freeze, upgrades and rollback, key rotation with overlap, device/host lifecycle runbook, security checklist |
| [Backup, restore, and keys](backup-restore-and-keys.md) | Host-side backup helper, encrypted archives and signed manifests, verify/combine, quarantine restore, `restore --quarantine` reconciliation, key rotation details |

## What the operator must never do

- Never put secrets in `deployment.toml`; `.env` is generated and secret-free. Runtime secrets
  live only in the secret tree described in [design 10 §3.2](../design/10-deployment-and-operations.md).
- Never add public DNS records for `admin.<domain>` or `internal.<domain>`.
- Never enable a Caddy admin listener, HTTP/3/QUIC, or a Caddy UDP 443 socket; UDP 443 belongs
  to `egress-proxy`.
- Never add a Docker bridge network, publish ports, mount the Docker socket, or expose the
  egress firewall exceptions for loopback/private/overlay/metadata destinations.
- Never lift restore quarantine by editing the database; run `meshctl restore --quarantine`.
- Never reuse the fixed test-only keys from `contracts/` in a deployment. Instance keys are
  generated per host by `meshctl bootstrap` from an OS CSPRNG.
- Never edit `control.db` by hand; never run ad-hoc `sqlite3` writes against the live database.
