# OwnMesh self-hosting guide

English · [简体中文](../zh-CN/self-hosting/README.md)

This guide is for the person who runs the OwnMesh server: the control node and, optionally, an
egress node. The target architecture and operating model are defined by
[design 10 · Deployment and operations](../design/10-deployment-and-operations.md) and
[ADR-0004 · Deployment profiles](../adr/0004-deployment-profiles.md). This guide maps that
target onto the tools that actually exist in this repository and marks what is still a
skeleton.

> **Read this first — current status.** The deployment tree is an **M0.5 skeleton**, not a
> working installer:
>
> - `meshctl` really implements configuration validation/rendering, dry-run and `--apply`
>   bootstrap of the local state tree, key status/rotation plans, the host-side backup helper,
>   restore-quarantine reconciliation, host-agent pin helpers, and `doctor`. Commands that need
>   a running control plane and Docker — `meshctl egress join|register|status`,
>   `meshctl device ...`, `meshctl target ...` — are explicit placeholders that fail with
>   exit code 4 ([tools/meshctl/README.md](../../tools/meshctl/README.md)).
> - The generated Compose files are valid YAML and pass invariant tests, but **no Docker image
>   has been built**, no Compose project has been started on a Docker host, and the egress
>   image is a stub whose entrypoints exit 70 because Hysteria 2 and GOST binaries are not
>   vendored ([deploy/README.md](../../deploy/README.md),
>   [deploy/images/egress/README.md](../../deploy/images/egress/README.md)).
> - Image digests in `deploy/images.lock.example.toml` are **synthetic placeholders**
>   (`resolved = false`, warning `CFG092`) until a signed release manifest exists.
> - The control plane currently has no real Headscale adapter and no egress collector
>   ([services/control-plane/README.md](../../services/control-plane/README.md)).
> - The M0.5 integration gate has **not** passed. Missing runners or environments are BLOCKED
>   evidence, never waived ([design 14 §1.2](../design/14-delivery-roadmap.md)).
>
> Do not expose this skeleton to the public Internet as a production install. Use it to
> validate configuration, prepare a host, and dry-run operations.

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
