# OwnMesh · 自有组网

**English** · [简体中文](README.zh-CN.md) · [Run a server](deploy/SERVER.md) · [Connect devices](docs/user-guide/connect-devices.md) · [Troubleshooting](docs/troubleshooting/README.md)

Connect your own computers and phones. Pick up a remote desktop, retrieve a file or route traffic through your own exit node. The administration console stays inside the mesh.

[![CI](https://github.com/CodeMzt/ownmesh/actions/workflows/ci.yml/badge.svg)](https://github.com/CodeMzt/ownmesh/actions/workflows/ci.yml) · [GPL-3.0-or-later](LICENSE) · [Release readiness](docs/reviews/release-readiness-v1.0.md)

> **Development preview.** There is no signed stable release yet. Keep a working network and independent administrative access. Match clients, host tools and server images to the same commit.

![OwnMesh brand preview](design/brand/shots/social-preview.png)

## Start here

| Goal | First step |
| --- | --- |
| Run a new network | [Single-server setup](deploy/SERVER.md) on Linux amd64. Prepare DNS and the image lock, preview with `./ownmesh up` and install with `--apply` |
| Add a device | [Enroll a computer, phone or tablet](docs/user-guide/connect-devices.md). Issue the first enrollment locally, then use the console |
| Access a computer remotely | [Windows and Linux host setup](services/host-agent/INSTALL.md). Select a dedicated share, verify the fingerprint and grant access per device |
| Add an exit node, back up or migrate | [Operations guide](docs/self-hosting/README.md). Check firewall enforcement before enabling egress |
| Work from source | [Development](docs/development/README.md) · [Desktop and host builds](https://github.com/CodeMzt/ownmesh/actions/workflows/desktop-package.yml) · [Server builds](https://github.com/CodeMzt/ownmesh/actions/workflows/release-images.yml) |

## Design goals

- **Owned connectivity** — a Headscale-backed overlay network for your own devices, with
  Headscale-authoritative addressing and signed, verified inventories.
- **Optional egress** — Hysteria 2 and authenticated SOCKS5 with per-device credentials,
  shared routing policy, and quota-aware traffic accounting.
- **Directional permissions** — grant remote-desktop, file, and clipboard access from one
  device to another; default deny, explicit save, Fresh verification for sensitive changes.
- **Guarded remote desktop** — a shared Go host agent terminates SSH and RFB on managed
  hosts, enforces view/control/clipboard policy at the host, and keeps raw VNC loopback-only.
- **File workspace** — SFTP browsing and resumable, integrity-checked transfers with
  bounded queues, rate limiting, and no silent overwrites.
- **Calm administration** — a warm, quiet web console and native mobile structure with
  live traffic, device health, sessions, trusted devices, and permissions.
- **Bilingual from the start** — English and Simplified Chinese documentation and UI.

## Platform roles

| Platform | Role |
|---|---|
| Web console | Administration from an overlay-connected browser |
| Windows / Linux desktop | Tauri app: admin, remote desktop, file workspace, local network status |
| Windows / Linux managed host | Shared `host-agent` (in-process SSH, SFTP, RFB policy guard, policy lease) |
| HarmonyOS (phone/tablet) | Native ArkTS app with sing-box VPN extension, remote desktop, files |
| Android (phone/tablet) | Native Kotlin/Compose app with sing-box `VpnService`, remote desktop, files |
| Server (Linux, containers) | Single-host all-in-one or split control/egress Compose profiles |

## Repository layout

```text
apps/         Web, desktop, HarmonyOS, Android clients
services/     control-plane, host-agent, egress-agent
packages/     remote-go (shared mobile engine), guards, policy
contracts/    API, bootstrap/config schemas, protocol vectors, design tokens, i18n
deploy/       Compose profiles, images, deployment example, bootstrap scripts
docs/         design set (EN + zh-CN), ADRs, reviews, user/self-hosting/development docs
design/       OwnMesh brand assets and brand sheet
security/     Release verification anchors and disclosure metadata
tools/        meshctl and repository checks
```

## Design and implementation

[Product scope](docs/design/00-product-scope.md) · [Interaction](docs/design/07-ux-and-interaction.md) · [Prototypes](design/product/README.md) · [Architecture decisions](docs/adr/0001-clean-repository-gpl.md) · [Field notes](docs/reviews/full-stack-iterations.md) · [Launch checklist](docs/development/milestones-and-evidence.md)

## Design highlights

- **GPL-3.0-or-later** across the repository; no personal domains, device lists, trust
  anchors, or credentials are compiled into clients.
- **Runtime trust:** signed bootstrap bundles, per-subject multi-signature inventories with
  monotonic revision/sequence, dual-signed key rotation, and rust-owned desktop RFB
  authentication with an ephemeral loopback WebSocket bridge and a pinned, narrowly
  patched noVNC.
- **Deployable by one person:** single-host Compose with host networking and a Unix-socket
  listener matrix, plus a split control/egress profile; offline backup verification and a
  quarantine restore that never silently resurrects revoked access.
- **Performance budgets in CI:** Web first-load JS ≤ 110 KiB gzip, cached API targets,
  mobile VPN memory ceilings, and measured release benchmarks (see design `11`).

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md) before proposing changes. Security reports go
through the private channels in [SECURITY.md](SECURITY.md). We follow the
[Contributor Covenant](CODE_OF_CONDUCT.md). Brand and fork naming rules are in
[TRADEMARK.md](TRADEMARK.md).

## License

OwnMesh is licensed under [GPL-3.0-or-later](LICENSE). Third-party components and notices
are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The project is not
affiliated with or endorsed by Headscale, sing-box, Hysteria, GOST, or any VNC vendor.
