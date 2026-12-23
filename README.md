# OwnMesh · 自有组网

**Own your mesh.** OwnMesh is a self-hosted personal mesh and remote workspace: connect
your Windows, Linux, Android, and HarmonyOS devices into one private overlay network,
reach your computers through a guarded remote desktop and file workspace, and optionally
route selected traffic through your own egress node.

English · [简体中文](README.zh-CN.md)

> **In development · 2026-12-23**
> Server and protocol milestones have evidence. Fresh installs cannot yet complete
> enrollment and remote access. Keep your existing network available.
> [Current gaps and trial order](docs/development/milestones-and-evidence.md) ·
> [Product acceptance](docs/reviews/release-readiness-v1.0.md) · [M0.5 record](docs/reviews/m0.5-exit.md)

![OwnMesh brand preview](design/brand/shots/social-preview.png)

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

## Intended platform roles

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
services/     control-plane, host-agent, egress-proxy, egress-ctl
packages/     remote-go (shared mobile engine), guards, policy
contracts/    API, bootstrap/config schemas, protocol vectors, design tokens, i18n
deploy/       Compose profiles, images, deployment example, bootstrap scripts
docs/         design set (EN + zh-CN), ADRs, reviews, user/self-hosting/development docs
design/       OwnMesh brand assets and brand sheet
security/     Release verification anchors and disclosure metadata
tools/        meshctl and repository checks
```

## Design-first

This repository is being built from a reviewed design baseline rather than ad-hoc code:

- [Design documents](docs/design/00-product-scope.md) — 00–15 covering product scope,
  system architecture, control plane/API/data, network/tunnels/traffic, security/trust,
  brand and voice, design system, UX, web/desktop, mobile, deployment/operations,
  performance, quality/testing/release, open-source governance, delivery roadmap, and
  optional guards. Simplified Chinese mirrors live under `docs/zh-CN/` for all 16 design
  documents, the 12 ADRs, and the user, self-hosting, development, and troubleshooting guides.
- [Architecture decision records](docs/adr/0001-clean-repository-gpl.md)
- [Brand assets and guidelines](design/brand/README.md)
- [Review records](docs/reviews/) — self-reviews and independent GPT-6-Astra xhigh design
  review rounds with resolutions (Round 4: APPROVE WITH REQUIRED CHANGES, only G4-01, since
  fixed; see [round 4](docs/reviews/gpt-6-astra-xhigh-round-4.md) and the decision records).
- [M0.5 release-readiness report](docs/reviews/release-readiness-m0.5.md) — dated test matrix,
  verified local runs, and environment-blocked items; [Linux integration report](docs/reviews/linux-integration-report.md)
  — real Linux/Docker/Headscale findings.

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
