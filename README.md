# OwnMesh · 自有组网

**Own your mesh.** OwnMesh is a self-hosted personal mesh and remote workspace: connect
your Windows, Linux, Android, and HarmonyOS devices into one private overlay network,
reach your computers through a guarded remote desktop and file workspace, and optionally
route selected traffic through your own egress node.

English · [简体中文](README.zh-CN.md)

> **M0.5 engineering preview · 2026-12-15 UTC**
> The v1.0 design baseline includes 16 design documents and 11 ADRs with
> Simplified Chinese mirrors. Four design reviews led to a conditional freeze
> after the G4-01 socket-ownership fix. The software is still under integration.
> No signed public release is available. Use an isolated test environment.
>
> [Release gates](docs/reviews/release-readiness-m0.5.md) ·
> [Linux integration](docs/reviews/linux-integration-report-4.md) ·
> [Recovery drill](docs/reviews/restore-drill.md) ·
> [Client checks](docs/reviews/client-integration.md)

![OwnMesh brand preview](design/brand/shots/social-preview.png)

### What has been tested

| Area | Verified in the reference implementation | Remaining checks |
|---|---|---|
| [Control plane](services/control-plane/README.md) and [Web](apps/web/README.md) | Real Headscale enrollment, signed inventory, TLS-pinned traffic collection, SSE and HTTP contract tests for 48 operations | Full browser workflows and operational load |
| [Linux deployment](deploy/README.md) and [egress](services/egress-agent/README.md) | Two TUN clients, Caddy, per-UID nftables, authenticated Hysteria and SOCKS TCP, SOCKS UDP and attributed byte counts | Clean host, split nodes, public certificates, live rotation and 24-hour stability |
| [meshctl](tools/meshctl/README.md) | Encrypted snapshot, signed manifest, isolated restart, blocked recovery and successful reconciliation on a copy | Quiesced production backup, offline recipient keys and split recovery |
| [Desktop](apps/desktop/README.md) and [host agent](services/host-agent/README.md) | Rust shell, SSH, SFTP, read-only file browsing, RFB and a browser pixel check with a test server | Installed desktop workflows, native vault and complete file operations |
| [Android](apps/android/README.md) and [shared Go engine](packages/remote-go/README.md) | Linked JNI and libbox, ART, offline system VPN consent, TUN startup, revocation and descriptor cleanup on API 35 | Physical devices, online routing, handover and battery testing |
| [HarmonyOS](apps/harmony/README.md) | Default HAP and separate unsigned native verification and configuration-check packages for two ABIs | Device NAPI, HUKS, VPN lifecycle and networking |
| [Guards](packages/guards/README.md) and distribution | Policy and recovery logic with test fixtures | Endpoint kernel and WFP tests, installers, release signatures and provenance |

## What it does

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

## Platforms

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
  documents, the 11 ADRs, and the user, self-hosting, development, and troubleshooting guides.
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
