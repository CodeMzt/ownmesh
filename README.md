# OwnMesh · 自有组网

**Own your mesh.** OwnMesh is a self-hosted personal mesh and remote workspace: connect
your Windows, Linux, Android, and HarmonyOS devices into one private overlay network,
reach your computers through a guarded remote desktop and file workspace, and optionally
route selected traffic through your own egress node.

English · [简体中文](README.zh-CN.md)

> **v1.0 release-candidate readiness · 2026-12-23 UTC**
> The v1.0 design baseline includes 16 design documents and 12 ADRs (including
> [ADR-0012 · Solo-maintainer gates](docs/adr/0012-solo-maintainer-gates.md)) with
> Simplified Chinese mirrors. M0.5 is **CLOSED** and M1 `E1–E11` is signed off; Wave 1–4
> feature, packaging, and release-tooling batches are green on public CI (run `51341254247`,
> 13/13 success). No signed `v1.0.0` release tag exists yet — offline Ed25519 key ceremony
> and final soak completion remain ahead.
>
> [v1.0 release readiness](docs/reviews/release-readiness-v1.0.md) ·
> [M0.5 exit](docs/reviews/m0.5-exit.md) ·
> [Evidence index](docs/reviews/m0.5-evidence-index.md) ·
> [ADR-0012](docs/adr/0012-solo-maintainer-gates.md)

![OwnMesh brand preview](design/brand/shots/social-preview.png)

### What has been tested

| Area | Verified in the reference implementation | Remaining checks |
|---|---|---|
| [Control plane](services/control-plane/README.md) and [Web](apps/web/README.md) | Real Headscale enrollment, signed inventory, TLS-pinned traffic collection, SSE, 48-op HTTP contract tests, M1 `E1–E11` signed off | Production load beyond 12 h soak |
| [Linux deployment](deploy/README.md) and [egress](services/egress-agent/README.md) | Public VPS ACME DNS-01 (RFC 2136) + reboot (R13), reproducible unsigned GHCR images (R14), 3-guest KVM split acceptance (R15), `egress.hy2_host` DNS SANs, 16 alert rules | Automatic ACME renewal, 12 h `G2-14` soak completion |
| [meshctl](tools/meshctl/README.md) and release tools | `meshctl.pyz`, GPL/MPL source bundle, `check_notices.py`, offline Ed25519 sign/verify round-trip, 36/36 `PASS` pre-1.0 dataplane + quarantine restore drill | Offline release key ceremony & `release-keys.json` anchor |
| [Desktop](apps/desktop/README.md) and [host agent](services/host-agent/README.md) | All 11 IPC commands live, `ownmesh-transfer` streaming downloads (`files=read`), Linux desktop + real host-agent + Tauri GUI E2E, unsigned Win (NSIS/MSI) + Linux (deb/AppImage) installers | 1 manual Win11 desktop↔host run, native Secret Service/CNG vault |
| [Android](apps/android/README.md) and [shared Go engine](packages/remote-go/README.md) | Canonical `rfb.*`/`files.list`/`transfer.*` ops (SFTP/transfer gated behind `!ownmesh_no_ssh`), 168 unit tests, 607 EN/zh-CN strings, lint 0 errors (`abortOnError = true`), arm64 APK `68,142,241` B (≤65 MiB) | Keystore C ABI SSH injection, physical arm64 device |
| [HarmonyOS](apps/harmony/README.md) | 72 Node tests, `clipboard_permission_required` i18n, clean unsigned HAP (`2,541,167` B, DevEco `26.0.1.450`), dual-ABI native libs (`rfbfixture=0 marker=0`) | Physical device NAPI/HUKS/VPN/networking, `v1.0.0` HAP tag build |
| [Guards](packages/guards/README.md) and distribution | Linux nftables namespace tests in CI, unsigned desktop/server/HAP artifacts with `SHA256SUMS`, solo-maintainer custody rules (`ADR-0012`) | Elevated Win11 WFP check (before enabling by default), signed `v1.0.0` GitHub Release |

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
