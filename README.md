# OwnMesh · 自有组网

**Own your mesh.** OwnMesh is a self-hosted personal mesh and remote workspace: connect
your Windows, Linux, Android, and HarmonyOS devices into one private overlay network,
reach your computers through a guarded remote desktop and file workspace, and optionally
route selected traffic through your own egress node.

English · [简体中文](README.zh-CN.md)

> **Project status (2026-12-14):** the v1.0 design baseline is complete — 16 design documents
> and 11 ADRs with Simplified Chinese mirrors, the brand system, and four independent
> GPT-6-Astra xhigh review rounds. Round 4 returned **APPROVE WITH REQUIRED CHANGES** with a
> single remaining Major finding, G4-01 (`egress-proxy` control-socket directory ownership);
> it has been fixed in the design, ADR-0004, the config contracts and the review/decision
> records, so the design can be frozen conditionally.
>
> **M0 foundation and M0.5 reference implementations have landed** (contracts, control plane,
> host and egress agents, shared Go engine, `meshctl`, guards, Rust desktop core + Tauri 2
> shell + patched noVNC, web console, Android and HarmonyOS app logic) with component tests
> and documented limitations below. **OwnMesh is not production-ready and no release
> artifact exists:** the M0.5 integration gate has not passed. The real Compose stack has not
> run end to end (no built/running images, pinned Headscale/Compose bring-up, Caddy, UID,
> firewall or real HY2/GOST runtime), no real Headscale join, mobile VPN tunnel, desktop
> installer or device acceptance has been verified, and kernel guard (nftables/WFP) tests,
> a 24 h soak and release signing have not run. Dated evidence and blockers:
> [release-readiness-m0.5.md](docs/reviews/release-readiness-m0.5.md),
> [linux-integration-report.md](docs/reviews/linux-integration-report.md), and each component
> README (authoritative for its own status and test counts).

![OwnMesh brand preview](design/brand/shots/social-preview.png)

### Implementation snapshot (2026-12-14)

M0 foundation and M0.5 reference implementations are in the tree. Test counts below are
point-in-time local runs (details, commands, and gaps in the component READMEs and the
release-readiness report).

| Area | What exists | Verified in this tree | Main limits |
|---|---|---|---|
| Contracts and tooling | Version ledger, JSON Schemas, bootstrap/config/tokens/i18n contracts, frozen vectors, `tools/check_contracts.py` and `tools/check_repo.py` | `check_contracts.py` 5,922 checks OK; vector freshness OK; `check_repo.py` OK | OpenAPI export and generated TS types are still placeholders |
| Control plane (`services/control-plane`) | M0.5 vertical slice: bundle store/portal, auth/CSRF/Fresh/step-up, devices, inventory, host policy/tickets, egress auth/registration, ops freeze, restore quarantine | 113 pytest passed | Fake Headscale only; no egress collector/traffic ingestion, SSE, background reaper, persisted Idempotency-Key, real Caddy/UDS ownership or OpenAPI |
| `meshctl` (`tools/meshctl`) | Config validate/render, bootstrap, keys status/rotate plans, backup/restore, quarantine, host-agent pins, doctor | 126 passed, 2 skipped on Windows (POSIX-only tests skipped) in the 2026-12-14 run | `egress join/register/status` and `device`/`target` commands are placeholders; backup uses host-local AES-256-GCM; Docker/Linux runtime unverified |
| Guards (`packages/guards`) | Policy/grants, audit, nonce store, recovery plans, nftables/WFP plan generators, CLI | 189 unit tests passed | Kernel/WFP enforcement and nftables namespace tests not run (**BLOCKED**, need privileged runners) |
| Host agent (`services/host-agent`) | In-process SSH, allowlisted SFTP, `ownmesh-transfer`, RFB policy guard, fixed exec handlers, signed host-policy lease, audit | 52 test functions across 8 packages pass and `go vet` clean on Windows (Go 1.24.5) | Real TightVNC/TigerVNC, Windows service/ACL, OS clipboard/rotation helpers and Linux runtime re-verification are open |
| Egress agent (`services/egress-agent`) | `egress-ctl` + `egress-proxy`: auth HTTP/gRPC adapters, registration, traffic sampler, TLS manager, metrics, firewall plans, config render, fake-child supervision | 105 test functions across 16 packages pass and `go vet` clean on Windows | Real Hysteria 2.14.0/GOST 3.3.3 binaries, nftables/iptables, cross-UID sockets and public HY2 runtime are unverified; image has no vendored binaries |
| Shared Go engine (`packages/remote-go`) | Trust, locator/bundle/inventory/host-policy, VncAuth/DES, RFB client, transfer, encrypted journal, SSH client, C ABI/JNI core | 98 test functions across 8 packages pass and `go vet` clean on Windows | `-race`, c-shared/JNI builds, mobile platform adapters and VPN integration not built here |
| Desktop (`apps/desktop`) | Rust core crates (`trust`, `rfb`, `ssh`, `journal`), Tauri 2 shell (`src-tauri`), pinned patched noVNC 1.7.0 | `cargo test --workspace --locked -j 1`: 111 passed (core 78 + Tauri shell 33); noVNC `build.mjs --check` OK and 17 Node tests passed | No packaged installer, GUI/WebView2 launch, live OS vault, real host-agent/TightVNC E2E or packaged-noVNC E2E |
| Web console (`apps/web`) | React/Vite admin UI, 8 routes, mock-backend tests, bundle budget gate, visual self-check | 123 Vitest tests passed; `npm run build` + bundle gate PASS (first-load JS 107.54 KiB gzip, CSS 7.95 KiB); 36 screenshots with 0 console/page errors | No real control-plane E2E (`SSE` against a real server) or Playwright suite; API types hand-written |
| Android (`apps/android`) | Kotlin/Compose app logic, JVM tests, AIDL VPN boundary, unsigned debug and release APKs | Per README and owner artifacts: 98 JVM tests passed; `assembleDebug` builds on Windows and Linux (debug APK ≈14 MiB); unsigned R8 release APK 2,091,182 bytes (arm64-v8a, no native libraries) | `libbox` AAR and `libmeshremote.so` not built/linked (paths fail closed); no emulator/device, Android Lint/UI tests or VPN acceptance |
| HarmonyOS (`apps/harmony`) | ArkTS/ArkUI app, Node-tested core logic, generators, build script | 14 Node logic tests, 13 project checks, i18n/token drift checks pass; unsigned HAP built locally with DevEco Studio (2,343,458 bytes, SHA-256 `ca8e5c81…a740d2234`) | Native NAPI/VPN not linked (fail closed); no device/emulator, HUKS pairing, E2E or release signing |
| Deployment (`deploy/`) | Compose profiles, image Dockerfiles/entrypoints, env/example configs, host-prep and tmpfiles templates | Compose render/invariant tests in `meshctl`; Dockerfiles now build app/agent sources (egress without vendored HY2/GOST) | Images not built or run end to end here; pinned digests in the image lock are synthetic; Caddy/DNS-module and Headscale DERP configuration issues are recorded in the Linux report |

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
