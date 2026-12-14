# 00 · OwnMesh Product Scope and Design Principles

Status: Draft for review · Applies to: OwnMesh 1.x (open-source baseline)

> **Brand note.** The product is **OwnMesh** (Chinese descriptor: 自有组网). Brand
> identity, naming, logo, voice, and bilingual copy rules are defined in
> `05-brand-identity-and-voice.md`; the visual system is in `06-design-system.md`.

## 1. What OwnMesh is

OwnMesh is a self-hosted personal device mesh and remote workspace. An individual
(or a family / small trusted group) runs one control plane, optionally one egress node,
and installs a small host agent on computers they want to reach. Native clients on
Windows, Linux, Android, and HarmonyOS plus a browser administration console then provide:

1. **Private connectivity** — every enrolled device joins an overlay network backed by
   Headscale (control) and standard WireGuard-based clients through sing-box profiles.
2. **Optional egress** — Hysteria 2 and authenticated SOCKS5 egress with per-device
   credentials, shared routing policy, and traffic accounting against configurable quota
   cycles.
3. **Directional access control** — the owner explicitly grants remote-desktop, file, and
   clipboard permissions from a source device (typically a phone or tablet) to a target
   computer.
4. **Remote desktop** — RFB/VNC over an authenticated SSH tunnel to a loopback-only VNC
   service. Never an exposed 5900 port.
5. **File workspace** — SFTP file browsing and queue-based transfers with resumable
   uploads/downloads, bounded rate limits, no-overwrite semantics, and integrity checks.
6. **Operations console** — device inventory, traffic history, session and trusted-device
   management, service health, and an audit trail.
7. **Safety rails (optional)** — per-application/per-user egress firewalling on Windows
   (WFP) and Linux (nftables) with signed, short-lived recovery grants.

The product is deliberately **single-owner / single-deployment** (one instance belongs to
one owner, with one administrator account). It is not a multi-tenant SaaS. Multiple people
may use devices in one instance, but trust, billing, and administration are shared.

## 2. Goals

- **Boring to self-host** — a new user can go from a clean Linux host and a domain name to
  a working control plane with one documented command path, or adopt the split control /
  egress topology when they need isolation or scale.
- **No personal data in source** — no hard-coded domains, IP ranges, device names, SSH
  aliases, trust anchors, or credentials. Every deployment value is generated, configured,
  or injected at build time through a documented schema.
- **One contract, many clients** — the control API, protocol constants, trust formats,
  design tokens, and i18n glossary live in `contracts/` and are validated across languages.
- **Predictable performance** — budgets exist for first paint, interaction latency, traffic
  fan-out, background memory, VPN process RSS, remote input latency, and transfer
  throughput; CI enforces what can be enforced and benchmarks record the rest.
- **Security by construction** — least privilege, explicit trust anchors, hashed tokens,
  no plaintext credential storage, no shell/source injection across hosts, loopback-only
  host services, encryption in transit by default.
- **Open-source governance** — GPL-3.0-or-later across the repository, clear contribution,
  security, and release processes, reproducible builds where the ecosystem permits, and
  complete third-party notices.
- **Bilingual by contract** — UI catalogs and user-facing docs change bilingually in the
  same PR; design docs and ADRs keep a Simplified Chinese mirror within a 10-working-day
  window, and 1.0 ships complete English/Chinese pairs.

## 3. Non-goals (1.x)

- Multi-tenant accounts, organizations, or delegated administration.
- Public SaaS hosting, hosted sign-up, or billing.
- Native iOS/macOS clients. The web console works in a browser there; desktop support is
  Windows and Linux only.
- Remote audio streaming, multi-user simultaneous control of one desktop, or VNC over the
  public Internet.
- macOS host-side VNC integration.
- A web-based remote desktop or file workspace in an ordinary browser. Remote/file
  workspaces remain native-app features because they require OS credential stores,
  keyboard capture, and local file access.
- Replacing mature data-plane projects (Headscale, sing-box, Hysteria 2, GOST, VNC
  servers) with custom implementations.

## 4. Supported platforms and capability matrix

| Capability | Web console | Windows desktop | Linux desktop | HarmonyOS | Android |
|---|---|---|---|---|---|
| Admin login, devices, traffic, security | Yes | Yes (embedded web UI) | Yes (embedded web UI) | Yes | Yes |
| Overlay VPN | n/a (uses host network) | Host network service | Host network service | Embedded sing-box VPN extension | Embedded sing-box `VpnService` |
| Remote desktop (view / control) | No | Yes | Yes | Yes | Yes |
| File workspace (SFTP, resume, limits) | No | Yes | Yes | Yes | Yes |
| Clipboard / text sharing | No | Yes (subject to grant) | Yes, X11 (subject to grant) | Yes (subject to grant) | Yes (subject to grant) |
| Trusted-device key login | WebCrypto P-256 + IndexedDB | Shared web UI | Shared web UI | HUKS P-256 | Android Keystore P-256 |
| Host side (managed host) | No | Shared host agent (Windows adapter) + UltraVNC loopback | Shared host agent (Linux adapter) + X0tigervnc loopback | n/a | n/a |
| Managed host service | Client only | `services/host-agent` Windows build | `services/host-agent` Linux build | Client only | Client only |

Explicit platform boundaries:

- Linux is supported on Ubuntu 22.04/24.04 x86_64 for desktop packages; server roles
  (control plane, Headscale, egress, Caddy) are supported as multi-arch containers
  (amd64/arm64) via Docker Compose in 1.x. Native systemd server units are not part of 1.x
  (managed-host services run natively). Other distributions may work but are not a 1.x
  release gate.
- Windows is supported on x64 (Windows 10/11). Official builds SHOULD carry Authenticode;
  unsigned builds are allowed only when explicitly labeled `unsigned` in release notes,
  artifact metadata, and the updater UI, and are never a build requirement for contributors.
- HarmonyOS requires API 24+ (HarmonyOS 6.1.1+), phone and tablet. Release tags MUST be
  built as an unsigned release HAP by the mandatory `harmony-build` job on a self-hosted
  Windows runner/designated build machine (DevEco Studio), then signed only in the offline
  release-signing environment; a missing build machine is BLOCKED, never a reason to omit
  the release artifact. Pull requests run static/logic checks only (`harmony-static`);
  optional nightly smoke builds are a separate, non-gating convenience and are not a
  release exemption. The release-tag gate wording in `12`/`13` is canonical.
- Android targets API 26–36, arm64-v8a release builds (x86_64 for emulator debug). sing-box
  `libbox` is built from a pinned sing-box source tag with a fixed Go/NDK/gomobile toolchain
  (no official prebuilt AAR is assumed), and the shared Go remote engine is a pinned
  in-repository dependency.
- Headless desktop browsers remain usable for the administration console.

## 5. Users and primary jobs

| Actor | Primary jobs | Success signal |
|---|---|---|
| Owner / administrator | Bootstrap the instance, enroll devices, grant access, watch traffic and health, revoke lost devices | Safe default state; every security action is explicit and reversible where possible |
| Desktop user | Open app, sign in, see device status and live rates, open a remote desktop or file workspace | First useful screen in one glance; connection requires no retyping of saved passwords |
| Mobile user (HarmonyOS / Android) | Connect VPN, sign in with device key, check devices/traffic, control or view a desktop, move files | One-hand flows on phones, two-pane flows on tablets; predictable background behavior |
| Managed host owner | Install the host agent, set the VNC password, confirm the SSH host fingerprint, keep VNC loopback-only | Host services and raw VNC are reachable only through the host agent's policy-enforcing SSH server from overlay peers |
| Contributor / operator | Read architecture, run tests locally, build packages, upgrade and roll back | Clone-to-test path works without private infrastructure |

## 6. Design principles

1. **Calm by default.** The interface shows what matters now: connectivity, devices, rates,
   and one clear next action. Glass surfaces are limited to navigation and floating layers;
   content sits on solid, quiet surfaces.
2. **One primary model per screen.** Overview is spatial (the mesh map); devices, traffic,
   and security are structured lists and charts. No page duplicates the same data without
   a distinct job.
3. **Native where it counts, shared where it helps.** Web and desktop share one React
   codebase; mobile platforms share protocol and engine code through `packages/remote-go`
   and shared tokens, but use native UI toolkits and native lifecycle integration.
4. **Runtime configuration over compiled identity.** Clients learn their control origin,
   trust anchors, and device inventory at onboarding time. Build-time injection exists only
   as a convenience for development and branded builds.
5. **Fail closed, explain locally.** When authorization, freshness, or trust is uncertain,
   stop input/flow and show a specific, actionable state. Never fill missing samples with
   zero or invent traffic.
6. **Measure before optimizing.** Every performance claim has a baseline, method, and
   target in `11-performance-engineering.md`; regressions block or annotate releases.
7. **Small owned surface.** Keep custom code for orchestration, trust, and UX. Delegate
   VPN, proxy, TLS, VNC, SFTP, identity primitives, and storage to mature projects.
8. **Docs and code move together.** A behavior change updates its design section, contract,
   tests, and both language catalogs in the same change.

## 7. Terminology

| Term | Meaning |
|---|---|
| **Instance** | One deployed OwnMesh (one control plane, optional egress, one owner account) |
| **Control plane** | FastAPI service + SQLite + Headscale integration + admin/subscription APIs |
| **Egress node** | Optional Hysteria 2 + GOST SOCKS5 server with auth adapter and metrics |
| **Managed host** | A Windows or Linux computer running the shared host agent (in-process SSH on overlay `:22380` with SFTP, RFB policy guard, and signed policy lease; raw VNC stays loopback-only) |
| **Source / target** | Direction of an access rule: source device (client) → target computer |
| **Trusted device** | A browser/mobile/desktop key pair registered for passwordless admin login |
| **Grant** | Effective permission tuple `(remote, files, clipboard)` for a source → target pair |
| **Target certificate** | Ed25519-signed descriptor binding immutable `target_id`, addresses, transport, SSH host key fingerprint, validity window, per-target monotonic `revision`, and random 32-hex `certificate_id` |
| **Bootstrap bundle** | QR/deep-link payload containing control origin, subscription token, and authority key |
| **Single-host profile** | One Linux machine running Caddy, Headscale, control plane, and egress via Compose |
| **Split profile** | Control plane and egress deployed on separate nodes, connected by private network |
| **Peer inventory** | Owner-defined list of devices with stable names, addresses, and kinds (`client`, `target`, `infrastructure`, `proxy_only`); managed-host capability comes from an active `targets` row |

## 8. Compatibility and migration

- The existing private deployment at the author's infrastructure is **not** part of the
  open-source repository. It becomes a private operator overlay using the same container
  images and a generated config.
- Existing device principals (Headscale users, subscription tokens, device key pairs,
  desktop passwords) are preserved across a server upgrade through an export/import tool;
  clients are updated after the server because API v1 is extended compatibly during 1.x.
- A new clean Git repository is created with a single baseline history. The legacy
  Tailscale/Mihomo fallback stack stays in the private archive; a migration note explains
  how to move to the new repository without promising direct script compatibility.
- Application identifiers are build-time configuration (`applicationId` / bundle name /
  Tauri identifier), not part of the product source. Existing private installs preserve
  their legacy identifier through an operator-local build override so in-place upgrades
  keep working; fresh open-source builds default to a generic example identifier from
  the build configuration.
- API v1 endpoints remain stable within 1.x; new behavior is additive. Error payloads
  migrate to a standard problem-details shape with stable machine codes, while legacy
  fields can be provided by a compatibility layer until all clients ship the new shape.

## 9. Definition of done for 1.0

A release is 1.0-ready only when:

- The repository builds from a clean clone using documented toolchains, with no files
  outside the repository except pinned toolchains and dependency caches.
- All personal identifiers are gone from source, fixtures, examples, and generated assets.
- Single-host and split deployment profiles pass the smoke tests in
  `12-quality-testing-release.md`; backup/restore and upgrade rollback are exercised.
- Web initial load, traffic update, mobile VPN memory, and remote/file benchmarks meet the
  budgets in `11-performance-engineering.md`.
- Unit, contract, integration, and end-to-end suites pass in CI, and release artifacts
  include license notices, SBOM, checksums, and signatures.
- English and Chinese documentation and UI catalogs have full key parity, and no
  user-facing hard-coded strings remain in client code.
- Self-review rounds, GPT-6-Astra xhigh design review rounds, threat-model verification,
  the M0.5 vertical-slice evidence, and automated security tests are recorded with all
  blocking findings resolved. An
  independent third-party penetration test is recommended before exposing an instance to
  untrusted networks but is not a 1.0 release blocker; it is tracked as residual risk.
