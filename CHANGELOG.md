# Changelog

All notable changes to OwnMesh are documented in this file. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) and this project adheres to
[Semantic Versioning 2.0.0](https://semver.org/).

## [Unreleased]

### Changed

- Paired clients reuse valid local state. Recoverable interruptions during enrollment now
  keep an explicit way back. The desktop reports readiness only after the overlay is usable.
- Remote sessions and file operations release pending input and blocked transfers on close.
  The host tolerates its assigned address appearing shortly after login.

- Corrected the v1.0 readiness assessment. The [installed product paths](docs/reviews/release-readiness-v1.0.md)
  remain open. Repository CI checks the evidence table and `--require-rc` checks candidate eligibility.

### Added

- [Single-server installer](deploy/SERVER.md) with a read-only preview and a matching
  Linux operator archive. [Desktop host setup](services/host-agent/INSTALL.md) and
  [client enrollment](docs/user-guide/connect-devices.md) cover the remaining steps.

- Local first-client issuance with `meshctl device add` and automatic Headscale address
  adoption after join. The Caddy image now packages the Web console for the overlay admin
  origin. `host-agent init-config` generates runtime JSON with embedded installation pins.
  Use matching control, Caddy and CLI builds and regenerate the Caddy configuration.
- **M0.5 closure & solo-maintainer governance (`ADR-0012`):** right-sized v1.0 release
  gates for a single maintainer while preserving all 9 security invariants; closed M0.5
  and signed off M1 `E1–E11` with archived evidence packs `R13`–`R16` (public VPS ACME
  DNS-01 RFC 2136, reproducible unsigned GHCR images, isolated three-guest KVM split
  deployment, clock-skew probe, and real-Caddy `G3-01` locator/quarantine).
- **M2 egress & observability:** added optional `egress.hy2_host` DNS SAN wiring through
  `tlsmgr.EnsureInitial` and `RenewalManager.DNSNames` (`meshctl` + `egress-ctl` lockstep
  upgrade required), aligned `tools/meshctl/pyproject.toml` pins with `requirements.txt`,
  and added `deploy/alerts/ownmesh.rules.yml` (16 rules over 15 exported `ownmesh_*`
  metrics).
- **M3 file transfer and desktop packaging:** implemented `ownmesh-transfer` v1
  streaming downloads (`download_begin`, `download_read`, `download_close`) in
  `host-agent` with `files=read` download-only authorization (keeping uploads and
  `KindFileOp` strictly `files=write`); added desktop IPC handlers (transfer
  pipeline, remote control/clipboard/display/quality, system actions); added unsigned
  packaging scripts and workflow (`apps/desktop/tools/package-desktop.ps1`,
  `.github/workflows/desktop-package.yml`).
- **M4/M5 shared Go engine & mobile clients:** implemented decoupled locking and canonical
  `rfb.*`, `files.list`, and `transfer.*` operations in `packages/remote-go` (gating
  SFTP/transfer behind `!ownmesh_no_ssh` to preserve Android's 65 MiB arm64 APK cap);
  wired HarmonyOS NAPI result/quality/display handling, `clipboard_permission_required`
  i18n, and HAP metadata/`SHA256SUMS` generation; wired Android canonical op constants,
  strict transfer error mapping, EN/zh-CN parity (607 strings), and fixed the
  `LocalContextConfigurationRead` lint error (`abortOnError = true`).
- **M6 release engineering tooling:** added `tools/release/{sign_manifest.py,
  verify_release.py,build_meshctl_pyz.py,build_source_bundle.py,run_soak.py,
  check_notices.py}`, updated `SECURITY.md` with solo-maintainer wording, and created
  `docs/reviews/release-readiness-v1.0.md` (`G2-15`).

- Device creation, actions and deletion now require an `Idempotency-Key`.
  Retries on the same source device can recover the outcome for the configured
  retention (`retention.idempotency_hours`, 1–168 hours, default 24).
  Enrollment and token rotation omit one-time credentials on replay. A stale
  pending reservation returns `409 idempotency_conflict` for the remainder of retention
  and is not automatically reissued.

- Verified a two-client isolated Headscale mesh, authenticated egress TCP and
  UDP accounting, pinned traffic collection, resumable SSE and startup checks
  against live nftables output. Added signed snapshot recovery on a second
  disconnected network.
- Published generated OpenAPI contracts and HTTP wire checks. Connected the
  desktop shell to read-only SFTP and RFB sessions with live grant revocation.
- Added Android JNI and libbox builds, an offline TUN exercise, encrypted
  cross-process profile handoff, and separate HarmonyOS verification builds
  with deterministic native source and dependency inventories.

- Complete v1.0 design baseline: 16 design documents (EN), 11 ADRs, self-review rounds and
  independent GPT-6-Astra xhigh review rounds with resolution records.
- OwnMesh brand identity: name, voice and bilingual terminology, orbit mark, wordmark,
  application icons, social preview, brand sheet, and brand guidelines.
- Repository governance baseline: GPL-3.0-or-later license, contributing guide, security
  policy, code of conduct, support, trademark policy, governance, maintainers, changelog.
- Design contracts for the v1.0 architecture: single-host and split Compose profiles,
  host-network/Unix-socket listener matrix, shared Go host agent, Headscale-authoritative
  addressing with join/final profiles, per-subject multi-signature signed inventory,
  Fresh authorization/step-up, quarantined restore, Rust-owned RFB authentication, native
  Android and HarmonyOS clients, bilingual UI, optional guards, and performance budgets.
- M0 foundation tooling: deterministic vector generator, `tools/check_contracts.py` (5,922
  contract checks), gitignore-aware `tools/check_repo.py` repository hygiene checks, and real
  GitHub Actions jobs for contracts, Python (control plane, `meshctl`, guards), Go (host agent
  on Ubuntu/Windows, egress agent on Ubuntu, remote-go), web, desktop core + pinned noVNC, and
  HarmonyOS static checks, plus the tag-only self-hosted Windows HAP release gate
  (`harmony-hap.yml`).
- M0.5 reference implementations with component tests and documented limitations: control
  plane vertical slice; `meshctl`; optional guards; Go host agent; Go egress agent; shared Go
  remote engine; Rust desktop core crates, Tauri 2 shell and pinned patched noVNC 1.7.0;
  React/Vite web console; Android Kotlin/Compose app; HarmonyOS ArkTS app; Compose/config
  deployment skeleton with Dockerfiles and entrypoints.
- Evidence records: `docs/reviews/release-readiness-m0.5.md` (dated local test matrix and
  environment-blocked items), `docs/reviews/linux-integration-report.md` (real
  Linux/Docker/Headscale findings), and Simplified Chinese mirrors for the design set, ADRs
  and user/self-hosting/development/troubleshooting guides under `docs/zh-CN/`.
- Governance metadata refresh: `REUSE.toml` annotations cover project code (GPL-3.0-or-later)
  and the pinned noVNC tree (MPL-2.0); `THIRD_PARTY_NOTICES.md` records the actual pins
  including noVNC 1.7.0, its source archive hash and vendored pako (MIT).

### Security

- Design addresses legacy security debt: no compiled personal identity, no plaintext proxy
  credentials, no `authorized_keys` policy materialization, host-side RFB enforcement,
  holder-of-key leases, durable security commits, and fail-closed restore quarantine.

## [1.0.0] - TBD

First public release. Scope, evidence, and verification steps will be recorded here when
the release candidate passes the gates in `docs/design/14-delivery-roadmap.md` and
`docs/design/12-quality-testing-release.md`.
