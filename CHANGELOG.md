# Changelog

All notable changes to OwnMesh are documented in this file. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) and this project adheres to
[Semantic Versioning 2.0.0](https://semver.org/).

## [Unreleased]

### Added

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
