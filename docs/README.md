# OwnMesh documentation · OwnMesh 文档

English · [简体中文文档](zh-CN/README.md)

> **In development.** [Launch scope](development/milestones-and-evidence.md) ·
> [上线前待办](zh-CN/development/milestones-and-evidence.md) ·
> [Product acceptance / 产品验收表](reviews/release-readiness-v1.0.md)

## By role

| Reader | Start here | Also useful |
|---|---|---|
| Personal user | [User guide](user-guide/README.md) | [First run](user-guide/first-run.md), [Devices and permissions](user-guide/devices-and-access.md), [Remote desktop and files](user-guide/remote-desktop-and-files.md), [Error codes](user-guide/error-codes.md), [Privacy and diagnostics](user-guide/privacy-and-diagnostics.md), [Install and verify](user-guide/install-and-verify.md) |
| Self-hoster / operator | [Self-hosting guide](self-hosting/README.md) | [Architecture and requirements](self-hosting/architecture-and-requirements.md), [Configuration](self-hosting/configuration.md), [Install and bootstrap](self-hosting/install-and-bootstrap.md), [Operations](self-hosting/operations.md), [Backup, restore, and keys](self-hosting/backup-restore-and-keys.md) |
| Contributor / maintainer | [Development guide](development/README.md) | [Environment and structure](development/environment-and-structure.md), [Testing](development/testing.md), [Building](development/building.md), [Contracts and vectors](development/contracts-and-vectors.md), [Contributing](development/contributing.md), [Launch scope and evidence](development/milestones-and-evidence.md) |
| Anyone debugging | [Troubleshooting](troubleshooting/README.md) | [Overlay and onboarding](troubleshooting/overlay-and-onboarding.md), [Console, auth, and devices](troubleshooting/console-auth-and-devices.md), [Remote desktop and files](troubleshooting/remote-desktop-and-files.md), [Egress](troubleshooting/egress.md), [Server and maintenance](troubleshooting/server-and-maintenance.md) |

## Design set (English, canonical)

| # | Document | zh-CN mirror |
|---|---|---|
| 00 | [Product scope](design/00-product-scope.md) | [00](zh-CN/design/00-product-scope.md) |
| 01 | [System architecture](design/01-system-architecture.md) | [01](zh-CN/design/01-system-architecture.md) |
| 02 | [Control plane: data and API](design/02-control-plane-data-api.md) | [02](zh-CN/design/02-control-plane-data-api.md) |
| 03 | [Network, tunnels, and traffic](design/03-network-tunnels-traffic.md) | [03](zh-CN/design/03-network-tunnels-traffic.md) |
| 04 | [Security and trust model](design/04-security-trust-model.md) | [04](zh-CN/design/04-security-trust-model.md) |
| 05 | [Brand identity and voice](design/05-brand-identity-and-voice.md) | [05](zh-CN/design/05-brand-identity-and-voice.md) |
| 06 | [Design system](design/06-design-system.md) | [06](zh-CN/design/06-design-system.md) |
| 07 | [UX and interaction](design/07-ux-and-interaction.md) | [07](zh-CN/design/07-ux-and-interaction.md) |
| 08 | [Web and desktop architecture](design/08-web-and-desktop-architecture.md) | [08](zh-CN/design/08-web-and-desktop-architecture.md) |
| 09 | [Mobile, HarmonyOS, and Android](design/09-mobile-harmony-android.md) | [09](zh-CN/design/09-mobile-harmony-android.md) |
| 10 | [Deployment and operations](design/10-deployment-and-operations.md) | [10](zh-CN/design/10-deployment-and-operations.md) |
| 11 | [Performance engineering](design/11-performance-engineering.md) | [11](zh-CN/design/11-performance-engineering.md) |
| 12 | [Quality, testing, and release](design/12-quality-testing-release.md) | [12](zh-CN/design/12-quality-testing-release.md) |
| 13 | [Open-source governance](design/13-open-source-governance.md) | [13](zh-CN/design/13-open-source-governance.md) |
| 14 | [Delivery roadmap](design/14-delivery-roadmap.md) | [14](zh-CN/design/14-delivery-roadmap.md) |
| 15 | [Guards](design/15-guards.md) | [15](zh-CN/design/15-guards.md) |

Reading order: 00 → 01 → 02 → 03 → 04 → 05/06 → 07 → 08/09 → 10 → 11 → 12 → 13 → 14 → 15.
Translations live under `docs/zh-CN/design/` and are checked for structure parity; English remains
canonical, and mirrors must stay within the translation window
([13 §4](design/13-open-source-governance.md)).

## Architecture decision records

Twelve ADRs live in `docs/adr/` (English) with mirrors in `docs/zh-CN/adr/`:

| ADR | Decision |
|---|---|
| [0001](adr/0001-clean-repository-gpl.md) | Clean repository; GPL-3.0-or-later; personal operations stay private |
| [0002](adr/0002-control-plane-stack.md) | Python 3.12 + FastAPI + SQLAlchemy/SQLite + Alembic |
| [0003](adr/0003-runtime-configuration-and-trust.md) | Runtime bootstrap and signed inventory; no deployment-specific values compiled into clients |
| [0004](adr/0004-deployment-profiles.md) | Single-host Compose default and split-node profile, per-service identities, egress split |
| [0005](adr/0005-frontend-stack-and-i18n.md) | React 19 + Vite + TanStack Router/Query + CSS Modules + generated tokens + i18next |
| [0006](adr/0006-mobile-shared-go-engine.md) | Native mobile UI + shared Go remote engine + sing-box libbox/core; Rust core on desktop |
| [0007](adr/0007-performance-budgets.md) | Performance budgets are part of the definition of done |
| [0008](adr/0008-visual-direction.md) | Warm-orbit visual direction, native mobile layout |
| [0009](adr/0009-rust-rfb-auth-bridge.md) | Rust terminates RFB auth; loopback token-bound WebSocket bridge to the pinned patched noVNC |
| [0010](adr/0010-release-signing-custody.md) | Unsigned CI build → offline/HSM signing → verify-and-publish release job |
| [0011](adr/0011-signed-trust-documents.md) | Canonical Ed25519 JSON trust documents: inventory, target certificates, bundles, host policies, tickets |
| [0012](adr/0012-solo-maintainer-gates.md) | Solo-maintainer right-sizing of v1.0 release, CI, and governance gates (preserving all 9 security invariants) |

## Reviews and decision records

- [Current product evidence](reviews/release-readiness-v1.0.md) and [release scope under ADR-0012](adr/0012-solo-maintainer-gates.md).
- Historical decisions and resolution maps are grouped by review. See [G1](reviews/gpt-1-decisions.md), [G2](reviews/gpt-2-decisions.md), [G3](reviews/gpt-3-decisions.md) and [G4](reviews/gpt-6-astra-xhigh-round-4.md).
- [M0.5 closure](reviews/m0.5-exit.md) and [evidence index](reviews/m0.5-evidence-index.md) retain the earlier build and test results.

## Component and foundation documentation

| Area | README |
| --- | --- |
| Contracts | [contracts/README.md](../contracts/README.md) |
| Bootstrap | [contracts/bootstrap/README.md](../contracts/bootstrap/README.md), [locator.md](../contracts/bootstrap/locator.md) |
| Protocol | [contracts/protocol/README.md](../contracts/protocol/README.md) |
| Config | [contracts/config/README.md](../contracts/config/README.md) |
| Design tokens / i18n / API | [contracts/design/README.md](../contracts/design/README.md), [contracts/i18n/README.md](../contracts/i18n/README.md), [contracts/api/README.md](../contracts/api/README.md) |
| Tooling | [tools/README.md](../tools/README.md), [tools/meshctl/README.md](../tools/meshctl/README.md) |
| Control plane | [services/control-plane/README.md](../services/control-plane/README.md) |
| Host agent | [services/host-agent/README.md](../services/host-agent/README.md) |
| Egress agent | [services/egress-agent/README.md](../services/egress-agent/README.md) |
| Shared Go engine | [packages/remote-go/README.md](../packages/remote-go/README.md) |
| Desktop | [apps/desktop/README.md](../apps/desktop/README.md) |
| Web console | [apps/web/README.md](../apps/web/README.md) |
| Mobile apps | [apps/android/README.md](../apps/android/README.md), [apps/harmony/README.md](../apps/harmony/README.md) |
| Guards | [packages/guards/README.md](../packages/guards/README.md) |
| Deployment | [deploy/README.md](../deploy/README.md), [deploy/images/egress/README.md](../deploy/images/egress/README.md) |
| Security metadata | [security/README.md](../security/README.md), [security/disclosure.md](../security/disclosure.md) |
| Brand | [design/brand/README.md](../design/brand/README.md) |

## Contracts, security, and project policies

- [tools/README.md](../tools/README.md) — vector generation and contract/repository checks;
  [tools/meshctl/README.md](../tools/meshctl/README.md) — operator CLI status.
- [security/README.md](../security/README.md) and
  [security/disclosure.md](../security/disclosure.md) — release anchors and disclosure metadata.
- [README.md](../README.md) / [README.zh-CN.md](../README.zh-CN.md) — project overview.
- [CONTRIBUTING.md](../CONTRIBUTING.md), [GOVERNANCE.md](../GOVERNANCE.md),
  [MAINTAINERS.md](../MAINTAINERS.md), [CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md).
- [SECURITY.md](../SECURITY.md), [SUPPORT.md](../SUPPORT.md), [TRADEMARK.md](../TRADEMARK.md),
  [CHANGELOG.md](../CHANGELOG.md), [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

## Documentation conventions

- English guide pages live under `docs/user-guide/`, `docs/self-hosting/`, `docs/development/`,
  and `docs/troubleshooting/`; each has a Simplified Chinese mirror at the matching path under
  `docs/zh-CN/` with a language switch link at the top.
- Translations follow the authoritative terminology in
  [design 05 §4](design/05-brand-identity-and-voice.md) and
  [`contracts/i18n/glossary.json`](../contracts/i18n/glossary.json).
- Docs never invent commands. Planned or unverified behaviour is labelled as such; commands
  come from component READMEs, `--help`, and actual tooling in this repository.
- No real domains, IPs, keys, tokens, personal paths, or operator data. Examples use
  `example.test`, `100.64.0.x`, and synthetic names.
