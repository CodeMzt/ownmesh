# OwnMesh documentation · OwnMesh 文档

Navigation entry point for OwnMesh documentation, in English and Simplified Chinese.
English is canonical for design documents; user-facing guides have matching zh-CN mirrors under
`docs/zh-CN/`.

> **Status (English, 2026-12-14; gate right-sizing updated 2026-12-23):** the v1.0 design baseline is complete — 16 design documents,
> 12 ADRs (including [ADR-0012](adr/0012-solo-maintainer-gates.md) right-sizing v1.0 release, CI, and governance gates for a solo maintainer), and the brand system, with Simplified Chinese mirrors under `docs/zh-CN/`. The
> independent GPT-6-Astra xhigh review completed four rounds; Round 4 returned **APPROVE WITH
> REQUIRED CHANGES** with a single remaining Major finding, G4-01, which has since been fixed
> in the design, ADR-0004, the config contracts and the review/decision records, so the design
> can be frozen conditionally. M0 contracts are implemented and validated under `contracts/`;
> M0 foundation and M0.5 vertical-slice components (control plane, host agent, egress agent,
> shared Go engine, `meshctl`, guards, Rust desktop core + Tauri 2 shell, web console,
> Android/HarmonyOS app logic, deployment skeleton) have landed with component tests, but the
> **M0.5 integration gate has not passed** and there are **no built/running real images,
> runtime acceptance results, or release artifacts**. The dated local test matrix and
> environment-blocked items are recorded in
> [release-readiness-m0.5.md](reviews/release-readiness-m0.5.md) and
> [linux-integration-report.md](reviews/linux-integration-report.md); component READMEs remain
> authoritative for each component's behaviour and limits. See also
> [development milestones and evidence](development/milestones-and-evidence.md) and
> [design 14 · Delivery roadmap](design/14-delivery-roadmap.md). The design set describes the
> full target architecture; where implementation, commands, or status differ, the component
> README and the current repository state are authoritative.
>
> **状态（简体中文，2026-12-14；2026-12-23 更新门禁裁剪）：** v1.0 设计基线已完成——16 份设计文档、12 份 ADR（含面向个人维护者裁剪 v1.0 发布、CI 与治理门禁的 [ADR-0012](zh-CN/adr/0012-solo-maintainer-gates.md)）与品牌体系，
> 简体中文镜像位于 `docs/zh-CN/`。GPT-6-Astra xhigh 独立评审共 4 轮；第 4 轮结论为
> **APPROVE WITH REQUIRED CHANGES**，唯一剩余 Major 为 G4-01，随后已在设计、ADR-0004、配置契约
> 与评审/决议记录中修复，设计可按条件冻结。M0 contracts 已在 `contracts/` 中实现并通过校验；M0
> 基础与 M0.5 纵向切片组件（控制面、主机代理、出口代理、共享 Go 引擎、`meshctl`、guards、Rust
> 桌面核心 + Tauri 2 外壳、Web 控制台、Android/HarmonyOS 应用逻辑、部署骨架）已落地并有组件测试，
> 但 **M0.5 集成门禁尚未通过**，目前**没有真实构建/运行的镜像、运行时验收结果或发布产物**。带日期
> 的本机测试矩阵与环境阻塞项见 [M0.5 发布就绪报告](reviews/release-readiness-m0.5.md) 与
> [Linux 集成报告](reviews/linux-integration-report.md)；各组件 README 仍是其行为与限制的权威来源。
> 另见 [开发里程碑与证据](zh-CN/development/milestones-and-evidence.md) 与
> [设计 14 · 交付路线图](zh-CN/design/14-delivery-roadmap.md)。设计文档描述完整目标架构；实现、命令
> 或状态有出入时，以组件 README 与当前仓库实际状态为准。

## English

### By role

| Reader | Start here | Also useful |
|---|---|---|
| Personal user | [User guide](user-guide/README.md) | [First run](user-guide/first-run.md), [Devices and permissions](user-guide/devices-and-access.md), [Remote desktop and files](user-guide/remote-desktop-and-files.md), [Error codes](user-guide/error-codes.md), [Privacy and diagnostics](user-guide/privacy-and-diagnostics.md), [Install and verify](user-guide/install-and-verify.md) |
| Self-hoster / operator | [Self-hosting guide](self-hosting/README.md) | [Architecture and requirements](self-hosting/architecture-and-requirements.md), [Configuration](self-hosting/configuration.md), [Install and bootstrap](self-hosting/install-and-bootstrap.md), [Operations](self-hosting/operations.md), [Backup, restore, and keys](self-hosting/backup-restore-and-keys.md) |
| Contributor / maintainer | [Development guide](development/README.md) | [Environment and structure](development/environment-and-structure.md), [Testing](development/testing.md), [Building](development/building.md), [Contracts and vectors](development/contracts-and-vectors.md), [Contributing](development/contributing.md), [Milestones and evidence](development/milestones-and-evidence.md) |
| Anyone debugging | [Troubleshooting](troubleshooting/README.md) | [Overlay and onboarding](troubleshooting/overlay-and-onboarding.md), [Console, auth, and devices](troubleshooting/console-auth-and-devices.md), [Remote desktop and files](troubleshooting/remote-desktop-and-files.md), [Egress](troubleshooting/egress.md), [Server and maintenance](troubleshooting/server-and-maintenance.md) |

### Design set (English, canonical)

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

### Architecture decision records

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

### Reviews and decision records

Historical self-review and external review records live under `docs/reviews/`. Authoritative
closure records to read first:

- [gpt-3-decisions.md](reviews/gpt-3-decisions.md) — canonical resolutions G3-01–G3-09.
- [gpt-6-astra-xhigh-round-4.md](reviews/gpt-6-astra-xhigh-round-4.md) — focused closure review and
  the G4-01 correction (reflected in the design, ADR-0004 and config-contract text; verdict
  APPROVE WITH REQUIRED CHANGES with G4-01 the only remaining Major, since fixed so the design
  can be frozen conditionally).
- [gpt-1-decisions.md](reviews/gpt-1-decisions.md) and [gpt-2-decisions.md](reviews/gpt-2-decisions.md)
  — earlier canonical decision sets (G1/G2).
- Round resolutions: [round 1](reviews/gpt-6-astra-xhigh-round-1-resolutions.md),
  [round 2](reviews/gpt-6-astra-xhigh-round-2-resolutions.md),
  [round 3](reviews/gpt-6-astra-xhigh-round-3-resolutions.md).
- Self-review records: [self-review-01-decisions.md](reviews/self-review-01-decisions.md),
  [self-review-02-resolutions.md](reviews/self-review-02-resolutions.md).
- Evidence reports: [release-readiness-m0.5.md](reviews/release-readiness-m0.5.md) — dated local
  test matrix and environment-blocked items; [linux-integration-report.md](reviews/linux-integration-report.md)
  — real Linux/Docker/Headscale findings and fixes still required.

Review files are historical records; they may reference the legacy product name or historical
paths, which are not part of the product or current documentation.

### Component and foundation documentation

Each component README is the source of truth for that component's implemented behaviour and test
results. The status column reflects the current tree; no component claims a passing M0.5 gate.

| Area | README | Current state (summary) |
|---|---|---|
| Contracts | [contracts/README.md](../contracts/README.md) | Version ledger, bootstrap/protocol/config/tokens/i18n contracts, frozen vectors; validated by `tools/check_contracts.py` (5922 checks OK on 2026-12-14). OpenAPI export is still a placeholder ([contracts/api/README.md](../contracts/api/README.md)) |
| Bootstrap | [contracts/bootstrap/README.md](../contracts/bootstrap/README.md), [locator.md](../contracts/bootstrap/locator.md) | Bundle schema, locator grammar, synthetic examples; strict parser vectors |
| Protocol | [contracts/protocol/README.md](../contracts/protocol/README.md) | Constants, errors, state machines, transfer framing/journal, Ed25519 vectors |
| Config | [contracts/config/README.md](../contracts/config/README.md) | `deployment.toml` → `control.toml` schemas, examples, validation rules |
| Design tokens / i18n / API | [contracts/design/README.md](../contracts/design/README.md), [contracts/i18n/README.md](../contracts/i18n/README.md), [contracts/api/README.md](../contracts/api/README.md) | Tokens and bilingual catalogs validated; API contract reserved |
| Tooling | [tools/README.md](../tools/README.md), [tools/meshctl/README.md](../tools/meshctl/README.md) | Vector generator and contract/repo checks; `meshctl` M0.5 skeleton (config, bootstrap, keys, backup/restore, host-agent pins, doctor; some commands are placeholders): 126 passed, 2 skipped on Windows (2026-12-14) |
| Control plane | [services/control-plane/README.md](../services/control-plane/README.md) | M0.5 vertical slice implemented; 113 pytest passed (2026-12-14); fake Headscale only, no egress collector/SSE/reaper yet |
| Host agent | [services/host-agent/README.md](../services/host-agent/README.md) | Go agent with in-process SSH, SFTP, transfer, RFB guard, policy lease; Windows Go tests pass (52 test functions / 8 packages, `go vet` clean); the Linux rename-path bug found by the Linux run is fixed in the source but needs Linux re-verification; no service packaging |
| Egress agent | [services/egress-agent/README.md](../services/egress-agent/README.md) | `egress-ctl` + `egress-proxy` Go processes with UDS/fake-child tests (105 test functions / 16 packages pass on Windows, `go vet` clean); real HY2/GOST/firewall/UID runtime unverified; image has no vendored HY2/GOST binaries |
| Shared Go engine | [packages/remote-go/README.md](../packages/remote-go/README.md) | Trust/VncAuth/RFB/transfer client/files journal/SSH client/C ABI; 98 test functions / 8 packages pass on Windows, `go vet` clean; race, c-shared/JNI not compiled; no mobile VPN integration |
| Desktop | [apps/desktop/README.md](../apps/desktop/README.md) | Rust core crates + Tauri 2 shell + patched noVNC: `cargo test --workspace --locked -j 1` 111 passed (core 78 + shell 33), noVNC `build.mjs --check` OK and 17 Node tests; no verified packaged installer, GUI launch or real VNC E2E; OS vault live backends fail closed |
| Web console | [apps/web/README.md](../apps/web/README.md) | React/Vite admin UI with 123 passing Vitest tests (2026-12-14), 36-screenshot visual self-check against a mock backend, first-load JS 107.54 KiB gzip; hand-written API types (no OpenAPI yet); no real-backend E2E or release bundle |
| Mobile apps | [apps/android/README.md](../apps/android/README.md), [apps/harmony/README.md](../apps/harmony/README.md) | Android: 98 JVM tests; unsigned debug APK builds on Windows/Linux and unsigned R8 release APK (2,091,182 bytes, arm64-v8a, no native libs) per README/owner artifacts; HarmonyOS: 14 Node tests, 13 project checks, unsigned HAP built locally per README; native engines (libbox, libmeshremote, NAPI/VPN) remain unbuilt/unlinked and fail closed; no release-signed APK/HAP or device acceptance verified |
| Guards | [packages/guards/README.md](../packages/guards/README.md) | Optional guard planners, signed recovery grants, nftables/WFP plan generation; 189 unit tests pass per README; kernel enforcement tests not run (BLOCKED) |
| Deployment | [deploy/README.md](../deploy/README.md), [deploy/images/egress/README.md](../deploy/images/egress/README.md) | Compose render + invariant tests; Dockerfiles build app/agent sources (egress without vendored HY2/GOST); images not built or run end to end here, synthetic image lock, real Linux/Docker findings in the Linux report |
| Security metadata | [security/README.md](../security/README.md), [security/disclosure.md](../security/disclosure.md) | Release key registry (`keys: []`), disclosure metadata; release anchors not yet published |
| Brand | [design/brand/README.md](../design/brand/README.md) | Orbit mark, wordmark, app icons, social card, brand sheet (the only design asset tree) |

### Contracts, security, and project policies

- [tools/README.md](../tools/README.md) — vector generation and contract/repository checks;
  [tools/meshctl/README.md](../tools/meshctl/README.md) — operator CLI status.
- [security/README.md](../security/README.md) and
  [security/disclosure.md](../security/disclosure.md) — release anchors and disclosure metadata.
- [README.md](../README.md) / [README.zh-CN.md](../README.zh-CN.md) — project overview.
- [CONTRIBUTING.md](../CONTRIBUTING.md), [GOVERNANCE.md](../GOVERNANCE.md),
  [MAINTAINERS.md](../MAINTAINERS.md), [CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md).
- [SECURITY.md](../SECURITY.md), [SUPPORT.md](../SUPPORT.md), [TRADEMARK.md](../TRADEMARK.md),
  [CHANGELOG.md](../CHANGELOG.md), [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

## 简体中文

### 读者角色导航

| 读者 | 从这里开始 | 其他常用页面 |
|---|---|---|
| 个人用户 | [用户指南](zh-CN/user-guide/README.md) | [安装与验证](zh-CN/user-guide/install-and-verify.md)、[首次使用](zh-CN/user-guide/first-run.md)、[设备与权限](zh-CN/user-guide/devices-and-access.md)、[远程桌面与文件](zh-CN/user-guide/remote-desktop-and-files.md)、[错误码](zh-CN/user-guide/error-codes.md)、[隐私与诊断](zh-CN/user-guide/privacy-and-diagnostics.md) |
| 自托管者 / 运维者 | [自托管指南](zh-CN/self-hosting/README.md) | [架构与要求](zh-CN/self-hosting/architecture-and-requirements.md)、[配置](zh-CN/self-hosting/configuration.md)、[安装与首次引导](zh-CN/self-hosting/install-and-bootstrap.md)、[运维](zh-CN/self-hosting/operations.md)、[备份、恢复与密钥](zh-CN/self-hosting/backup-restore-and-keys.md) |
| 贡献者 / 维护者 | [开发指南](zh-CN/development/README.md) | [环境与仓库结构](zh-CN/development/environment-and-structure.md)、[测试](zh-CN/development/testing.md)、[构建](zh-CN/development/building.md)、[Contracts 与向量](zh-CN/development/contracts-and-vectors.md)、[贡献](zh-CN/development/contributing.md)、[里程碑与证据](zh-CN/development/milestones-and-evidence.md) |
| 故障排查 | [故障排查](zh-CN/troubleshooting/README.md) | [覆盖网络与上手](zh-CN/troubleshooting/overlay-and-onboarding.md)、[控制台、认证与设备](zh-CN/troubleshooting/console-auth-and-devices.md)、[远程桌面与文件](zh-CN/troubleshooting/remote-desktop-and-files.md)、[出口](zh-CN/troubleshooting/egress.md)、[服务器与维护](zh-CN/troubleshooting/server-and-maintenance.md) |

### 设计文档（简体中文镜像；英文为规范版本）

| # | 文档 |
|---|---|
| 00 | [产品范围](zh-CN/design/00-product-scope.md) |
| 01 | [系统架构](zh-CN/design/01-system-architecture.md) |
| 02 | [控制面：数据与 API](zh-CN/design/02-control-plane-data-api.md) |
| 03 | [网络、隧道与流量](zh-CN/design/03-network-tunnels-traffic.md) |
| 04 | [安全与信任模型](zh-CN/design/04-security-trust-model.md) |
| 05 | [品牌识别与语调](zh-CN/design/05-brand-identity-and-voice.md) |
| 06 | [设计系统](zh-CN/design/06-design-system.md) |
| 07 | [UX 与交互](zh-CN/design/07-ux-and-interaction.md) |
| 08 | [Web 与桌面架构](zh-CN/design/08-web-and-desktop-architecture.md) |
| 09 | [移动端、HarmonyOS 与 Android](zh-CN/design/09-mobile-harmony-android.md) |
| 10 | [部署与运维](zh-CN/design/10-deployment-and-operations.md) |
| 11 | [性能工程](zh-CN/design/11-performance-engineering.md) |
| 12 | [质量、测试与发布](zh-CN/design/12-quality-testing-release.md) |
| 13 | [开源治理](zh-CN/design/13-open-source-governance.md) |
| 14 | [交付路线图](zh-CN/design/14-delivery-roadmap.md) |
| 15 | [守卫](zh-CN/design/15-guards.md) |

中文镜像位于 `docs/zh-CN/design/`，CI 校验结构一致性；英文为规范版本，镜像需保持在翻译窗口内
（[13 §4](zh-CN/design/13-open-source-governance.md)）。英文版见上方 "Design set" 表。

### 架构决策记录（ADR）

英文位于 `docs/adr/`，中文镜像位于 `docs/zh-CN/adr/`（文件名相同）：

| ADR | 中文镜像 | 主题 |
|---|---|---|
| 0001 | [0001](zh-CN/adr/0001-clean-repository-gpl.md) | 干净仓库；GPL-3.0-or-later |
| 0002 | [0002](zh-CN/adr/0002-control-plane-stack.md) | Python 3.12 + FastAPI + SQLAlchemy/SQLite + Alembic |
| 0003 | [0003](zh-CN/adr/0003-runtime-configuration-and-trust.md) | 运行时引导与签名清单 |
| 0004 | [0004](zh-CN/adr/0004-deployment-profiles.md) | 单主机与分离部署配置档案 |
| 0005 | [0005](zh-CN/adr/0005-frontend-stack-and-i18n.md) | 前端技术栈与 i18n |
| 0006 | [0006](zh-CN/adr/0006-mobile-shared-go-engine.md) | 移动端共享 Go 引擎 |
| 0007 | [0007](zh-CN/adr/0007-performance-budgets.md) | 性能预算 |
| 0008 | [0008](zh-CN/adr/0008-visual-direction.md) | 视觉方向 |
| 0009 | [0009](zh-CN/adr/0009-rust-rfb-auth-bridge.md) | Rust RFB 认证桥 |
| 0010 | [0010](zh-CN/adr/0010-release-signing-custody.md) | 发布签名托管 |
| 0011 | [0011](zh-CN/adr/0011-signed-trust-documents.md) | 已签名信任文档 |
| 0012 | [0012](zh-CN/adr/0012-solo-maintainer-gates.md) | 个人维护者门禁裁剪 |

### 评审记录、组件与政策

- 评审记录为历史英文文档，位于 `docs/reviews/`；建议先读
  [G3 决议](reviews/gpt-3-decisions.md)、[第四轮评审](reviews/gpt-6-astra-xhigh-round-4.md)，
  其余见上方英文导航。评审记录可能提及旧产品名或历史路径，不属于当前产品文档。
- 组件 README 目前为英文：控制面 [services/control-plane/README.md](../services/control-plane/README.md)、
  主机代理 [services/host-agent/README.md](../services/host-agent/README.md)、
  出口代理 [services/egress-agent/README.md](../services/egress-agent/README.md)、
  共享 Go 引擎 [packages/remote-go/README.md](../packages/remote-go/README.md)、
  桌面端 [apps/desktop/README.md](../apps/desktop/README.md)（`apps/desktop/src-tauri/` 已有 Tauri 2 外壳源码与测试）、
  Web 控制台 [apps/web/README.md](../apps/web/README.md)、
  Android [apps/android/README.md](../apps/android/README.md)、
  HarmonyOS [apps/harmony/README.md](../apps/harmony/README.md)、
  守卫 [packages/guards/README.md](../packages/guards/README.md)、
  部署 [deploy/README.md](../deploy/README.md)、
  contracts [contracts/README.md](../contracts/README.md)、
  工具 [tools/README.md](../tools/README.md) 与 [tools/meshctl/README.md](../tools/meshctl/README.md)、
  安全元数据 [security/README.md](../security/README.md)、
  品牌 [design/brand/README.md](../design/brand/README.md)。实现状态与测试证据以这些 README 与
  [开发指南](zh-CN/development/README.md) 为准。
- 项目政策：[README.md](../README.zh-CN.md)、[CONTRIBUTING.md](../CONTRIBUTING.md)、
  [GOVERNANCE.md](../GOVERNANCE.md)、[SECURITY.md](../SECURITY.md)、
  [CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md)、[SUPPORT.md](../SUPPORT.md)、
  [TRADEMARK.md](../TRADEMARK.md)、[CHANGELOG.md](../CHANGELOG.md)、
  [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)。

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
