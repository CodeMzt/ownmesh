---
translation_of: docs/README.md
source_rev: 5232bee0b333066af5ff43741f3421e5d00e06a2
---

# OwnMesh 文档

[English](../README.md) · 简体中文

OwnMesh 文档的简体中文导航入口。设计文档以英文为规范版本；面向用户的指南在 `docs/zh-CN/` 下提供对应的简体中文镜像。

> **状态（简体中文，基线 2026-12-14；2026-12-23 更新门禁裁剪；最新门禁记录见 `docs/reviews/`）：** v1.0 设计基线已完成——16 份设计文档、12 份 ADR（含面向个人维护者裁剪 v1.0 发布、CI 与治理门禁的 [ADR-0012](adr/0012-solo-maintainer-gates.md)）与品牌体系，简体中文镜像位于 `docs/zh-CN/`。GPT-6-Astra xhigh 独立评审共 4 轮；第 4 轮结论为 **APPROVE WITH REQUIRED CHANGES**，唯一剩余 Major 为 G4-01，随后已在设计、ADR-0004、配置契约与评审/决议记录中修复，设计可按条件冻结。M0 contracts 已在 `contracts/` 中实现并通过校验；M0 基础与 M0.5 纵向切片组件（控制面、主机代理、出口代理、共享 Go 引擎、`meshctl`、guards、Rust 桌面核心 + Tauri 2 外壳、Web 控制台、Android/HarmonyOS 应用逻辑、部署骨架）已落地并有组件测试，但 **M0.5 集成门禁尚未通过（OPEN）**，尚无已签名的发布产物或已分发的 GHCR 镜像。带日期的测试矩阵、隔离/公网验证记录与环境阻塞项见 [M0.5 退出清单](../reviews/m0.5-exit.md)、[M0.5 证据索引](../reviews/m0.5-evidence-index.md)、[M0.5 发布就绪报告](../reviews/release-readiness-m0.5.md) 与 [Linux 集成报告](../reviews/linux-integration-report.md)；各组件 README 仍是其行为与限制的权威来源。另见 [开发里程碑与证据](development/milestones-and-evidence.md) 与 [设计 14 · 交付路线图](design/14-delivery-roadmap.md)。设计文档描述完整目标架构；实现、命令或状态有出入时，以组件 README 与当前仓库实际状态为准。

## 按角色导航

| 读者 | 从这里开始 | 其他常用页面 |
|---|---|---|
| 个人用户 | [用户指南](user-guide/README.md) | [首次使用](user-guide/first-run.md)、[设备与权限](user-guide/devices-and-access.md)、[远程桌面与文件](user-guide/remote-desktop-and-files.md)、[错误码](user-guide/error-codes.md)、[隐私与诊断](user-guide/privacy-and-diagnostics.md)、[安装与验证](user-guide/install-and-verify.md) |
| 自托管者 / 运维者 | [自托管指南](self-hosting/README.md) | [架构与要求](self-hosting/architecture-and-requirements.md)、[配置](self-hosting/configuration.md)、[安装与首次引导](self-hosting/install-and-bootstrap.md)、[运维](self-hosting/operations.md)、[备份、恢复与密钥](self-hosting/backup-restore-and-keys.md) |
| 贡献者 / 维护者 | [开发指南](development/README.md) | [环境与仓库结构](development/environment-and-structure.md)、[测试](development/testing.md)、[构建](development/building.md)、[Contracts 与向量](development/contracts-and-vectors.md)、[贡献](development/contributing.md)、[里程碑与证据](development/milestones-and-evidence.md) |
| 故障排查 | [故障排查](troubleshooting/README.md) | [覆盖网络与上手](troubleshooting/overlay-and-onboarding.md)、[控制台、认证与设备](troubleshooting/console-auth-and-devices.md)、[远程桌面与文件](troubleshooting/remote-desktop-and-files.md)、[出口](troubleshooting/egress.md)、[服务器与维护](troubleshooting/server-and-maintenance.md) |

## 设计文档（简体中文镜像；英文为规范版本）

| # | 中文镜像 | 英文规范版本 |
|---|---|---|
| 00 | [产品范围](design/00-product-scope.md) | [00](../design/00-product-scope.md) |
| 01 | [系统架构](design/01-system-architecture.md) | [01](../design/01-system-architecture.md) |
| 02 | [控制面：数据与 API](design/02-control-plane-data-api.md) | [02](../design/02-control-plane-data-api.md) |
| 03 | [网络、隧道与流量](design/03-network-tunnels-traffic.md) | [03](../design/03-network-tunnels-traffic.md) |
| 04 | [安全与信任模型](design/04-security-trust-model.md) | [04](../design/04-security-trust-model.md) |
| 05 | [品牌识别与语调](design/05-brand-identity-and-voice.md) | [05](../design/05-brand-identity-and-voice.md) |
| 06 | [设计系统](design/06-design-system.md) | [06](../design/06-design-system.md) |
| 07 | [UX 与交互](design/07-ux-and-interaction.md) | [07](../design/07-ux-and-interaction.md) |
| 08 | [Web 与桌面架构](design/08-web-and-desktop-architecture.md) | [08](../design/08-web-and-desktop-architecture.md) |
| 09 | [移动端、HarmonyOS 与 Android](design/09-mobile-harmony-android.md) | [09](../design/09-mobile-harmony-android.md) |
| 10 | [部署与运维](design/10-deployment-and-operations.md) | [10](../design/10-deployment-and-operations.md) |
| 11 | [性能工程](design/11-performance-engineering.md) | [11](../design/11-performance-engineering.md) |
| 12 | [质量、测试与发布](design/12-quality-testing-release.md) | [12](../design/12-quality-testing-release.md) |
| 13 | [开源治理](design/13-open-source-governance.md) | [13](../design/13-open-source-governance.md) |
| 14 | [交付路线图](design/14-delivery-roadmap.md) | [14](../design/14-delivery-roadmap.md) |
| 15 | [守卫](design/15-guards.md) | [15](../design/15-guards.md) |

建议阅读顺序：00 → 01 → 02 → 03 → 04 → 05/06 → 07 → 08/09 → 10 → 11 → 12 → 13 → 14 → 15。中文镜像位于 `docs/zh-CN/design/`，校验结构一致性；英文为规范版本，镜像需保持在翻译窗口内（[13 §4](design/13-open-source-governance.md)）。

## 架构决策记录（ADR）

12 份 ADR 的简体中文镜像位于 `docs/zh-CN/adr/`，英文位于 `docs/adr/`：

| ADR | 决议主题 |
|---|---|
| [0001](adr/0001-clean-repository-gpl.md) | 干净仓库；GPL-3.0-or-later；个人运维保持私有 |
| [0002](adr/0002-control-plane-stack.md) | Python 3.12 + FastAPI + SQLAlchemy/SQLite + Alembic |
| [0003](adr/0003-runtime-configuration-and-trust.md) | 运行时引导与签名清单；不将部署特定值编译进客户端 |
| [0004](adr/0004-deployment-profiles.md) | 单主机 Compose 默认档案与分离部署配置档案、逐服务身份、出口拆分 |
| [0005](adr/0005-frontend-stack-and-i18n.md) | React 19 + Vite + TanStack Router/Query + CSS Modules + 生成令牌 + i18next |
| [0006](adr/0006-mobile-shared-go-engine.md) | 原生移动端 UI + 共享 Go 远程引擎 + sing-box libbox/core；桌面端 Rust 核心 |
| [0007](adr/0007-performance-budgets.md) | 性能预算是完成定义的一部分 |
| [0008](adr/0008-visual-direction.md) | Warm-orbit 视觉方向，原生移动端布局 |
| [0009](adr/0009-rust-rfb-auth-bridge.md) | Rust 终结 RFB 认证；通过回环令牌绑定 WebSocket 桥连接固定的补丁版 noVNC |
| [0010](adr/0010-release-signing-custody.md) | 未签名 CI 构建 → 离线/HSM 签名 → 验证并发布的流水线 |
| [0011](adr/0011-signed-trust-documents.md) | 规范化 Ed25519 JSON 信任文档：清单、目标证书、引导包、主机策略、票据 |
| [0012](adr/0012-solo-maintainer-gates.md) | 个人维护者 v1.0 发布、CI 与治理门禁裁剪（保留全部 9 项安全不变量） |

## 评审与决议记录

历史自审与外部评审记录为英文，位于 `docs/reviews/`。建议优先阅读的权威闭环记录：

- [gpt-3-decisions.md](../reviews/gpt-3-decisions.md) — G3-01–G3-09 规范化决议。
- [gpt-6-astra-xhigh-round-4.md](../reviews/gpt-6-astra-xhigh-round-4.md) — 聚焦闭环评审与 G4-01 修正（已反映在设计、ADR-0004 与配置契约中；结论为 APPROVE WITH REQUIRED CHANGES，唯一剩余 Major 为 G4-01，已修复，设计可按条件冻结）。
- [gpt-1-decisions.md](../reviews/gpt-1-decisions.md) 与 [gpt-2-decisions.md](../reviews/gpt-2-decisions.md) — 早期规范化决议集（G1/G2）。
- 各轮决议：[第一轮](../reviews/gpt-6-astra-xhigh-round-1-resolutions.md)、[第二轮](../reviews/gpt-6-astra-xhigh-round-2-resolutions.md)、[第三轮](../reviews/gpt-6-astra-xhigh-round-3-resolutions.md)。
- 自审记录：[self-review-01-decisions.md](../reviews/self-review-01-decisions.md)、[self-review-02-resolutions.md](../reviews/self-review-02-resolutions.md)。
- 证据报告：[m0.5-exit.md](../reviews/m0.5-exit.md) — M0.5 退出清单；[m0.5-evidence-index.md](../reviews/m0.5-evidence-index.md) — 统一证据索引；[release-readiness-m0.5.md](../reviews/release-readiness-m0.5.md) — M0.5 发布就绪报告；[linux-integration-report.md](../reviews/linux-integration-report.md) — 真实 Linux/Docker/Headscale 发现与历史报告。

评审记录属于历史档案，可能提及旧产品名或历史路径，不属于当前产品文档。

## 组件与基础文档

各组件 README 目前为英文，是该组件已实现行为与测试结果的权威来源。下表摘要与当前仓库基线对应；没有任何组件宣称通过 M0.5 门禁。

| 领域 | README | 当前状态（摘要） |
|---|---|---|
| Contracts | [contracts/README.md](../../contracts/README.md) | 版本账本、bootstrap/protocol/config/tokens/i18n 契约与冻结向量；由 `tools/check_contracts.py` 校验。另见 [contracts/api/README.md](../../contracts/api/README.md) |
| Bootstrap | [contracts/bootstrap/README.md](../../contracts/bootstrap/README.md)、[locator.md](../../contracts/bootstrap/locator.md) | 引导包 schema、定位器语法、合成示例与严格解析器向量 |
| Protocol | [contracts/protocol/README.md](../../contracts/protocol/README.md) | 常量、错误、状态机、传输帧/日志、Ed25519 向量 |
| Config | [contracts/config/README.md](../../contracts/config/README.md) | `deployment.toml` → `control.toml` schema、示例与校验规则 |
| 设计令牌 / i18n / API | [contracts/design/README.md](../../contracts/design/README.md)、[contracts/i18n/README.md](../../contracts/i18n/README.md)、[contracts/api/README.md](../../contracts/api/README.md) | 令牌与双语目录已校验；API 快照见 `contracts/api/` |
| 工具 | [tools/README.md](../../tools/README.md)、[tools/meshctl/README.md](../../tools/meshctl/README.md) | 向量生成与契约/仓库校验；运维 CLI `meshctl`（配置、引导、密钥、备份/恢复、主机代理 pins、doctor、出口 join、`secret set acme-dns`） |
| 控制面 | [services/control-plane/README.md](../../services/control-plane/README.md) | M0.5 纵向切片已实现；详情与最新测试结果见组件 README |
| 主机代理 | [services/host-agent/README.md](../../services/host-agent/README.md) | Go 代理，含进程内 SSH、SFTP、传输、RFB 守卫与策略租约；详情与限制见组件 README |
| 出口代理 | [services/egress-agent/README.md](../../services/egress-agent/README.md) | `egress-ctl` + `egress-proxy` Go 进程；真实部署边界见组件 README 与 `docs/reviews/` |
| 共享 Go 引擎 | [packages/remote-go/README.md](../../packages/remote-go/README.md) | 信任/VncAuth/RFB/传输客户端/文件日志/SSH 客户端/C ABI；详情与限制见组件 README |
| 桌面端 | [apps/desktop/README.md](../../apps/desktop/README.md) | Rust 核心 crate + Tauri 2 外壳 + 补丁版 noVNC；打包安装器与 OS vault 等限制见组件 README |
| Web 控制台 | [apps/web/README.md](../../apps/web/README.md) | React/Vite 管理端 UI；详情与验证范围见组件 README |
| 移动端 | [apps/android/README.md](../../apps/android/README.md)、[apps/harmony/README.md](../../apps/harmony/README.md) | Android 与 HarmonyOS 应用逻辑、RFB 解码器接线与模拟器证据；真机验收与签名发布仍开放，详情见组件 README |
| 守卫 | [packages/guards/README.md](../../packages/guards/README.md) | 可选出口守卫规划器、签名恢复授权、nftables/WFP 计划生成；Linux 隔离 nftables IPv4/IPv6 夹具已通过 CI，WFP 与重启持久化仍 BLOCKED |
| 部署 | [deploy/README.md](../../deploy/README.md)、[deploy/images/egress/README.md](../../deploy/images/egress/README.md) | Compose 渲染与不变量测试、生产 Dockerfile；最新镜像与部署验收边界见 `docs/reviews/` |
| 安全元数据 | [security/README.md](../../security/README.md)、[security/disclosure.md](../../security/disclosure.md) | 发布密钥登记表（`keys: []`）与漏洞披露元数据；发布锚点尚未发布 |
| 品牌 | [design/brand/README.md](../../design/brand/README.md) | Orbit 徽标、字标、应用图标、社交卡片与品牌规范图 |

## Contracts、安全与项目政策

- [tools/README.md](../../tools/README.md) — 向量生成与契约/仓库校验；[tools/meshctl/README.md](../../tools/meshctl/README.md) — 运维 CLI 说明。
- [security/README.md](../../security/README.md) 与 [security/disclosure.md](../../security/disclosure.md) — 发布锚点与漏洞披露元数据。
- [README.md](../../README.md) / [README.zh-CN.md](../../README.zh-CN.md) — 项目概览。
- [CONTRIBUTING.md](../../CONTRIBUTING.md)、[GOVERNANCE.md](../../GOVERNANCE.md)、[MAINTAINERS.md](../../MAINTAINERS.md)、[CODE_OF_CONDUCT.md](../../CODE_OF_CONDUCT.md)。
- [SECURITY.md](../../SECURITY.md)、[SUPPORT.md](../../SUPPORT.md)、[TRADEMARK.md](../../TRADEMARK.md)、[CHANGELOG.md](../../CHANGELOG.md)、[THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md)。

## 文档约定

- 英文指南页面位于 `docs/user-guide/`、`docs/self-hosting/`、`docs/development/` 与 `docs/troubleshooting/`；`docs/zh-CN/` 下对应相同路径提供简体中文镜像，并在页首提供语言切换链接。
- 翻译遵循 [设计 05 §4](design/05-brand-identity-and-voice.md) 与 [`contracts/i18n/glossary.json`](../../contracts/i18n/glossary.json) 中的权威术语表。
- 文档不虚构命令；规划中或未验证的行为须明确标注。命令来自组件 README、`--help` 与仓库实际工具。
- 不包含真实域名、IP、密钥、令牌、个人路径或运维数据；示例使用 `example.test`、`100.64.0.x` 与合成名称。
