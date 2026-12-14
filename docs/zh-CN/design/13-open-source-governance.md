# 13 · 开源治理与发布工程

状态：待评审草案 · 负责人：维护者 · 依赖：`00-product-scope.md`、`01-system-architecture.md`、`10-deployment-and-operations.md`、`12-quality-testing-release.md`、`14-delivery-roadmap.md`、`15-guards.md`

本文档定义公开 OwnMesh 项目的许可、仓库规则、决策制定、文档与双语工作流、CI/CD 门禁、发布签名、安全披露和兼容性策略。MUST、MUST NOT、SHOULD、SHOULD NOT 和 MAY 遵循 RFC 2119。示例使用 `example.test`；以 `example.test` 结尾的电子邮件地址是占位符，发布前必须替换。治理文件中不得出现任何个人域名、IP、路径或姓名。

## 目录

- [1. 许可与贡献者条款](#1-许可与贡献者条款) · [2. 仓库、分支与版本管理](#2-仓库分支与版本管理)
- [3. 治理文件与决策](#3-治理文件与决策) · [4. 文档与双语工作流](#4-文档与双语工作流)
- [5. CI/CD 门禁与分支保护](#5-cicd-门禁与分支保护) · [6. 安全披露与发布签名](#6-安全披露与发布签名)
- [7. 社区与兼容性策略](#7-社区与兼容性策略) · [8. 文件清单与推出优先级](#8-文件清单与推出优先级)

## 1. 许可与贡献者条款

**项目许可证。** 整个仓库采用 **GPL-3.0-or-later** 许可（ADR-0001）。根 `LICENSE` 包含 GNU GPL v3 的逐字文本；“or later”授权通过每个源文件中的 SPDX 标识符以及两个 README 的 License 部分声明。1.x 中没有按目录或混合的项目许可证；文档、设计令牌、夹具和示例采用同一许可证。上游依赖不重新许可：每个依赖保持其自身许可证，并记录在声明和 SBOM 中。

**SPDX 头。** 每个第一方源文件（`.py`、`.ts`、`.tsx`、`.rs`、`.go`、`.kt`、`.ets`、`.c`、`.cc`、`.h`、`.sh`，以及语言允许注释的工作流或配置文件）必须以该语言的注释语法以 `SPDX-FileCopyrightText: 2026 OwnMesh contributors` 和 `SPDX-License-Identifier: GPL-3.0-or-later` 开头。无法携带注释的文件由 `REUSE.toml` 中的显式路径注解覆盖。生成文件携带“generated, do not edit”头并继承其生成器输入的许可证；内置第三方文件保留原始头并出现在 `THIRD_PARTY_NOTICES.md` 中。格式化和 linter 必须保留头，且 `reuse lint` 必须对每个受跟踪文件通过。

**第三方声明与 SBOM。** `THIRD_PARTY_NOTICES.md` 由 `tools/check_licenses` 根据锁文件和平台依赖报告（`cargo metadata`/`cargo-about`、npm 许可证数据、`go-licenses`、Python 元数据、Gradle 报告、HarmonyOS 依赖清单）生成，并在 CI 中以差异检查提交。它按交付产物分组（服务器容器、web 包、桌面安装器、Android 包、HarmonyOS HAP、`meshctl`），列出组件、版本、许可证、源 URL 和修改；noVNC 行必须写明固定的上游发布以及 `apps/desktop/third_party/novnc/` 下的第一方小型补丁，并附 MPL-2.0 声明和修改源码的可获取性。`LICENSES/` 保存随附的每个非 GPL 许可证全文。每个发布产物和容器镜像必须携带附加到该发布的 CycloneDX SBOM；应用的“关于 → 许可证”屏幕必须为移动端和桌面构建显示声明。许可证允许列表为 MIT、Apache-2.0、BSD-2-Clause、BSD-3-Clause、ISC、MPL-2.0、LGPL-2.1/3.0（仅动态链接或构建工具）和 GPL-3.0-or-later；任何其他或许可证不明都会阻塞合并，直到维护者记录带法律审查的决定。

**GPL 对应源码与发布源码包。** 每个二进制分发（安装器、APK/AAB、HAP、容器镜像、`meshctl`）必须随附该产物的精确对应源码，或从发布链接到它：发布标签提交、构建脚本、锁文件、SBOM，以及应用于上游组件（如 sing-box 和 HarmonyOS 核心适配器）的补丁。发布源码包还必须包含打包桌面应用的 MPL-2.0 源码义务：固定的上游 noVNC 源码标签、`apps/desktop/third_party/novnc/` 下的第一方补丁、补丁源码文件、构建脚本和声明。容器镜像必须携带 `org.opencontainers.image.source` 和 `org.opencontainers.image.revision` 标签；源码归档在二进制分发期间以及此后至少三年内保留。不得以任何附加条款限制使用或再分发。项目不得使用签名或验证启动机制阻止用户运行修改后的构建：发布工程必须记录如何在锁定平台上安装未签名开发者构建，且防篡改特性不得被描述为用户控制设备之上的安全边界。任何锁定二进制分发之前，移动平台的安装信息义务均须在 ADR 中评审。

**打了补丁的 noVNC（G3-05）。** 打包的桌面应用必须仅发布固定的上游 noVNC 发布版加上 `apps/desktop/third_party/novnc/` 下第一方维护的小型补丁；确切上游版本固定在 `contracts/version.json`（例如上游 1.7.0）。该目录包含补丁文件、构建脚本、MPL-2.0 声明和源码清单；不发布未修改的上游 noVNC。补丁仅限于与防护兼容的规范像素格式（32 bpp、深度 24、LE、真彩色、最大 255、移位 16/8/0、零填充）、允许列表中的 `SetEncodings` 提议、禁用 Continuous Updates/`EnableContinuousUpdates` 并采用基于请求的节奏，以及匹配的 RGB 解码；它不派生无关行为。受 MPL 覆盖的修改文件、补丁和构建脚本在仓库和每个发布源码包中发布；保留 MPL-2.0 声明，未修改文件保持其 MPL-2.0 条款，且不重新许可任何文件。CI（`novnc-patch`）获取/检出固定上游标签，确定性地应用/比较补丁，并验证版本固定、声明和源码清单；任何版本升级都会重新生成补丁并重新运行真实 TightVNC/TigerVNC 线路跟踪。

**sing-box 命名与商标。** “sing-box”“singbox_harmony”及上游项目标记不得出现在项目名称、域名、应用标识符、徽标或暗示隶属关系的宣传中。引用必须描述性且指名（“捆绑未修改的 sing-box 核心；不隶属于其作者，亦未获其认可”）。上游许可证和名称声明必须包含在 `THIRD_PARTY_NOTICES.md` 和应用内许可证中；修改源码和补丁发布在 `third_party/patches/sing-box/` 下；不得复用上游图标和品牌。如果上游要求更改命名，项目必须在 30 天内遵从。

| 组件类别 | 典型上游许可证 | 项目策略 |
|---|---|---|
| 第一方代码、文档、设计令牌 | GPL-3.0-or-later（项目） | 以 GPL-3.0-or-later 分发，无按目录例外 |
| sing-box 核心、HarmonyOS 核心适配器、桥接层 | GPL-3.0-or-later | 必须保持 GPL 兼容；补丁和构建脚本公开；包含声明和名称条款 |
| noVNC（固定上游 + 第一方小型补丁） | MPL-2.0 | 打包应用仅使用固定的上游发布加上 `apps/desktop/third_party/novnc/` 下的补丁（版本在 `contracts/version.json`）；修改源码、补丁文件、构建脚本和声明在仓库/发布源码包中公开；未修改文件保持 MPL-2.0；不重新许可；不发布未修改的上游 noVNC |
| Web、桌面和服务器依赖 | MIT、Apache-2.0、BSD、ISC | 在允许列表下允许；声明和 SBOM 条目自动生成 |
| 构建时和宿主工具 | LGPL-2.1 或 LGPL-3.0 | 仅当未链接进交付二进制或可重新链接时允许 |
| 专有、SSPL 或未知条款 | — | 拒绝；厂商 SDK 在任何使用前需要维护者批准和法律审查 |

**贡献者许可。** 贡献按 **inbound = outbound** 接受：提交贡献即表示贡献者将其以 GPL-3.0-or-later 许可，并同意行为准则。项目使用 Developer Certificate of Origin 1.1，而非 CLA；每个提交必须携带 `Signed-off-by: Name <email>`，在 CI 中检查，squash 合并保留签核。贡献者保留版权；企业贡献者代表其雇主签核。拒绝 CLA 的理由是：(a) 对 GPLv3 项目而言不必要，因为许可证已保证下游自由；(b) 无需法律实体或版权转让来管理它；(c) 它防止静默重新许可，因此许可证变更需要贡献者同意，Git 历史即为记录；(d) 它避免了大型 DCO 项目记录的贡献摩擦和同意歧义。维护者私有仓库的初始导入由 ADR-0001 中记录的同意和 DCO 签核覆盖。

## 2. 仓库、分支与版本管理

**主干开发。** `main` 受保护且必须始终可发布。工作在短生命周期分支上进行，命名为 `feat/<slug>`、`fix/<slug>`、`docs/<slug>` 或 `chore/<slug>`，存在时间不应超过五个工作日，并变基到 `main`。PR 以单个 Conventional Commit 进行 squash 合并；不使用合并提交。仅当维护线需要回移植时才创建 `release/1.x` 分支，从 `main` 精选提交，并运行相同的必需检查。发布标签为带注释且已签名，仅由发布经理创建。

**Conventional Commits。** squash 标题必须匹配 `<type>(<scope>)!: <summary>`（破坏性标记可选），由 commitlint 对 PR 标题校验。类型为 `feat`、`fix`、`perf`、`refactor`、`docs`、`test`、`build`、`ci`、`chore` 和 `revert`；scope 固定为顶层领域（`control`、`web`、`desktop`、`android`、`harmony`、`remote-go`、`host-agent`、`deploy`、`contracts`、`docs`、`tools`、`ci`）。正文解释原因、风险、推出和回滚说明；`BREAKING CHANGE:` 页脚包含迁移步骤。squash 标题成为 CHANGELOG 条目，因此含糊或复合标题必须拆分为单独的 PR。

| 类型 | 用途 | CHANGELOG 类别 |
|---|---|---|
| `feat` | 新的用户可见能力 | 新增 |
| `fix` | 修正缺陷 | 修复 |
| `perf` | 经测量的性能改进 | 变更 |
| `refactor` | 保持行为的重构 | 不记录 |
| `docs` | 仅文档 | 不记录 |
| `test` | 仅测试 | 不记录 |
| `build`, `ci` | 打包、工具链、工作流 | 不记录，除非改变交付产物 |
| `chore` | 维护和版本升级 | 不记录 |
| `revert` | 回滚先前提交（在正文中引用） | 被回滚变更的类别 |

**PR 范围与评审。** 一个 PR 必须处理一个问题，必须在同一变更中保留测试和契约，必须在同一 PR 中双语更新 UI 字符串目录和面向用户的文档，且必须按 §4 的 10 个工作日窗口保持设计文档和 ADR 的 zh-CN 镜像；它应保持在 400 行变更以内（不含生成文件、锁文件和夹具），超过 800 行时维护者可以要求拆分。生成文件必须放在单独提交中。UI 变更包含两种语言的截图；破坏性或设计级变更链接已接受的 ADR。首次评审响应目标为三个工作日内，敏感路径为一个工作日内。

| CODEOWNERS 模式 | 必需评审者 | 批准规则 |
|---|---|---|
| `.github/workflows/**`、`tools/release/**`、`security/**`、`VERSION`、`CHANGELOG.md` | 发布经理 | 发布启动阶段：维护者批准；达到 ≥3 名维护者后：2 个批准 |
| `deploy/**`、`services/control-plane/**/config.py`、`api/internal.py`、`adapters/signing.py`、`services/host-agent/**` | 控制面负责人 + 安全官 | 发布启动阶段：维护者批准；达到 ≥3 名维护者后：2 个批准 |
| `contracts/**`、`packages/remote-go/**` | 协议负责人 | 1 个代码所有者批准；达到 ≥3 名维护者后，破坏性协议向量或引导包/配置 schema 变更需 2 个 |
| `apps/desktop/**`、`apps/harmony/**`、`apps/android/**` | 平台负责人 | 1 个代码所有者批准；达到 ≥3 名维护者后，VPN 和原生桥接需 2 个 |
| `packages/guards/**`、`docs/design/15-guards.md` | 安全负责人 | 发布启动阶段：维护者批准；达到 ≥3 名维护者后：2 个批准；每个 PR 必需 `guards` 单元作业，WFP/nftables 内核测试每夜/自托管 |
| `docs/**`、README 文件、`contracts/i18n/**` | 文档负责人 + 一名 `zh-CN` 评审者 | 存在第二位评审者后各需 1 个批准；发布启动阶段：维护者评审 |

批准数量遵循 §3 的发布启动引导规则（G1-21）：维护者少于三名时，重大/敏感变更需要维护者批准加上适用的懒共识窗口；至少三名维护者后适用两个批准。发布签名保管是独立的：发布启动阶段单一维护者配离线硬件令牌，任命第二位维护者后强制双人保管（§6）。

**版本管理。** 仓库根 `VERSION` 是单一事实来源，保存裸 SemVer 2.0.0 字符串。首个公开发布为 `1.0.0`；预发布为 `1.0.0-rc.1`；标签为 `v$(cat VERSION)`。普通 PR 可以在 `CHANGELOG.md` 的 `[Unreleased]` 下添加条目；只有发布 PR 更改 `VERSION` 并将 `[Unreleased]` 移到新版本标题下，且两项更改都需要发布经理批准。`tools/sync_version` 必须将相同版本写入桌面 `Cargo.toml` 和 Tauri 配置、web `package.json`、Android `versionName` 和确定性的 `versionCode`、HarmonyOS `app.json5` 版本字段、Python 包元数据、OpenAPI `info.version` 和 OCI 镜像标签；移动商店版本码由 SemVer 组件和预发布编号派生。`tools/sync_version --check` 在 CI 中运行，任何漂移都会失败；Debian 打包将 `-rc.N` 映射为 `~rc.N` 以正确排序。顶层 CHANGELOG 章节必须匹配 `VERSION`。

| 目标 | 由 `tools/sync_version` 写入的字段 | 格式 |
|---|---|---|
| 桌面 | `Cargo.toml` 版本、Tauri 配置版本 | `1.0.0` 或 `1.0.0-rc.1` |
| Web 与共享 UI | `package.json` 版本 | 相同 SemVer 字符串，包保持私有 |
| Android / HarmonyOS | `versionName`、`versionCode` | SemVer 字符串；版本码 `major*1_000_000 + minor*10_000 + patch*100 + suffix`，其中 suffix 对 `-alpha.N` 为 1–29，对 `-beta.N` 为 31–59，对 `-rc.N` 为 61–89，稳定版为 90（`1.0.0` = 1,000,090） |
| HarmonyOS | `app.json5` 版本名和版本码 | SemVer 字符串；整数码来自同一单调公式 |
| Python 服务 | 包元数据和 `meshctl --version` | SemVer 字符串 |
| 契约 | OpenAPI `info.version` 和生成的客户端头 | SemVer 字符串 |
| 容器 | OCI 标签 `org.opencontainers.image.version` 和 `revision` | 标签版本和 Git 提交 |
| CHANGELOG 与 Git | 顶层标题链接和带注释标签 | `## [1.0.0] - YYYY-MM-DD`、`v1.0.0` |

**生成产物与锁文件。** 每个生成文件要么是生成并检查（文档化脚本生成，CI 差异失败），要么是构建时生成（绝不提交）。生成并检查包括 `contracts/api/openapi.json`、`THIRD_PARTY_NOTICES.md` 和 i18n 键清单；构建时生成包括 API 客户端存根、原生库、web 包、SBOM、校验和和安装器。锁文件必须像代码一样提交和评审：`Cargo.lock`、`package-lock.json`、`go.sum`、带哈希的 Python 锁文件、Gradle 验证元数据和 `oh-package-lock.json5`。仅锁文件 PR 允许，并运行完整必需检查。

| 产物 | 策略 | 执行 |
|---|---|---|
| `contracts/api/openapi.json` | 从 FastAPI 应用生成并提交 | 在 `contracts` 作业中导出并差异 |
| `THIRD_PARTY_NOTICES.md`、i18n 键清单 | 生成并提交 | 重新生成并差异；陈旧时发布阻塞 |
| API 客户端存根、原生库、web 包、安装器 | 构建时生成，绝不提交 | `.gitignore`、文件大小护栏、仅发布产物 |
| SBOM、来源证明、校验和、发布清单、签名 | 发布产物 | 由 CI `build` 作业生成为未签名输出加哈希/SBOM/来源证明，在离线签名环境签名，然后由 CI `release` 作业验证并附加 |
| 锁文件 | 源文件，提交 | 在 PR 中评审；仅由依赖机器人刷新 |

**大文件与 LFS。** 二进制和归档（`.so`、`.a`、`.hap`、`.apk`、`.aab`、`.exe`、`.dll`、安装器、容器导出、SBOM）不得提交；它们在 CI 中构建或由经校验和验证的脚本获取。除经维护者批准的已评审视觉资产外，任何文件不得超过 2 MiB。Git LFS 默认禁用，仅可对经批准的设计资产在总计 50 MB 预算内启用并覆盖 CODEOWNERS；LFS 不得保存构建产物或发布产物。CI 检查报告超过限制的受跟踪文件，历史重写需要维护者批准、公开通知，涉及凭据时还需轮换密钥。

## 3. 治理文件与决策

| 文件 | 必需内容 | 负责人 / 执行 |
|---|---|---|
| `README.md`、`README.zh-CN.md` | 定位、它不是什么、架构摘要、能力矩阵、快速开始链接、支持平台、安全态势、许可证、指向 SECURITY、GOVERNANCE 和 SUPPORT 的链接 | 维护者；在 PR 中评审一致性 |
| `CONTRIBUTING.md` | 开发环境与工具链、分支和提交规则、DCO 签核、测试和文档期望、ADR 路径、CoC 和安全链接、评审者期望 | 维护者 |
| `SECURITY.md` | 支持版本、私有报告渠道、范围、SLA、披露策略（§6） | 安全官 |
| `CODE_OF_CONDUCT.md` | Contributor Covenant 2.1 逐字文本加执行联系人、范围和流程 | 维护者 |
| `SUPPORT.md` | 在哪里提问、支持的版本和平台、志愿者尽力而为免责声明、如何生成脱敏诊断包 | 维护者 |
| `CHANGELOG.md` | Keep a Changelog 1.1.0 格式、SemVer 标题、`Unreleased` 章节、新增/变更/弃用/移除/修复/安全类别、带日期发布、链接 | 发布经理 |
| `GOVERNANCE.md` | 角色、发布启动引导（<3 名维护者、一位创始人、发布/安全角色重叠、第二位维护者后双人保管）、懒共识、≥3 名维护者后投票、维护者生命周期、决策记录、本文件变更 | 维护者；变更遵循重大决策流程 |
| `MAINTAINERS.md` | 当前维护者、领域评审者、安全官、发布经理、荣誉列表 | 维护者 |
| `TRADEMARK.md` | 项目名称和徽标使用、fork 命名、sing-box 非隶属声明 | 维护者 |
| `.github/ISSUE_TEMPLATE/*.yml`、`PULL_REQUEST_TEMPLATE.md` | 带脱敏指引的缺陷、功能和问题表单；PR 清单 | 维护者 |
| 标签与 `good first issue` | 文档化标签集和精选入门问题 | 分诊维护者 |

- **角色与发布启动引导（G1-21）。** 贡献者提交变更；领域评审者在一个领域承担分诊和评审职责；维护者合并、设定方向并持有仓库权限；安全官处理私有报告和公告；发布经理拥有标签、签名和发布；荣誉维护者是因其服务而获认可的前任维护者。开源发布启动时只有**一名人类维护者（创始人）**，其可以使用代理和贡献者；创始人可以同时承担发布经理和安全官职责。这些角色是最小可行闭环，而不是虚构的独立人员。任命第二位维护者后，发布签名变为双人保管，仓库/域名恢复由两位维护者共享。一旦至少有三位维护者，重大决策需要两位维护者批准。每个阶段的角色必须在 `MAINTAINERS.md` 中如实列出。
- **懒共识。** 日常 PR 需要必需检查、存在负责人时的负责人评审，以及没有未解决的反对意见。正常决策（设计、依赖、公共 API 新增、支持变更）需要提案 issue 或 ADR 加上七天评论期；沉默即接受。重大决策（许可证、治理、平台移除、破坏性 API、数据模型）需要 ADR。维护者少于三位时，维护者批准决策并适用**七天懒共识**窗口；至少三位维护者后，适用**两位维护者批准**和十四天评论期。安全决策由安全官私下做出，第二位维护者出现后，由一位未涉入的维护者在 72 小时内共同决定，并在修复后公布。
- **反对与升级。** 反对必须陈述技术理由和补救措施。持续阻塞在十四天后仍未解决时升级至维护者；平局维持现状。仅有一位维护者时，维护者在 ADR/决策日志中记录未解决的反对意见、理由和决定。利益冲突必须披露，相关人员回避。每个正常或重大决策都记录在 `docs/adr/` 或决策日志中，并从实施 PR 链接。
- **维护者生命周期。** 在至少三个月持续贡献和评审后由维护者提名，经七天懒共识批准。六个月不活跃后授予荣誉身份，可应请求恢复。因违反行为准则或安全规定的移除在至少三位维护者后需要其余维护者的三分之二批准；人数较少时，决策维护者记录决定及任何未涉入评审。`GOVERNANCE.md` 变更遵循重大决策流程，包括 <3 名维护者的引导规则。

```mermaid
flowchart LR
    P["Proposal or pull request"] --> T{"Change type"}
    T -->|"routine"| R["Review, required checks,<br/>no unresolved objection"]
    T -->|"normal"| N["Issue or ADR,<br/>7-day comment period"]
    T -->|"significant"| S["ADR; fewer than 3 maintainers: maintainer approval + 7-day lazy consensus;<br/>3 or more maintainers: 2 approvals, 14-day comment"]
    T -->|"security"| U["Security officer (and, once available, one uninvolved maintainer),<br/>private decision, then advisory"]
    R --> M["Merge or close with a written reason"]
    N --> M
    S --> M
    U --> A["Fix, advisory, public record"]
```

**行为准则执行与 good first issue。** 报告发送到 `CODE_OF_CONDUCT.md` 中的私有联系人（发布前替换为受监控的地址或表单），在三个工作日内确认，由未涉入事件的维护者处理。执行使用文档化的阶梯：私下警告、临时禁止参与、永久禁止；行动记录理由，申诉提交给未涉入的维护者。发布匿名年度摘要。`good first issue` 必须有明确范围、验收标准、指定导师，并避免安全敏感或架构繁重的工作；首次贡献者 PR 在三个工作日内获得首次评审。分诊标签为 `type/*`、`area/*`、`priority/P0`–`P2`、`status/needs-repro`、`status/blocked`、`good first issue`、`help wanted`、`i18n` 和 `platform/*`。

| 步骤 | 行动 | 决定与记录 |
|---|---|---|
| 1 | 私下警告并说明预期行为 | 一名未涉入维护者；保密案件日志 |
| 2 | 临时禁止（最长 90 天）并附返回条件 | 两名未涉入维护者；向报告者告知结果 |
| 3 | 永久禁止 | 未涉入维护者三分之二投票；告知报告者；匿名年度摘要 |
| 申诉 | 由未决定该案件的维护者复议 | 书面理由；除出现新证据外为最终决定 |

上表中的法定人数在维护者数量足以满足时适用；发布启动阶段由唯一维护者记录决定及任何可获得的未涉入评审，涉及维护者的报告提交给外部未涉入评审者。

## 4. 文档与双语工作流

| 位置 | 内容 | 语言与同步规则 |
|---|---|---|
| `docs/design/` 和 `docs/zh-CN/design/` | 编号设计集（`00`–`15`；`05` 品牌、`06` 设计系统、`07` UX、`08` web/桌面、`15` guards） | 英文为规范；英文变更后 10 个工作日内更新 zh-CN，由 issue 和标签跟踪 |
| `docs/adr/` 和 `docs/zh-CN/adr/` | `NNNN-slug.md`，含状态、背景、决策、后果、替代方案（ADR-0001–ADR-0011） | 双语；架构、许可证、安全、API 和平台决策必须提供 ADR |
| `docs/user-guide/` | 设备和客户端使用、远程工作区、权限、可信设备 | 同一 PR 双语更新 |
| `docs/self-hosting/` | 快速开始、配置参考、运维、升级、备份/恢复、加固（实现设计 `10`） | 同一 PR 双语更新 |
| `docs/development/` | 工具链、按平台构建与测试、模拟器、贡献者签名、发布清单 | 同一 PR 双语更新 |
| `docs/troubleshooting/` | 以症状为先的指南，镜像设计 `10` §5.6，脱敏指引 | 同一 PR 双语更新 |
| `docs/README.md` | 文档索引和翻译状态 | 双语 |

**ADR 索引。** 当前 ADR 文件为 `0001-clean-repository-gpl.md`（GPL-3.0-or-later 干净仓库）、`0002-control-plane-stack.md`、`0003-runtime-configuration-and-trust.md`、`0004-deployment-profiles.md`、`0005-frontend-stack-and-i18n.md`、`0006-mobile-shared-go-engine.md`、`0007-performance-budgets.md`（`11` 中的单一性能账本）、`0008-visual-direction.md`（视觉与交互方向）、`0009-rust-rfb-auth-bridge.md`（Rust RFB 认证桥：回环 WebSocket、单次使用令牌、CSP）、`0010-release-signing-custody.md`（未签名构建 CI 与离线/HSM 发布签名；单一维护者发布启动令牌、第二位维护者后双人保管）和 `0011-signed-trust-documents.md`（已签名清单和信任文档；按主体 revision/sequence、双签重叠、退役仅验证密钥）。新 ADR 使用下一个空闲编号；所有引用必须解析到这些文件。第一轮决策 G1-01–G1-24、第二轮决策 G2-01–G2-15 和第三轮决策 G3-01–G3-09 已在归属文档 `00`–`15` 和这些 ADR 中实现（ADR-0004/0007/0009/0010/0011 按适用情况更新）；这些决议不需要额外 ADR。

- **翻译同步。** 英文是事实来源。每个英文 Markdown 文件在 `docs/zh-CN/` 下相同路径有 zh-CN 镜像，带 front matter `translation_of` 和 `source_rev`（被翻译的提交）。UI 字符串目录和面向用户的文档——包括 README、CLI 帮助、错误补救和安全修复发布说明——必须在同一 PR 中双语更新。设计文档和 ADR 可以先用英文落地，前提是 zh-CN 更新由 issue 跟踪且镜像在 10 个工作日内落地；CI 通过比较 `source_rev` 与源文件的最后变更来标记陈旧镜像，并应用 `i18n:stale`，这对面向用户的文档是发布阻塞项。`1.0.0` 发布必须为设计集 `00`–`15`、ADR `0001`–`0011`、所有面向用户文档和所有 UI 目录提供完整的 EN/zh-CN 对；陈旧的设计或 ADR 镜像是 1.0 发布阻塞项。
- **翻译评审与贡献者。** 每个翻译至少由一名 `zh-CN` 评审者批准（发布启动阶段，由维护者评审并记录批准，直到有单独的 `zh-CN` 评审者）；机器翻译只能作为未经评审的草稿，由人工编辑并批准。代码块、命令、配置键、错误码、许可证文本和产品名称保持不翻译。翻译 PR 不需要领域所有者代码评审，除非它们更改代码，且命名翻译评审者角色记录在 `MAINTAINERS.md` 中。发布说明和安全公告在发布前或发布当天翻译。
- **翻译执行项（C-04 / G1-24）。** 此快照中尚不存在 `docs/zh-CN/` 树。创建镜像树并完成设计 `00`–`15`、ADR `0001`–`0011`、用户/自托管/开发/故障排查文档和 UI 目录的已评审 EN/zh-CN 对，是 WS8 负责的明确 P1 交付物，且在完成前仍为 **1.0 发布门禁**；陈旧的设计/ADR 镜像（超出 10 个工作日窗口）或缺失面向用户的对会阻塞发布。CI 比较文件集、front matter `source_rev`、标题结构并标记陈旧镜像；机器翻译或未评审的镜像不能满足门禁。

```yaml
---
title: Deployment and Operations
translation_of: docs/design/10-deployment-and-operations.md
source_rev: <commit-sha>
---
```

1. 贡献者更改英文源，并且对于同 PR 文档，更新 zh-CN 镜像并将 `source_rev` 设置为包含英文变更的提交。
2. `zh-CN` 评审者检查术语、占位符、链接和完整性；机器翻译未经人工评审绝不批准。
3. 对于走 10 个工作日路径的设计文档和 ADR，文档负责人开启带 `i18n` 标签和目标日期的跟踪 issue。
4. `docs` 作业比较 `source_rev` 与源文件历史，检查文件和标题一致性，并标记陈旧镜像。
5. 发布经理在打任何发布标签前确认没有面向用户的陈旧镜像残留，并确认 `1.0.0` 具有完整的 EN/zh-CN 对且没有陈旧的设计或 ADR 镜像。

- **术语表。** `contracts/i18n/glossary.json` 是文档和 UI 的唯术语来源，字段为 `term`、`translation`、`definition`、`avoid` 和 `example`。变更需要文档负责人和 `zh-CN` 评审者。种子术语：

| 英文 | zh-CN | 避免 |
|---|---|---|
| Instance | 实例 | 站点、服务器集群 |
| Overlay | 覆盖网络 | 内网穿透、组网服务 |
| Egress node | 出口节点 | 代理机、机场 |
| Managed host | 受管主机 | 节点机、受控端 |
| Grant | 权限 | 令牌、授权组（权限元组在 UI 中称为权限） |
| Bootstrap bundle | 引导包 | 激活码、配置文件 |
| Bootstrap locator | 引导定位符 | 引导链接、激活链接（仅紧凑 `s`/`b`/`f` 定位符；不含引导包/令牌/成员密钥） |
| Trusted device | 可信设备 | 可信设备、白名单设备 |
| Quota cycle | 配额周期 | Billing cycle、套餐周期（1.x 无计费） |
| Subscription | 订阅 | 节点订阅、机场订阅 |
| Self-hosted | 自托管 | 私有化部署 |
| Device key | 设备密钥 | 设备密码 |

- **链接与图表检查。** `docs` CI 作业运行 markdownlint、`lychee` 检查链接（PR 内部锚点，外部链接每周带缓存和显式允许列表），以及每个图表的固定版本 Mermaid CLI 渲染。双语检查比较英文和 zh-CN 文件集及标题结构。禁止私有 URL 和个人示例；示例使用 `example.test` 和 `100.64.0.x`。
- **UI i18n 目录。** Web 和桌面使用 `apps/web/src/i18n/catalogs/en.json` 和 `zh-CN.json` 带类型化键（按 08 §5）；Android 使用 `res/values/strings.xml` 和 `res/values-zh-rCN/strings.xml`（包括 Android 复数资源）；HarmonyOS 使用 `en_US` 和 `zh_CN` 资源目录（包括 HarmonyOS 复数资源）；桌面原生菜单和服务器 problem-details 补救字符串也包含在内。`contracts/i18n/glossary.json` 是唯术语来源，必须与 05 §4 匹配。键遵循 `<area>.<component>.<purpose>`，不得通过拼接构造，一致性在**逻辑消息键 + 占位符层面**强制，允许区域有效复数形式：英文使用 `_one`/`_other`，中文使用 `_other`，原生平台按情况使用其复数资源格式（G1-24）。数字、日期和列表使用区域 API。CI 归一化复数后缀，比较逻辑键和命名占位符，并在 EN/zh-CN 中运行零/一/多夹具；缺失/多余逻辑键、占位符不匹配、空值、未翻译发布构建和 lint 标记的硬编码用户可见字符串都会失败。添加区域需要完整逻辑键覆盖、命名评审者、长字符串布局检查和正常决策。

| 检查 | 规则 | 门禁 |
|---|---|---|
| 键一致性 | 归一化区域有效复数后缀后，英文和 zh-CN 目录具有相同逻辑消息键集 | `web`、`android`、`harmony-static` 作业 |
| 占位符与复数一致性 | 相同命名占位符；每个区域使用其有效复数资源形式（英文 `_one`/`_other`、中文 `_other`、Android plurals/HarmonyOS 复数资源）并通过零/一/多夹具 | 相同作业 |
| 未翻译值 | 空值或复制英文句子使发布构建失败 | `release` 作业 |
| 硬编码文本 | Lint 拒绝组件和原生视图中的用户可见字面量 | 客户端 lint 作业 |
| 类型化键 | Web 和桌面针对生成的键类型编译 | TypeScript 构建 |
| 布局 | 在手机和平板视口上用长 zh-CN 字符串做截图检查 | UI 测试套件 |

## 5. CI/CD 门禁与分支保护

| 作业 | 运行器 | 触发条件 | 关键步骤 | 超时 | 阻塞 |
|---|---|---|---|---|---|
| `contracts` | ubuntu-24.04 | PR、main | OpenAPI 导出差异、精确字节协议黄金向量（清单/主机策略/票据/引导包、含签名的完整已签名引导包指纹、引导定位符规范化/QR Q-H 容量向量、权威状态转移、content_digest、bootstrap_id、G3-02 追赶/墓碑/强制双签向量、G3-03 主机策略/票据验证向量、密封引导包存储密钥/AAD 夹具、补丁版 noVNC 线路夹具）、公共引导查找契约/缓存/8 KiB 校验、Caddy `protocols h1 h2` 和 `egress-proxy`/`egress-ctl` 服务名夹具，跨 Python/Rust/Go/Kotlin/ArkTS/TS、版本同步检查（包括固定的 noVNC 版本）、schema 校验、变更日志/版本匹配 | 10 分钟 | 是 |
| `python` | ubuntu-24.04 | PR、main | 冻结依赖同步、ruff、mypy、带覆盖率的 pytest，包括 step-up 403/429 局部性、单调租约、密封已签发引导包存储/读取/擦除/AAD 篡改/主密钥轮换/备份恢复测试、G3-02 追赶测试、主机侧备份/冻结及 helper 实际 `ops.token` 路径/唯一 `maintenance_in_progress` 错误码测试、按服务身份（`egress-proxy` 10002/`egress-ctl` 10003 UID/挂载/UDS）、reset-enrollment、从上一发布的迁移测试 | 15 分钟 | 是 |
| `web` | ubuntu-24.04 | PR、main | `npm ci`、eslint、tsc、单元测试、生产构建、i18n 一致性、包预算 | 15 分钟 | 是 |
| `desktop-linux` | ubuntu-24.04 | PR、main | `cargo fmt --check`、clippy、`cargo test --locked`、Tauri 构建检查；打包的 noVNC 仅来自 `apps/desktop/third_party/novnc/`（固定上游 + 补丁，MPL 声明） | 45 分钟 | 是 |
| `desktop-windows` | windows-latest | PR、main | clippy、`cargo test --locked`、Tauri 构建检查；打包 noVNC 路径/固定检查；不上传安装包 | 45 分钟 | 是 |
| `remote-go` | ubuntu-24.04 | PR、main | go vet、staticcheck、测试、共享库构建冒烟；G3-02 追赶向量和规范像素格式/允许编码移动端解码器测试 | 15 分钟 | 是 |
| `host-agent` | ubuntu-24.04 + windows-latest | PR、main | 共享 `services/host-agent` go vet、`go test -race ./...`、SSH/RFB 防护原始客户端语料库（合法 SetPixelFormat/允许编码 + 恶意格式/编码）、主机主导传输子系统 begin/resume/write/commit/abort、单调租约（`GetTickCount64`/恢复即关闭；无 `QueryUnbiasedInterruptTime`）和双签测试、G3-02 追赶和 G3-03 既有固定主机策略/票据验证、持久主机固定路径/原子写入测试（Windows/Linux）、Windows 路径语料库和 Linux 单元 | 15 分钟 | 是 |
| `guards` | ubuntu、windows | PR、每夜 | PR 上必需单元测试（`packages/guards/**`、WS9/M5 交付物）；nftables 命名空间和 WFP 内核测试每夜在特权自托管运行器上（缺少运行器 = BLOCKED 证据） | 20 分钟 | 单元是；内核每夜 |
| `android` | ubuntu-24.04 + SDK | PR、main、标签 | PR：Gradle 测试、lint、调试构建。标签：必需的未签名发布 APK 构建供离线签名（CI 中无签名材料）；缺少 SDK/构建机器 = BLOCKED | 30 分钟 | 是；标签构建门禁 |
| `harmony-static` | ubuntu-24.04 | PR、main | Node 工具测试、JSON5 schema 检查、HAP 清单和许可证检查、G3-02 追赶/解码器格式测试；PR 仅运行静态检查（无 DevEco 构建）；可选每夜冒烟构建不同且绝不作发布豁免 | 10 分钟 | 是 |
| `harmony-build` | 自托管 Windows（或指定构建机器） | 标签强制；每夜可为冒烟预构建 | 未签名发布 HAP 的 DevEco 构建、ABI 和许可证校验；强制发布标签门禁；PR 仅运行 `harmony-static`；可选每夜冒烟构建是单独的非门禁便利项，绝不作发布豁免；仅在离线签名环境签名；缺少构建机器 = BLOCKED，绝不对标签可选 | 60 分钟 | 标签门禁 |
| `novnc-patch` | ubuntu-24.04 | PR、main | 验证 `contracts/version.json` 中固定的 noVNC 上游版本；获取/检出固定上游标签；确定性应用/比较 `apps/desktop/third_party/novnc/` 补丁和构建脚本；验证 MPL-2.0 声明、补丁/补丁源码/源码包清单；运行补丁版 noVNC 格式/编码/节奏单元测试（真实 TightVNC/TigerVNC 跟踪每夜/M0.5） | 15 分钟 | 是 |
| `license-secret-scan` | ubuntu-24.04 | PR、每夜 | gitleaks（PR 差异，每夜全历史）、`reuse lint`、许可证允许列表、`tools/check_personal_data`、品牌/名称/隶属扫描、SBOM 试运行；验证补丁版 noVNC MPL-2.0 声明、补丁/源码文件和发布源码包包含 | 10 分钟 | 是 |
| `docs` | ubuntu-24.04 | PR、main、每周 | markdownlint、lychee、Mermaid 渲染、EN/zh 文件和标题一致性、翻译陈旧 | 10 分钟 | 是 |
| `codeql` | ubuntu-24.04 | PR、每周 | 对 Python、JS/TS、Go、Kotlin 和 Rust 在受支持处运行 CodeQL | 30 分钟 | 是 |
| `dependencies` | GitHub | 每周、安全公告 | Dependabot 或 Renovate 分组；安全补丁立即处理；仅 CI 工具和锁文件维护自动合并 | — | 建议性 |
| `nightly` | ubuntu-24.04 + 特权自托管 Linux/Windows（guards 内核） | 每夜 | Compose 验收（单机和拆分、真实固定 Headscale 和 egress-proxy/egress-ctl）、干净拆分待定出口启动、Caddy admin off/公共 hs 允许列表负向测试、使用生产 UID 的出口拆分/防火墙（注册/TLS 预置/公共 HY2 认证；拒绝私有/回环/控制/覆盖网络/元数据/链路本地/CGNAT/组播；ctl 狭窄允许列表；UDS 对端 UID；TLS 旧对回退/重载）、Caddy+HY2 共存（`ss`/进程 UDP 443 归属、Caddy h1/h2、外部 HY2 认证、仅覆盖网络的 SOCKS/流量/指标）、引导定位符/公共查找允许列表/统一 404/no-store/日志脱敏/非消费验收加密封引导包定位符持久性/轮换/擦除/备份恢复、G3-02 追赶、G3-03 带持久固定/新租约/无陈旧权限的主机轮换重启、备份 helper/冻结/Headscale 静默、按服务 UID/TLS 续期、生命周期 reset-enrollment、Fresh/引导包/双签测试、维护 helper 路径/唯一错误码、通过 Rust 桥/主机防护对真实 TightVNC/TigerVNC 运行实际打包补丁版 noVNC 的真实线路跟踪（精确提议/颜色/节奏/剪贴板/发布 WebView）及补丁可复现性/MPL 声明/源码包、GetTickCount64/恢复即关闭、本地 ACME CA、升级/回滚、迁移夹具、合成性能 + **`soak-short` ≤180 分钟**、自托管运行器上的 guards 内核测试、镜像扫描 | 180 分钟 | 每夜门禁 |
| `soak-short` | ubuntu-24.04（GitHub 托管） | 每夜 | 单机和拆分上的短时浸泡 + Compose 验收 + 合成性能；包括设置在内 180 分钟内完成；超时/无界增长失败 | 180 分钟 | 每夜门禁 |
| `soak-24h` | **标有 `soak` 的自托管 Linux 运行器/VM**（`runs-on: [self-hosted, linux, soak]`）或外部监督的 VM；24 小时工作负载绝不使用 GitHub 托管 | 每周、1.0 RC、手动触发 | 在一个栈上连续 ≥24 小时浸泡（单机和拆分），带合成性能探针；上传持久证据（指标、日志、SHA-256 校验和、开始/结束时间戳）；清理（销毁/回收栈/卷，轮换临时凭据，验证无残留容器/卷）；托管工作流只可派发/收集；缺少运行器/证据 = **BLOCKED**，绝不用多次全新的 6 小时运行替代；**24 小时浸泡 + 基准账本为 1.0 RC 门禁** | 1620 分钟 | 每周证据；1.0 RC 门禁 |
| `build` | ubuntu-24.04、windows-latest、自托管 Windows（矩阵） | 标签 | 在干净环境中从标签构建或收集所有发布产物（包括平台构建作业产生的未签名 Windows 包和未签名 APK/HAP）、web 包、`meshctl.pyz`、服务器镜像；生成 `SHA256SUMS`、每个产物的 CycloneDX SBOM 和来源证明；按摘要构建并推送容器镜像，带无密钥 Sigstore/OIDC 签名加来源证明（`id-token: write`）；组装发布源码包，包括固定上游 noVNC + `apps/desktop/third_party/novnc/` 补丁/构建脚本/补丁文件/MPL 声明；为离线签名暂存输出，绝不发布 Release | 120 分钟 | 发布门禁 |
| `release` | 受保护的 `release` 环境 | 标签，在 `build` 和离线签名之后 | 验证标签/版本；对照已发布锚点验证 Ed25519 发布清单和平台包签名（按 §5 的 SHOULD 规则验证 Windows Authenticode、APK v2+/v3、HAP）、镜像无密钥签名/来源证明、哈希和 SBOM；验证补丁版 noVNC 源码/声明包含、强制 HAP 标签构建证据和 G3 收口证据；发布 GitHub Release 并按摘要镜像/提升镜像；发布后冒烟。绝不构建或签名发布产物 | 30 分钟 | 发布门禁 |

- **缓存与并发。** 缓存以锁文件哈希为键，由 PR 恢复，仅由受信任的 `main` 或标签运行写入；缓存不含密钥。推荐缓存为 cargo 注册表和 target 目录（可用时使用 sccache）、npm、uv/pip、Go 模块和构建缓存、Gradle 以及 Harmony 工具 npm 缓存。并发组仅取消被取代的 PR 运行；`main` 和标签上的运行绝不取消。产物 14 天后过期，发布资产除外。

| 生态 | 缓存 | 键 | 写入策略 |
|---|---|---|---|
| Rust | Cargo 注册表和 Git 检出、sccache target 缓存 | `Cargo.lock` 哈希和工具链版本 | 仅 `main` 和标签 |
| Node | npm 下载缓存、可选构建缓存 | `package-lock.json` 哈希 | 仅 `main` 和标签 |
| Python | uv 或 pip wheel 缓存 | 锁文件哈希和 Python 版本 | 仅 `main` 和标签 |
| Go | 模块缓存和构建缓存 | `go.sum` 哈希和 Go 版本 | 仅 `main` 和标签 |
| Android 与 HarmonyOS | Gradle 缓存、OHOS 工具缓存 | 版本目录、锁文件和 SDK 版本 | 仅 `main` 和标签 |

- **最小权限与运行器安全。** 默认工作流权限为 `contents: read`；`id-token: write` 仅授予使用 Sigstore/OIDC 对容器镜像和来源证明进行无密钥签名的那个作业，`contents: write` 加包发布权限仅限受保护的 `release` 环境，并按发布启动规则配置必需评审者（发布启动阶段为维护者；存在第二位维护者后为两名评审者，且强制双人保管）。第三方 action 必须固定到完整提交 SHA 并经过评审；`pull_request_target` 不得检出并执行 PR 代码。自托管运行器不得运行不受信任的 fork PR；此类作业需要 `safe-to-test` 标签和批准。`soak` 运行器/VM 是专用的可信环境（包括外部监督的 VM 选项），绝不用于不受信任的 fork PR；仅受信任的定时/手动触发工作流可以运行 `soak-24h`。构建和发布作业在临时运行器上运行；离线签名环境位于 CI 之外，运行器永远无法访问它。任何长期有效的签名私钥都不得存储在 GitHub secrets、CI 变量、工作流文件或运行器存储中。日志不得打印密钥或令牌。

```mermaid
flowchart LR
    T["Tag v1.0.0 on main"] --> V["Verify VERSION, CHANGELOG,<br/>ancestry, and tag signature"]
    V --> B["CI build jobs: unsigned artifacts,<br/>SHA-256 manifest, SBOM, provenance"]
    B --> I["Container images pushed by digest,<br/>keyless Sigstore/OIDC signing + provenance"]
    B --> O["Offline signing environment:<br/>air-gapped or org HSM/hardware token;<br/>maintainer at launch, two-person custody<br/>after a second maintainer; sign release<br/>manifest, Windows package, APK, HAP"]
    O --> R["CI release job: verify signatures,<br/>hashes, SBOM and provenance only"]
    I --> R
    R --> P["Publish GitHub Release,<br/>images by digest, SBOMs, signatures"]
    P --> Q["Post-release verification<br/>on clean machines"]
```

**`main` 和标签的分支保护设置。**

| 设置 | 值 |
|---|---|
| 拉取请求 | 必需；发布启动阶段：维护者在必需检查和适用的懒共识窗口之后自行合并（仅有一位维护者时不要求第二名人类）；第二位维护者出现后需一个批准；达到 ≥3 名维护者后，敏感 CODEOWNERS 路径需两个批准 |
| 代码所有者评审 | 有所有者的路径必需；发布启动阶段所有者即维护者 |
| 过期批准 | 推送时撤销 |
| 对话解决 | 合并前必需 |
| 线性历史 | 必需；繁忙时段启用合并队列 |
| 强制推送和删除 | 阻止；包括管理员 |
| 签名提交 | 应当（SHOULD）要求 |
| DCO | PR 中每个提交携带 `Signed-off-by`；检查必需 |
| 必需检查 | `contracts`、`python`、`web`、`desktop-linux`、`desktop-windows`、`remote-go`、`host-agent`、`guards`（单元）、`android`、`harmony-static`、`novnc-patch`、`license-secret-scan`、`docs`、`codeql`；`harmony-build` 是必需的发布标签门禁（PR 静态检查和可选每夜冒烟构建与之不同，绝不作为发布豁免），不是 PR 检查 |
| 所有者保护路径 | `VERSION`、`CHANGELOG.md`、工作流、`security/**` 和发布工具 |
| 标签 | 受保护规则集；仅发布经理；提交仅限从 `main` 可达 |

**发布流程（构建 → 离线签名 → 受保护的 `release` 环境；发布启动阶段：一名维护者配离线硬件令牌；第二位维护者出现后：双人保管）。**

1. 发布 PR 提升 `VERSION` 并将 `CHANGELOG.md` 从 `Unreleased` 移出；按 §3，发布启动阶段由维护者批准，达到 ≥3 名维护者后需两名批准者。
2. 发布经理用已签名的 `v<version>` 标签标记已合并的 `main` 提交。
3. CI `build` 作业在临时运行器上从标签运行，在干净环境中构建每个产物，产出**未签名**的 Windows 包、APK、HAP、web 包、`meshctl` 和服务器镜像（控制面加提供 `egress-proxy` 和 `egress-ctl` 的出口镜像）；`harmony-build` 标签作业在其自托管 Windows/指定构建机器上构建未签名 HAP（强制；缺失 = BLOCKED；PR 静态检查和可选每夜冒烟构建与之不同，绝不作为发布豁免），Android 作业构建未签名发布 APK；它们组装发布源码包（GPL 对应源码加固定上游 noVNC 源码、`apps/desktop/third_party/novnc/` 补丁/构建脚本/补丁文件及 MPL-2.0 声明），并记录工具链和基础镜像摘要、`SHA256SUMS`、每个产物的 CycloneDX SBOM 以及构建来源证明。输出进入受保护的工作流产物/暂存区，绝不进入公开 Release。
4. 来自同一标签的容器镜像按摘要推送到暂存注册表，并使用 Sigstore/OIDC 无密钥签名并附来源证明；其摘要记录为发布清单的输入。
5. 在离线签名环境（气隙工作站或组织 HSM/硬件令牌）中，**发布启动阶段的唯一维护者**对照 CI 哈希清单和来源证明验证每个下载的哈希，然后签署 Ed25519 发布清单（包括镜像摘要、SBOM 摘要、提交和构建输入）和平台包：Windows Authenticode（官方构建应当（SHOULD）签名；仅按下方标注规则才允许未签名）、Android APK 和 HarmonyOS HAP。一旦任命**第二位维护者**，双人保管即成为强制要求，两人共同验证并签署/见证仪式；这是 ADR-0010 离线保管的 G1-21 启动引导。私钥绝不进入一般 CI、构建运行器、工作流文件或 CI 变量。
6. 已签名清单、已签名包和签名通过受保护的 `release` 环境返回。CI `release` 作业**只验证**：对照 `security/release-keys.json` 和已发布锚点验证签名，验证镜像无密钥签名/来源证明、哈希和 SBOM，验证发布源码包中包含补丁版 noVNC 源码/补丁/MPL 声明并执行固定上游版本/补丁检查，确认自托管 `soak-24h` 证据/清理以及 G2/G3 验收/收口记录（包括六个 G3 收口用例）已被链接，然后创建并发布 GitHub Release，附二进制、安装器、移动端包、SBOM、来源证明、校验和、分离签名、源码包以及由 CHANGELOG 生成的说明；它按摘要同步/提升容器镜像。它绝不构建或签名发布产物。
7. 发布后检查在干净机器上下载并验证资产，比较容器摘要，并运行 `10-deployment-and-operations.md` 中的干净主机快速开始（Python 3.12、curl、OpenSSL、Docker Engine 27+、Compose v2.29+；`meshctl.pyz`、`SHA256SUMS`、分离签名以及独立发布密钥指纹验证）。

- **Windows Authenticode 与未签名构建。** 官方构建的 Windows 包应当（SHOULD）携带 Authenticode 签名，在离线签名环境（§6）中签名。仅当在发布说明、产物名称/元数据和更新器元数据/UI 中明确标注 `unsigned` 时才允许未签名构建；发布作业会拒绝该标注中的任何不一致。工具和 `meshctl` 默认不得拒绝未签名产物；`--require-platform-signatures`（及等价的发布验证标志）使缺少平台签名成为致命错误，官方签名发布必须使用它。发布说明记录 Authenticode 决定及任何残留风险。
- **M0.5 垂直切片门禁。** `14-delivery-roadmap.md` 中定义的 M0.5 门禁（固定 Headscale + 单机与拆分干净启动 Compose、密封已签发引导包存储/查找/擦除、带 MUST 双签的经认证权威追赶、两个客户端、按主体双签清单/304、带持久主机密钥固定项和主机主导传输的主机代理 SSH/RFB 防护/租约、两种配置档案的引导包、主机侧备份 helper/冻结/Headscale 静默（包括密封 blob 和恢复隔离）、带生产 UID 防火墙和出口 TLS 续期的 egress-proxy/egress-ctl 拆分、补丁版 noVNC 线路跟踪、Caddy h1/h2 + 公共 HY2 UDP 443 共存、按服务 UID/TLS 续期、出口待定/注册、Caddy admin off、Fresh step-up、GetTickCount64/恢复即关闭、只读 ops.token/唯一 maintenance_in_progress、G2 重点示例以及六个 G3 收口用例）必须通过并在分配并行客户端实现之前记录。其证据是 1.0 记录的一部分。
- **1.0 评审门禁。** `1.0.0` 标签要求记录自我评审、GPT-6-Astra xhigh 设计评审轮次、威胁模型验证和自动化安全测试结果且所有阻塞性发现已关闭；M0.5 门禁已通过；记录一次完整的 1.0 前**在自托管 `soak` 运行器/VM 上的连续 24 小时浸泡 + 基准账本**（持久指标/日志/校验和/时间戳及清理证据）（不推迟到 1.0 之后；缺少运行器/证据即 BLOCKED，绝不用多次全新的 6 小时托管运行替代）；记录 G2-01..G2-15 和 G3-01..G3-09 重点验收/收口证据（包括六个 G3 收口用例、GetTickCount64/恢复即关闭、维护 helper 路径/唯一错误码、补丁版 noVNC 线路/许可证/源码证据）；并且所有必需平台/主机证据齐备（HarmonyOS HAP 强制发布标签构建——PR 静态检查和可选每夜冒烟构建不同，绝不作为发布豁免；Android 构建、Windows/Linux 主机集成、真实固定 Headscale + Compose 单机/拆分、guards 内核测试；发布源码包中的补丁版 noVNC MPL-2.0 声明/源码）。发布启动阶段的维护者/保管人员配置如实写明（发布启动阶段一名创始人维护者；角色可以重叠；第二位维护者后双人保管）。缺少运行器/设备/构建机器/浸泡环境证据即 **BLOCKED**，不视为通过；任何范围缩减由负责人在发布评审中记录。在将实例暴露给不受信任网络之前建议进行独立第三方渗透测试；它不是 1.0 发布阻塞项，并作为残留风险记录在发布记录中。1.0 之后不适用任何推迟的外部评审门禁。
- **发布清单与保管。** `12-quality-testing-release.md` 中的发布清单在构建、离线签名和发布阶段记录产物哈希、可复现重建比较、M0.5 证据（G2 重点示例加六个 G3 收口用例）、带清理证据的自托管 24 小时浸泡 + 账本、精确字节信任文档向量和平台证据；它还记录补丁版 noVNC 固定版本/补丁应用检查、MPL-2.0 声明和发布源码包包含，并保持 HarmonyOS HAP 发布标签构建为强制，同时区分 PR 静态检查和可选每夜冒烟构建（绝不作为发布豁免；G3-09）。任何哈希不匹配、缺失 SBOM、无法验证的签名、不一致的 `unsigned` 标注、缺失补丁版 noVNC 源码/声明证据或缺失必需证据都会阻塞发布。每个产物和阶段只有一条分级/保管规则：构建作业产出未签名产物，离线/HSM 环境签名，受保护的 `release` 作业验证/发布；移动端签名沿用同一规则——发布启动阶段单一维护者配离线硬件令牌，第二位维护者后双人保管（ADR-0010）——不单设移动端保管规则（G2-15）。验证对官方签名发布使用 `--require-platform-signatures`，并以干净主机快速开始检查结束。

- **每夜验收（≤180 分钟，托管）。** 每夜作业运行单机和拆分配置的 Compose 验收套件，使用真实固定 Headscale 和 `egress-proxy`/`egress-ctl`、干净拆分待定出口启动、Caddy admin-off/公共 hs 允许列表负向测试、带生产 UID 和 UDS 对端 UID 检查及 TLS 旧对回退/重载的出口拆分/防火墙、Caddy+HY2 共存（`ss`/进程 UDP 443 归属、Caddy h1/h2、真实外部 HY2 认证、仅覆盖网络的 SOCKS/流量/指标）、主机侧备份 helper/冻结/静默（包括密封引导包 blob）和恢复隔离、带真实 Caddy 路由的密封已签发引导包定位符持久性/轮换/擦除/AAD 篡改/备份恢复测试、G3-02 追赶和 G3-03 带持久固定项/新租约/无陈旧权限的主机轮换重启、Fresh step-up 403/429 局部性和引导包/reset-enrollment 生命周期、按主体清单/content_digest 和双签/状态测试、按服务 UID/TLS 续期、维护 helper 实际 `ops.token` 路径/唯一 `maintenance_in_progress` 错误码、通过 Rust 桥/主机防护/真实 TightVNC/TigerVNC 运行实际打包补丁版 noVNC（精确线路提议、颜色、60/30/15 节奏、剪贴板、发布 WebView）以及补丁可复现性/MPL/源码检查、GetTickCount64/恢复即关闭、升级和回滚、密钥轮换、迁移夹具、针对本地 ACME CA 的证书续期、合成性能加 **`soak-short` ≤180 分钟**，以及在特权自托管运行器上的 `guards` WFP/nftables 内核测试（PR 上仍要求单元测试）。缺少自托管运行器会使内核证据为 BLOCKED。
- **性能门禁。** 基准测试对照 `11-performance-engineering.md` 中的预算；超过 10% 的回退在报告中标注，超过 20% 的回退阻塞下一个发布，除非维护者在发布 issue 中记录注明负责人和日期的豁免。
- **浸泡与演练（G2-14）。** `soak-short` 在 ≤180 分钟每夜作业内于 GitHub 托管运行器上运行。`soak-24h` 在标有 `soak` 的专用自托管 Linux 运行器/VM（`runs-on: [self-hosted, linux, soak]`）或外部监督的 VM 上运行，绝不在 GitHub 托管运行器上运行（无论请求的超时如何，GitHub 托管作业上限为 6 小时）；托管工作流只能派发该作业并收集/验证产物。工作负载在一个栈（单机和拆分）上连续运行 ≥24 小时，跟踪内存/磁盘/WAL/延迟漂移和租约/通道清理，并上传持久证据（指标、日志、SHA-256 校验和、开始/结束时间戳）。清理是强制且经过验证的：销毁/回收栈和卷、轮换临时凭据/令牌，并确认无残留容器或卷。缺少 `soak` 运行器或缺少证据/清理即 **BLOCKED**，绝不豁免或用多次全新的 6 小时栈替代。浸泡环境上的一次完整 **24 小时浸泡 + 基准账本**是 1.0 RC 门禁，而不是 1.0 之后汇报（G1-22）。**每季度**的离线解密/恢复演练由循环 issue 跟踪，其结果从发布说明链接（B-09）。

## 6. 安全披露与发布签名

**SECURITY.md 内容。** 该文件必须包含以下章节。报告地址和 PGP 指纹在发布前替换之前为占位符。

| 章节 | 必需内容 |
|---|---|
| 支持的版本 | 1.x 中最新次版本和上一个次版本接收安全修复；EOL 表和升级建议 |
| 报告渠道 | GitHub 私有漏洞报告加一个受监控地址（`security@example.test` 占位符）；PGP 密钥位于 `security/pgp-key.asc` 并附指纹 |
| 报告内容 | 受影响版本和组件、影响、复现、脱敏日志、联系方式和致谢偏好 |
| 范围和安全港 | 范围内的组件和端点、范围外事项、善意研究安全港 |
| 响应目标 | 2 个工作日内确认，5 个工作日内分诊，7 天内修复或缓解（严重）、30 天（高）、90 天（中）、下一个发布（低）；24 小时内遏制主动利用事件 |
| 披露 | 90 天或修复发布，以先到者为准；GitHub Security Advisories、CHANGELOG Security、在适当时申请 CVE、致谢报告者 |
| 赏金与团队 | 无金钱赏金；除非拒绝否则公开致谢；安全团队范围和利益冲突规则 |

**安全响应 SLA。** 以下目标适用于每份报告；严重性在分诊时指定，观察到利用时可以提高。主动利用遏制适用于任何初始严重性分级。

| 阶段或严重性 | 目标 |
|---|---|
| 确认报告 | ≤2 个工作日 |
| 分诊 | ≤5 个工作日 |
| 严重修复或缓解 | ≤7 天 |
| 高修复或缓解 | ≤30 天 |
| 中修复或缓解 | ≤90 天 |
| 低修复 | 下一个发布 |
| 主动利用事件遏制 | ≤24 小时 |

- **安全团队（发布启动引导，G1-21）。** 安全官角色自发布启动起即存在，可由创始人维护者担任；它不是一个虚构的独立人员。存在第二位维护者后，至少两名维护者承担安全角色，其中一名为安全官。分诊和修复决策由安全官做出，第二位维护者可用后，由一名未涉入的维护者共同决定；利益冲突者回避；报告在协同披露之前保持在私有公告中。记录每个公告的日期及其修复版本，发布后评审检查该问题类别是否需要新的测试或 lint 规则。

**发布签名架构（ADR-0010，G1-21）。** 两阶段交接保持不变：CI `build` 作业从标签产出未签名产物、哈希、SBOM 和来源证明；离线/HSM 签名环境签署发布清单和平台包；受保护的 CI `release` 作业只验证签名/校验和/来源证明并发布。容器镜像带无密钥 Sigstore/OIDC 签名加来源证明构建并推送，并按摘要记录在已签名清单中。发布启动阶段由**单一维护者**使用**硬件令牌**进行离线签名；`security/release-keys.json` 和公共锚点通过独立渠道发布并交叉核对。一旦任命第二位维护者，发布密钥和平台签名密钥必须实行**双人保管**。任何必需证据缺口（缺少平台构建、运行器、设备或构建机器）均为 **BLOCKED**，不能视为通过或豁免；发布经理在发布记录中记录该缺口及任何经负责人批准的范围缩减。

| 密钥或凭据 | 用途 | 保管 | 访问 | 轮换 |
|---|---|---|---|---|
| 发布签名密钥（Ed25519） | 签署发布清单（产物哈希、镜像摘要、SBOM 摘要、提交、构建输入）和密钥轮换声明 | 离线发布签名环境：气隙工作站或组织 HSM/硬件令牌；加密离线备份存放在两个独立位置；绝不位于一般 CI、GitHub secrets、CI 变量、构建运行器、开发者笔记本或受 DPAPI 保护的用户级存储中 | 发布启动阶段单一维护者持有离线硬件令牌；**任命第二位维护者后强制双人保管** | 每年、角色变更时或存疑时；新密钥由旧密钥交叉签名 |
| Windows Authenticode 密钥 | 在离线签名环境中签署官方 Windows 安装器和可执行文件 | 离线发布签名环境（组织 HSM/硬件令牌或气隙工作站）；绝不在构建机器或一般 CI 上 | 发布启动阶段由维护者离线令牌访问；第二位维护者后双人访问并留审计轨迹；官方构建应当（SHOULD）签名 | 每年或角色变更时 |
| Linux 仓库签名密钥 | 在离线签名环境中签署仓库元数据和包 | 离线发布签名环境（组织 HSM/硬件令牌或气隙工作站） | 发布启动阶段由维护者离线令牌访问；第二位维护者后双人访问并留审计轨迹 | 每年或角色变更时 |
| Android 上传/发布签名密钥 | 在离线签名环境中签署发布 APK/AAB（签名方案 v2+/v3） | 离线发布签名环境（组织 HSM/硬件令牌或气隙工作站）；无仓库或 CI 密钥存储 | 发布启动阶段由维护者离线令牌访问；第二位维护者后双人访问和恢复流程；每年测试 | 角色变更时；恢复计划每年测试 |
| HarmonyOS HAP 签名材料 | 在离线签名环境中签署发布 HAP；内容检查器在发布前验证 | 离线发布签名环境（组织 HSM/硬件令牌或气隙工作站）；无仓库或 CI 密钥存储 | 发布启动阶段由维护者离线令牌访问；第二位维护者后双人访问和恢复流程；每年测试 | 角色变更时；恢复计划每年测试 |
| 容器镜像和来源证明签名 | 可验证的无密钥镜像签名和来源证明 | 发布工作流中使用短生命周期身份（`id-token: write`）的无密钥 Sigstore/OIDC，无长期签名密钥；验证策略固定签发者、身份和工作流 | 发布经理通过受保护环境访问；发布作业在同步/提升镜像前验证 | 每次运行临时生成；策略每年评审 |
| GitHub 组织和域名 | 源码、发布、DNS、维护者身份 | 组织拥有的账户并强制 2FA；恢复码在发布启动阶段由创始人持有，任命第二位维护者后由两名维护者持有 | 维护者和发布经理 | 维护者离开时；每 6 个月评审 |
| 实例密钥 | `10` 中描述的按部署密钥 | 运维者所有；项目绝不生成或存储 | 仅运维者 | 按 `10` §5.3 |

**发布密钥仪式检查清单。**

- 发布启动阶段由单一维护者操作气隙机器或硬件令牌并记录仪式；任命第二位维护者后，两人出席（一人操作，另一人见证并记录），两人在签名前都验证 CI 哈希清单、SBOM、来源证明和镜像摘要。
- 仅当带标签的 CI `build` 作业完成且强制 `harmony-build`/Android 标签构建产出了未签名产物后才开始仪式；发布签名者在签名前验证 CI 哈希清单、SBOM、来源证明和镜像摘要。
- 发布清单和平台包（Windows Authenticode、APK、HAP）用上述密钥签名；任何私钥都不进入 CI。未签名 Windows 产物仅在按 §5 标注 `unsigned` 时允许，官方签名发布通过 `--require-platform-signatures`。
- 密钥使用已发布参数生成；加密备份存放在两个独立位置，并在第二台设备上测试恢复。
- 公钥、指纹和验证命令公开发布，并通过至少两个渠道交叉核对。
- 使用已发布的验证脚本对测试产物进行签名和验证；仪式记录存放在 `security/ceremonies/YYYY-MM-DD.md`。

- **发布密钥连续性。** `security/release-keys.json` 列出活动密钥和退役公钥及其有效期窗口和轮换声明。`meshctl` 和客户端固定至少两个密钥，因此轮换绝不会使受支持版本被搁置。新密钥至少在首次使用前 90 天公布，在其下的首个发布在旧密钥可用时由旧密钥和新密钥双重签名，重叠期结束后旧密钥标记为退役。公钥和指纹发布在仓库、发布说明和文档中。验证命令是 `10-deployment-and-operations.md` 中干净主机快速开始的一部分：运维者必须通过文档化的独立渠道验证发布密钥 SHA-256 指纹，然后才信任 `security/release-key.pub`，随后在运行 `meshctl.pyz` 之前使用 OpenSSL/minisign 验证 `SHA256SUMS` 及其分离签名。

**泄露或失陷响应。** 如果怀疑签名密钥、令牌或密钥材料已暴露：

1. 暂停发布和签名。
2. 撤销密钥和任何相关令牌。
3. 审计工作流日志、产物和访问记录。
4. 发布包含受影响版本和产物的公告。
5. 发布由旧密钥（如果仍受信任）和新密钥签名的密钥轮换声明。
6. 重新签名并重新发布产物，从发布和注册表中移除受失陷影响的资产，同时保留证据。
7. 告知用户如何更新固定的密钥以及哪些产物不应信任。
8. 完成事后评审；提交的密钥必须视为已公开并立即轮换，因为仅重写历史从来不是补救措施。

- **构建完整性与签名交接。** CI `build` 作业从标签运行，使用临时运行器，按摘要或提交固定基础镜像和 action，且绝不接收签名私钥；它们将未签名产物、`SHA256SUMS`、每个产物的 SBOM 和来源证明发布到受保护的暂存区。离线签名环境在签署发布清单和平台包之前验证这些哈希和来源证明；签名输出通过受保护的 `release` 环境返回，`release` 作业在那里验证每个签名、摘要和 SBOM 并发布。容器镜像由发布工作流构建并推送，使用 Sigstore/OIDC 无密钥签名加来源证明，其摘要在发布前记录在已签名发布清单中。工具默认不拒绝未签名 Windows 产物，但 `--require-platform-signatures` 强制执行所需平台签名，并用于官方签名发布。在生态允许处追求可复现构建；当构建不能逐位可复现时，SBOM 和来源证明加已签名校验和是最低证据。发布经理在宣布发布前验证下载的资产和已发布摘要列表。

## 7. 社区与兼容性策略

**公共兼容面。** 1.x 内变更必须为增量：服务器不得移除或重命名字段、更改字段语义或移除稳定错误码；客户端必须忽略未知字段并容忍新的枚举值。新端点和可选字段是次版本发布，修复是补丁版本，破坏性变更需要 2.0.0，并与 v1 并行推出新的 `/api/v2` 前缀。

| 兼容面 | 稳定性 | 变更规则 |
|---|---|---|
| `/api/v1` | 公开，1.x 内稳定 | 仅增量；2.0 移除 |
| `/sub/*`、`/usage/*` | 公开，1.x 内稳定 | 增量的头和字段；令牌语义不变 |
| `GET /api/v1/bootstrap/{bootstrap_id}` | 公开，1.x 内稳定；仅在公共门户 `mesh.<domain>` 上提供（完整门户服务集：`/sub/*`、`/usage/*`、`GET /api/v1/well-known/mesh`、本查找） | 仅增量；128 位能力，无认证/cookie/CORS，GET 无请求体/查询，仅对 `status='issued'` ∧ `erased_at IS NULL` ∧ 未过期 ∧ 设备状态属于 `{pending, active}` 的引导包，从密封存储逐字返回完整已签名引导包 JSON ≤8 KiB（已停用设备在停用期间返回 404；其 blob 可保留至过期/擦除），绝不消费，统一 404 且不提供预言机；绝不在 admin/internal/ops/hs `8003`/egress `8002` 上注册；2.0 移除 |
| 密封的已签发引导包存储（`bootstrap_bundles`，G3-01） | 密封不可变引导包列：`bundle_ciphertext`（AES-256-GCM）、`bundle_nonce`（12 字节）、`bundle_aead='aes-256-gcm'`、`bundle_key_epoch`、`bundle_sha256`、`bundle_bytes ≤8192`、`erased_at`；存储密钥 = HKDF-SHA256(实例主密钥, salt `OwnMesh bootstrap-store v1`, info `instance_id \|\| "\n" \|\| bootstrap_id`)；AAD 绑定 `OwnMesh bootstrap-store v1\n`、实例、引导包、设备、用途、过期时间、SHA-256 十六进制 | 存储 v1 内增量；已存储字节绝不重新生成；权威轮换保持存储字节/指纹不变，主密钥轮换在同一事务中取代/擦除旧纪元；最终擦除将密文置空并保留审计元数据；普通 `/sub` 仍仅使用摘要 |
| 引导定位符（`ownmesh://join/v1`） | 公开交付格式，1.x 内稳定 | 路径 `/v1`，查询严格按顺序为 `s,b,f`，规范百分号编码，ASCII ≤512 字节，`b` 为 32 位小写十六进制，`f` 为 64 位小写十六进制，表示包含 `signature` 的完整 `OwnMesh bootstrap v1` 指纹；仅注册显示单个 Q/H 二维码，且绝不包含引导包/令牌/成员密钥；旧的内嵌引导包链接被拒绝，不提供兼容模式；手动回退是完整已签名引导包 JSON 粘贴/文件 ≤8 KiB |
| 引导包 schema（`contracts/bootstrap`） | 带版本，必需 `v`（=1）；无 `version` 或 `role` 字段；`device.kind` ∈ `client`、`target`、`infrastructure`、`proxy_only`；`bootstrap_id` 精确为 32 位小写十六进制（128 位）；每条交付路径中完整已签名引导包 JSON ≤8 KiB（8192 字节）；`authority_keys[].status` ∈ `{active,next,retiring,verify_only,retired}`；`host_policy_keys`/`password_ticket_keys` 保留不带签名者状态的密钥对象 | 新的 `v` 版本为增量；1.x 客户端验证并接受受支持的 `v` 引导包；字段列表和 8 KiB 上限由 `contracts/bootstrap` 拥有；超过 8 KiB 在签发、粘贴/文件和查找响应时拒绝 |
| 已签名信任文档（`inventory`、主机策略、桌面密码票据） | JSON 对象信封 `{payload:<object>, signatures:[{kid,signature}]}`，签名覆盖 ASCII 前缀与 `RFC8785(payload_object)` 的拼接（前缀为 `OwnMesh inventory v1\n`、`OwnMesh host policy v1\n`、`OwnMesh desktop password v1\n`）；主机策略载荷 `{v,target_id,target,nonce,issued_at,expires_at,policy_revision,peers,grants,host_policy_keys,password_ticket_keys}`；票据 `{ticket:{payload:{v:1,source_id,target_id,challenge,expires,issued_at},signatures:[...]},expires_at}`；未知字段和重复 `kid` 被拒绝；`kid` 为小写 `[a-z0-9_-]{1,32}`；无填充 base64url | 仅在文档 `v` 内增量；线路字节由 `contracts/protocol/vectors/` 中的精确 JSON+签名向量冻结；Python/Rust/Go/Kotlin/ArkTS/TS 运行器在合并/发布前必须逐字节匹配（G2-03）；G3-02 追赶允许既有合格签名者引入未见过的 `kid`，并带不可变绑定/永久墓碑，而重叠期必须对每个活动+退役权威密钥双签；G3-03 主机验证任何已持久化的既有固定签名者，忽略未知见证签名，对畸形/重复/未知/不匹配输入故障关闭，并保留持久固定/墓碑状态 |
| 协议黄金向量（`contracts/protocol`） | 带版本的常量和 `vectors/`；初始签发、仅过期刷新、重叠、退役、主机策略双签、票据、引导包、权威状态转移、G3-02 追赶/墓碑/必须双签、G3-03 主机策略/票据验证、密封存储密钥/AAD、补丁版 noVNC 线路提议/节奏、content_digest、bootstrap_id、GetTickCount64/恢复即关闭夹具的精确字节 | 版本提升须在全部六个运行器中带跨语言测试；添加向量而未更新所有消费方会使 CI 失败 |
| `deployment.toml` / `control.toml` | schema 版本 1（`contracts/config`）；`overlay.ipv4_cidr` 位于 `100.64.0.0/10` 内（默认 `100.64.0.0/16`，/16–/24），`overlay.ipv6_cidr` 为位于 `fd7a:115c:a1e0::/48` 内的 /48–/64（拒绝如 `fd00:64::/48` 的任意 ULA）；Caddy 以 `admin off` 运行（无管理 API），并在每个 server 上显式配置 `protocols h1 h2`（无 HTTP/3/QUIC，无 UDP 443）；按服务 UID/GID 矩阵（control-plane `10001`、caddy `20001`、headscale `20002`、`egress-proxy` `10002`、`egress-ctl` `10003`、overlay-client `20003`）；`ops.token` 仅位于只读不可变密钥根；维护 API 唯一错误码 `maintenance_in_progress`（503） | 增量的键；弃用的键警告两个次版本，然后报错；校验时拒绝无效前缀/管理 API/Caddy HTTP-3 配置；更改出口服务名/UID 或维护错误码需要新的 schema/破坏性决策 |
| Caddy 协议与公共 UDP 443（G3-06） | 每个 Caddy server 使用 `protocols h1 h2`（TLS 上的 HTTP/1.1 + HTTP/2；禁用 HTTP/3/QUIC；Caddy 不打开 UDP 443）；HY2 在 `egress-proxy` 中绑定公网/通配 `0.0.0.0:443/udp`（默认），与已采纳覆盖网络身份无关；SOCKS/中继/指标仍仅限覆盖网络 | 协议/归属变更需要 ADR 和更新的共存测试；不作 HTTP/3 性能声明或基准 |
| 单调租约时钟（G3-07） | 包含挂起时间的单调经过时间：Linux `CLOCK_BOOTTIME`、Windows `GetTickCount64`（包括睡眠/休眠）；不使用 `QueryUnbiasedInterruptTime`；没有包含挂起时间的时钟的平台/API 在恢复时关闭通道，并在 I/O 前刷新；租约截止 = `fetch_start + (expires_at - issued_at)` | 规范行为冻结；替换 API 需要验证时钟包含挂起，并附带测试；不用墙钟/收据延长 |
| 补丁版 noVNC 固定与线路契约（G3-05） | 打包桌面应用仅使用固定的上游 noVNC（确切版本在 `contracts/version.json`）+ `apps/desktop/third_party/novnc/` 下的第一方小型补丁；MPL-2.0 声明/补丁/构建脚本/源码公开；规范像素格式（移位 16/8/0）、允许编码（Raw/CopyRect/Hextile/Tight 过滤器 0–4/DesktopSize/ExtendedDesktopSize/Fence）、无 Continuous Updates/`EnableContinuousUpdates`、请求节奏为 60/30/15 请求 | 上游升级需要重新生成补丁、对照固定上游的确定性应用检查、真实 TightVNC/TigerVNC 线路跟踪，以及发布源码/声明更新；不发布未修改的上游 noVNC |
| 维护 API 与运维令牌（G3-08） | `ops.token` 仅存在于只读不可变密钥根的 `secrets.dir/ops.token`（`0400`、`10001:10001`），由主机侧 helper 从主机密钥路径/卷读取；所有维护错误使用唯一错误码 `maintenance_in_progress`（HTTP 503）；`maintenance_freeze` 仅保留为数据库设置名，不是 API 错误 | 契约快照冻结该唯一错误码；未经契约/版本变更不得新增维护错误码；可写的验证器/auth-secrets 绝不保存 `ops.token` |
| `/internal/v1` | 内部，为拆分部署带版本 | 可在 1.x 内随滚动兼容变更；不是公共契约 |

**引导包字段。** `contracts/bootstrap` 拥有该 schema：必需 `v`（=1）、`purpose`（`enroll` 或 `reauth`）、`instance_id`、`origin`（规范 HTTPS 覆盖网络管理来源，无路径）、`portal_origin`（规范公共门户来源）、`internal_origin`（规范仅覆盖网络内部来源）、`subscription_url`（`portal_origin` 上以 `/sub/{43-char token}` 精确结尾的规范 HTTPS URL）、`token`、`device{id,name,kind}`、`authority_keys`（带 `status` 的规范密钥对象；初始引导包种子可以包含 `active`/`retiring`/`next`，其签名必须在所含 `active`/`retiring` 密钥下验证）、`bootstrap_id`（在所有位置精确为 32 位小写十六进制字符，128 位）、`issued_at`、`expires`、`signature`；条件字段 `headscale_url`（覆盖网络设备必需，`proxy_only` 缺失）、`membership_key`（仅用于 `purpose=enroll` 的覆盖网络设备；`reauth`/`proxy_only` 缺失）、`host_policy_keys` 和 `password_ticket_keys`（当设备为受管主机时两者都必需，通常为 `device.kind == "target"` 或活动 targets 行；不带签名者状态字段的规范密钥对象）、`dns_rules`；可选 `control_ca`（base64url DER，仅当部署使用内部 CA 时必需）。在适用 `headscale_url` 处，各来源必须是不同的规范来源。受管主机能力来自活动的 `targets` 行，而不仅来自 `kind`；源资格为 `kind ∈ {client,target}`。阶段校验按配置档案而异：`phase=join` 携带 `169.254.0.0/16` 内无路由的仅链路 TUN；`phase=final` 携带受支持覆盖网络前缀内的 Headscale 采纳 IPv4/IPv6，且 `egress_available` 跟随 `egress.phase`（待定时为 `false`，不渲染出口出站/SOCKS 端点；经认证的注册设置 active/固定项并递增 `subscription_rev` 后为 `true`）。限制：在每条交付路径（粘贴/导入的 JSON、`GET /api/v1/bootstrap/{bootstrap_id}` 响应和签发）中，完整已签名引导包 JSON 为 ≤8 KiB（8192 字节）；二维码/深链定位符 `ownmesh://join/v1?s=<percent-encoded canonical portal_origin>&b=<bootstrap_id>&f=<64-lowercase-hex fingerprint>` 单独为 ≤512 字节，仅包含有序的 `s`/`b`/`f`，使用规范百分号编码，单个 Q/H 二维码符号，且绝不内嵌引导包/令牌/成员密钥；`f` 是覆盖包含 `signature` 的完整已签名引导包的完整 `OwnMesh bootstrap v1` 指纹；生命周期 ≤15 分钟，校验窗口 ≤20 分钟。公共查找是非消费性的，解密密封存储并仅返回 `status='issued'` ∧ `erased_at IS NULL` ∧ 未过期 ∧ 设备状态属于 `{pending, active}` 的引导包（已停用设备在停用期间返回统一 404；其 blob 可保留至过期/擦除；消费/取代/过期/撤销/重置/恢复擦除均返回统一 404），为 `no-store` 且无 ETag/cookie/CORS，且仅在公共门户 `mesh` vhost 上提供（绝不在 admin/internal/ops/hs `8003`/egress `8002` 上）；旧的内嵌引导包深链被拒绝。

**信任文档线路契约（G2-01/G2-03）。** 清单、主机策略和桌面密码票据响应是 JSON 对象，绝不是 base64 载荷字符串：`{payload:<JSON object>, signatures:[{kid, signature}, ...]}`。签名字节是对 `ASCII(prefix) || RFC8785(payload_object)` 的 Ed25519 签名，无尾随换行；前缀为 `OwnMesh inventory v1\n`、`OwnMesh host policy v1\n` 和 `OwnMesh desktop password v1\n`。`kid` 为小写 `[a-z0-9_-]{1,32}`；签名和密钥为无填充 base64url；未知字段和重复 `kid` 被拒绝；签名顺序在语义上不重要。清单的 `authority_keys` 携带已签名的 `status ∈ {active,next,retiring,verify_only,retired}`；主机策略/密码票据/备份密钥对象保留 `{kid,purpose,public_key,not_before,not_after}`，不带 `status` 字段。`content_digest = SHA-256(RFC8785(payload_object minus {sequence, issued_at, expires}))`，因此在同一 revision 上的仅过期刷新保持摘要和活动会话。信封的 `signatures` 仅作为见证载体，绝不派生或扩大信任；验证要求至少一个来自既有合格签名者（`active`/`retiring`）的有效签名，并且仅对已见过的 `kid` 应用向前转移（`next→active`、`active→retiring`、`active|retiring→verify_only`、任何→`retired`），而由既有合格签名者认证的载荷可以直接将未见过的 `kid` 引入为 `active`/`retiring`/`verify_only`/`next`，或记录未见过的 `retired` 墓碑（G3-02 追赶）；`verify_only|retired→active|next|retiring` 被拒绝，墓碑（包括密钥绑定）永久有效，仅由见证者引入或没有既有合格签名者的未知 `active`/`retiring` `kid` 被拒绝。在目标权威重叠期间，每个 `active` 和 `retiring` 权威密钥必须（而非 SHOULD）签署清单信封；签发始终为双签。主机策略和密码票据响应使用 G3-03 主机接受规则：至少一个在已持久化的既有固定密钥下的有效签名，未知/未固定的见证签名被忽略，畸形签名/重复 `kid`/未知字段/无效密钥/载荷固定值不匹配时故障关闭，重叠响应包含活动密钥和每个退役密钥。初始签发、仅过期刷新、重叠、退役、主机策略双签、票据、引导包、G3-02 追赶/墓碑/必须双签以及恶意退役密钥追加的精确 JSON+签名字节向量冻结在 `contracts/protocol/vectors/` 中，由 Python、Rust、Go、Kotlin、ArkTS 和 TS 运行器消费；跨语言不匹配会使 `contracts`/发布失败。

**部署信任边界（G2-02/G2-06/G2-09/G3-04/G3-06/G3-08）。** Caddy 在每个配置档案中以 `admin off` 运行，并在每个 server 上显式配置 `protocols h1 h2`（TLS 上的 HTTP/1.1 + HTTP/2；无 HTTP/3/QUIC，无 UDP 443）；不存在 `127.0.0.1:2019` 监听器或配置 API，配置变更使用 `caddy validate` + 原子文件替换 + 服务重启，并通过公网/覆盖网络 HTTPS vhost 和 `meshctl status` 做健康检查（绝不使用管理 API）。两种配置档案下出口都拆分为两个进程/服务：`egress-proxy`（UID 10002）仅运行 Hysteria 2 公网通配 `0.0.0.0:443/udp`（默认，与已采纳覆盖网络身份无关）以及已采纳覆盖网络地址上的 GOST SOCKS5 `:21080/tcp` 和中继 `:21100-21199/udp`；其出站防火墙/cgroup 策略拒绝回环、RFC1918 私有、链路本地、CGNAT/覆盖网络、组播、元数据（`169.254.169.254`/`169.254.0.0/16`）和主机本地目标，仅允许公网互联网（无客户端出站回环例外；以 proxy-owned secret 保护的仅回环统计 API `127.0.0.1:21090/tcp` HY2 trafficStats 与 `127.0.0.1:21091/tcp` GOST API/metrics 是入站监听器）；它不持有任何控制 API/指标令牌或控制凭据，通过命令 helper 在 `/run/ownmesh/egress/auth.sock`（`/auth/hy2`）认证 HY2 客户端、通过 gRPC 插件在 `/run/ownmesh/egress/gost-auth.sock` 认证 GOST 客户端（对端 UID 检查；ctl 仅接受 UID 10002；可选 `proxy-stats.sock` 仅辅助/诊断，非唯一统计来源）。`egress-ctl`（UID 10003）运行认证适配器、已采纳覆盖网络 `:9100/tcp` 上的流量/指标/健康 HTTPS（`/traffic` JSON 采集器、`/metrics` Prometheus 文本、`/healthz`；每个请求 Bearer `egress.metrics_token` 常量时间校验，`no-store`；P-256 固定值）、注册/固定项暂存和 TLS 续期；其出站允许列表仅为回环 `127.0.0.1:8002`（或 `[::1]:8002`）、用于携带各自 secret 轮询本地代理统计 API 的回环 `127.0.0.1:21090`/`127.0.0.1:21091`、覆盖网络控制 `internal.<domain>` TCP 443 和配置的 DNS 解析器 53，没有其他私有/回环/链路本地/CGNAT/元数据目标，也没有公网入站（活动时 `egress.metrics_url = https://<adopted-egress-overlay-address>:9100/traffic`；`proxy-stats.sock` 非唯一统计来源）。共享运行时/状态：`/run/ownmesh/egress` 为 `0750` `10003:ownmesh-egress`，套接字 `0660`；`egress-tls` 由 `egress-ctl` 所有（`0750` `10003:ownmesh-egress`，组包含代理 UID 10002；`hy2/` 证书+密钥对代理组可读，密钥 `0440` `root/10003`，`metrics/` 仅 ctl 可读，密钥 `0400`）；续期向控制面暂存新固定值、等待传播、原子替换证书/密钥、通过 UDS 通知 `egress-proxy` 重载，并在任何失败时保持旧对生效。每个服务在已发布的 UID/GID/挂载矩阵下仅拥有自己的密钥（Caddy 仅拥有自己的 DNS 密钥；`egress-ctl` 拥有可写的 `egress-tls` 和 `egress-state`；control-plane 拥有认证密钥；`ops.token` 仅位于只读不可变密钥根 `secrets.dir/ops.token`，`0400`，`10001:10001`，由主机侧 helper 从主机密钥路径/卷读取，绝不在可写的验证器/auth-secrets 存储中；备份签名密钥 `/etc/ownmesh/backup-signing-<kid>.key` 保留在主机侧，绝不在 API 中；审计归档密钥 `signing/audit-archive-<kid>.key`（用途 `audit_archive`）对 control-plane 只读）。维护 API 错误使用唯一错误码 `maintenance_in_progress`（HTTP 503）；不存在 `maintenance_freeze` API 错误。公共 `hs.<domain>` vhost 仅暴露固定版本节点控制/Noise/DERP HTTP 允许列表；管理 gRPC（`/headscale.v1.HeadscaleService/*`）、`/api/v1`、`/metrics`、`/debug`、`/swagger` 和未知路径返回 404。公共门户 `mesh.<domain>` vhost 精确提供 `/sub/*`、`/usage/*`、`GET /api/v1/well-known/mesh` 和精确的 `GET /api/v1/bootstrap/<32 lowercase hex>` 查找（绝不在 admin/internal/hs/ops `8003`/egress `8002` 上提供），使用 `no-store`、无 ETag/cookie/CORS、对不合格状态统一返回 404（仅限已签发/未过期/未擦除/设备状态 `{pending, active}`），并对路径/ID 做日志脱敏。

**弃用。** 弃用的 API 字段在 OpenAPI 中标记为 `deprecated: true`，在 CHANGELOG 的 `Deprecated` 下列出，并附迁移说明；在适用处，响应携带 `Deprecation` 和 `Sunset` 头。由于项目没有使用遥测，移除决策较为保守，并在发布说明和 Discussions 中公布。从上一个次版本升级经过测试；更早的跳跃需要顺序升级，降级仅通过备份恢复（`10` §5.1）。

| 阶段 | 行动 | 最短持续时间 |
|---|---|---|
| 公布 | OpenAPI 弃用标记、CHANGELOG `Deprecated`、适用处的头、迁移说明 | 至少两个次版本或六个月，以较长者为准 |
| 警告 | 运行时头和配置警告；更新文档和升级指南 | 重叠期 |
| 移除 | 仅下一个主版本；移除列入升级指南 | 2.0.0 |

**支持的平台。**

| 平台 | 1.x 中支持 | 说明 |
|---|---|---|
| 服务器 | Linux x86_64 和 arm64 容器；Ubuntu 24.04 LTS 或 Debian 12+ 主机；Docker Engine 27+、Compose 2.29+ | 单机和拆分配置档案 |
| 桌面 | Windows 10/11 x64；Ubuntu 22.04/24.04 x64 | 不支持原生 macOS 和 iOS；Windows 包应当（SHOULD）带 Authenticode 签名，未签名构建标注 `unsigned` |
| 管理控制台 | Evergreen Chrome、Edge、Firefox、Safari（最新两个版本） | 无头桌面浏览器仍可使用 |
| Android | API 26–36，arm64 | x86_64 模拟器调试构建 |
| HarmonyOS | API 24+，手机和平板 | 发布标签 HAP 构建在自托管 Windows 运行器/指定构建机器上强制；PR 仅运行静态/逻辑检查（`harmony-static`）；可选每夜冒烟构建与之不同，绝不作为发布豁免；DevEco 构建在自托管运行器上运行 |
| 社区 | 无根 Podman、Kubernetes、Nix、其他发行版 | 尽力而为，不是发布门禁 |

支持窗口、操作系统生命周期终止和平台新增每年及每个主版本前评审；移除受支持平台需要 ADR、六个月通知，通常还需要一个主版本发布。

- **公共 TLS 与 DNS 边界。** 默认公共证书是通过 ACME DNS-01 签发的通配符 `*.<domain>`，因此证书透明度日志不会泄露仅覆盖网络的 `admin.` 和 `internal.` 名称。这些名称没有公共 `A`/`AAAA` 记录，仅通过已签名的配置档案 DNS 规则解析；不支持对仅覆盖网络名称使用按名称 DNS-01。没有 DNS-01 自动化的运维者可在实验室或离线部署中使用 `tls.provider=internal-ca`，其 CA 以 `control_ca` 形式在引导包中交付（`10-deployment-and-operations.md` §4、`04-security-trust-model.md`）。

- **Issue 分诊。** 维护者每周轮换分诊职责。首次响应目标为五个工作日内；安全或数据丢失报告转介到私有报告渠道。可复现缺陷获得 `status/needs-repro`；等待报告者输入的问题在 30 天后关闭；功能请求经懒共识纳入路线图，或以“not planned”附理由关闭。问题转到 Discussions，而不是 issue 跟踪器。欢迎英文或中文报告，并尽可能使用报告所用语言回复。Issue 和日志必须脱敏；`meshctl support bundle` 提供安全的诊断格式。
- **贡献者成长。** 路径为首次贡献者 → 贡献者 → 领域评审者 → 维护者 → 荣誉维护者。Good-first-issue 导师具名，首次 PR 在三个工作日内获得首次评审，持续的贡献者在维护者提名后被邀请参与领域评审。维护者依据 §3 的流程，按持续的质量、评审、设计工作以及行为准则遵守情况提名。发布说明致谢贡献者，`TRANSLATORS.md` 致谢译者，且不要求任何贡献者签署 CLA 或转让版权。

## 8. 文件清单与推出优先级

优先级：**P0** 在仓库变为公开之前必需；**P1** 在 1.0.0 标签之前必需；**P2** 在 1.0.0 之后。

**与治理相关的仓库布局。**

```text
apps/desktop/third_party/novnc/     # 固定上游 noVNC + 第一方补丁、构建脚本、MPL-2.0 声明
services/egress-proxy/              # UID 10002：仅 Hysteria 2 + GOST SOCKS5
services/egress-ctl/                # UID 10003：认证适配器、流量/指标/健康/TLS、注册/续期
docs/
├─ design/                          # 英文规范设计集 00–15
│  ├─ 00-product-scope.md
│  ├─ 01-system-architecture.md
│  ├─ 02-control-plane-data-api.md
│  ├─ 03-network-tunnels-traffic.md
│  ├─ 04-security-trust-model.md
│  ├─ 05-brand-identity-and-voice.md
│  ├─ 06-design-system.md
│  ├─ 07-ux-and-interaction.md
│  ├─ 08-web-and-desktop-architecture.md
│  ├─ 09-mobile-harmony-android.md
│  ├─ 10-deployment-and-operations.md
│  ├─ 11-performance-engineering.md
│  ├─ 12-quality-testing-release.md
│  ├─ 13-open-source-governance.md
│  ├─ 14-delivery-roadmap.md
│  └─ 15-guards.md
├─ zh-CN/                           # design/、adr/、user-guide/、self-hosting/、development/
├─ adr/                             # 0001–0011
└─ reviews/
contracts/
├─ api/openapi.json
├─ bootstrap/                       # 引导包 schema + 示例
├─ config/                          # deployment.schema.json、control.schema.json
├─ protocol/                        # 常量、vectors/
├─ design/tokens.json
├─ i18n/glossary.json
└─ version.json
```

| 路径 | 职责 | 优先级 |
|---|---|---|
| `LICENSE`、`REUSE.toml`、SPDX 头 | GPL-3.0-or-later 文本、对第三方安全的“or later”授权、REUSE 覆盖 | P0 |
| `THIRD_PARTY_NOTICES.md`、`LICENSES/` | 按产物聚合的声明和许可证全文；重新生成检查 | P0 基线，P1 完整 |
| `README.md`、`README.zh-CN.md` | 产品入口、平台矩阵、快速开始、许可证和安全链接 | P0 |
| `CONTRIBUTING.md`、`.github/PULL_REQUEST_TEMPLATE.md` | 工作流、DCO、测试、双语规则、PR 清单 | P0 |
| `SECURITY.md`、`security/pgp-key.asc`、`security/release-keys.json` | 披露渠道、SLA、PGP 密钥、发布密钥元数据 | P0 |
| `CODE_OF_CONDUCT.md` | Contributor Covenant 2.1 加执行流程和联系人 | P0 |
| `GOVERNANCE.md`、`MAINTAINERS.md`、`.github/CODEOWNERS` | 角色、懒共识、决策记录、评审所有权 | P0 |
| `VERSION`、`CHANGELOG.md`、`tools/sync_version` | 单一版本来源、同步和检查脚本、变更日志基线 | P0 |
| `.github/workflows/ci.yml`（最小）、`license-secret-scan`、`docs` | 契约、测试、密钥、许可证、个人数据和文档的必需检查 | P0 |
| `security/release-key.pub` | 随 `meshctl` 交付并记录用于验证的发布信任锚 | P0 |
| `TRADEMARK.md` | 项目名称和徽标使用、fork 命名、sing-box 非隶属 | P0 |
| `SUPPORT.md` | 支持范围、志愿者尽力而为期望、诊断指引 | P1 |
| `docs/adr/0001-clean-repository-gpl.md`、`0002-control-plane-stack.md`、`0003-runtime-configuration-and-trust.md`、`0004-deployment-profiles.md`、`0005-frontend-stack-and-i18n.md`、`0006-mobile-shared-go-engine.md`、`0007-performance-budgets.md`、`0008-visual-direction.md`、`0009-rust-rfb-auth-bridge.md`、`0010-release-signing-custody.md`、`0011-signed-trust-documents.md` | 许可证、技术栈、信任、部署、前端、移动端、性能、视觉方向、Rust RFB 认证、发布签名和已签名信任文档的已记录决策 | ADR-0001 为 P0；ADR-0002–0011 为 P1 |
| `docs/design/00`–`15` 和 `docs/zh-CN/**` | 完整设计集（包括 `05-brand-identity-and-voice.md`、`06-design-system.md`、`07-ux-and-interaction.md`、`08-web-and-desktop-architecture.md`、`15-guards.md`）和 EN/zh-CN 镜像 | P1 |
| `apps/desktop/third_party/novnc/` | 固定上游 noVNC 源码固定（`contracts/version.json`）、第一方小型补丁、构建脚本、MPL-2.0 声明、补丁源码/发布源码包清单；`novnc-patch` 和 `license-secret-scan` 检查 | P1 |
| `services/egress-proxy/`、`services/egress-ctl/`、`deploy/**` | 出口拆分服务（UID 10002/UID 10003）、按 UID 的防火墙/cgroup 策略、共享 `/run/ownmesh/egress` UDS、TLS 续期/固定值暂存归属、Caddy `protocols h1 h2` 与公共 HY2 `:443/udp` 共存 | P1 |
| `contracts/api`、`contracts/bootstrap`、`contracts/config`、`contracts/protocol`（包括 `vectors/`）、`contracts/design/tokens.json`、`contracts/i18n/glossary.json`、`contracts/version.json` | OpenAPI、引导包 schema、配置 schema、协议常量/向量、设计令牌、术语表、schema 版本 | P0 基线，P1 完整 |
| `docs/README.md`、`docs/zh-CN/**`、`contracts/i18n/glossary.json` | 文档索引、翻译、术语表、一致性 | P1 |
| `.github/ISSUE_TEMPLATE/*.yml`、标签、good-first-issue 待办列表 | 结构化报告和新手入口 | P1 |
| `.github/dependabot.yml` 或 Renovate 配置 | 分组的依赖更新和安全补丁 | P1 |
| `packages/guards/**`、`docs/design/15-guards.md` | 可选 WFP/nftables 安全护栏（1.x 范围）、WS9/M5 交付物和测试；PR 上必需 `guards` 单元作业，内核测试每夜/自托管 | P1 |
| `.github/workflows/release.yml`、`nightly.yml`、`soak.yml`、`codeql.yml` | 未签名 `build` 作业（带哈希/SBOM/来源证明）、强制 `harmony-build` 标签门禁、离线签名交接、验证并发布的 `release` 作业、无密钥镜像签名/来源证明、每夜托管 `soak-short` ≤180 分钟验收（包括 guards 内核测试）、在自托管 `soak` 运行器/VM（`runs-on: [self-hosted, linux, soak]`）上带连续 24 小时工作负载、持久证据、清理和凭据轮换的独立 `soak-24h`（1.0 RC 门禁；缺少运行器/证据 = BLOCKED）、CodeQL | P1 |
| `security/release-key` 保管和轮换运行手册 | 离线签名环境（气隙/HSM）仪式、发布启动阶段单一维护者硬件令牌之后第二位维护者双人保管、构建→签名→发布交接、备份、交叉签名、平台包签名（Authenticode/APK/HAP）、验证说明 | P1 |
| `docs/zh-CN/**` 翻译执行（C-04 / G1-24） | 创建设计 `00`–`15`、ADR `0001`–`0011` 和用户文档的镜像树及已评审 EN/zh-CN 对；由 issue/标签跟踪；**在完成前仍为 1.0 发布门禁**，陈旧性在 CI 中阻塞 | P1 |
| `TRANSLATORS.md`、翻译状态仪表板、文档站点 | 社区认可和渲染文档 | P2 |
| 年度评审（治理、平台、SBOM、密钥轮换） | 本文件及其控制的定期维护 | P2 |

- **阶段 0（任何公开推送之前，约两周）。** 落地 P0 集：许可证和 SPDX 覆盖、声明基线、双语 README、带 DCO 的 CONTRIBUTING、带 §6 SLA 的 SECURITY、行为准则、GOVERNANCE、MAINTAINERS、CODEOWNERS（包括 `packages/guards/**` 和 `docs/design/15-guards.md`）、`VERSION`（`1.0.0`）和同步脚本、记录 ADR-0001、由创始人维护者使用硬件令牌离线生成发布密钥（任命第二位维护者后双人保管成为强制）并公布公钥/指纹、最小 CI（`contracts`、`license-secret-scan`、`docs`），阻塞密钥、个人数据和品牌/隶属违规、许可证缺口以及失败的测试。启用分支保护、私有漏洞报告和 2FA。验证干净克隆使用文档化工具链可构建。
- **阶段 1（1.0.0 标签之前，约六周）。** 完成 P1 集：完整作业矩阵和必需检查，包括带 WFP/nftables 内核测试每夜/自托管的必需 `guards` 单元作业以及强制 `harmony-build` 标签门禁；发布工作流拆分为 `build`（未签名产物、`SHA256SUMS`、SBOM、来源证明；无密钥 Sigstore/OIDC 镜像签名）→ 离线签名环境（发布启动阶段单一维护者硬件令牌；第二位维护者后双人保管）处理发布清单、Windows Authenticode、APK、HAP → 只验证并发布的 `release` 作业；每夜验收包括主机侧备份/冻结/Headscale 静默和恢复隔离、按服务 UID/TLS 续期、干净拆分待定出口启动、Caddy admin off/公共 hs 允许列表、升级/回滚、拆分配置档案和密钥轮换；**在并行客户端实现之前 M0.5 垂直切片通过并记录**（包括 G2 重点示例加六个 G3 收口用例——定位符持久性、错过轮换、主机轮换重启、出口防火墙、真实桌面协商、UDP 共存——GetTickCount64/恢复即关闭、只读 ops.token/唯一 maintenance_in_progress、干净拆分启动、备份 helper/冻结（包括密封 blob）、按服务 UID/TLS 续期）；**在自托管 `soak` 运行器/VM 上完成一次连续 24 小时浸泡 + 基准账本**，带持久证据和清理，并在 1.0 标签之前记录（不是 1.0 之后；缺少运行器/证据即 BLOCKED，绝不用多次全新的 6 小时运行替代）；精确字节信任文档向量（包括 G3-02 追赶/G3-03 固定向量）在全部六个语言运行器中通过；补丁版 noVNC 固定版本/确定性补丁检查、MPL-2.0 声明/源码可获取性和发布源码包经验证（`novnc-patch`/`license-secret-scan`）；文档和翻译基线在 1.0.0 前为设计 `00`–`15`、ADR `0001`–`0011`、用户文档和 UI 目录提供完整 EN/zh-CN 对（`docs/zh-CN/` 树是明确的执行项，在完成前仍为发布门禁）；`15-guards.md` 设计带 WS9/M5 交付物和测试；issue 和 PR 模板、分诊标签、精选 good-first-issue 集；记录 ADR-0002–0011；`10-deployment-and-operations.md` 中的干净主机快速开始试运行，带 Python 3.12、curl、OpenSSL、Docker Engine 27+、Compose v2.29+、`meshctl.pyz`、`SHA256SUMS`、分离签名以及独立发布密钥指纹验证；1.0 评审门禁记录：自我评审、GPT-6-Astra xhigh 设计评审轮次、威胁模型验证和自动化安全测试（所有阻塞性发现已关闭），外加推荐但非阻塞的独立第三方渗透测试的残留风险条目；所有必需平台/主机证据齐备，缺失运行器/设备/构建机器/浸泡环境的证据记录为 BLOCKED（绝不视为通过）。
- **阶段 2（1.0.0 之后）。** 添加 P2 项：渲染文档站点、翻译认可、区域扩展，以及治理、支持平台和密钥保管的年度评审。自托管 `soak` 运行器/VM 上的连续 24 小时浸泡和基准账本已经是 1.0 前门禁（G1-22/G2-14），不是阶段 2。在将实例暴露给不受信任网络之前建议进行独立第三方渗透测试，可在 1.0 之后委托进行；它不是 1.0 发布阻塞项，其结果会更新残留风险登记册。
- **“开源就绪”的退出条件。** 干净克隆仅使用文档化工具链即可构建和测试；`reuse lint` 对每个受跟踪文件通过；gitleaks 在完整历史上干净；`tools/check_personal_data` 和品牌/隶属扫描只报告 `example.test`、`100.64.0.x` 和允许的指名引用；每个交付产物都有声明、SBOM、校验和以及来自构建 → 离线签名 → 发布流程的可验证签名（未签名 Windows 产物仅在一致的 `unsigned` 标注下允许；官方签名发布用 `--require-platform-signatures` 验证）；容器镜像带来源证明无密钥签名；所有必需检查在 `main` 上通过，包括 `guards` 单元测试；干净主机快速开始试运行通过，发布密钥指纹通过文档化的独立渠道验证；M0.5 垂直切片已通过；记录 1.0 前在自托管 `soak` 运行器/VM 上的连续 24 小时浸泡 + 基准账本（持久指标/日志/校验和/时间戳及清理证据）以及所有必需平台/主机证据（缺少运行器/设备/构建机器/浸泡环境或缺少证据即 BLOCKED，因此项目不算“开源就绪”）；精确字节信任文档向量在全部六个运行器中通过，且 G2 重点加六个 G3 收口证据已记录（包括 GetTickCount64/恢复即关闭、helper 路径/唯一 maintenance_in_progress、补丁版 noVNC 线路/MPL/源码/补丁检查、HarmonyOS HAP 标签门禁措辞）；1.0 评审门禁（自我评审、GPT-6-Astra xhigh 设计评审轮次、威胁模型验证和自动化安全测试且所有阻塞性发现已关闭）已记录，推荐第三方渗透测试明确作为残留风险跟踪而非 1.0 阻塞项；设计 `00`–`15`、ADR `0001`–`0011`、用户文档和 UI 目录的完整 EN/zh-CN 对已存在；私有报告渠道已端到端测试；且本文件、GOVERNANCE、SECURITY 和 CODE_OF_CONDUCT 在发布启动治理模型下如实批准（发布启动阶段一名创始人维护者；发布经理/安全官角色可同时担任；任命第二位维护者后强制双人发布保管；达到至少三名维护者后两个批准）。
