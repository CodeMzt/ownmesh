# 贡献

[English](../../development/contributing.md) · 简体中文

[`CONTRIBUTING.md`](../../../CONTRIBUTING.md) 是权威贡献指南。本页概述对本文档树与代码变更最重要
的规则，并链接政策文档而不是复制全文。

## 开始之前

- 阅读[设计概览](../design/00-product-scope.md)与相关设计章节或 ADR。涉及信任、认证、主机代理、
  RFB、守卫或发布工程的变更必须引用适用设计条款或新增 ADR。
- 先查看已有 issue/Discussion。对于较大改动，先开设计/功能 issue 说明问题、约束与备选方案。
- **安全漏洞绝不要在公开 issue 中报告。** 使用 [`SECURITY.md`](../../../SECURITY.md)。不要把密钥、
  token、locator 或私有日志粘贴到 issue 或 Discussion 中。
- 遵守[贡献者公约](../../../CODE_OF_CONDUCT.md)；治理与维护者期望见
  [GOVERNANCE.md](../../../GOVERNANCE.md) 与 [MAINTAINERS.md](../../../MAINTAINERS.md)。

## 工作流与提交

1. fork 并从 `main` 建分支，使用 `feat/...`、`fix/...`、`docs/...` 或 `refactor/...`。
2. 提交保持小而聚焦。
3. 使用 [Conventional Commits](https://www.conventionalcommits.org/)（`feat:`、`fix:`、`perf:`、
   `docs:`、`refactor:`、`test:`、`build:`、`ci:`、`chore:`）。
4. **为每个提交签署 DCO**：`git commit -s`。提交即表示你以 GPL-3.0-or-later 许可你的改动
   （inbound = outbound），与 [ADR-0001](../adr/0001-clean-repository-gpl.md) 及仓库
   [LICENSE](../../../LICENSE) 一致。
5. 添加或更新测试：线格式变化时更新契约/黄金向量；领域逻辑用单元测试；流程用集成/端到端测试；
   安全控制用对抗性测试。
6. 在同一 PR 更新文档：
   - UI 字符串与面向用户的文档：同一 PR 内提供英文**与**简体中文。
   - 设计文档与 ADR：英文为规范版本；zh-CN 镜像应在 10 个工作日内更新，且发布前必须完成。
   - 范围、架构、安全、API 或平台策略变化需要 ADR 或设计修订。
7. 运行与你的改动相关的检查。完整 PR 矩阵见[设计 12 §5](../design/12-quality-testing-release.md)；
   当前本仓库的 `.github/workflows/ci.yml` 只运行 contracts 作业（向量新鲜度、
   `check_contracts.py`、`check_repo.py`）。不要添加声称会通过的占位 CI 作业。

评审与合并：必须的 CI 作业全部通过且至少一名维护者批准；维护者达到三人及以上后，重大/安全变更
需要两名批准。PR 中说明问题、方案、权衡、测试证据以及 UI 截图（明/暗、EN/ZH、窄/宽）。

## 双语文档规则

仓库从一开始就是双语的：

- **英文为规范版本。** `docs/user-guide/`、`docs/self-hosting/`、`docs/development/` 与
  `docs/troubleshooting/` 下的每个面向用户的指南页面，都在 `docs/zh-CN/` 对应路径下有简体中文
  镜像，并在顶部放语言切换链接。纯索引除非另有说明，遵循同样模式。
- **术语**必须遵循[设计 05 §4](../design/05-brand-identity-and-voice.md) 与
  [`contracts/i18n/glossary.json`](../../../contracts/i18n/glossary.json)。使用权威 zh-CN 术语
  （管理密码、验证码、可信设备、出口、受管主机、仅代理、在线/离线/数据已过期、权限、远程桌面、
  剪贴板共享、文件权限、撤销、继续/暂停/取消、未签名版本），并避免
  [`contracts/i18n/glossary.json`](../../../contracts/i18n/glossary.json) 中 `forbidden` 列出的禁用
  说法。
- **链接：** 使用指向实际存在文件的相对链接；英文页面链接英文设计文档（`../design/...`），其
  zh-CN 镜像用相同相对路径链接 `docs/zh-CN/design/` 下的 zh-CN 设计文档。保持表格列数一致、代码
  围栏平衡。不要杜撰命令或不存在的命令；明确标注计划中或未验证的行为。
- **不得包含个人数据：** 示例使用 `example.test`、`100.64.0.x` 与合成名称。绝不提交真实域名、IP、
  主机名、订阅、token、密钥或日志。仓库文档中不要包含开发机绝对路径。
- 文档工作流**不要编辑** `docs/design/`、`docs/adr/`、`docs/reviews/`、`contracts/` 或代码，除非
  你的任务拥有它们；链接代码 README 并标明差异。

## 编码期望（摘自 CONTRIBUTING.md）

- **安全：** 在信任边界校验、失败即关闭、绝不记录密钥或剪贴板内容、清零密钥材料、避免对路径/命令
  做 shell/字符串插值、限制所有输入/大小/队列。新依赖需要理由、GPL-3.0-or-later 兼容许可审查、
  固定版本以及声明/SBOM 更新。
- **性能：** 在参考负载上测量前后差异并遵守[设计 11](../design/11-performance-engineering.md) 的
  预算；UI PR 附带包体积/时延证据。
- **设计系统：** 使用 `contracts/design` 的语义令牌；功能 CSS 中不使用原始 hex 或 px 字号；必须有
  可访问名称、焦点管理、减少动效/透明度支持以及 44 px 触控目标。
- **双语文案：** 遵循设计 05 与术语表；保持占位符与复数一致；未经人工审阅不使用机器翻译。

## 文档树归属

本套文档覆盖：

- `docs/user-guide/` 与 `docs/zh-CN/user-guide/`——终端用户指南；
- `docs/self-hosting/` 与 `docs/zh-CN/self-hosting/`——运维指南；
- `docs/development/` 与 `docs/zh-CN/development/`——贡献者指南；
- `docs/troubleshooting/` 与 `docs/zh-CN/troubleshooting/`——按症状排查；
- `docs/README.md`——双语导航入口。

设计文档、ADR、评审记录、contracts 与代码 README 仍归各自工作流所有；文档页面链接它们并引用所依据
的具体章节。当组件 README 的命令或测试结果变化时，更新链接的指南文本，而不是整段复制 README。

## 受变更影响的检查（速查）

| 变更 | 最低检查 |
|---|---|
| 仅 Markdown/文档 | 链接与表格/围栏一致性、`python tools/check_repo.py`（CI）、双语镜像一致 |
| Contracts/向量 | `tools/vectors/build_vectors.py --check`、`tools/check_contracts.py`、受影响的组件套件 |
| 控制面 | `services/control-plane` 的 `pytest`；ruff；信任/bundle/认证/设备测试 |
| Go 组件 | `go test ./...`、`go vet ./...`；必要时 Linux 交叉构建 |
| 桌面核心 | `cargo test --workspace`；noVNC `node build.mjs --check` 与 Node 测试 |
| Web | `npm test`、`npm run lint`、`npm run typecheck`、`npm run build` |
| 移动端 | Android `./gradlew testDebugUnitTest`；HarmonyOS 在 `apps/harmony/tests` 下 `npm test`/`npm run check` |
| 部署 | `meshctl` 测试；`meshctl config validate --strict`；Docker 主机上的 Compose `config --quiet`（此处不可用） |
