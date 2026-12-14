# 测试

[English](../../development/testing.md) · 简体中文

测试位于各组件目录中，并从该目录运行。本页列出命令、组件 README 中记录的证据，以及参考环境中
无法运行的内容。下文的计数与通过/失败陈述是**时间点快照**，不是永久声明；依赖它们之前请先重跑，
结果变化时更新所属 README。

## 命令与已记录结果

| 领域 | 命令（在组件目录中） | 证据来源与当前状态 |
|---|---|---|
| Contracts 与向量 | 在仓库根（已安装 `tools/requirements.txt`）运行 `python tools/vectors/build_vectors.py --check` 与 `python tools/check_contracts.py` | 本次文档更新期间重跑：**vectors up to date (8 files)**、**`check_contracts: OK (5922 checks)`**。CI 还会运行 `python tools/check_repo.py` |
| 仓库卫生 | `python tools/check_repo.py` | CI 作业 `contracts`；本次文档更新期间未运行完成（会扫描整个工作树，含未跟踪缓存）。请在 CI 或干净树上运行 |
| `meshctl` | 在 `tools/meshctl` 运行 `python -m pytest`（用其 `.venv`） | README 记录 Windows 上 **126 passed, 2 skipped**（跳过 POSIX 模式断言）；本次重跑退出码 0，跳过模式相同 |
| 控制面 | 在 `services/control-plane` 运行 `python -m pytest`（用其 `.venv`） | 11 个测试模块，覆盖向量、配置、DB、认证、bundle/门户、设备/清单、主机策略、出口/ops、路由/隔离、CLI。**本次期间处于变动中**：一次重跑退出码 0，随后一次运行失败 3 个测试（`tests/test_egress_ops.py::test_maintenance_freeze_blocks_mutations_while_reads_and_ops_continue`、`tests/test_egress_ops.py::test_maintenance_freeze_expiry_and_startup_clear`、`tests/test_hostpolicy.py::test_ticket_dual_sign_overlap_and_ticket_ttl_config`），同时该组件正被并行修改。请重跑，不要认为该套件为绿 |
| 主机代理 | 在 `services/host-agent` 运行 `go test ./... -timeout 300s` | README：Windows 上约 4 秒，覆盖真实 `x/crypto/ssh` 客户端、针对进程内伪 VNC 后端的 RFB 守卫矩阵、SFTP、传输/续传、固定 exec、策略向量/lease/固定值持久化。Windows 测试已执行；Linux 运行时未执行（README 中 `GOOS=linux go build ./...` 交叉编译已验证） |
| 出口代理 | 在 `services/egress-agent` 运行 `go test ./...`、`go vet ./...` | README：使用真实 Go 代码、真实 Unix 套接字、伪上游子进程、mock 控制面的单元/集成测试；Linux 专属 `SO_PEERCRED`/权限测试在 Windows 上跳过。真实 Hysteria 2.14.0/GOST 3.3.3、真实 UID 防火墙、Docker 所有权**未运行** |
| 共享 Go 引擎 | 在 `packages/remote-go` 运行 `go test ./...`、`go vet ./...` | README：Go 1.24.5 Windows 上所有包通过；原地消费 contract 向量；`GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./...` 通过。`go test -race ./...` **未运行**（没有 C 编译器）；`c-shared` C ABI 与 JNI 代码**未编译** |
| 桌面 Rust 核心 | 在 `apps/desktop` 运行 `cargo test --workspace`；单 crate 用 `cargo test -p ownmesh-{trust,rfb,ssh,journal}` | README：四个核心 crate 在 debug 与 release 均 **78 passed, 0 failed**。`src-tauri` 现为工作区成员并有自己的测试文件（`core_flows`、`http_hardening`、`journal_roots`、`remote_flow`、`session_api` 共 16 个测试函数）；其结果尚未写入 README，也未在此验证。未运行 Tauri WebView/安装包或真实 host-agent/VNC 端到端 |
| 修补版 noVNC | 在 `apps/desktop/third_party/novnc` 运行 `node build.mjs --check` 与 `node --test tests/novnc-rfb.test.mjs` | README：固定/补丁/dist 哈希通过；**17 passed, 0 failed**。未运行 Tauri/WebView 或真实 VNC 服务器 |
| Web 控制台 | 在 `apps/web` 运行 `npm test`（`vitest run`）、`npm run lint`、`npm run typecheck`、`npm run build`、`npm run verify:contracts`、`npm run check:visual` | 本次重跑 `npm test`：**13 个测试文件、123 个测试通过**。README 记录了实测构建（首屏 JS 107.54 KiB gzip，预算 110 KiB；首屏 CSS 7.95 KiB gzip）以及针对 mock 后端的 36 张截图视觉自检。本次未重跑 lint/typecheck/build/视觉检查；未运行真实控制面/SSE 端到端（仅有 mock 后端） |
| Guards | 在 `packages/guards` 运行 `python -m pytest`（用其 `.venv`） | README：**189 passed**（ruff 干净）；未运行内核/root/nftables 或 Windows WFP 执行（内核证据为 BLOCKED） |
| Android | 在 `apps/android` 运行 `./gradlew --no-daemon testDebugUnitTest assembleDebug`（JDK 17+ / 21、Android SDK Platform 36 / Build-Tools 36.0.0） | README 记录了 JVM 单元测试与可安装的未签名 **debug** APK；确切计数在交付报告中而非 README。原生 `libbox`/`libmeshremote.so` 未构建或链接，因此 VPN/远程/传输路径失败即关闭；无模拟器/设备测试，无发布 APK/R8 验证。本次文档更新未重跑 |
| HarmonyOS | 在 `apps/harmony/tests` 运行 `node --import ./tests/register.mjs --test tests/core.test.mjs` 与 `node tests/check-project.mjs`；HAP 用 `apps/harmony/tools/build-hap.ps1` 构建 | README：**14 tests, 14 pass** 以及 **13 项项目检查通过**（Node 22.15+/24）。本次文档更新未重跑；DevEco/HAP 构建未验证；原生桥与 VPN 内核未链接（失败即关闭） |
| 部署 / Compose | `docker compose --env-file ... -f ... config --quiet`（目标） | 未运行：没有 Docker（警告 `CFG090`）；镜像未构建；出口镜像是桩（退出码 70） |

## 本仓库中任何地方都未运行的内容

以下内容需要仓库不具备的环境，根据[设计 14 §1.2](../design/14-delivery-roadmap.md) 仍属于
**BLOCKED** 证据：

- 任何 Docker 构建（`deploy/images/*`）或 `docker compose up`；真实容器启动、监听与套接字所有权
  （`ss`/`ps`）、只读根文件系统与按 UID 挂载；带固定版本 DNS 模块的 `caddy validate` 与真实 ACME
  签发。
- 真实固定版本 Headscale/Tailscale 加入与 DERP；控制面的 Headscale 适配器是伪实现，outbox 分发
  器未实现。
- 真实 Hysteria 2 / GOST 出口二进制、配置与代理认证；真实按 UID 的 nftables/iptables 执行与跨 UID
  `SO_PEERCRED`（10002/10003）。
- 主机代理的 Linux 运行时；真实 TightVNC/TigerVNC 服务器；在发布 Tauri WebView 中经 Rust 桥与
  真实主机 RFB 守卫运行的打包修补版 noVNC。
- Web 控制台真实后端端到端/SSE（测试使用 mock 后端）；Tauri 安装包构建与 Windows 签名；
  Android 模拟器/设备测试、发布 APK 与 VPN 验收；受保护 Windows 运行器上的 HarmonyOS HAP
  构建；真实 HAP/APK 签名。
- `go test -race`（需要 cgo）与 C ABI/JNI 编译（需要 C 编译器/NDK）。
- 24 小时浸泡、性能基准台账与发布签名仪式。

## 证据规则

1. 开 PR 前运行最相关的测试及 contracts 检查。在 PR 描述或发布工单中写明命令、环境（操作系统/
   工具链）与确切结果。
2. 线格式、信任文档或 schema 变更必须更新向量，并同步六种语言（Python、Rust、Go、Kotlin、
   ArkTS、TypeScript）的消费方；见[Contracts 与向量](contracts-and-vectors.md)。
3. 安全敏感变更需要针对负面情形的对抗性测试（策略降级、重放、回滚、拒绝信任未知密钥等），而不仅
   是正常路径。
4. 运行器或工具链不可用时，明确说明并把门禁标为 BLOCKED。绝不用"在我机器上能跑"或更短的替代运行
   代替证据。
5. M0.5 门禁证据必须按[设计 14 §2](../design/14-delivery-roadmap.md) 作为脚本化输出记录在
   `tests/e2e/` 或发布工单中；目前尚无此类证据。

## 测试运行排查

- **`go` 下载更新的工具链：** 设置 `GOTOOLCHAIN=local` 以使用固定的 Go 1.24.5（见主机代理
  README）。
- **Windows PowerShell 执行或 POSIX 模式：** Windows 跳过 POSIX 模式断言；真实所有权与防火墙证据
  请使用 Linux 主机/CI。
- **缺少 `cryptography`/`argon2-cffi`：** 在组件自己的虚拟环境中安装其 `requirements-dev.txt`；
  不要把根 tools venv 与服务 venv 混用。
- **向量看起来过期：** 提交前检查 `tools/vectors/build_vectors.py --write` 产生的差异；绝不手工
  编辑生成的向量或示例。
