# 测试

[English](../../development/testing.md) · 简体中文

测试位于各组件目录中，通常从该目录运行。本页列出需要运行的命令、执行这些命令的 CI 作业，以及
已记录的证据和仍未覆盖的边界。CI 工作流定义与组件 README 才是权威依据。下文按提交限定范围的
结果是**时间点证据**，不是永久测试总数；验证某个修订时，请在该修订上重新运行相关命令。

## 当前已记录的基线

- 提交 `5df6307` 的已记录控制面快照：332 项测试通过（含 Fresh 矩阵与进程退出测试），Ruff 通过；
  `app/logging.py` 结构化日志使用真实动态路由模板，不输出原始路径/查询/请求头/正文/异常文本。
  公网最新 `80901e8` 新增可注入 egress metrics 适配器（`Runtime` 中的
  `HttpEgressMetricsAdapter` / `FakeEgressMetricsAdapter`）与由旧测试流量用例重构的合成
  legacy traffic 回放夹具（**非历史用户流量**）；覆盖流量 API 条件缓存 304。
  真实 Linux 隔离 V4.0 工具快照以 UID `10001:10001` 运行于
  `--network none --read-only --cap-drop ALL --security-opt no-new-privileges`，仅 `/tmp`
  tmpfs（Python 3.12.16）：scrypt 升级/重启与实际写失败 503 测试通过；配对精确字节等相关
  17 项检查通过。上游 Caddy 2.10.2 Linux 二进制回环 TLS/路由测试实际通过；公开 CI 接入已在
  `80901e8` 提交（此处不宣称 CI 通过结果）。
- Android 最新 Linux 本地结果：157 项 JVM 单元测试通过、0 skipped，`assembleDebug` 通过。
  HarmonyOS 最新本地结果：59 项 Node 测试、13 项静态工程检查、i18n 595 逻辑字符串、真实
  未签名 HAP 构建通过；HAP 仍只证明未签名打包（不等于发布签名），生产 ArkTS/TS 运行时信任
  接入尚未完成。Kotlin/ArkTS 新增按客户端角色校验的 host-policy 8 项与 desktop-password
  ticket 5 项精确向量、篡改与跨域测试；不声明移动端 host policy/pin 状态机。Go `remote-go`
  在 `3ee9a08` 通过 `test` + `vet`；Rust 工作区在 `3ee9a08` 通过 128 项、1 项忽略。
  TypeScript trust vectors 通过 7 tests / 4,029 assertions（inventory 13、history 9 steps、
  host-policy 8、desktop-password 5、target-certificate 2、bootstrap 2 bundles / 25 locators）。
- 历史上的 `3d8fef1` GitHub CI 全部 13 个作业实例通过：`contracts`、`python-control-plane`、
  `python-meshctl`、`python-guards`、`go-host-agent`（Ubuntu 与 Windows）、
  `go-egress-agent`、`go-remote-go`、`web`、`desktop-rust`、`harmony-static`、`android` 和
  `desktop-tauri`。
- 当前公开 CI 运行 `49569782713` 为 12/13：仅新增真实 WebKitGTK `driver_targets` 步骤仍失败
  （桌面/客户端后续项，不重开已满足的 #5/#7 证据，也不新增 M0.5 条件）。
- 提交 `4143495` 的守卫 CI：双栈守卫夹具在 Linux `7.0.0-1020-azure`、nftables `1.0.6`
  上通过 IPv4 与 IPv6，在 +0.25 秒阻断、+3.17 秒完成 supervisor 清理。
- 隔离 Linux Docker 证据记录在 [Linux 集成报告 3](../../reviews/linux-integration-report-3.md)、
  [Linux 集成报告 4](../../reviews/linux-integration-report-4.md) 与
  [恢复演练](../../reviews/restore-drill.md) 中。GitHub CI 不运行这些 Compose/真实运行时检查；
  它们是在一次性 Linux Docker 主机上单独记录的执行结果。
- 真实隔离 Linux split restore 在 `17b5f52` 阶段、188 文件清单
  `23970608a28b5afe`（含本轮恢复工作区，不是全新干净 HEAD）上，以
  `OWNMESH_SMOKE_RESTORE=1 OWNMESH_SMOKE_SPLIT_RESTORE=1 OWNMESH_SMOKE_DATAPLANE=1
  OWNMESH_SMOKE_TUN=1 OWNMESH_SMOKE_SOAK_SECONDS=35` 通过：真实 Headscale 停/重启、
  split 快照/复合验签、隔离还原、clone 重启、故障重入两标识仍锁定、释放一次并清除两标识、
  令牌及注册隔离拒绝。该项是 split 备份恢复，不等同 split 新机部署。
- 公网最新 `80901e8` 记录隔离 Ubuntu 22.04 真实网络运行：真实 Headscale 0.27.0、三 TUN
  Tailscale 1.88.1 客户端与 Caddy HTTPS，实时时钟 3600 秒；稳定段 A/B 各 241 polls，
  条件请求各 240，304 各 236（总 472/482），签发各 5，`max_gap=15.0`；grant/revoke 两段
  A/B 各 2 polls，目标变化而非目标保持；PASS。该项与 Windows ASGI 及 3601 秒双 TUN
  恢复运行分开，且非 24 小时浸泡。

## 命令与证据

| 领域 | 命令 | CI 与已记录证据 |
|---|---|---|
| Contracts 与仓库卫生 | 在仓库根安装 `tools/requirements.txt` 后：`python tools/vectors/build_vectors.py --check`；`python tools/check_contracts.py`；`python tools/check_repo.py` | CI 作业 `contracts`；在 PR 或发布工单中记录命令的实际输出，不要把计数复制成文档永久声明 |
| 控制面 | 在 `services/control-plane` 安装 `requirements-dev.txt` 后：`python -m ruff check app tests`；`python ../../tools/export_openapi.py --check`；`python -m pytest` | CI 作业 `python-control-plane` 运行 Ruff、离线 OpenAPI 漂移检查、pytest、离线库存 smoke 测试，以及真实 UID `10001` 只读根文件系统 verifier 测试。覆盖 Alembic/SQLite 持久性、认证/Fresh（19 个敏感路由 × 两种负向矩阵 = 42 项检查）、bundle/门户、设备/幂等、已签名库存/撤销、主机策略、出口/ops、路由/隔离/恢复与 CLI。已记录的 `5df6307` 套件通过（332 项测试）；Ruff 通过。公网 `80901e8` 新增可注入 egress metrics 适配器与合成 legacy traffic 回放（非历史用户流量），以及条件缓存 304 覆盖。真实 Linux 隔离 V4.0 快照通过 scrypt 升级/重启与实际写失败 503 测试，以及 17 项配对精确字节/相关检查 |
| `meshctl` | 在 `tools/meshctl` 安装 `requirements.txt` 与 `../../services/control-plane/requirements.txt`，并确保 PATH 中有 Go 1.24.5：`OWNMESH_CONTROL_PYTHON="$(command -v python)" python -m pytest` | CI 作业 `python-meshctl`，包含 Alembic 恢复演练。Windows 跳过 POSIX 模式断言；所有权/防火墙证据请在 Linux 上运行。真实隔离 freeze/thaw 与恢复流程记录在 [Linux 集成报告 4](../../reviews/linux-integration-report-4.md) 和 [恢复演练](../../reviews/restore-drill.md) 中；上游 Caddy 2.10.2 Linux 二进制回环 TLS/路由测试实际通过，公开 CI 接入已在 `80901e8` 提交（此处不宣称结果） |
| 主机代理 | 在 `services/host-agent`：`go vet ./...`；`go test ./... -count=1` | CI 作业 `go-host-agent` 在 Ubuntu 与 Windows 运行，并定义了 Linux race 测试。Linux `desktop-tauri` 作业还会运行真实 Go 主机代理回环测试（SSH/SFTP/策略/RFB/撤权）以及独立的临时 TigerVNC 测试；二者不是打包修补版 noVNC 的单一端到端链路。Windows 服务/ACL 行为仍待验证 |
| 出口代理 | 在 `services/egress-agent`：`go vet ./...`；`go test ./... -count=1` | CI 作业 `go-egress-agent` 只在 Linux 上运行使用伪子进程的单元/回环测试。真实 Hysteria 2.14.0、GOST 3.3.3-ownmesh.1、UID 隔离、nftables 启动检查、TLS 指标、流量/UDP/SSE 与恢复记录在 [Linux 集成报告 4](../../reviews/linux-integration-report-4.md) 的隔离 Linux Docker 运行中；按该报告命令在一次性 Linux 主机复现 |
| 共享 Go 引擎 | 在 `packages/remote-go`：`go vet ./...`；`go test ./... -count=1` | CI 作业 `go-remote-go` 在 Ubuntu 运行；`android` 作业交叉编译并验证 JNI 库与完整 libbox 打包。本地 `3ee9a08` 记录 `test` + `vet` 通过。fuzzing 与生产移动运行时尚未记录 |
| 桌面 Rust 核心与修补版 noVNC | 在 `apps/desktop`：`cargo test --workspace --locked -j 1`；在 `apps/desktop/third_party/novnc`：`node build.mjs --check`；`node --test tests/novnc-rfb.test.mjs` | CI `desktop-rust` 运行四个核心 crate 测试与 noVNC 哈希/行为检查；`desktop-tauri` 运行桌面资源测试、无头 Chrome 中的 `npm run check:webview`、外壳测试，以及需要显式启用的真实 Go 主机代理/TigerVNC 测试。本地 `3ee9a08` Rust 工作区通过 128 项、1 项忽略。已安装 Tauri 包、真实 OS 密钥库，以及打包 noVNC/真实 VNC 的单条链路仍待验证 |
| Web 控制台 | 在 `apps/web` 执行 `npm ci` 后：`npm run check:api`；`OWNMESH_CONTROL_PYTHON="$(command -v python)" npm run check:api-wire`；`OWNMESH_CONTROL_PYTHON="$(command -v python)" npm test`；`npm run build`；另有 `npm run lint`、`npm run typecheck`、`npm run verify:contracts` 与 `npm run check:visual`（使用 mock 后端的无头浏览器检查） | CI 作业 `web` 运行生成的 API 类型/wire 检查、带真实回环控制面/SSE fixture 的 Vitest，以及带包体积预算检查的生产构建。完整安装环境/Caddy/TLS 的 UI 端到端验收尚未记录 |
| Guards | 在 `packages/guards`：`python -m pytest -q`。在 Linux Docker 主机运行内核夹具：`docker build --file scripts/Dockerfile.nft --tag ownmesh-guards-nft:test .`；`bash scripts/verify_nft_namespace.sh ownmesh-guards-nft:test`；`bash scripts/verify_nft_namespace.sh ownmesh-guards-nft:test ipv6` | CI `python-guards` 每次触发都运行单元测试；内核夹具构建及 IPv4/IPv6 运行只限推送到 `main` 与 `workflow_dispatch`。提交 `4143495` 在 Linux `7.0.0-1020-azure` / nftables `1.0.6` 上两类均通过，+0.25 秒阻断、+3.17 秒 supervisor 清理。Windows WFP 原生执行、重启持久化、崩溃/重启陈旧状态恢复以及整条隧道/代理的 IPv6 不在此夹具范围内 |
| Android | 在 `apps/android`：`./gradlew --no-daemon testDebugUnitTest assembleDebug` 与 `assembleRelease`；原生构建使用 `python tools/native.py remote` / `python tools/libbox.py`，以及 [apps/android/README.md](../../../apps/android/README.md) 记录的 `-PownmeshNative=remote|full` Gradle 构建 | CI 作业 `android` 构建 JNI/remote 与完整 libbox 变体，运行 JVM 测试，构建未签名 debug/instrumented/release APK，并检查 ABI、ELF 段、ZIP 对齐与发布包体积。最新 Linux 本地结果：157 项 JVM 测试通过、0 skipped，`assembleDebug` 通过；含按客户端角色的 host-policy 8 / desktop-password ticket 5 精确向量、篡改与跨域测试（不声明移动端 host 状态机）。未签名 release APK 已存在；生产签名、设备/路由 VPN、网络切换、功耗与 16 KiB 内核验收仍待验证 |
| HarmonyOS | 在 `apps/harmony`：`node --import ./tests/register.mjs --test "tests/*.test.mjs"`；`node tests/check-project.mjs`；`node tools/gen-i18n.mjs --check`；`node tools/gen-tokens.mjs --check` | CI 作业 `harmony-static` 在无需 DevEco 的情况下运行 Node 逻辑测试、工程一致性、i18n/token 检查、原生源码归档检查、控制面 profile 兼容性检查与固定版本 sing-box profile 检查。未签名 HAP 通过 DevEco 工具链上的 `apps/harmony/tools/build-hap.ps1` 打包；仅标签触发的自托管 `.github/workflows/harmony-hap.yml` 是构建并记录未签名 HAP 的标签门禁（运行器可用时执行）。最新本地结果：59 项 Node 测试、13 项静态工程检查、i18n 595 逻辑字符串、真实未签名 HAP 构建通过；含按客户端角色的 host-policy 8 / ticket 5 精确向量、篡改与跨域测试（不声明移动端 host 状态机）。HAP 只证明未签名打包；发布签名、生产 ArkTS/TS 运行时信任、原生桥/VPN 接入与设备执行仍待验证 |
| 部署 / Compose | 在一次性 Linux Docker 主机上按 [Linux 集成报告 4](../../reviews/linux-integration-report-4.md) 复现，并设置 `OWNMESH_SMOKE_RESTORE=1` 运行 [恢复演练](../../reviews/restore-drill.md) 的恢复路径；split restore 另加 `OWNMESH_SMOKE_SPLIT_RESTORE=1`；inventory 运行使用 `OWNMESH_SMOKE_DATAPLANE=1 OWNMESH_SMOKE_INVENTORY_SECONDS=3600` | GitHub CI 不运行 Compose、Headscale、出口代理或镜像构建。已记录的隔离运行覆盖真实 Headscale 0.27.0、Caddy、Tailscale 1.88.1、Hysteria/GOST、UID/nftables、流量/SSE、隔离与加密恢复、真实 Headscale 停/重启的 split restore（split 备份恢复，不等同 split 新机部署），以及公网 `80901e8` 的 Ubuntu 22.04 实时 3600 秒三 TUN/Caddy HTTPS/Headscale inventory 运行（一小时，非 24 小时）。它们不覆盖生产主机网络/systemd、公网 ACME/DNS/路由、异机故障切换、在线 TLS 轮换、IPv6 数据转发或 24 小时稳定性 |

## 证据边界与后续门禁

以下内容**不**由上述测试证明：

- **生产主机运行时：** 干净主机上的 host-network Compose/systemd 启动、公网 ACME DNS、生产路由/
  防火墙、异机出口、真实故障切换、端到端证书轮换、IPv6 数据面转发，以及连续 24 小时浸泡与
  基准台账。
- **端点 Guards：** Windows WFP 原生应用/卸载、重启持久化、崩溃/重启陈旧恢复，以及整条隧道/代理
  的 IPv6 验收（Linux 守卫夹具只验证守卫探针）。
- **桌面端：** 已安装的 Tauri 包、原生对话框/更新器/Windows 签名、真实 OS 密钥库后端，以及打包
  修补版 noVNC 经 Rust 桥/主机守卫连接真实 TightVNC/TigerVNC 的单条端到端链路。CI 中真实 Go
  主机代理回环与 TigerVNC 是两个分段用例。
- **移动端：** Android 设备/模拟器上的路由 VPN、网络切换、功耗、16 KiB 内核与生产签名；
  HarmonyOS 设备/模拟器运行时、生产 ArkTS/TS 信任状态与原生桥/VPN 接入、生产签名。HAP 编译/
  打包目前仅为未签名产物。
- **发布：** 已签名的安装包/镜像/APK/HAP、SBOM/溯源、发布清单、镜像锁摘要、发布密钥与离线签名
  仪式。CI 只产出未签名工程产物与测试镜像。

## 证据规则

1. 开 PR 前运行最相关的测试及 contracts 检查。在 PR 描述或发布工单中写明命令、环境（操作系统/
   工具链）与确切结果。
2. 线格式、信任文档或 schema 变更必须更新向量，并同步六种语言（Python、Rust、Go、Kotlin、
   ArkTS、TypeScript）的消费方；见[Contracts 与向量](contracts-and-vectors.md)。
3. 安全敏感变更需要针对负面情形的对抗性测试（策略降级、重放、回滚、拒绝信任未知密钥等），而不仅
   是正常路径。
4. 运行器或工具链不可用时，明确说明并把门禁标为 BLOCKED。绝不用"在我机器上能跑"或更短的替代运行
   代替证据。
5. M0.5 门禁证据必须按[设计 14 §2](../design/14-delivery-roadmap.md) 以脚本化方式记录在
   `tests/e2e/` 或发布工单中。`docs/reviews/` 中的既有报告与 CI 日志是按修订限定的部分证据；
   完整 M0.5 门禁仍未关闭。

## 测试运行排查

- **`go` 下载更新的工具链：** 设置 `GOTOOLCHAIN=local` 以使用固定的 Go 1.24.5（见各组件
  README）。
- **Windows PowerShell 执行或 POSIX 模式：** Windows 跳过 POSIX 模式断言；真实所有权与防火墙证据
  请使用 Linux 主机/CI。
- **缺少 `cryptography`/`argon2-cffi`：** 在组件自己的虚拟环境中安装其 `requirements-dev.txt`；
  不要把根 tools venv 与服务 venv 混用。
- **向量看起来过期：** 提交前检查 `tools/vectors/build_vectors.py --write` 产生的差异；绝不手工
  编辑生成的向量或示例。
- **开发主机没有 Docker/Compose：** 使用一次性 Linux Docker 主机，按
  [Linux 集成报告 4](../../reviews/linux-integration-report-4.md) 的复现命令执行；不要用仅配置
  检查代替隔离运行时证据。
