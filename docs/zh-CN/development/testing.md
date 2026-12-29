# 测试

[English](../../development/testing.md) · 简体中文

## 先选需要的检查

每次改动先说明可能影响的一个操作，选择能判断它是否正常的最小检查。已有结果覆盖同一构建和场景时，直接引用。

| 变更 | 日常验证 |
|---|---|
| 文档或文案 | 检查改动涉及的链接、术语或翻译。纯文档改动到此为止。 |
| 界面或手势 | 预览改动涉及的尺寸和状态。远控重点看目标与控件能否同时看见。 |
| 状态、传输、授权 | 复用最相关的用例。涉及数据或权限时覆盖中断、拒绝或撤销。 |
| 接口、打包或原生桥接 | 检查实际生产方与调用方的交接。仅在构建输入变化时重打受影响的包。 |

**手机、平板留给联调。** 按[上线前待办](milestones-and-evidence.md)完成连续操作。需要系统授权、硬件或系统网络行为才可定位的故障可以提前上机。日常改动不反复装包、扫码或重走入网。

完整 CI 与发布条件见[构建工作流](../../../.github/workflows/ci.yml)和[验收记录](../../reviews/release-readiness-v1.0.md)。发布时复用同一次实测，记录构建、环境、结果和限制。过往结果见[M0.5 证据索引](../../reviews/m0.5-evidence-index.md)。

## 按需查命令

下表列出单组件命令。优先指定受影响的文件、测试名或包。准备命令与环境变量见各组件 README。

| 领域 | 命令 |
|---|---|
| Contracts 与仓库卫生 | 在仓库根安装 `tools/requirements.txt` 后：`python tools/vectors/build_vectors.py --check`；`python tools/check_contracts.py`；`python tools/check_repo.py` |
| 控制面 | 在 `services/control-plane` 安装 `requirements-dev.txt` 后：`python -m ruff check app tests`；`python ../../tools/export_openapi.py --check`；`python -m pytest` |
| `meshctl` | 在 `tools/meshctl` 安装 `requirements.txt` 与 `../../services/control-plane/requirements.txt`，并确保 PATH 中有 Go 1.24.5：`OWNMESH_CONTROL_PYTHON="$(command -v python)" python -m pytest` |
| 主机代理 | `services/host-agent` · `go test ./... -count=1` · `go vet ./...` |
| 出口代理 | `services/egress-agent` · `go test ./... -count=1` · `go vet ./...` |
| 共享 Go 引擎 | `packages/remote-go` · `go test ./... -count=1` · `go vet ./...` |
| 桌面 Rust 核心与修补版 noVNC | 在 `apps/desktop`：`npm test` · `cargo test --workspace --locked -j 1`；在 `apps/desktop/third_party/novnc`：`node build.mjs --check`；`node --test tests/novnc-rfb.test.mjs` |
| Web 控制台 | 在 `apps/web` 执行 `npm ci` 后：`npm run check:api`；`OWNMESH_CONTROL_PYTHON="$(command -v python)" npm run check:api-wire`；`OWNMESH_CONTROL_PYTHON="$(command -v python)" npm test`；`npm run build`；另有 `npm run lint`、`npm run typecheck`、`npm run verify:contracts` 与 `npm run check:visual`（使用 mock 后端的无头浏览器检查） |
| Guards | 在 `packages/guards`：`python -m pytest -q`。在 Linux Docker 主机运行内核夹具：`docker build --file scripts/Dockerfile.nft --tag ownmesh-guards-nft:test .`；`bash scripts/verify_nft_namespace.sh ownmesh-guards-nft:test`；`bash scripts/verify_nft_namespace.sh ownmesh-guards-nft:test ipv6` |
| Android | 在 `apps/android`：`./gradlew --no-daemon testDebugUnitTest assembleDebug` 与 `assembleRelease`；原生构建使用 `python tools/native.py remote` / `python tools/libbox.py`，以及 [apps/android/README.md](../../../apps/android/README.md) 记录的 `-PownmeshNative=full` Gradle 构建 |
| HarmonyOS | 在 `apps/harmony`：`node --import ./tests/register.mjs --test "tests/*.test.mjs"`；`node tests/check-project.mjs`；`node tools/gen-i18n.mjs --check`；`node tools/gen-tokens.mjs --check` |
| 部署 / Compose | 在一次性 Linux Docker 主机上按 [Linux 集成报告 4](../../reviews/linux-integration-report-4.md) 复现，并设置 `OWNMESH_SMOKE_RESTORE=1` 运行 [恢复演练](../../reviews/restore-drill.md) 的恢复路径；split restore 另加 `OWNMESH_SMOKE_SPLIT_RESTORE=1`；inventory 运行使用 `OWNMESH_SMOKE_DATAPLANE=1 OWNMESH_SMOKE_INVENTORY_SECONDS=3600` |

## 证据规则

1. 开 PR 前运行最相关的测试及 contracts 检查。在 PR 描述或发布工单中写明命令、环境（操作系统/
   工具链）与确切结果。
2. 线格式、信任文档或 schema 变更必须更新向量，并同步六种语言（Python、Rust、Go、Kotlin、
   ArkTS、TypeScript）的消费方；见[Contracts 与向量](contracts-and-vectors.md)。
3. 安全敏感变更需要针对负面情形的对抗性测试（策略降级、重放、回滚、拒绝信任未知密钥等），而不仅
   是正常路径。
4. 运行器或工具链不可用时，明确说明并把门禁标为 BLOCKED。绝不用"在我机器上能跑"或更短的替代运行
   代替证据。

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
