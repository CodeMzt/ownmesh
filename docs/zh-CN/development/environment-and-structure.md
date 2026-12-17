# 环境与仓库结构

[English](../../development/environment-and-structure.md) · 简体中文

## 工具链

确切版本固定在 [`contracts/version.json`](../../../contracts/version.json) 与各包的锁文件
（`package-lock.json`、`Cargo.lock`、`go.sum`、`requirements*.txt`）中。不要提交工具链二进制、
虚拟环境、`node_modules`、缓存或构建产物。

| 组件 | 工具链 | 说明 |
|---|---|---|
| `services/control-plane` | Python 3.12；FastAPI、SQLAlchemy 2 Core、Alembic、SQLite；pytest、ruff（`requirements-dev.txt`） | 使用目录内已备好的 `.venv`；可用 `python -m venv .venv` 与 `pip install -r requirements-dev.txt` 重建。工作流对 `app tests` 运行 Ruff（新增步骤；下一次推送后在托管 CI 生效）、离线 OpenAPI 漂移检查与 pytest。 |
| `tools/meshctl` | Python 3.12；Typer、cryptography、argon2-cffi、jsonschema、PyYAML、httpx | 在 `tools/meshctl` 用其 `.venv` 运行，或 `pip install -e tools/meshctl`；CI 还会安装匹配的控制面 schema 与 Go 1.24.5 用于严格出口配置加载器。 |
| `packages/guards` | Python 3.12；cryptography、jsonschema；pytest；Linux 内核夹具运行器需要 Docker | 单元测试在 CI 运行。隔离 Linux nftables 内核夹具（`scripts/Dockerfile.nft` + `scripts/verify_nft_namespace.sh`）仅在 push 到 `main` 或 `workflow_dispatch` 时运行；Windows WFP、应用 socket 强制关闭与重启持久化尚未验证。 |
| `tools/` contracts 检查 | Python 3.12；`cryptography==46.0.3`、`jsonschema==4.25.1`、`PyYAML==6.0.3`（`tools/requirements.txt`） | 仓库根 `.venv`；不是运行时依赖 |
| `services/host-agent` | Go 1.24.5；`x/crypto v0.39.0`、`x/sys v0.34.0`、`pkg/sftp v1.13.9`（仅测试） | 需要固定本地工具链时设置 `GOTOOLCHAIN=local`；CI 在 Ubuntu 与 Windows 上运行 `go vet` 和测试，Linux 桌面作业通过回环检验真实 host-agent。Windows 服务/ACL 行为仍未验证。 |
| `services/egress-agent` | Go 1.24.5；BurntSushi/toml、yaml.v3、x/sys、grpc/protobuf | CI 运行 Linux 单元/回环测试，使用伪子进程，不运行真实 Hysteria/GOST 或防火墙。隔离 Linux 运行时证据在集成报告中；生产主机网络/ACME 未验证。 |
| `packages/remote-go` | Go 1.24.5；`x/crypto v0.36.0`、`x/sys v0.31.0` | CI 在 Ubuntu 上运行 `go vet` 与测试；Android 作业交叉编译并链接 JNI/libbox。`go test -race` 与模糊测试未运行；HarmonyOS VPN/原生桥集成仍开放。 |
| `apps/desktop` | Rust 稳定版工作区（Cargo.lock；成员 `trust`、`rfb`、`ssh`、`journal` 与 `src-tauri`）、修补版 noVNC 检查用 Node.js | README 记录 Windows 上 Rust 1.100.1 GNU；不需要 OpenSSL/AWS-LC。Tauri 2 外壳已是工作区成员；CI 分为 `desktop-rust`（核心 + noVNC）与 Linux `desktop-tauri`（外壳、WebView 检查、真实 Go host-agent/TigerVNC）两个作业。 |
| `apps/desktop/third_party/novnc` | Node.js；固定版本 noVNC 1.7.0 加第一方小幅补丁 | `node build.mjs --check`、`node --test tests/novnc-rfb.test.mjs` |
| `apps/web` | Node.js ≥ 22、npm（package-lock.json）；React 19、Vite、TypeScript、Vitest、ESLint、Stylelint | CI 针对 Python 3.12 控制面 fixture 运行 API 类型/wire 检查、含真实回环 fixture 的 Vitest 与生产包体积预算构建。视觉自检使用无头 Edge/Chrome + `playwright-core`。 |
| `apps/android` | JDK 17+（使用 JDK 21）、Android SDK Platform 36 / Build-Tools 36.0.0、minSdk 26、Gradle 8.14.3 wrapper、Go 1.24.5 与用于 libbox 的固定 Go 1.26.12 | CI 构建 remote/JNI 与 full libbox 变体、运行 JVM 测试并检查未签名 debug/instrumented/release APK 与对齐；不进行生产签名或设备运行。 |
| `apps/harmony` | 按 [CONTRIBUTING.md](../../../CONTRIBUTING.md) 的 DevEco Studio / HarmonyOS SDK（DevEco Studio 26.0.1.450、SDK 26.0.1.130），逻辑/静态测试用 Node 22.15+/24 | `harmony-static` CI 在无 DevEco 情况下运行 Node 逻辑、项目、i18n、令牌与配置档检查；未签名 HAP 构建是自托管 Windows runner 上的仅标签工作流（`harmony-hap.yml`）。 |
| `deploy/` | Docker Engine 27+ 与 Compose v2.29+（Linux 主机） | CI 不运行 Compose/Headscale/出口或构建镜像；隔离 Linux 证据记录在集成报告中。参考 Windows 开发主机没有 Docker。 |

仅文档提及或未验证的工具链版本在各组件 README 中都有标注；固定版本变化时以
`contracts/version.json` 为登记台账更新。

## 本地检查与 CI 门禁

### 上手步骤与本地命令

只创建需要的、被忽略的虚拟环境（`tools/` 用根 `.venv`，另有
`services/control-plane/.venv`、`tools/meshctl/.venv`、`packages/guards/.venv`）；使用所在平台的
Python 启动器（Windows `Scripts/python.exe`，Linux/macOS `bin/python`）。运行检查前从固定的
requirements/锁文件安装依赖。以下命令与 CI 作业一致；组件专属步骤以各组件 README 为准。

| 范围 | 与 CI 一致的本地命令 |
|---|---|
| Contracts | `python -m pip install -r tools/requirements.txt`；`python tools/vectors/build_vectors.py --check`；`python tools/check_contracts.py`；`python tools/check_repo.py` |
| 控制面 | 在 `services/control-plane` 安装 `requirements-dev.txt` 后：`python -m ruff check app tests`；`python ../../tools/export_openapi.py --check`；`python -m pytest`。Ruff 步骤是本次工作流改动新增的步骤，将在下一次推送后才在托管 CI 运行。 |
| `meshctl` | 在 `tools/meshctl` 安装 `requirements.txt` 与 `../../services/control-plane/requirements.txt`，确保 Go 1.24.5 在 `PATH` 上；`OWNMESH_CONTROL_PYTHON="$(command -v python)" python -m pytest` |
| Guards | 在 `packages/guards` 安装 `-e ".[dev]"` 后：`python -m pytest -q`。在 Linux Docker 主机上：`docker build --file scripts/Dockerfile.nft --tag ownmesh-guards-nft:test .`，再运行 `bash scripts/verify_nft_namespace.sh ownmesh-guards-nft:test`。 |
| Go 组件 | 在 `services/host-agent`（CI 为 Ubuntu + Windows 矩阵）、`services/egress-agent`（Linux，仅伪子进程/回环）、`packages/remote-go`（Linux）运行 `go vet ./...` 与 `go test ./... -count=1`。 |
| Web | 在 `apps/web` 安装 `npm ci` 后：`npm run check:api`；`OWNMESH_CONTROL_PYTHON=/path/to/python npm run check:api-wire`；`OWNMESH_CONTROL_PYTHON=/path/to/python npm test`；`npm run build`。CI 提供 Python 3.12 并安装控制面 `requirements-dev.txt`。 |
| 桌面 | `cargo test --locked -p ownmesh-trust -p ownmesh-rfb -p ownmesh-ssh -p ownmesh-journal`；在 `third_party/novnc` 运行 `node build.mjs --check` 与 `node --test tests/novnc-rfb.test.mjs`。Linux CI 作业还会构建 web/桌面资源、运行桌面 `npm test`、`npm run check:webview`、`cargo test -p ownmesh-desktop`，以及默认忽略的真实 Go host-agent/TigerVNC 测试。 |
| HarmonyOS | 在 `apps/harmony` 用 Node 22 运行 `node --import ./tests/register.mjs --test tests/*.test.mjs`、`node tests/check-project.mjs`、`node tools/gen-i18n.mjs --check`、`node tools/gen-tokens.mjs --check`；`harmony-static` 还会校验原生源码与控制面生成的配置档。HAP 打包是下方独立的仅标签工作流。 |
| Android | CI 安装 SDK 36/NDK，交叉编译 remote/JNI，运行 JVM 测试与 `-PownmeshNative=remote` 的 debug/instrumented/未签名 release 构建，检查 APK/ELF/ZIP 对齐，验证 libbox 只读模块缓存，用 Go 1.26.12/JDK 17 编译固定 libbox，并构建/检查完整原生 APK。本地 Gradle 命令见 `apps/android/README.md`。 |

### 触发条件与门禁范围

- **`ci.yml` 触发条件：** 推送到 `main`、针对 `main` 的 `pull_request` 与
  `workflow_dispatch`。权限为只读，action 固定到完整提交 SHA，不运行密钥或发布/签名作业，
  不使用 `pull_request_target`。PR 运行会取消被取代的运行；push 运行不会。
- **常规 CI 触发的组件作业：** `contracts`（向量新鲜度、契约检查、仓库卫生）；
  `python-control-plane`（Ruff lint、离线 OpenAPI 漂移检查、pytest）；`python-meshctl`
  （meshctl 测试与 Alembic 恢复演练）；`python-guards`（单元测试——Linux nftables 内核夹具
  为条件步骤，见下）；`go-host-agent`（Ubuntu 与 Windows 矩阵）；`go-egress-agent`（Ubuntu）；
  `go-remote-go`（Ubuntu）；`web`（Node 22、生成 API + 真实 HTTP wire 检查、含真实控制面
  fixture 的 Vitest、生产包体积预算）；`desktop-rust`（核心 crate + noVNC 哈希/测试；Tauri
  外壳在 Linux 桌面作业构建）；`harmony-static`（Node 逻辑/静态/i18n/令牌/移动配置档检查，
  不构建 DevEco）；`android`（JVM 测试、remote/JNI 与 full libbox 构建、未签名 APK 检查）；
  `desktop-tauri`（Linux GTK/WebKit 桌面资源、无头 WebView 检查、外壳测试、真实 Go
  host-agent 回环与 TigerVNC 测试）。
- **Linux 真实内核 guards 门禁：** 仅 `python-guards` 的内核夹具步骤
  （构建 `scripts/Dockerfile.nft` 与运行 `scripts/verify_nft_namespace.sh`）限制在 push 到
  `main` 与 `workflow_dispatch`；**不会**在 pull request 运行。单元测试在所有触发条件运行。
  夹具验证 Linux 上真实 nftables 数据面行为；不覆盖应用 TCP socket 强制关闭、重启持久化或
  Windows WFP（Windows WFP 后端未提供，CI 也不运行）。
- **仅标签 HarmonyOS HAP 门禁：** `.github/workflows/harmony-hap.yml` 仅在 push 标签 `v*` 与
  `workflow_dispatch` 触发，绝不在 PR 运行。它在设置了 `DEVECO_STUDIO_HOME` 的
  `[self-hosted, windows, harmony]` 上运行，校验标签与 `VERSION` 匹配，执行静态检查，构建
  未签名 HAP，记录 SHA-256 并上传未签名产物供离线签名。缺少/配置错误的自托管 runner 会使
  作业排队或失败（**BLOCKED**，绝不在托管 runner 上模拟）。
- **当前证据与待运行步骤：** 已推送的设备重试批次 `fa83d6a` 通过了其 GitHub CI 运行
  （全部作业；[run 49550292086](https://github.com/CodeMzt/ownmesh/actions/runs/49550292086)）。
  新的控制面 Ruff lint 步骤存在于当前工作流改动中，尚未在托管 CI 运行，将在下一次推送后生效。
- **CI 未覆盖 / 尚未完成：** Compose/Headscale/出口真实运行时、Docker 镜像构建、夜间/浸泡
  作业、生产 ACME/DNS/IPv6/故障切换、模拟器/真机运行、已安装桌面包、发布镜像锁与签名。
  自托管 Harmony 构建运行器与离线/HSM 正式签名仪式尚未完成；CI 只产出未签名工程产物，
  不存在已签名发布（ADR-0010）。不要把单元/渲染/组件检查当作运行时或发布验收，也不要添加
  声称会通过的占位作业。

## 仓库结构

| 路径 | 内容 | 先读 |
|---|---|---|
| `apps/web/` | React 19 + Vite Web 控制台（登录、上手、概览、设备、权限、流量、安全、设置；远程桌面/文件是仅桌面路由） | [apps/web/README.md](../../../apps/web/README.md) |
| `apps/desktop/` | Rust 工作区（`trust`、`rfb`、`ssh`、`journal` crate）、`src-tauri/` 下的 Tauri 2 外壳源码与固定版本修补版 noVNC | [apps/desktop/README.md](../../../apps/desktop/README.md)、[`apps/desktop/src-tauri/tauri.conf.json`](../../../apps/desktop/src-tauri/tauri.conf.json) |
| `apps/harmony/` | ArkTS/ArkUI HarmonyOS 应用、VPN 扩展边界、Node 核心测试与静态检查 | [apps/harmony/README.md](../../../apps/harmony/README.md)、[`apps/harmony/entry/src/main/cpp/README.md`](../../../apps/harmony/entry/src/main/cpp/README.md) |
| `apps/android/` | Kotlin/Compose Android 应用、领域逻辑、单元测试与 CI 原生/JNI 打包 | [apps/android/README.md](../../../apps/android/README.md) |
| `services/control-plane/` | FastAPI + SQLAlchemy + SQLite 控制面（M0.5 信任/引导/设备/清单/主机策略/出口/ops 契约） | [README](../../../services/control-plane/README.md) |
| `services/host-agent/` | 共享 Go 主机代理：进程内 SSH、SFTP、`ownmesh-transfer`、RFB 策略守卫、固定 exec、策略 lease | [README](../../../services/host-agent/README.md) |
| `services/egress-agent/` | `egress-ctl` + `egress-proxy` Go 进程 | [README](../../../services/egress-agent/README.md) |
| `packages/remote-go/` | 移动客户端共享 Go 引擎：信任、VncAuth/RFB、传输客户端、文件日志、C ABI/JNI 中间层 | [README](../../../packages/remote-go/README.md) |
| `packages/guards/` | 可选 WFP/nftables 守卫规划器、已签名恢复授权与隔离 Linux 内核夹具 | [packages/guards/README.md](../../../packages/guards/README.md) |
| `contracts/` | 版本台账、引导 schema/locator、协议常量/错误/状态机/传输帧/向量、配置 schema、设计令牌、i18n 术语表与目录、生成的 OpenAPI 快照 | [README](../../../contracts/README.md) |
| `deploy/` | Compose 配置档案、镜像 Dockerfile、deployment/control/env 示例、主机准备与 tmpfiles 脚本、合成镜像锁 | [README](../../../deploy/README.md) |
| `docs/` | 设计文档（EN + zh-CN）、ADR、评审记录，以及用户/自托管/开发/故障排查指南 | [docs/README.md](../../README.md) |
| `design/brand/` | 品牌资产与规范（唯一的设计资产树） | [README](../../../design/brand/README.md) |
| `security/` | 发布密钥登记表/schema、披露元数据、发布锚点（仅公开信息） | [README](../../../security/README.md) |
| `tools/` | 契约/向量/仓库检查脚本；`tools/meshctl` 运维 CLI；`tools/vectors` 生成器 | [tools/README.md](../../../tools/README.md)、[meshctl README](../../../tools/meshctl/README.md) |
| `.github/workflows/ci.yml` | 契约与组件 CI：测试、OpenAPI/包体积检查、原生移动构建、Linux 桌面/真实 host-agent 测试，以及条件性 Linux 真实内核 guards 夹具 | [CI workflow](../../../.github/workflows/ci.yml) |
| `.github/workflows/harmony-hap.yml` | 仅标签自托管 Windows 未签名 HAP 构建门禁；缺少 runner/工具链即 BLOCKED；签名保持离线 | [Harmony HAP workflow](../../../.github/workflows/harmony-hap.yml) |

工作流归属定义在[设计 14 §1](../design/14-delivery-roadmap.md)。各工作流拥有互不重叠的目录；
contracts 变更需要 WS0 评审，并同步 Python、Rust、Go、Kotlin、ArkTS 与 TypeScript 的消费方。
文档工作应限于文档目录，链接代码 README 而不是复制全文。

## 环境说明

- **虚拟环境是本地且被忽略的。** `tools/` 检查使用根 `.venv`，`meshctl` 使用
  `tools/meshctl/.venv`，控制面使用 `services/control-plane/.venv`，guards 使用
  `packages/guards/.venv`。绝不提交它们。
- **Windows 开发与 Linux 运行时的差别。** CI 在 Windows 与 Ubuntu 上运行主机代理，并在 Linux
  runner 上检验真实 host-agent/TigerVNC 路径；Windows 服务/ACL 行为、真实 OS 密钥库与已安装
  桌面包仍需验证。Windows 上跳过 POSIX 模式断言；许多 `meshctl` 测试使用临时目录与尽力而为
  的模式。
- **Docker 与运行时范围。** 参考 Windows 开发主机没有 Docker；隔离 Linux Docker 运行记录在
  集成报告中，但 CI 不运行 Compose/Headscale/出口运行时，也不构建镜像。不要从渲染/单元/组件
  测试推断运行成功。
- **README 中的命令可能含开发机路径**（例如自定义 Go 或 Rust 工具链目录）。请使用你自己的
  `PATH` 上的工具链；仓库文档与脚本不得依赖个人绝对路径。
- **不要添加占位 CI 作业。** 不要添加没有真实源码与命令却声称会通过的作业；上面的 CI 章节与
  `.github/workflows/*.yml` 是当前范围，自托管构建与正式签名门禁仍未完成。
