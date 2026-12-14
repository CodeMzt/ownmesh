# 环境与仓库结构

[English](../../development/environment-and-structure.md) · 简体中文

## 工具链

确切版本固定在 [`contracts/version.json`](../../../contracts/version.json) 与各包的锁文件
（`package-lock.json`、`Cargo.lock`、`go.sum`、`requirements*.txt`）中。不要提交工具链二进制、
虚拟环境、`node_modules`、缓存或构建产物。

| 组件 | 工具链 | 说明 |
|---|---|---|
| `services/control-plane` | Python 3.12；FastAPI、SQLAlchemy 2 Core、Alembic、SQLite；pytest、ruff（`requirements-dev.txt`） | 使用目录内已备好的 `.venv`；可用 `python -m venv .venv` 与 `pip install -r requirements-dev.txt` 重建 |
| `tools/meshctl` | Python 3.12；Typer、cryptography、argon2-cffi、jsonschema、PyYAML、httpx | 在 `tools/meshctl` 用其 `.venv` 运行，或 `pip install -e tools/meshctl` |
| `packages/guards` | Python 3.12；cryptography、jsonschema；pytest | README 记录 189 个单元测试通过；内核测试需要隔离命名空间/Windows 运行器，未运行（BLOCKED） |
| `tools/` contracts 检查 | Python 3.12；`cryptography==46.0.3`、`jsonschema==4.25.1`、`PyYAML==6.0.3`（`tools/requirements.txt`） | 仓库根 `.venv`；不是运行时依赖 |
| `services/host-agent` | Go 1.24.5；`x/crypto v0.39.0`、`x/sys v0.34.0`、`pkg/sftp v1.13.9`（仅测试） | 需要固定本地工具链时设置 `GOTOOLCHAIN=local`；`GOOS=linux go build ./...` 仅通过交叉编译验证 |
| `services/egress-agent` | Go 1.24.5；BurntSushi/toml、yaml.v3、x/sys、grpc/protobuf | 防火墙计划渲染已测试；内核/Hysteria/GOST 运行时未验证 |
| `packages/remote-go` | Go 1.24.5；`x/crypto v0.36.0`、`x/sys v0.31.0` | 纯 Go 测试；C ABI 构建需要 C 编译器（原开发环境没有） |
| `apps/desktop` | Rust 稳定版工作区（Cargo.lock；成员 `trust`、`rfb`、`ssh`、`journal` 与 `src-tauri`）、修补版 noVNC 检查用 Node.js | README 记录 Windows 上 Rust 1.100.1 GNU；不需要 OpenSSL/AWS-LC。Tauri 2 外壳（`src-tauri`）现已是工作区成员；README 仍将其描述为后续项 |
| `apps/desktop/third_party/novnc` | Node.js；固定版本 noVNC 1.7.0 加第一方小幅补丁 | `node build.mjs --check`、`node --test tests/novnc-rfb.test.mjs` |
| `apps/web` | Node.js ≥ 22、npm（package-lock.json）；React 19、Vite、TypeScript、Vitest、ESLint、Stylelint | README 快速开始使用 `npm install`/`npm ci`；构建会生成 tokens/i18n 并检查包体积预算；视觉自检使用无头 Edge + `playwright-core` |
| `apps/android` | JDK 17+（使用 JDK 21）、Android SDK Platform 36 / Build-Tools 36.0.0、minSdk 26、Gradle 8.14.3 wrapper | Kotlin/Compose；README 记录了 JVM 单元测试与未签名 debug APK；原生 `libbox`/`libmeshremote.so` 库未打包 |
| `apps/harmony` | 按 [CONTRIBUTING.md](../../../CONTRIBUTING.md) 的 DevEco Studio / HarmonyOS SDK（DevEco Studio 26.0.1.450、SDK 26.0.1.130），逻辑/静态测试用 Node 22.15+/24 | HAP 构建工具需要 DevEco 工具链，本环境未验证 |
| `deploy/` | Docker Engine 27+ 与 Compose v2.29+（Linux 主机） | 参考开发环境没有 Docker；未构建任何镜像 |

仅文档提及或未验证的工具链版本在各组件 README 中都有标注；固定版本变化时以
`contracts/version.json` 为登记台账更新。

## 仓库结构

| 路径 | 内容 | 先读 |
|---|---|---|
| `apps/web/` | React 19 + Vite Web 控制台（登录、上手、概览、设备、权限、流量、安全、设置；远程桌面/文件是仅桌面路由） | [apps/web/README.md](../../../apps/web/README.md) |
| `apps/desktop/` | Rust 工作区（`trust`、`rfb`、`ssh`、`journal` crate）、`src-tauri/` 下的 Tauri 2 外壳源码与固定版本修补版 noVNC | [apps/desktop/README.md](../../../apps/desktop/README.md)、[`apps/desktop/src-tauri/tauri.conf.json`](../../../apps/desktop/src-tauri/tauri.conf.json) |
| `apps/harmony/` | ArkTS/ArkUI HarmonyOS 应用、VPN 扩展边界、Node 核心测试与静态检查 | [apps/harmony/README.md](../../../apps/harmony/README.md)、[`apps/harmony/entry/src/main/cpp/README.md`](../../../apps/harmony/entry/src/main/cpp/README.md) |
| `apps/android/` | Kotlin/Compose Android 应用、领域逻辑与单元测试 | [apps/android/README.md](../../../apps/android/README.md) |
| `services/control-plane/` | FastAPI + SQLAlchemy + SQLite 控制面（M0.5 信任/引导/设备/清单/主机策略/出口/ops 契约） | [README](../../../services/control-plane/README.md) |
| `services/host-agent/` | 共享 Go 主机代理：进程内 SSH、SFTP、`ownmesh-transfer`、RFB 策略守卫、固定 exec、策略 lease | [README](../../../services/host-agent/README.md) |
| `services/egress-agent/` | `egress-ctl` + `egress-proxy` Go 进程 | [README](../../../services/egress-agent/README.md) |
| `packages/remote-go/` | 移动客户端共享 Go 引擎：信任、VncAuth/RFB、传输客户端、文件日志、C ABI/JNI 中间层 | [README](../../../packages/remote-go/README.md) |
| `packages/guards/` | 可选 WFP/nftables 守卫规划器与已签名恢复授权 | [packages/guards/README.md](../../../packages/guards/README.md) |
| `contracts/` | 版本台账、引导 schema/locator、协议常量/错误/状态机/传输帧/向量、配置 schema、设计令牌、i18n 术语表与目录、API 占位 | [README](../../../contracts/README.md) |
| `deploy/` | Compose 配置档案、镜像 Dockerfile、deployment/control/env 示例、主机准备与 tmpfiles 脚本、合成镜像锁 | [README](../../../deploy/README.md) |
| `docs/` | 设计文档（EN + zh-CN）、ADR、评审记录，以及用户/自托管/开发/故障排查指南 | [docs/README.md](../../README.md) |
| `design/brand/` | 品牌资产与规范（唯一的设计资产树） | [README](../../../design/brand/README.md) |
| `security/` | 发布密钥登记表/schema、披露元数据、发布锚点（仅公开信息） | [README](../../../security/README.md) |
| `tools/` | 契约/向量/仓库检查脚本；`tools/meshctl` 运维 CLI；`tools/vectors` 生成器 | [tools/README.md](../../../tools/README.md)、[meshctl README](../../../tools/meshctl/README.md) |
| `.github/workflows/ci.yml` | 当前只运行 contracts/仓库卫生作业；其他作业在源码/工具链落地前保持注释 | [CI workflow](../../../.github/workflows/ci.yml) |

工作流归属定义在[设计 14 §1](../design/14-delivery-roadmap.md)。各工作流拥有互不重叠的目录；
contracts 变更需要 WS0 评审，并同步 Python、Rust、Go、Kotlin、ArkTS 与 TypeScript 的消费方。
文档工作应限于文档目录，链接代码 README 而不是复制全文。

## 环境说明

- **虚拟环境是本地且被忽略的。** `tools/` 检查使用根 `.venv`，`meshctl` 使用
  `tools/meshctl/.venv`，控制面使用 `services/control-plane/.venv`，guards 使用
  `packages/guards/.venv`。绝不提交它们。
- **Windows 开发与 Linux 运行时的差别。** 主机代理的 Go 测试在 Windows 上运行；Linux 运行时路径
  （`renameat2`、`CLOCK_BOOTTIME`、`unix://` VNC、真实防火墙）只做过交叉编译。Windows 上跳过
  POSIX 模式断言。许多 `meshctl` 测试使用临时目录与尽力而为的模式。
- **原开发环境没有 Docker、没有 Linux 防火墙、没有 VNC 服务器、没有模拟器/设备。** 不要从渲染或
  单元测试推断运行成功。
- **README 中的命令可能含开发机路径**（例如自定义 Go 或 Rust 工具链目录）。请使用你自己的
  `PATH` 上的工具链；仓库文档与脚本不得依赖个人绝对路径。
- **今天 CI 有意保持精简。** 目前只定义了 `contracts` 作业（向量新鲜度、`check_contracts.py`、
  `check_repo.py`）。不要添加声称会通过的占位作业；每个作业都要带着真实源码、命令与分支保护
  更新一起加入。
