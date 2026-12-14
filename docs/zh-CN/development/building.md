# 构建

[English](../../development/building.md) · 简体中文

本页说明各种产物如何构建，以及同样重要的：本仓库目前**不能**构建什么。发布产物由 CI 与离线
签名环境共同产出（[ADR-0010](../adr/0010-release-signing-custody.md)、
[设计 13 §6](../design/13-open-source-governance.md)）；今天**没有任何发布产物**。

## 状态矩阵

| 产物 | 构建状态 | 构建现有内容的方法 |
|---|---|---|
| Web 控制台 | 源码可用 Vite 构建并通过 [README](../../../apps/web/README.md) 记录的实测包体积预算；无打包发布 | `cd apps/web && npm ci && npm run build` → `apps/web/dist`（尚无终端用户部署包） |
| 桌面应用 | Rust 核心 crate 可构建/测试；修补版 noVNC 可复现；`src-tauri/` 已有 Tauri 2 外壳源码与测试；**无已验证安装包** | `cd apps/desktop && cargo test --workspace`；`cd apps/desktop/third_party/novnc && node build.mjs --check` |
| Android 应用 | Gradle 项目、JVM 单元测试与未签名 debug APK（见 [README](../../../apps/android/README.md)）；**原生引擎未打包、无发布 APK** | `cd apps/android && ./gradlew --no-daemon testDebugUnitTest assembleDebug`（JDK 17+ / 21、Android SDK Platform 36） |
| HarmonyOS 应用 | ArkTS 源码、Node 逻辑测试（README 记录 14 项通过）与 13 项项目检查；**原生桥/VPN 内核未链接、无 HAP** | `cd apps/harmony/tests && npm test && npm run check`；HAP 需在 DevEco 工具链上用 `apps/harmony/tools/build-hap.ps1` |
| `meshctl` | 可从源码运行；`meshctl.pyz` 未打包/发布 | `pip install -r tools/meshctl/requirements.txt`；`PYTHONPATH=tools/meshctl python -m meshctl --help` |
| 控制面镜像 | Dockerfile 存在；**未构建**（入口是桩；需要复制/安装应用） | `deploy/images/control-plane/Dockerfile`——需要 Docker；未验证 |
| Caddy 镜像 | Dockerfile 存在；**未构建**（需要 Docker 与固定版 `rfc2136` 模块 build-arg） | `deploy/images/caddy/Dockerfile`——模块字段名未验证 |
| 出口镜像 | **桩**——占位入口以退出码 70 结束；未随仓库提供 Hysteria 2/GOST 二进制 | 固定二进制引入步骤见 [deploy/images/egress/README.md](../../../deploy/images/egress/README.md) |
| Overlay 客户端镜像 | Dockerfile 存在；**未构建/加入注入待完成** | `deploy/images/overlay-client/Dockerfile` |
| 容器（全部） | 无已发布镜像；镜像锁摘要是合成占位 | 用已签名发布锁替换 `deploy/images.lock.example.toml` |

## Web 控制台

```sh
cd apps/web
npm ci
npm run dev        # 本地开发服务器
npm run build      # prebuild 生成 tokens + i18n、tsc -b、vite build、包体积检查
npm run preview    # 在 4173 端口预览构建产物
npm run lint       # eslint + stylelint
npm run typecheck
npm test           # vitest run
npm run verify:contracts   # 生成的 tokens / 品牌副本 / i18n 目录保持同步
npm run check:visual       # 无头 Edge + playwright-core 截图（mock 后端）
```

`prebuild` 运行 `node scripts/generate-tokens.mjs` 与 `node scripts/merge-i18n.mjs`；生成的 tokens
与 i18n 文件由 `npm run verify:contracts` 校验，包体积预算由 `npm run check:bundle` 检查（目标：
首屏 JS ≤ 110 KiB gzip，见[设计 11](../design/11-performance-engineering.md)）。
[Web README](../../../apps/web/README.md) 记录了实测构建：首屏 JS **107.54 KiB gzip**（预算
110 KiB）、首屏 CSS **7.95 KiB**（预算 16 KiB），以及针对合成 mock 后端的 **36 张截图**视觉自检。
Web 构建从不注册远程桌面/文件路由；那些是仅桌面界面。测试使用
`src/tests/fixtures/mockBackend.ts`；未运行真实控制面/SSE 端到端。部署时构建产物通过覆盖网络上
的 Caddy 在仅覆盖源 `admin.<domain>` 提供；尚未打包或验证任何生产构建。

## 桌面端（Windows、Linux）

`apps/desktop` 中已有的内容：

- Rust 工作区 crate：`ownmesh-trust`（规范 JSON、已签名信任文档、固定值与 lease）、
  `ownmesh-rfb`（VncAuth 凭据派生、RFB 3.8 校验、回环 WebSocket 桥）、`ownmesh-ssh`（russh 客户端、
  P-256 签名者 trait、固定通道允许列表）、`ownmesh-journal`（加密 locator 日志、根注册表）。
- 固定版本 noVNC 1.7.0 加第一方小幅补丁，位于 `apps/desktop/third_party/novnc`，带 `build.mjs`
  校验与 Node 行为测试。
- `apps/desktop/src-tauri/` 下的 Tauri 2 外壳 crate `ownmesh-desktop`（现为工作区成员）：
  commands/core/http/logging/remote/validate/vault 模块、capabilities、CSP 配置
  （`frontendDist` 指向 `../../web/dist`）以及集成测试（`core_flows`、`http_hardening`、
  `journal_roots`、`remote_flow`、`session_api`）。

**尚未验证或仍缺失：** 真实 OS 密钥库后端（Windows CNG/Linux Secret Service 失败即关闭并返回
`VaultUnavailable`）、Rust 侧的传输/文件操作协议载荷、真实 host-agent/VNC 端到端测试、在发布
Tauri WebView 中以生产 CSP 运行修补版 noVNC，以及打包/更新器/Windows 代码签名。
`apps/desktop/README.md` 的"测试结果"只涵盖四个核心 crate（78 个测试），仍将 `src-tauri/` 列为
后续项；运行 `cargo test --workspace` 可包含外壳 crate 的测试。目前没有经过验证的可安装桌面包。

## 移动端

### Android

- Kotlin/Compose 应用，含领域逻辑（引导 bundle/locator、清单信任、权限、设备操作、step-up 认证、
  配置校验、传输队列）与单元测试；见 [apps/android/README.md](../../../apps/android/README.md)。
- `compileSdk`/`targetSdk` 36、`minSdk` 26、JDK 17+（使用 JDK 21）、Android SDK Platform 36 /
  Build-Tools 36.0.0、Gradle 8.14.3 wrapper（分发 SHA-256 已固定）。
- README 记录了 `./gradlew --no-daemon testDebugUnitTest assembleDebug` 产出可安装的**未签名 debug
  APK**。**未打包任何原生库**：sing-box `libbox` AAR 与 `libmeshremote.so` 未构建或链接，因此
  VPN/远程/传输路径以明确的不可用状态失败即关闭。`applicationId` 是中性默认值
  `test.ownmesh.app`；发布打包/R8 与签名未验证。未运行模拟器、设备或 VPN 验收。
- 原生引擎构建需要 Android NDK 与 `packages/remote-go` C ABI 构建（`cabi/build-linux.sh`），此处
  未编译。

### HarmonyOS

- ArkUI/ArkTS 应用，含页面、上手引导、API 客户端、i18n，以及核心逻辑的 Node 托管测试
  （`apps/harmony/tests`：`npm test`、`npm run check`）。
- [apps/harmony/README.md](../../../apps/harmony/README.md) 记录了 **14 tests, 14 pass**
  （`node --import ./tests/register.mjs --test tests/core.test.mjs`）与 **13 项项目检查通过**
  （`node tests/check-project.mjs`），使用冻结的 contract 向量。
- 原生引擎边界（`entry/src/main/cpp/README.md`）与 sing-box VPN 内核**未链接**：
  `NotLinkedNativeBridge` 以 `native_not_linked` 失败即关闭，`UnlinkedVpnController` 以
  `vpn_kernel_not_linked` 失败即关闭。
- HAP 构建需要 DevEco Studio 工具链（`apps/harmony/tools/build-hap.ps1`）；未产出或验证任何 HAP。
  发布流程中发布标签 HAP 构建必须在受保护的自托管 Windows 构建机上执行
  （[设计 10 §5.1](../design/10-deployment-and-operations.md)）；PR 检查仅为静态检查。

## `meshctl` 与容器镜像

- `meshctl` 用 Python 3.12 从源码运行（[tools/meshctl/README.md](../../../tools/meshctl/README.md)）。
  设计以 `meshctl.pyz` zipapp 加 wheel 的形式为 Linux x86_64/arm64 发布；该打包与发布校验流程尚未
  实现。
- `deploy/images/` 下存在 control-plane、Caddy、egress 与 overlay-client 的 Dockerfile。本仓库中
  **均未构建**：control-plane 需要复制/安装应用与真实入口；Caddy 需要 Docker 与固定版 DNS 模块
  build-arg；egress 是桩，需要引入经 SHA-256 校验的固定版本 Hysteria 2 `app/v2.14.0` 与 GOST
  `v3.3.3` 二进制；overlay-client 需要加入注入。所有基础镜像与二进制在发布时必须固定摘要/标签；
  绝不使用 `:latest`，也不在构建时下载可变标签。
- 镜像存在后，`.env` 必须通过真实镜像锁按摘要引用它们；当前 `deploy/images.lock.example.toml`
  是合成的（`resolved = false`，`CFG092`）。

## 发布产物与签名

- 目前没有发布产物、没有已公布的 `release-key.pub`，`security/release-keys.json` 中也没有密钥。
- 目标发布流程：CI 构建作业生成未签名产物及哈希、SBOM 与溯源信息；离线/HSM 签名环境签署发布清单
  与平台包（Authenticode、APK、HAP）；受保护的发布作业只验证签名并发布。`meshctl` 与客户端固定
  发布密钥，并在重叠期同时接受旧密钥与新密钥。
- 未签名构建必须在发布说明、产物元数据与"关于"中标注 **unsigned / 未签名版本**；缺少平台签名证据
  会阻塞官方发布。在没有签名的发布件时，绝不声称构建已签名或发布已存在。

## 延伸阅读

- [设计 12 · 质量、测试与发布](../design/12-quality-testing-release.md)
- [设计 13 · 开源治理与发布工程](../design/13-open-source-governance.md)
- [ADR-0010 · 发布签名托管](../adr/0010-release-signing-custody.md)
- [security/README.md](../../../security/README.md)
