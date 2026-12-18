# 构建

[English](../../development/building.md) · 简体中文

本页说明各种产物如何构建，以及哪些输出只是**未签名工程构建**而非已签名发布产物。发布产物由 CI
与离线签名环境共同产出（[ADR-0010](../adr/0010-release-signing-custody.md)、
[设计 13 §6](../design/13-open-source-governance.md)）；目前**没有已签名或已发布的发布产物**。
未签名 debug/release APK、未签名 HAP、Web/桌面构建以及一次性 Linux 测试镜像作为工程产物存在。

## 状态矩阵

| 产物 | 当前状态 | 构建方法与证据 |
|---|---|---|
| Web 控制台 | Vite 生产构建通过（含 token/i18n 生成、TypeScript 与包体积预算检查）；CI 作业 `web` 会运行构建；没有已签名或已发布的终端用户包 | `cd apps/web && npm ci && npm run build` → `apps/web/dist` |
| 桌面应用 | Rust 工作区与 Tauri 2 外壳可构建/测试；修补版 noVNC 固定校验/测试通过；Linux CI 还运行无头 WebView 检查及真实 Go 主机代理/TigerVNC 用例（分段）。**没有已验证的已签名安装包**；真实 OS 密钥库后端、已安装应用流程、更新器与 Windows 签名仍待验证 | `cd apps/desktop && cargo test --workspace --locked -j 1`；`cd apps/desktop/third_party/novnc && node build.mjs --check`；桌面 UI 测试见 `npm --prefix apps/desktop ci && npm --prefix apps/desktop test` |
| Android 应用 | Gradle 项目；显式启用的原生构建包含 JNI `remote-go` 与固定版本 sing-box `libbox`；最新 Linux 本地运行通过 157 项 JVM 测试（0 skipped）与 `assembleDebug`；CI 构建并检查**未签名 debug 与未签名 release APK**（原生 ABI、ELF 段、ZIP 对齐与发布包体积）。没有生产签名或已发布 release APK；路由 VPN、设备、网络切换、功耗与 16 KiB 内核验收仍待完成 | 本地 Gradle 见 [apps/android/README.md](../../../apps/android/README.md)；原生准备 `python tools/native.py remote`、`python tools/libbox.py`，然后使用带 `-PownmeshNative=remote` 或 `full` 的 Gradle 构建 |
| HarmonyOS 应用 | ArkTS/ArkUI 项目；最新本地结果通过 59 项 Node 测试、13 项静态工程检查、i18n 595 逻辑字符串，并通过 DevEco 构建脚本完成真实**未签名 HAP 构建**。HAP 只证明未签名编译/打包（不等于发布签名）；生产 ArkTS/TS 运行时信任接入、原生桥/VPN 集成与设备执行尚未完成 | `cd apps/harmony && node --import ./tests/register.mjs --test "tests/*.test.mjs" && node tests/check-project.mjs && node tools/gen-i18n.mjs --check && node tools/gen-tokens.mjs --check`；HAP 使用 DevEco 工具链上的 `apps/harmony/tools/build-hap.ps1`；仅标签触发的自托管门禁 `.github/workflows/harmony-hap.yml` |
| `meshctl` | 可从源码运行；`meshctl.pyz` zipapp/wheel 分发尚未打包或发布 | `pip install -r tools/meshctl/requirements.txt`；`PYTHONPATH=tools/meshctl python -m meshctl --help` |
| 控制面镜像 | Dockerfile 安装控制面应用与入口；已在隔离 Linux Docker 报告中构建并运行。尚未发布或做发布签名；签入的镜像锁是合成示例 | `docker build -t ownmesh-local/control:dev -f deploy/images/control-plane/Dockerfile .`（复现见 [Linux 集成报告 4](../../reviews/linux-integration-report-4.md)） |
| Caddy 镜像 | 构建 Caddy 2.10.2 并编译固定版本 `github.com/caddy-dns/rfc2136` 模块；已在隔离 Linux 报告中使用内部 CA 构建并运行。公网 ACME 签发未验证；尚未发布或做发布签名 | `docker build -t ownmesh-local/caddy:dev -f deploy/images/caddy/Dockerfile .` |
| 出口镜像 | 真实 Go `egress-ctl`/`egress-proxy` 镜像；数据面构建会获取并校验固定版本 Hysteria 2 `app/v2.14.0` 与 GOST `v3.3.3-ownmesh.1`（SHA-256 与补丁校验）；探针镜像仅用于测试。已在 [Linux 集成报告 4](../../reviews/linux-integration-report-4.md) 中构建并运行；尚无发布镜像或发布签名 | `docker build -t ownmesh-local/egress:core -f deploy/images/egress/Dockerfile .`；数据面使用 `-f deploy/images/egress/Dockerfile.dataplane`；见 [deploy/images/egress/README.md](../../../deploy/images/egress/README.md) |
| Overlay 客户端镜像 | Dockerfile 包装固定基础镜像；隔离 Linux smoke 使用测试 overlay 容器而非该生产包装器，生产加入注入/镜像打包尚未验证 | `deploy/images/overlay-client/Dockerfile` |
| 容器发布集合 | 无已发布镜像；`deploy/images.lock.example.toml` 仍是合成的未解析示例。发布清单摘要、SBOM、溯源信息与镜像签名均不存在 | 待发布工程创建已签名发布清单后，以其中的真实摘要替换示例镜像锁 |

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
npm run check:visual       # 无头浏览器截图（mock 后端）
```

`prebuild` 运行 `node scripts/generate-tokens.mjs` 与 `node scripts/merge-i18n.mjs`；生成的 tokens
与 i18n 文件由 `npm run verify:contracts` 校验，包体积预算由 `npm run check:bundle` 检查（首屏
JS ≤ 110 KiB gzip，见[设计 11](../design/11-performance-engineering.md)）。CI 作业 `web` 运行生成
的 API 类型/wire 检查、带真实回环控制面/SSE fixture 的 Vitest，以及带预算检查的生产构建。视觉检查
使用合成 mock 后端；完整安装环境/Caddy/TLS 的端到端 UI 验收尚未记录。部署时构建产物通过 Caddy 在
仅覆盖源的 `admin.<domain>` 提供；尚未发布或签名生产包。

## 桌面端（Windows、Linux）

`apps/desktop` 中已有的内容：

- Rust 工作区 crate：`ownmesh-trust`（规范 JSON、已签名信任文档、固定值与 lease）、
  `ownmesh-rfb`（VncAuth 凭据派生、RFB 3.8 校验、回环 WebSocket 桥）、`ownmesh-ssh`（russh 客户端、
  P-256 签名者 trait、固定通道允许列表）与 `ownmesh-journal`（加密 locator 日志、根注册表）。
- 固定版本 noVNC 1.7.0 加第一方小幅补丁，位于 `apps/desktop/third_party/novnc`，带 `build.mjs`
  校验与 Node 行为测试。
- `apps/desktop/src-tauri/` 下的 Tauri 2 外壳 crate `ownmesh-desktop`：commands/core/http/logging/
  remote/validate/vault 模块、capabilities、CSP 配置（`frontendDist` 指向 `../../web/dist`）以及
  集成测试（`core_flows`、`http_hardening`、`journal_roots`、`remote_flow`、`session_api`）。

CI `desktop-rust` 测试四个核心 crate 与固定版本 noVNC；Linux `desktop-tauri` 构建 Web/桌面资源，
运行桌面 UI 测试、无头 WebView 检查、外壳测试、真实 Go 主机代理回环 SSH/SFTP/策略/RFB/撤权测试，
以及独立的临时 TigerVNC 测试。这些真实 Go/TigerVNC 用例是分段证据，不是打包修补版 noVNC 的单一
端到端链路。

**尚未验证：** 真实 OS 密钥库后端（Windows CNG/Linux Secret Service 失败即关闭并返回
`VaultUnavailable`）、原生对话框、OS 剪贴板集成、更新器行为、已签名安装包/发布包、Windows 代码
签名，以及生产 WebView2/GTK 验收。目前没有已验证的可安装桌面发布包。

## 移动端

### Android

- Kotlin/Compose 应用，含领域逻辑（引导 bundle/locator、清单信任、权限、设备操作、step-up 认证、
  配置校验、传输队列）与 JVM 测试；见 [apps/android/README.md](../../../apps/android/README.md)。
- `compileSdk`/`targetSdk` 36、`minSdk` 26、JDK 17+（使用 JDK 21）、Android SDK Platform 36 /
  Build-Tools 36.0.0、Gradle 8.14.3 wrapper（分发 SHA-256 已固定）。
- 最新 Linux 本地检查通过 157 项 JVM 单元测试（无 skip）与 `assembleDebug`。
- 构建模式：默认 `none` 不含原生引擎并以失败即关闭处理；`remote` 编译/链接 `remote-go` JNI 库；
  `full` 还链接固定版本 sing-box 1.14.3 `libbox` AAR。CI 作业 `android` 构建 remote/JNI 与 full
  变体，运行 JVM 测试，构建未签名 debug、instrumented-test 与未签名 release APK，并检查 ABI、
  ELF 段、ZIP 16 KiB 对齐与发布包体积。`applicationId` 是中性默认值 `test.ownmesh.app`。
- 未签名 **release** APK（R8/资源缩减、arm64-v8a）已作为构建产物存在并在 CI 中检查；它**未签名、
  未发布**。生产签名、真机与路由 VPN 验收、网络切换、功耗与 16 KiB 内核行为仍待验证。Android
  README 中记录的一次性模拟器/libbox 探针证据不是设备/路由器验收声明。

### HarmonyOS

- ArkUI/ArkTS 应用，含页面、上手引导、API 客户端、i18n，以及纯核心逻辑的 Node 托管测试
  （`apps/harmony/tests`：`npm test`、`npm run check`）。
- [apps/harmony/README.md](../../../apps/harmony/README.md) 记录了基于冻结 contract 向量的
  Node/TS 测试、13 项工程检查、i18n/token 漂移检查，以及使用 DevEco 工具链构建的**未签名 HAP**
  （`entry-default-unsigned.hap`）。CI `harmony-static` 在无需 DevEco 的情况下运行 Node、工程、
  i18n、token、原生源码与 profile 兼容性检查；仅标签触发的自托管
  `.github/workflows/harmony-hap.yml` 是发布标签构建并记录未签名 HAP 的门禁（运行器可用时执行）。
  最新本地结果：59 项 Node 测试、13 项静态工程检查、i18n 595 逻辑字符串、真实未签名 HAP
  构建通过。
- HAP 编译只证明**未签名打包**。仅 Node/TS 的已签名库存检查尚未接入生产 ArkTS/TS 运行时/信任
  状态；HUKS/原生桥与 sing-box VPN 内核仍未链接或处于禁用状态，且未在真机/模拟器执行，也未做
  生产签名。不要把已编译 HAP 当作运行时或发布验收。

## `meshctl` 与容器镜像

- `meshctl` 用 Python 3.12 从源码运行（[tools/meshctl/README.md](../../../tools/meshctl/README.md)）。
  设计以 `meshctl.pyz` zipapp 加 wheel 形式发布；该打包与发布校验尚未实现。
- `deploy/images/` 下的 Dockerfile 覆盖 control-plane、Caddy、egress 与 overlay-client。
  [Linux 集成报告 3](../../reviews/linux-integration-report-3.md)、
  [Linux 集成报告 4](../../reviews/linux-integration-report-4.md) 与
  [恢复演练](../../reviews/restore-drill.md) 中的隔离 Linux Docker 证据记录了对 control-plane、
  Caddy（带固定 DNS 模块）、egress core/data-plane/probe 与测试 meshctl 镜像的真实构建/运行，
  以及真实 Headscale 0.27.0/Tailscale 1.88.1 客户端。这些是一次性测试镜像，不是已发布的发布
  镜像；overlay-client 包装器不是这些隔离运行中的生产路径。
- 生产主机网络/systemd、公网 ACME/DNS/路由、异机出口、故障切换、在线证书轮换、IPv6 数据转发与
  24 小时浸泡仍待验证。Dockerfile 中的基础镜像标签是开发默认值；发布镜像必须在真实镜像锁中按
  摘要固定。签入的 `deploy/images.lock.example.toml` 仍是合成示例（`resolved = false`，
  `CFG092`）；下方未签名 GHCR 发布 workflow 可生成带真实摘要的 `release-unsigned` 锁产物，
  只有未来的已签名发布清单才能在无该 unsigned-release `CFG092` 警告的情况下解析镜像锁。

## 未签名 GHCR 镜像发布 workflow（M0.5）

`.github/workflows/release-images.yml` 仅手动触发（`workflow_dispatch`），使用固定
`docker/setup-buildx-action`、固定 buildx 版本与 BuildKit 镜像摘要，构建并发布四个未签名镜像：
`ghcr.io/codemzt/ownmesh-control-plane`、`ghcr.io/codemzt/ownmesh-caddy`、
`ghcr.io/codemzt/ownmesh-egress`（dataplane）与 `ghcr.io/codemzt/ownmesh-overlay`；Headscale
不重建/镜像，只记录上游 `docker.io/headscale/headscale` 索引摘要。流程使用提交时间的
`SOURCE_DATE_EPOCH`、revision/source 标签、`--provenance=false --sbom=false` 与
`rewrite-timestamp=true,oci-mediatypes=true`，每个镜像在两个全新 builder 上构建两次（第二次
`--no-cache`）并比较 manifest/config 摘要；egress core 作为内部 OCI layout 命名上下文构建、不推送；
推送按 digest 并只用 `imagetools inspect` 验证后打 `sha-<12>` 标签（不使用移动标签）。产物为
`release-manifest.json`（`status: unsigned-m0.5`，未签名、无 SBOM/溯源）与
`images.lock.toml`（`status = "release-unsigned"`, `resolved = true`，严格校验接受但有独立的
unsigned-release `CFG092` 警告、无错误）。普通 CI 只做仓库策略检查，不会 dispatch 该 workflow；
发布与 GHCR 冷启动仍待维护者触发（见[发布就绪度](../../reviews/release-readiness-m0.5.md)）。

独立 Linux 主机可用 `python3 tools/release/rebuild-compare.py --manifest release-manifest.json
--lock images.lock.toml` 在同一 commit 的全新 builder 上以相同参数重建并比较摘要；R9 比较仅为
信息性（`python3 tools/release/r9-compare.py --kind <control-plane|caddy|egress|overlay>
--image <ghcr-ref@digest> --r9-tar <r9.oci.tar>`），不在 CI 运行。R9 使用 classic builder，摘要
不保证与 buildx OCI 输出一致。

## 发布产物与签名

- 目前没有已签名或已发布的发布产物、没有已公布的 `release-key.pub`，`security/release-keys.json`
  中也没有密钥。未签名工程输出（Web `dist`、未签名 Android debug/release APK、未签名 HarmonyOS
  HAP、桌面构建、一次性测试镜像）不是发布包。
- 目标发布流程：CI 构建作业生成未签名产物及哈希、SBOM 与溯源信息；离线/HSM 签名环境签署发布清单
  与平台包（Authenticode、APK、HAP）；受保护的发布作业验证签名并发布。`meshctl` 与客户端固定
  发布密钥，并在重叠期同时接受旧密钥与新密钥。
- 未签名构建必须在发布说明、产物元数据与"关于"中标注 **unsigned / 未签名版本**；缺少平台签名证据
  会阻塞官方发布。在没有签名的发布件时，绝不声称构建已签名或发布已存在。

## 延伸阅读

- [设计 12 · 质量、测试与发布](../design/12-quality-testing-release.md)
- [设计 13 · 开源治理与发布工程](../design/13-open-source-governance.md)
- [ADR-0010 · 发布签名托管](../adr/0010-release-signing-custody.md)
- [security/README.md](../../../security/README.md)
