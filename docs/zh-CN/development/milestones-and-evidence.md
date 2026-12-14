# 里程碑与证据状态

[English](../../development/milestones-and-evidence.md) · 简体中文

[设计 14 · 交付路线图](../design/14-delivery-roadmap.md) 规定顺序：M0（基础）、M0.5（并行客户端
工作前必须通过的纵向切片集成门禁）、M1（控制面 MVP）、M2（部署与出口集成）、M3–M5（客户端）、
M6（保障、文档与候选发布）。其证据规则（§1.2）很严格：缺少运行器、构建机或环境即门禁 **BLOCKED**；
绝不被豁免，也绝不记录为通过。本页记录 **2026-12-14** 在本仓库观察到的状态，同时组件仍在并行落地。
代码树变化后请重跑测试并更新本页。

**结论：M0 contracts 已完成并通过校验；M0.5 门禁尚未通过；M1 以 M0.5 纵向切片形式部分实现；没有经过
验证的发布客户端、容器镜像或发布产物。** 组件 README 是详细事实来源；其中多份在本文档撰写期间
（2026-12-14）新增或更新。

## 里程碑摘要

| 里程碑 | 退出标准来源 | 状态 |
|---|---|---|
| M0 · 基础 | [设计 14 §2 M0](../design/14-delivery-roadmap.md) | **完成**：干净仓库、GPL-3.0-or-later、治理、品牌资产、v1.0 设计文档（EN + zh-CN）、11 篇 ADR（EN + zh-CN）、评审记录、contracts、向量、CI contracts 作业 |
| M0.5 · 纵向切片门禁 | [设计 14 §2 M0.5](../design/14-delivery-roadmap.md)（九条退出标准） | **未通过 / BLOCKED**：组件各自在夹具层测试，但没有干净主机固定版本 Headscale + Compose 运行、没有真实出口二进制/防火墙、没有真实 VNC/noVNC 端到端、没有两个真实客户端测试夹具、没有 `tests/e2e/` 记录证据 |
| M1 · 控制面 MVP | [设计 14 §2 M1](../design/14-delivery-roadmap.md) | **部分完成**（M0.5 纵向切片）：信任、密封 bundle/门户、Fresh/step-up、设备/授权/证书/清单、主机策略/票据、出口端点、ops/冻结、路由/隔离在 FastAPI 中实现并有测试。缺少：真实 Headscale 适配器、出口采集器/流量摄入、SSE 流端点、后台清理器/调度器、持久化 Idempotency-Key、OpenAPI 快照/TS 类型、Playwright/端到端测试 |
| M2 · 部署与出口 | [设计 14 §2 M2](../design/14-delivery-roadmap.md) | **仅骨架**：Compose 渲染 + 不变量测试、`meshctl` 配置/引导/备份助手；镜像未构建、出口镜像是桩、Caddy ACME 模块未验证、没有 Linux/UID/防火墙运行 |
| M3–M5 · 客户端 | [设计 14 §2 M3–M5](../design/14-delivery-roadmap.md) | **基础加部分客户端界面**：Web 控制台（路由、测试、视觉自检）、Rust 桌面核心 + Tauri 2 外壳源码 + 修补版 noVNC、Go remote 引擎、Android 应用（未签名 debug APK，原生引擎缺失）、HarmonyOS 应用逻辑；没有经过验证的发布安装包、没有已链接的移动原生引擎、没有设备验收 |
| M6 · 保障与发布 | [设计 14 §2 M6](../design/14-delivery-roadmap.md) | **未开始**：无发布清单、未公布发布密钥、无浸泡运行器、无基准台账、无签名仪式 |

## 组件状态（据组件 README 加本次检查）

| 组件 | 已实现且有仓库内测试 | 未验证 / 仓库中不存在 | 主要限制 |
|---|---|---|---|
| `contracts/`、`tools/` 检查 | 版本台账、引导 schema/locator/示例、协议常量/错误/操作/状态机/传输帧/日志 schema、冻结向量、配置 schema、设计令牌、i18n 术语表/目录、检查脚本 | — | `contracts/api/openapi.json` 为占位；`check_repo.py` 需要干净树；CI 中向量消费方目前只有 Python |
| `services/control-plane` | 信任/向量校验、密封 bundle 存储 + 门户查询 + 两阶段配置、认证/CSRF/限流/Fresh/step-up、Argon2id/scrypt 升级、设备/操作/证书、签名清单、主机策略/票据（单调 nonce/lease）、出口认证/注册/TLS 固定、ops 冻结/解冻/加入 token、路由/隔离；11 个 pytest 模块 | 真实 Headscale；出口采集器与 `traffic_latest` 摄入（除非带外写入，`/usage` 返回 `503 traffic_unavailable`）；`/api/v1/traffic/stream` SSE；后台清理器/调度器；真实 Caddy/UDS 所有权；WebVNC/传输；OpenAPI 导出；模糊测试 | 仅有伪 Headscale；outbox 作业未分发；Idempotency-Key 接受但不持久化；消费后的加入配置刷新省略 `auth_key`；恢复对账为最小实现（完整流程由主机侧 `meshctl restore --quarantine` 完成）。**2026-12-14 文档更新期间测试套件处于变动中**：一次重跑退出码 0，随后一次运行失败 3 个测试（`test_egress_ops.py` 的冻结测试与 `test_hostpolicy.py` 的票据双签测试），同时代码在并行修改——称其为绿之前请重跑 |
| `tools/meshctl` | 配置 init/validate/render；引导 dry-run/apply（状态树、密钥、token、校验器、TOTP、出口材料）；`keys status`/`rotate`（文件级 + 计划）/`pins`；备份 init-key/create/verify/combine/restore/thaw；`restore --quarantine`；`egress join-token`；host-agent init-config/verify-pins；`doctor` | `egress join\|register\|status`、`device ...`、`target ...` 是退出码 4 的占位命令；无 `up/down/status/upgrade/audit/admin/migrate-legacy/support bundle`；无 `caddy apply-config` | README 记录 **126 passed, 2 skipped**（Windows）；2026-12-14 重跑退出码 0。备份使用主机本地 AES-256-GCM 密钥而非 age；`keys rotate` 绝不编辑 `control.db`（轮换计划 `awaiting_control_plane_integration`）；`egress-tls` 轮换只写计划（退出码 4）；引导出的 bundle 必须手动记录到控制 DB；Docker/Linux 运行时未验证 |
| `deploy/` | 三个 Compose 项目由渲染器生成并有断言测试（host 网络、无端口、UID/挂载矩阵、G4-01 套接字所有权、只读根）；示例 deployment/control/env/镜像锁；主机准备与 tmpfiles 模板 | 未构建镜像；未运行 Compose；出口镜像是桩（退出码 70，未随仓库提供 HY2/GOST）；Caddy rfc2136 字段为环境占位且未验证；overlay 加入注入待完成；`host-prep.sh` 未执行；告警规则缺失 | 镜像锁摘要为合成（`CFG092`）；GID 为骨架默认（`CFG091`）；干净主机清单 C-01 未通过 |
| `services/host-agent` | 覆盖 `:22380` 上的进程内 SSH、仅公钥认证、允许列表 `sftp`（只读、路径受限、`os.Root` + Lstat）、`ownmesh-transfer` 帧（begin/resume/write/commit/abort/status、主机临时记录、不替换提交、过期）、`ownmesh-rfb` 守卫（VncAuth 透传、像素格式/编码/消息允许列表、剪贴板门控）、固定 exec（`fileop`、`clipboard`、`rotate`）、带持久化固定值/墓碑的主机策略校验、单调 lease、JSON-lines 审计 | Linux 运行时（`renameat2`、硬链接回退、`CLOCK_BOOTTIME`、`unix://` VNC）；Windows 服务/ACL 安装；真实 TightVNC/TigerVNC；noVNC 桥端到端；真实 OS 剪贴板/轮换助手二进制（不可用 → 稳定错误）；真实挂起/恢复测试 | README：Windows `go test ./...` 通过（约 4 秒），`GOOS=linux go build ./...` 成功；无 Linux 运行时测试。传输记录在 OS 模式保护下为明文；无负载速率限制/配额；审计无轮换；Tight 过滤器 3–4 按设计拒绝 |
| `services/egress-agent` | `egress-ctl`（认证 HTTP 适配器、GOST gRPC 插件、注册、流量采样器、带暂存/等待/重载/退役与回滚的 TLS 管理器、指标/HTTPS 服务、防火墙计划 CLI）、`egress-proxy`（HY2/GOST 配置渲染+校验、UDS 认证助手、`control.sock` 重载协议、子进程监督、回环统计） | 真实 Hysteria 2.14.0/GOST 3.3.3 二进制与配置；真实按 UID 的 nftables/iptables 执行；Compose 下真实跨 UID `SO_PEERCRED` 与模式；真实覆盖/公网网络；防火墙存在性启动自检；自动指标密钥轮换；ACME 签发 | 仅有使用真实 Unix 套接字、伪子进程与 mock 控制面的单元/集成测试；开发环境无 Docker；G4-01 代理拥有的 `proxy/` 目录需要首次引导创建 |
| `packages/remote-go` | 信任/bundle/locator/清单/主机策略/票据/lease/固定状态、VncAuth/DES + 凭据派生、RFB 3.8 客户端核心（Raw/CopyRect/Hextile/Tight 解码、剪贴板门控、节流）、`ownmesh-transfer` 客户端 + 续传、AES-GCM 日志 + `needs_reselect`、固定主机密钥 SSH 客户端、C ABI/JNI 传输核心（句柄、帧、fd 复制） | 移动 VPN 集成（sing-box/libbox/VpnService/Harmony VPN 扩展）；平台密钥库；JNI 运行时桥；真实 host-agent 集成；本模块中的 SFTP 浏览客户端 | README：Windows 上所有 Go 包通过；`go test -race` 未运行（无 cgo 编译器）；`c-shared` C ABI 与 JNI 未编译；`GOOS=linux CGO_ENABLED=0 go build` 通过 |
| `apps/desktop` | Rust crate `ownmesh-trust`、`ownmesh-rfb`、`ownmesh-ssh`、`ownmesh-journal`；固定版本修补版 noVNC + 测试；**`src-tauri/` 下的 Tauri 2 外壳 `ownmesh-desktop`**（工作区成员；commands/core/http/logging/remote/validate/vault、capabilities、CSP、核心流程/HTTP 加固/日志根/远程流程/会话 API 集成测试） | 经过验证的打包安装包/针对真实 host-agent 与 TightVNC/TigerVNC 的 Tauri WebView 端到端；真实 OS 密钥库后端（失败即关闭）；Rust 侧传输/文件操作载荷；更新器/打包与 Windows 签名 | README：四个核心 crate 在 debug 与 release 均 **78 passed**；noVNC `build.mjs --check` 通过且 **17 个 Node 测试通过**。README 仍将 `src-tauri/` 列为后续项；外壳测试（5 个文件共 16 个测试函数）尚未进入 README 测试摘要，也未在此验证 |
| `apps/web` | 路由 `/login`、`/overview`、`/devices`、`/permissions`、`/traffic`、`/security`、`/settings`、`/onboarding`；设备生命周期对话框、bundle 面板/locator QR、step-up 对话框、剪贴板耦合的权限编辑器、流量图缺口/表格、安全页会话/可信设备、设置/主题/语言/诊断、仅桌面说明页；13 个针对合成 mock 后端的 Vitest 文件 | 真实控制面/SSE 端到端；Playwright 套件；生产部署包；Tauri WebView 宿主；OpenAPI 生成类型 | 2026-12-14 重跑 `npm test`：**123 个测试通过**；README 记录首屏 JS **107.54 KiB gzip**（预算 110 KiB）、CSS 7.95 KiB gzip，以及在测试视口下 0 控制台/页面错误的 36 张截图视觉自检。本次未重跑 lint/typecheck/build/视觉检查 |
| `apps/android` | Kotlin/Compose 应用 + 领域逻辑（引导 bundle/locator、清单信任、权限、设备操作、认证/step-up、配置校验、传输队列）与 JVM 单元测试；API 客户端/模型、安全存储、偏好、VPN AIDL 边界、主题/字符串 | 原生 `libbox`/`libmeshremote.so`；模拟器/设备测试；发布 APK/R8 验证与签名；设备上 VPN 验收 | README 记录 `testDebugUnitTest` 与通过 `assembleDebug` 产出的可安装**未签名 debug** APK；原生引擎缺失使 VPN/远程/传输路径失败即关闭；本次未重跑测试 |
| `apps/harmony` | ArkTS/ArkUI 页面/功能（概览、设备、文件、远程、安全、设置）、上手/登录、i18n、HTTP 传输、信任服务、纯核心逻辑的 Node 测试与静态项目检查 | 原生 Go 引擎 + sing-box VPN 扩展链接（今天失败即关闭）；DevEco HAP 构建；真实设备 VPN 验收；HUKS P-256 配对/SSH 密钥 | README：Node 逻辑 **14 个测试通过**，项目检查 **13 项通过**；不引用 `.so`；`NotLinkedNativeBridge`/`UnlinkedVpnController` 失败即关闭；本次未重跑测试 |
| `packages/guards` | WFP/nftables 计划生成器、策略/授权、审计、规范 JSON、nonce 存储、已签名恢复票据、过期监督器、CLI | 内核/WFP/nftables 执行测试（夜间/自托管） | README：**189 个单元测试通过**（ruff 干净）；内核执行未运行（BLOCKED）；守卫可选且默认禁用 |

## 阻塞项（环境与输入）

1. **M0.5 干净主机运行**——需要带 Docker Engine 27+/Compose v2.29+、真实固定版本 Headscale/
   Tailscale、真实 Hysteria 2.14.0/GOST 3.3.3 二进制以及特权网络命名空间/防火墙的 Linux 主机；参考
   环境均不具备。
2. **真实客户端测试夹具 / M0.5 标准 3 与 8**——两个独立客户端经 join → final 加入、在 Rust 桥与真实
   主机守卫后针对真实 TightVNC/TigerVNC 运行的打包修补版 noVNC；均不存在。
3. **打包工具链**——Tauri 打包构建与 Windows 签名；原生引擎所需 Android SDK/NDK 与模拟器/设备验收；
   DevEco Studio 与用于强制发布标签 HAP 构建的受保护自托管 Windows 运行器。
4. **性能/浸泡证据**——基准台账与 24 小时自托管浸泡；无浸泡运行器。
5. **发布签名**——离线密钥仪式、`release-key.pub`、已签名清单、SBOM/溯源；`security/release-keys.json`
   的 `keys` 按设计为空。
6. **Go race/C ABI**——`go test -race` 与 `-buildmode=c-shared` 需要 cgo 与 C 编译器，参考环境没有。

## M0.5 门禁"完成"的样子

[设计 14 §2 M0.5](../design/14-delivery-roadmap.md) 的九条退出标准必须执行，并作为脚本化证据
（命令、环境、固定版本、结果、G2 重点示例与 G3 关闭用例）记录在 `tests/e2e/` 或发布工单中：使用真实
Headscale 的干净主机单主机与分离首次引导；跨 TTL 的按主体清单；受主机守卫与单调 lease 约束的恶意
SSH/RFB 客户端；备份助手冻结/静默与隔离恢复；Fresh 门禁语义；只读根文件系统下的 UID/挂载/套接字/
防火墙矩阵；设备生命周期恢复路径；六个 G3 关闭用例；以及记录的证据。在此之前，请在发布说明与文档
中保持状态为**进行中 / BLOCKED**。

## 需要注意的已知文档偏差

- 组件 README 可能落后于并行落地的文件：`apps/desktop/README.md` 仍称 `src-tauri/` 不存在，尽管
  Tauri 2 外壳与测试现已存在；其测试摘要只涵盖四个核心 crate。部分 README（例如 Android）把确切
  测试计数指向单独的交付报告。
- `tools/README.md` 仍把 `meshctl` 描述为后续交付物；`tools/meshctl/README.md` 才是今天 `meshctl`
  实现内容的权威描述。
- README 中的测试计数与通过陈述都是时间点快照；控制面套件在上次文档更新期间处于变动中（一次全部
  通过的重跑，随后编辑中 3 个失败）。
- 设计文档描述完整目标；设计 10 中的若干命令（`meshctl upgrade`、`meshctl caddy apply-config`、
  `meshctl admin`、`meshctl device|target`、`meshctl egress join|status`、
  `meshctl egress rotate-token`）在当前 CLI 中不存在，任何面向用户的文本都必须标注为计划中。
