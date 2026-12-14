# OwnMesh · 自有组网

**自己的网络，自己掌握。** OwnMesh 是一套自托管的个人组网与远程工作台：把 Windows、
Linux、Android 和 HarmonyOS 设备连成一张私有覆盖网络，通过受策略保护的原生工具使用
远程桌面与文件工作台，并可按需让流量经过你自己的出口节点。

[English](README.md) · 简体中文

> **项目状态（2026-12-14）：** v1.0 设计基线已完成——16 份设计文档与 11 份 ADR（均含简体
> 中文镜像）、品牌体系，以及 4 轮独立的 GPT-6-Astra xhigh 评审。第 4 轮结论为
> **APPROVE WITH REQUIRED CHANGES**，仅剩 1 项 Major：G4-01（`egress-proxy` 控制套接字
> 目录所有权）；该问题已在设计、ADR-0004、配置契约与评审/决议记录中修复，设计可按条件冻结。
>
> **M0 基础与 M0.5 参考实现已落地**（contracts、控制面、主机/出口代理、共享 Go 引擎、
> `meshctl`、guards、Rust 桌面核心 + Tauri 2 外壳 + 补丁版 noVNC、Web 控制台、Android 与
> HarmonyOS 应用逻辑），各组件均带有组件测试与已记录的限制（见下表）。**OwnMesh 尚未达到
> 生产可用，也没有发布制品：** M0.5 集成门禁尚未通过——真实 Compose 栈尚未端到端跑通
> （未构建/运行镜像，未完成真实 Headscale/Compose 启动，Caddy、UID、防火墙与真实 HY2/GOST
> 运行时均未验证），未验证真实 Headscale 加入、移动 VPN 隧道、桌面安装包或真机验收，内核
> guards（nftables/WFP）测试、24 小时 soak 与发布签名均未执行。带日期的证据与阻塞项见
> [M0.5 发布就绪报告](docs/reviews/release-readiness-m0.5.md)、
> [Linux 集成报告](docs/reviews/linux-integration-report.md) 与各组件 README（各自状态与测试
> 数量的权威来源）。

![OwnMesh 品牌预览](design/brand/shots/social-preview.png)

### 实现快照（2026-12-14）

M0 基础与 M0.5 参考实现已在仓库中落地。下表的测试数量是本机时间点实测结果，详细命令、证据与
限制见各组件 README 与发布就绪报告。

| 领域 | 已实现 | 本仓库已验证 | 主要限制 |
|---|---|---|---|
| Contracts 与工具 | 版本账本、JSON Schema、引导/配置/tokens/i18n 契约、冻结向量、`tools/check_contracts.py` 与 `tools/check_repo.py` | `check_contracts.py` 5,922 项通过；向量新鲜度通过；`check_repo.py` 通过 | OpenAPI 导出与生成的 TS 类型仍是占位 |
| 控制面（`services/control-plane`） | M0.5 纵向切片：密封 bundle 存储/门户、认证/CSRF/Fresh/step-up、设备、清单、主机策略/票据、出口认证/注册、ops 冻结、隔离恢复 | pytest **113 通过** | 仅 Fake Headscale；无出口采集/流量入库、SSE、后台清理任务、持久化 Idempotency-Key、真实 Caddy/UDS 属主或 OpenAPI |
| `meshctl`（`tools/meshctl`） | 配置校验/渲染、bootstrap、密钥状态/轮换计划、备份/恢复、隔离、host-agent pin 辅助、doctor | 2026-12-14 Windows 实测 **126 通过、2 跳过**（仅 POSIX 测试被跳过） | `egress join/register/status` 与 `device`/`target` 为占位命令；备份使用主机本地 AES-256-GCM；Docker/Linux 运行时未验证 |
| Guards（`packages/guards`） | 策略/授权、审计、nonce 存储、恢复计划、nftables/WFP 计划生成、CLI | **189 项单元测试通过** | 内核/WFP 强制执行与 nftables 命名空间测试未运行（**BLOCKED**，需特权 runner） |
| 主机代理（`services/host-agent`） | 进程内 SSH、白名单 SFTP、`ownmesh-transfer`、RFB 策略守卫、固定 exec 处理、签名主机策略租约、审计 | Windows 上 Go 1.24.5：8 个包 **52 个测试函数**全部通过，`go vet` 无错误 | 真实 TightVNC/TigerVNC、Windows 服务/ACL、系统剪贴板/改密辅助程序与 Linux 运行时复验仍待完成 |
| 出口代理（`services/egress-agent`） | `egress-ctl` + `egress-proxy`：认证 HTTP/gRPC 适配、注册、流量采样、TLS 管理、metrics、防火墙计划、配置渲染、假子进程监管 | Windows 上 16 个包 **105 个测试函数**全部通过，`go vet` 无错误 | 真实 Hysteria 2.14.0/GOST 3.3.3 二进制、nftables/iptables、跨 UID 套接字与公网 HY2 运行时未验证；镜像未内置上述二进制 |
| 共享 Go 引擎（`packages/remote-go`） | 信任、locator/bundle/inventory/host-policy、VncAuth/DES、RFB 客户端、传输、加密日志、SSH 客户端、C ABI/JNI 核心 | Windows 上 8 个包 **98 个测试函数**全部通过，`go vet` 无错误 | `-race`、c-shared/JNI 构建、移动端平台适配器与 VPN 集成未在此构建 |
| 桌面端（`apps/desktop`） | Rust 核心 crate（`trust`、`rfb`、`ssh`、`journal`）、Tauri 2 外壳（`src-tauri`）、固定上游并打补丁的 noVNC 1.7.0 | `cargo test --workspace --locked -j 1`：**111 通过**（核心 78 + Tauri 外壳 33）；noVNC `build.mjs --check` 通过、**17 个 Node 测试**通过 | 无打包安装包、GUI/WebView2 启动、真实 OS 保险库、真实 host-agent/TightVNC 端到端或打包版 noVNC 端到端 |
| Web 控制台（`apps/web`） | React/Vite 管理台、8 条路由、mock 后端测试、包体预算门禁、视觉自检 | **123 个 Vitest 测试通过**；`npm run build` 与包体门禁通过（首屏 JS 107.54 KiB gzip、CSS 7.95 KiB）；36 张截图、0 控制台/页面错误 | 无真实控制面端到端（真实服务器 SSE）或 Playwright 套件；API 类型为手写 |
| Android（`apps/android`） | Kotlin/Compose 应用逻辑、JVM 测试、AIDL VPN 边界、未签名 debug 与 release APK | 按 README 与交付产物：**98 个 JVM 测试通过**；Windows 与 Linux 上 `assembleDebug` 构建成功（debug APK 约 14 MiB）；未签名 R8 release APK 2,091,182 字节（arm64-v8a，不含原生库） | `libbox` AAR 与 `libmeshremote.so` 未构建/链接（相关路径 fail closed）；无模拟器/真机、Android Lint/UI 测试或 VPN 验收 |
| HarmonyOS（`apps/harmony`） | ArkTS/ArkUI 应用、Node 测试的核心逻辑、生成器、构建脚本 | **14 个 Node 逻辑测试**、**13 项工程检查**、i18n/token 漂移检查全部通过；本机用 DevEco Studio 构建出未签名 HAP（2,343,458 字节，SHA-256 `ca8e5c81…a740d2234`） | 原生 NAPI/VPN 未链接（fail closed）；无真机/模拟器、HUKS 配对、端到端或发布签名 |
| 部署（`deploy/`） | Compose 配置、镜像 Dockerfile/入口脚本、env/示例配置、host-prep 与 tmpfiles 模板 | `meshctl` 中的 Compose 渲染/不变量测试；Dockerfile 已构建应用/代理源码（egress 未内置 HY2/GOST） | 镜像未在此实际构建或端到端运行；镜像锁中的 pin 摘要仍是合成占位；Caddy/DNS 模块与 Headscale DERP 配置问题见 Linux 集成报告 |

## 核心能力

- **自己的连接** — 基于 Headscale 的个人覆盖网络；地址由 Headscale 统一分配，OwnMesh
  在节点注册后校验并采纳，客户端只信任签名的清单与目标证书。
- **可选出口** — Hysteria 2 与认证 SOCKS5，每台设备独立凭据、共享分流策略，并统计
  配额周期内的真实流量。
- **方向明确的最小权限** — 按“来源设备 → 目标电脑”分别授予远程桌面、文件与剪贴板；
  默认全部拒绝，敏感变更需要重新验证管理员密码与验证码。
- **受保护的远程桌面** — 共享 Go 主机代理在受管主机内终止 SSH 与 RFB，在主机侧强制
  仅查看/可控制/剪贴板权限，原始 VNC 仅监听回环地址。
- **文件工作台** — SFTP 浏览、可恢复且校验完整性的传输队列、限速与不覆盖语义。
- **安静的界面** — 暖白/深色管理台与原生移动体验，覆盖实时流量、设备状态、登录会话、
  可信设备与权限管理。
- **从第一天起双语** — 英文与简体中文文档、界面与品牌文案。

## 支持平台

| 平台 | 用途 |
|---|---|
| Web 管理台 | 在已接入覆盖网络的浏览器中管理实例 |
| Windows / Linux 桌面端 | Tauri 应用：管理台、远程桌面、文件工作台、本机网络状态 |
| Windows / Linux 受管主机 | 共享 `host-agent`：内嵌 SSH、SFTP、RFB 策略守卫与策略租约 |
| HarmonyOS 手机/平板 | ArkTS 原生应用，内嵌 sing-box VPN 扩展、远程桌面与文件 |
| Android 手机/平板 | Kotlin/Compose 原生应用，sing-box `VpnService`、远程桌面与文件 |
| 服务端（Linux 容器） | 单机一体化或控制/出口分离 Compose 部署 |

## 仓库结构

```text
apps/         Web、桌面端、HarmonyOS、Android 客户端
services/     control-plane、host-agent、egress-proxy、egress-ctl
packages/     remote-go（移动端共享引擎）、guards、policy
contracts/    API、引导/配置 schema、协议向量、设计 token、术语表
deploy/       Compose 配置、镜像、部署示例与引导脚本
docs/         设计文档（英/中）、ADR、评审记录、用户/自托管/开发文档
design/       OwnMesh 品牌资产与品牌板
security/     发布验证公钥与安全披露信息
tools/        meshctl 与仓库检查脚本
```

## 设计先行

本项目按经过评审的设计基线推进，而不是在代码上临时修补：

- [设计文档总览](docs/design/00-product-scope.md)：00–15 涵盖产品范围、总体架构、控制面/
  API/数据、网络/隧道/流量、安全与信任、品牌与文案、设计系统、交互、Web/桌面架构、
  移动端、部署运维、性能、质量与发布、开源治理、交付路线图与可选 guards；
  简体中文镜像位于 `docs/zh-CN/`，涵盖全部 16 份设计文档、11 份 ADR，以及用户、自托管、
  开发与故障排查指南。
- [架构决策记录](docs/adr/0001-clean-repository-gpl.md)
- [品牌资产与规范](design/brand/README.md)
- [评审记录](docs/reviews/)：多轮自审与 GPT-6-Astra xhigh 独立设计评审及修订闭环。
- [M0.5 发布就绪报告](docs/reviews/release-readiness-m0.5.md)：带日期的测试矩阵、本机实测结果
  与环境阻塞项；[Linux 集成报告](docs/reviews/linux-integration-report.md)：真实 Linux/Docker/
  Headscale 环境发现（第 4 轮结论 APPROVE WITH REQUIRED CHANGES，唯一 G4-01 已修复，见
  [第四轮评审](docs/reviews/gpt-6-astra-xhigh-round-4.md) 与决议记录）。

## 设计要点

- 全仓 **GPL-3.0-or-later**；客户端不编译个人域名、设备清单、信任锚或凭据。
- **运行期信任**：签名引导包、按设备签发并同时携带 `revision`/`sequence` 的多签库存
  文档、重叠期双签密钥轮换，以及由 Rust 终止 VncAuth、经本机回环 WebSocket 桥接
  固定上游版本且带窄补丁的 noVNC 的桌面远控。
- **个人可部署**：宿主机网络 + Unix Socket 监听矩阵的单机 Compose，同时保留控制/出口
  分离模式；离线备份验证与隔离恢复（恢复不会静默复活已撤销的访问）。
- **性能预算纳入 CI**：Web 首屏 JS ≤ 110 KiB gzip、缓存 API 延迟目标、移动端 VPN 内存
  上限，以及带实测记录的发布基准（见设计文档 11）。

## 贡献与安全

提交改动前请阅读 [CONTRIBUTING.md](CONTRIBUTING.md)。安全问题请通过
[SECURITY.md](SECURITY.md) 中的私密渠道报告。社区行为遵循
[Contributor Covenant](CODE_OF_CONDUCT.md)。项目名称与标识的使用规则见
[TRADEMARK.md](TRADEMARK.md)。

## 许可

OwnMesh 以 [GPL-3.0-or-later](LICENSE) 授权；第三方组件与声明见
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。本项目与 Headscale、sing-box、
Hysteria、GOST 或任何 VNC 厂商无隶属或背书关系。
