# OwnMesh · 自有组网

**自己的网络，自己掌握。** OwnMesh 是一套自托管的个人组网与远程工作台：把 Windows、
Linux、Android 和 HarmonyOS 设备连成一张私有覆盖网络，通过受策略保护的原生工具使用
远程桌面与文件工作台，并可按需让流量经过你自己的出口节点。

[English](README.md) · 简体中文

> **M0.5 工程预览 · 2026-12-15 UTC**
> v1.0 设计基线包括 16 份设计文档和 11 份 ADR，均有简体中文镜像。经过四轮独立评审，
> G4-01 套接字目录所有权问题已修正，设计有条件冻结。软件仍在集成阶段，尚无签名正式版，
> 请在隔离环境中试用。
>
> [发布门槛](docs/reviews/release-readiness-m0.5.md) ·
> [Linux 集成](docs/reviews/linux-integration-report-4.md) ·
> [恢复演练](docs/reviews/restore-drill.md) ·
> [客户端验证](docs/reviews/client-integration.md)

![OwnMesh 品牌预览](design/brand/shots/social-preview.png)

### 已验证的范围

| 组件 | 参考实现实测 | 仍待验收 |
|---|---|---|
| [控制面](services/control-plane/README.md)和 [Web](apps/web/README.md) | 真实 Headscale 加入、签名库存、指标证书绑定、流量采集、SSE 与 48 个操作的 HTTP 契约检查 | 完整浏览器流程和实际负载 |
| [Linux 部署](deploy/README.md)和[出口](services/egress-agent/README.md) | 双 TUN、Caddy、按 UID 生效的 nftables、Hysteria 与 SOCKS 认证后 TCP、SOCKS UDP、按设备计量 | 干净宿主、分机部署、公网证书、在线轮换与 24 小时稳定性 |
| [meshctl](tools/meshctl/README.md) | 加密快照、清单验签、隔离重启、故障中断与副本恢复 | 生产停写、离线收件人密钥及分机恢复 |
| [桌面](apps/desktop/README.md)和[主机代理](services/host-agent/README.md) | Rust 外壳、SSH、SFTP、只读文件浏览、RFB、浏览器对测试服务逐像素验收 | 安装后流程、系统凭据库与完整文件操作 |
| [Android](apps/android/README.md) 和[共享 Go 引擎](packages/remote-go/README.md) | JNI、libbox、ART、API 35 断网模拟器的系统 VPN 授权、建立 TUN、撤销与描述符回收 | 真机、联网转发、网络切换与耗电 |
| [HarmonyOS](apps/harmony/README.md) | 默认 HAP 和两种双 ABI 独立未签名原生检查包 | 设备侧 NAPI、HUKS、VPN 生命周期和联网 |
| [终端防护](packages/guards/README.md)和分发 | 策略与恢复逻辑的测试夹具 | 终端内核与 WFP 实机、安装包、发布签名和来源证明 |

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
