# OwnMesh · 自有组网

[English](README.md) · **简体中文** · [部署服务器](deploy/SERVER.md) · [接入设备](docs/zh-CN/user-guide/connect-devices.md) · [排障](docs/zh-CN/troubleshooting/README.md)

把自己的电脑和手机连在一起。出门后可以从最近使用的电脑继续操作，取回文件，或者按需使用自己的网络出口。管理台只在组网内使用。

[![CI](https://github.com/CodeMzt/ownmesh/actions/workflows/ci.yml/badge.svg)](https://github.com/CodeMzt/ownmesh/actions/workflows/ci.yml) · [GPL-3.0-or-later](LICENSE) · [上线前验收](docs/reviews/release-readiness-v1.0.md)

> **开发试用。** 当前没有正式签名的稳定版。保留现有网络和独立管理通道。安装包、管理台与服务端请选择同一次提交。

![OwnMesh 品牌预览](design/brand/shots/social-preview.png)

## 从这里开始

| 你想做什么 | 第一步 |
| --- | --- |
| 搭建一套新的网络 | [单机部署](deploy/SERVER.md)支持 Linux amd64。准备域名、DNS 凭据和镜像锁后，用 `./ownmesh up` 预演，加 `--apply` 安装 |
| 把另一台设备加进来 | [手机、平板和电脑入网](docs/zh-CN/user-guide/connect-devices.md)。首台在服务器签发，后续在管理台添加 |
| 从外面访问这台电脑 | [Windows 与 Linux 被控端](services/host-agent/INSTALL.md)。选择专用共享目录，核对指纹，按来源设备授权 |
| 配置出口、备份、迁移 | [自托管指南](docs/zh-CN/self-hosting/README.md)。按需启用出口，先验证防火墙 |
| 从源码开始 | [开发指南](docs/zh-CN/development/README.md) · [桌面与主机打包](https://github.com/CodeMzt/ownmesh/actions/workflows/desktop-package.yml) · [服务器构建](https://github.com/CodeMzt/ownmesh/actions/workflows/release-images.yml) |

## 设计目标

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

## 各平台的用途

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
services/     control-plane、host-agent、egress-agent
packages/     remote-go（移动端共享引擎）、guards、policy
contracts/    API、引导/配置 schema、协议向量、设计 token、术语表
deploy/       Compose 配置、镜像、部署示例与引导脚本
docs/         设计文档（英/中）、ADR、评审记录、用户/自托管/开发文档
design/       OwnMesh 品牌资产与品牌板
security/     发布验证公钥与安全披露信息
tools/        meshctl 与仓库检查脚本
```

## 设计与实现

[产品范围](docs/zh-CN/design/00-product-scope.md) · [交互](docs/zh-CN/design/07-ux-and-interaction.md) · [设计原型](design/product/README.md) · [架构决策](docs/zh-CN/adr/0001-clean-repository-gpl.md) · [实测记录](docs/reviews/full-stack-iterations.md) · [上线前待办](docs/zh-CN/development/milestones-and-evidence.md)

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
