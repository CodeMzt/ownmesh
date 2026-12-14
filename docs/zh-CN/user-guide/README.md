# OwnMesh 用户指南

[English](../../user-guide/README.md) · 简体中文

OwnMesh（自有组网）是一套自托管的个人组网与远程工作空间。由你或你信任的运维者运行服务器；
你的 Windows、Linux、Android 和 HarmonyOS 设备加入同一张私有覆盖网络，并可从手机、平板或
另一台电脑打开受保护的远程桌面与文件工作空间。

> **状态：活跃开发中，尚无发布产物。** 设计文档描述完整的目标行为；实现正在并行落地，M0.5
> 集成门禁尚未通过（[设计 14 §2](../design/14-delivery-roadmap.md)、[开发里程碑](../development/milestones-and-evidence.md)）。
> 本指南中尚无已发布客户端能够执行的行为都会在页面中注明。**目前没有公开下载**：见
> [安装与验证](install-and-verify.md)。

## 平台

| 平台 | 用途 | 本仓库中的状态 |
|---|---|---|
| Web 控制台 | 在已接入覆盖网络的浏览器中管理（概览、设备、权限、流量、安全、设置、上手引导、登录） | React 界面、单元/集成测试以及针对 mock 后端的视觉自检（[README](../../../apps/web/README.md)）；远程桌面与文件是仅桌面端提供的界面（Web 构建会显示说明页）；尚无发布构建 |
| 桌面端（Windows、Linux） | 管理、远程桌面、文件工作空间、本地网络状态 | Rust 可信核心、修补版 noVNC 与带测试的 Tauri 2 外壳（[README](../../../apps/desktop/README.md)、`src-tauri/`）；尚无经过验证的可安装包或真实 host-agent/VNC 端到端 |
| 受管主机（Windows、Linux） | 在电脑上提供远程桌面、文件与剪贴板的共享 `host-agent` | Go 代理已实现并在 Windows 上测试；Linux 运行时尚未验证；尚无签名服务包 |
| HarmonyOS（手机/平板） | VPN、远程桌面、文件 | ArkTS 应用与经 Node 测试的核心逻辑（[README](../../../apps/harmony/README.md)）；原生 Go 引擎与 sing-box VPN 内核尚未链接（失败即关闭）；尚无 HAP 构建 |
| Android（手机/平板） | VPN、远程桌面、文件 | Kotlin/Compose 应用、领域逻辑与测试；可从源码构建未签名 debug APK，但未打包原生 `libbox`/JNI 库，因此 VPN/远程路径失败即关闭（[README](../../../apps/android/README.md)） |
| 服务器（Linux 容器） | 控制节点与可选的出口节点 | M0.5 纵向切片服务与部署骨架；Compose 尚未在 Docker 主机上启动 |

## 指南地图

| 页面 | 内容 |
|---|---|
| [安装与验证](install-and-verify.md) | 发布状态、未签名版本、将来如何校验签名与校验和、平台可用性 |
| [首次使用](first-run.md) | 引导 bundle：短 locator、QR、手动导入、指纹确认、join → final、登录、TOTP、可信设备、添加设备或受管主机 |
| [设备与权限](devices-and-access.md) | 权限模型（远程桌面、文件、剪贴板）、生命周期操作、禁用/启用/撤销/reset-enrollment/rotate-token/rotate-credential、恢复隔离 |
| [远程桌面与文件](remote-desktop-and-files.md) | 仅查看与可控制、更新节奏档位、剪贴板规则、上传/下载、继续传输、`needs_reselect`、冲突、回收站 |
| [错误码](error-codes.md) | 常见 API、上手引导、host-agent、RFB、传输与 lease 错误及处理 |
| [隐私与诊断](privacy-and-diagnostics.md) | 数据存放在哪里、日志包含什么、如何安全地分享诊断信息 |

## 术语

本指南使用[设计 05 §4](../design/05-brand-identity-and-voice.md) 与机器可读术语表
[`contracts/i18n/glossary.json`](../../../contracts/i18n/glossary.json) 中的产品术语：**管理密码**、
**验证码**、**可信设备**、**出口**、**出口节点**、**控制节点**、
**受管主机**、**仅代理**、**在线 / 离线 / 数据已过期**、**权限**、**远程桌面**、**剪贴板共享**、
**文件权限**、**撤销**、**未签名版本**。

## 接下来

- 你自己运行服务器：[自托管指南](../self-hosting/README.md)。
- 你构建或测试 OwnMesh：[开发指南](../development/README.md)。
- 遇到故障：[故障排查](../troubleshooting/README.md)。
