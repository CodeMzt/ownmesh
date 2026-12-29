# OwnMesh 用户指南

[English](../../user-guide/README.md) · 简体中文

OwnMesh（自有组网）是一套自托管的个人组网与远程工作空间。由你或你信任的运维者运行服务器；
你的 Windows、Linux、Android 和 HarmonyOS 设备加入同一张私有覆盖网络，并可从手机、平板或
另一台电脑打开受保护的远程桌面与文件工作空间。

> **试用中。** 本指南说明预期操作。不同安装包的能力有差异，先看[安装与验证](install-and-verify.md)和[实测范围](../development/milestones-and-evidence.md)。试用时保留原有网络。

## 平台

| 你想做什么 | 用什么 |
|---|---|
| 在浏览器管理设备和权限 | 在已入网的设备上打开 Web 管理台。 |
| 远控电脑或取文件 | 使用桌面客户端，或已包含远控引擎的移动试用包。 |
| 让别人或另一台设备访问电脑 | 在被控电脑上配置主机代理、共享目录和本机画面服务，按需授权。 |
| 自建网络或配置出口 | 参阅[自托管指南](../self-hosting/README.md)。 |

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
