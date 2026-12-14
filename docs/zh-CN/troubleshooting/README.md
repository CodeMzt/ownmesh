# 故障排查

[English](../../troubleshooting/README.md) · 简体中文

本指南按**症状**组织。每节列出可能原因、安全的诊断步骤与修复方法，并给出对应设计条款与验收测试
编号；当前仓库尚不能复现的步骤会明确说明。

> **当前状态。** OwnMesh 正在活跃开发中，M0.5 门禁尚未通过。远程桌面/文件端到端、真实
> Headscale/Tailscale、真实 Hysteria 2/GOST、Docker Compose 启动以及打包客户端均未验证。设计中的
> 部分命令（`meshctl doctor overlay <scope>`、`meshctl status`、`meshctl device ...`、
> `meshctl egress status`、`meshctl caddy apply-config`）在当前 CLI 骨架中不存在；条目使用现成
> 命令时会注明，否则说明应直接检查什么。见[里程碑与证据](../development/milestones-and-evidence.md)。

## 按症状选择

| 页面 | 症状 |
|---|---|
| [覆盖网络与上手](overlay-and-onboarding.md) | VPN 连不上；join 配置卡住；final 配置未到达；配置校验错误；`bootstrap_invalid` / `bootstrap_fetch_failed` / 404 / `bootstrap_consumed`；指纹或信任锚不匹配；恢复实例后的失败即关闭；移动端后台/VPN 权限 |
| [控制台、认证与设备](console-auth-and-devices.md) | 管理控制台不可达 / 403 / 502；登录失败；TOTP 被拒；`verifier_upgrade_failed`；step-up/Fresh 问题；401 与 403；权限无法保存；剪贴板授权不可用；设备被禁用且启用失败；重置注册；可信设备/会话；恢复隔离横幅 |
| [远程桌面与文件](remote-desktop-and-files.md) | 连接被禁用；VncAuth/桌面密码失败；RFB 像素格式/编码/协议错误；仅查看无法控制；剪贴板被拒；会话断开或 lease 过期；文件工作空间只读；上传/续传失败；主机传输过期；`needs_reselect`；速率限制/队列/后台 |
| [出口](egress.md) | 出口待就绪 / 仅覆盖网络；认证总是拒绝；TLS 固定失败；防火墙拦截 / 私有目标失败；指标/健康/流量错误；分离出口无法访问 `internal.<domain>`；UDP 443 冲突 |
| [服务器与维护](server-and-maintenance.md) | Host-agent 策略拉取失败；`policy-keys.json` 缺失/损坏；主机重启需新 lease；通道被拒；Caddy 配置/ACME/TLS 问题；Headscale 不可达；Compose/Docker 问题；维护冻结；SQLite 繁忙/锁定/已满；恢复隔离对账；就绪失败；磁盘/时间 |

## 安全诊断规则

- **绝不要为了绕过错误而关闭安全检查：** 指纹没有"仍然信任"；不跳过 TLS 或 SPKI 固定验证；不接受
  `None` VNC 安全类型；不放宽出口防火墙；不设置 `allow_private_targets = true`；不编辑
  `policy-keys.json`；不手动清除 `restore_state.quarantined` 或编辑 `control.db`。
- **不要为 `admin.<domain>` 或 `internal.<domain>` 添加公网 DNS 记录**，也不要用 hosts 文件绕过
  固定值校验。
- **先收集诊断信息：** 客户端**复制诊断**（已脱敏）、确切错误码、UTC 时间、应用/服务器版本、最近
  变化，以及带标识符的审计/host-agent 日志行。绝不分享 locator、QR 码、bundle JSON、token、密码、
  验证码、TOTP 种子、cookie 或私钥；见[隐私与诊断](../user-guide/privacy-and-diagnostics.md)。
- **运维变更：** 有风险的变更前先做已验证的备份，使用 `meshctl backup create`/`restore
  --quarantine` 而不是直接编辑数据库，先检查 `meshctl doctor` / `meshctl keys status`。
- **怀疑被入侵：** 停止使用该设备，在控制台撤销它（Fresh），轮换管理密码/密钥，并通过
  [`SECURITY.md`](../../../SECURITY.md) 私下报告。

## 本部分使用的命令状态

今天真实存在的 `meshctl` 命令：`config init|validate|render`、`bootstrap`、`keys
status|rotate|pins`、`backup init-key|create|verify|combine|restore|thaw`、`restore --quarantine`、
`egress join-token`、`host-agent init-config|verify-pins`、`doctor`。以退出码 4 失败的占位命令：
`egress join|register|status`、`device ...`、`target ...`。设计 10 中提到的其他命令（例如
`meshctl status`、`meshctl caddy apply-config`、`meshctl upgrade`、`meshctl admin`、
`meshctl support bundle`）都是规划中，当前不可用。

设计层诊断参考：[设计 10 §5.6](../design/10-deployment-and-operations.md)、
[设计 01 §8](../design/01-system-architecture.md)、
[设计 07 §2–§3](../design/07-ux-and-interaction.md)，以及
[设计 14 §2](../design/14-delivery-roadmap.md) 中的 M0.5 证据要求。
