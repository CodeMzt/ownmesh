# 隐私、日志与安全分享诊断信息

[English](../../user-guide/privacy-and-diagnostics.md) · 简体中文

OwnMesh 是自托管的：你的设备与你或运维者运行的实例通信。1.x 不发送任何主动外呼通知，也不收集
遥测数据。本页说明数据存放位置、日志与诊断包含什么，以及如何在分享问题报告时不泄露凭据。设计
来源：[设计 04](../design/04-security-trust-model.md)、
[设计 07 §3.8](../design/07-ux-and-interaction.md)、
[设计 10 §5.5](../design/10-deployment-and-operations.md)。

## 数据存放在哪里

| 数据 | 存放位置 | 说明 |
|---|---|---|
| 引导 bundle 与 locator | 你的设备，以及服务端的密封 bundle 存储（`bootstrap_bundles`） | 一次性，≤ 15 分钟；服务端用实例主密钥派生的密钥加密保存精确的已签名字节。已消费、过期、被取代、撤销、重置或恢复出的 bundle 会被擦除 |
| 订阅 token、信任锚、设备密钥 | 设备安全存储（平台密钥库/HUKS/Android Keystore；Web 使用 IndexedDB 中不可导出的 P-256 密钥） | 服务端只保存 token 的哈希；token 绝不出现在设备行、日志或诊断中 |
| 传输日志 | 设备本地应用数据 | 路径与文件名使用设备持有的密钥加密；日志绝不存储明文路径、主机临时名或根文件夹路径 |
| 远程桌面凭据 | 仅原生/可信核心；认证成功后可选地按单一精确绑定保存 | 绝不记录、绝不出现在诊断中，使用后清零 |
| 剪贴板内容 | 仅在显式复制/粘贴期间存在于内存 | 绝不在后台读取，绝不记录，绝不进入诊断 |
| 设备清单、权限、审计日志、流量历史 | 服务端数据库（SQLite） | 审计为哈希链，按 `control.audit_retention_days` 保留（默认 180 天）；清理前必须先有已签名归档（导出工具尚未完成） |
| 主机策略密钥与主机密钥 | 受管主机的操作系统保护本地文件（`policy-keys.json`、主机密钥） | 只含公钥固定值/墓碑；授权、对端与 lease 仅在内存中 |
| 备份 | 主机侧助手输出到备份目录；加密密钥离线保管 | 不要附在聊天/issue 中；见[备份与恢复](../self-hosting/backup-restore-and-keys.md) |

## 日志与脱敏

- 服务端日志为结构化 JSON，包含时间戳、级别、服务、事件、请求 ID，以及相关设备标识。token、
  cookie、密码、完整订阅 URL 与消息体必须脱敏。
- 公开引导查询与门户访问日志会脱敏凭据：路由记为 `/api/v1/bootstrap/[redacted]`、
  `/sub/[redacted]` 与 `/usage/[redacted]`；原始 bootstrap ID、locator 查询与订阅 token 绝不
  记录。admin 与 internal 路由不记录查询串。Caddy 与应用日志不得记录请求/响应体。
- 审计事件以事务方式写入并形成哈希链，覆盖登录、step-up、设备生命周期、出口、备份、隔离以及
  主机代理安全决策（`auth_success`、`rfb_violation`、`rfb_close`、`lease_expired`、
  `policy_downgraded`、`sftp_denied`、`channel_denied` 等）。剪贴板文本、凭据、票据载荷与文件
  内容绝不记录。
- 出口日志会脱敏类凭据字段与内联 bearer 值；设备 ID 绝不作为 Prometheus 标签。

## "复制诊断"

客户端在启动/登录错误、网络页与"关于"中提供**复制诊断**操作。它只包含：

- 应用版本与平台；
- 控制面源主机；
- 最近同步时间与 VPN 状态；
- 近期已脱敏的错误码。

它**必须排除** token、cookie、剪贴板内容、设备/覆盖地址、设备名称、远程桌面凭据、个人文件路径、
内部临时/回收站路径、主机传输 ID、引导 locator/QR 码/bundle JSON/bootstrap ID 以及本地根路径。
你可以在应用中自行查看地址或设备名称后，再决定是否单独分享。

> **状态。** 诊断内容已经规范，Web 控制台有诊断界面与测试；原生客户端尚未打包，粘贴报告前请
> 确认你的构建实际包含哪些内容。服务端脱敏的 `meshctl support bundle` 尚在规划中，当前 CLI 骨架
> 未实现。

## 安全分享清单

寻求帮助（issue、论坛、运维者沟通）时：

1. 从应用中的**复制诊断**开始，或由运维者提供脱敏后的服务端诊断。
2. 附上确切的错误码文本（例如 `fresh_login_required`、`bootstrap_invalid`、
   `unsupported_pixel_format`）、所在界面或步骤、大致 UTC 时间，以及是否可复现。
3. 附上应用版本、平台，以及（若知道）服务端版本。
4. 说明最近的变化（新 bundle、密钥轮换、恢复、设备禁用、网络切换）。
5. 发送前通读一遍报告，删除你不打算分享的内容。

**绝不要发布或发送：**

- 引导 locator、QR 码、bundle JSON、订阅 URL 或任何 token；
- 管理密码、验证码、TOTP 种子或会话 cookie；
- 私钥、`master.key`、`admin.verifier`、`admin.totp`、`backup-encryption.key`、备份签名密钥、
  `ops.token`、设备私钥或 VNC 密码；
- 未经阅读的完整服务端日志或备份（即使密钥已脱敏，它们仍可能包含设备名、地址或文件名）；
- 显示一次性 bundle 页面、订阅 URL 或含你不想公开的设备名称的截图。

如果怀疑设备丢失或被入侵，不要在公开场合披露细节：使用 [`SECURITY.md`](../../../SECURITY.md)
中的私密安全渠道，并请运维者从控制台或服务器 shell 撤销设备、轮换管理密码与密钥（见
[设备与权限](devices-and-access.md) 与[自托管运维](../self-hosting/operations.md)）。
