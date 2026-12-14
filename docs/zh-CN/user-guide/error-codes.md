# 常见错误码与处理

[English](../../user-guide/error-codes.md) · 简体中文

OwnMesh 错误都携带稳定的机器码。API 错误使用 RFC 9457 problem details：`type` 为
`urn:ownmesh:problem:<code>`，`code` 字段为同一个 `<code>`，每个码对应唯一固定的 HTTP 状态，
并带 `Cache-Control: no-store`。客户端负责本地化文案，只暴露非敏感详情。完整机器可读列表见
[`contracts/protocol/errors.json`](../../../contracts/protocol/errors.json)；上手引导的客户端码
列在其中 `client_codes` 下。

绝不要通过关闭 TLS 校验、SPKI 固定、主机密钥固定、引导指纹确认或主机代理策略守卫来绕过错误。
不存在"仍然信任"的路径。如果错误持续存在，请按[隐私与诊断](privacy-and-diagnostics.md)收集
经过脱敏的诊断信息。

## 登录、会话与 step-up

| 错误码 | HTTP | 含义 | 处理 |
|---|---|---|---|
| `invalid_credentials` | 401 | 登录时管理密码或验证码错误 | 仔细重新输入；TOTP 失败时检查设备时钟。连续失败会被限流 |
| `unauthenticated` | 401 | 该请求没有有效会话 | 登录 |
| `session_expired`、`session_invalid` | 401 | 会话过期或不再有效（被撤销、密码修改、恢复对账等） | 返回登录页。只有 `session_invalid` 会全局结束会话；其他情况草稿与 step-up 对话框都会保留 |
| `invalid_request`、`validation_failed` | 400 / 422 | 请求格式错误或字段值无效 | 按界面字段提示修正输入 |
| `rate_limited` | 429 | 登录或 step-up 配额耗尽；或实时流量流请求过多 | 等待界面显示的冷却时间；期间提交按钮禁用 |
| `fresh_login_required` | 403 | 该操作需要 Fresh 会话（由管理密码 + 验证码在近期签发，默认 300 秒） | 完成 step-up 对话框；原操作会带着保留的草稿只重试一次 |
| `step_up_failed` | 403 | step-up 中管理密码错误，或验证码错误/被重放 | 留在对话框内重试。不会退出登录，也不会丢弃草稿 |
| `verifier_upgrade_failed` | 503 | 服务端无法原子升级或写入密码校验器（`admin.verifier`，旧 scrypt 升级到 Argon2id） | 重试；若持续存在，运维者需修复 auth-secrets 卷的所有权/权限/剩余空间。绝不回退到旧校验器 |
| `csrf_failed`、`origin_mismatch` | 403 | CSRF token 缺失/无效，或 `Origin` 不符合预期 | 刷新 admin 源后重新登录（如需要）；不要从其他源发起请求 |
| `source_not_enrolled` | 403 | 请求来源不是已激活的已注册设备（例如从未加入覆盖网络的浏览器进行密码登录） | 使用已加入覆盖网络并应用签名 DNS 规则的设备 |
| `untrusted_proxy` | 403 | 请求经由不受信任的路径到达控制面 | 通过覆盖网络上的 Caddy 使用 `admin.<domain>` 源；不要直接调用回环监听 |
| `permission_denied`、`action_not_allowed`、`forbidden` | 403 | 你的账户或该请求无权执行此操作 | 检查操作与设备状态；刷新页面。它们不是 Fresh 错误 |
| `session_expired` 与 `fresh_login_required` | 401 与 403 | 过期会话与有效但非 Fresh 的会话 | 401 需要重新登录；403 Fresh 需要 step-up，且不丢失草稿 |

只要服务端存在 `admin.totp` 种子，TOTP 就是强制的。验证码在 ±1 个时间步（30 秒/步）内有效；
重放的验证码会被拒绝。如果验证码总是失败，请检查手机/电脑与服务端的 NTP（偏差超过约 30 秒会
导致 TOTP 失败）。

## 引导与上手

| 错误码 | 出现位置 | 含义 | 处理 |
|---|---|---|---|
| `bootstrap_invalid` | 客户端（本地或获取后）与 API | locator 或 bundle 校验失败：格式错误/旧式 locator、参数顺序或编码错误、输入过大（手动导入 > 8 KiB、locator > 512 字节）、schema/未知字段、源或 `subscription_url` 错误、`bootstrap_id` 不符、已过期、签名错误或完整指纹不匹配 | 向运维者索取新 bundle。指纹不匹配时**请勿继续**。没有保存任何状态 |
| `bootstrap_fetch_failed` | 客户端 | locator 获取失败：网络、TLS、重定向、非 200、`429`、内容类型错误、响应体超过 8 KiB，或统一的查询 404 | 检查网络后显式重试（重新确认获取）。遇到统一 404 请向运维者索取新 bundle；不会自动重试 |
| `bootstrap_consumed` | API（409） | 该一次性 bundle 已被之前的 `/sub` 请求消费 | "Bundle 已被使用——请向运维者索取新 bundle。"重试获取或导入都无法恢复 |
| 查询返回 `not_found` | API（404） | 未知、过期、已消费、被取代、已撤销、设备禁用或已擦除 bundle，以及格式错误或其他 bootstrap 路径的统一响应 | 界面只显示中性的"Bundle 不可用——它可能已过期、已被使用或已被替换。请向运维者索取新的 bundle。"不存在设备状态探测 |
| `/sub`、`/usage` 返回 `not_found` | API（404） | token 未知、已撤销、设备禁用或 URL 写错 | 若设备被禁用，运维者启用它（随后签发 reauth bundle）；若启用返回恢复错误则使用重置注册。撤销是终态 |
| `bootstrap_required` | API（403） | 待处理设备首次请求配置时缺少 `X-OwnMesh-Bootstrap` 头 | 使用客户端正常的上手流程；不要手动调用 `/sub` |
| `device_state_invalid` | API（409） | 请求的操作与设备状态不符（例如启用节点/地址缺失的禁用覆盖设备）；可能带 `recovery: "reset-enrollment"` | 按恢复路径处理：重置注册（Fresh）→ pending → 注册 → 新 bundle。绝不要对禁用设备执行注册 |
| `join_token_invalid` | API（403） | 出口加入 token 错误、过期或已使用 | 签发新的一次性加入 token；见[自托管出口](../self-hosting/install-and-bootstrap.md) |
| `restore_quarantined` | API（503） | 恢复后的服务器处于隔离中；在运维者完成对账前阻止变更 | 等待运维者处理；控制台横幅会说明。不要循环重试变更 |
| `maintenance_in_progress` | API（503） | 协调备份/维护冻结正在进行；读取、健康、出口认证、主机策略与 ops 保持可用 | "OwnMesh 因维护短暂暂停，请稍后重试。"冻结结束后重试；草稿会保留 |
| `not_ready`、`unavailable`、`database_busy`、`database_full` | API（503） | 服务端仍在启动、依赖不可用、SQLite 写入繁忙或已满 | 退避重试；若持续存在则属于服务端问题 |
| `traffic_unavailable` | API（503） | 暂无流量样本数据（`/usage`） | 在样本采集前流量保持不可用；缺口不会以零填充 |
| `name_taken`、`key_limit_reached`、`duplicate_key`、`challenge_used`、`conflict`、`idempotency_conflict`、`idempotency_in_progress`、`precondition_failed` | API（409 / 412） | 冲突：名称重复、可信密钥达到上限、配对挑战被复用、写入已过期、幂等冲突 | 刷新视图、保留草稿并解决冲突；不要用同一标识符创建第二个设备 |

## 远程桌面、RFB 与主机策略 lease

这些错误码来自 host-agent RFB 守卫、客户端 RFB 引擎与 Rust 桥。违规会关闭中继并写入
`rfb_violation` / `rfb_close` 审计事件；桌面端看到带重试/返回的原因卡片。

| 错误码 | 含义 | 处理 |
|---|---|---|
| `authentication_failed` | VncAuth 挑战/响应被主机的 VNC 服务器拒绝 | "该桌面密码无效。"重新输入桌面密码；如果主机上已修改，请获取新密码。已保存的凭据只在你确认后清除 |
| `too_many_auth_attempts` | VNC 服务器报告认证失败次数过多 | 等待后再试；连续失败会触发 VNC 服务器锁定 |
| `insecure_security_type` | 服务器只提供 None 安全类型（或未包含 VncAuth） | 服务器配置错误或不安全；请在主机回环 VNC 服务器上启用 VncAuth。不存在不安全回退 |
| `unsupported_pixel_format` | `SetPixelFormat` 不是精确的规范 20 字节格式（32 bpp、深度 24、小端、真彩色、最大值 255、位移 16/8/0、零填充） | 使用当前客户端与兼容的 VNC 服务器。这是协议基线，不是用户设置 |
| `unsupported_encoding` | 客户端或服务器选择了 Raw、CopyRect、Hextile、Tight、DesktopSize、ExtendedDesktopSize、Fence 或允许的扩展剪贴板伪编码之外的编码。Continuous Updates、ZRLE/TRLE、Tight JPEG/PNG、LastRect 与未知编码都会被拒绝 | 不要启用 Continuous Updates、有损编码或 ZRLE。使用受支持的客户端与兼容主机；主机日志记录确切错误码 |
| `unsupported_message` / `protocol_error` | 消息格式错误、不支持的客户端消息（例如 `SetColourMapEntries`、`EnableContinuousUpdates`）、填充错误、矩形越界或 Tight zlib 数据非法 | 更新客户端；若特定 VNC 服务器触发该错误，请附上服务器名称/版本与审计码报告。中继宁可失败即关闭也不错误解析 |
| `policy_violation` | 授权禁止该消息：仅查看模式下的键盘/指针、无"可控制 + 剪贴板"的剪贴板操作、指针超出帧缓冲，或未授权的服务器 cut-text/控制 | 检查权限规则。剪贴板需要"可控制"并开启剪贴板共享；仅查看会话不能发送输入 |
| `policy_downgraded` | 某次权限修订移除或降低了活动通道的授权 | 会话按设计关闭；重新检查权限，若仍允许则重连 |
| `lease_expired` | 主机策略 lease 到达单调时钟截止时间（默认 120 秒、最长 300 秒）仍未成功刷新；所有通道与中继关闭 | 主机恢复可达后重连。主机必须获取新的带 nonce 的策略；见[故障排查](../troubleshooting/remote-desktop-and-files.md) |
| `clock_step_detected` | 主机在检查 lease 时发现挂钟与单调时钟发生跳变 | 修复主机 NTP；在非暂停感知时钟上，代理可能要求先获取新 lease 才能继续 I/O |
| `key_resurrected` / `key_not_eligible` / `no_pinned_signature` / `signature_verification_failed` / `duplicate_kid` | 主机策略或票据校验失败：已退役/已立墓碑的密钥被重新公布、已固定密钥超出有效期、没有有效的固定签名、固定 kid 的签名失败，或签名者 ID 重复 | 原因不是主机连通性；检查 host-agent 审计日志与时钟。代理失败即关闭。若固定状态损坏或密钥错误，请重新注册主机；绝不手动修改固定值 |

### Host-agent 通道与能力错误

| 错误码或条件 | 含义 | 处理 |
|---|---|---|
| 通道被拒绝（`channel_denied`、`exec_denied`、`forwarding_denied`、`sftp_denied`） | 客户端请求了 `direct-tcpip`、`shell`、任意 exec、X11/代理转发、远程转发、SFTP 写操作、隐藏/内部名称，或授权缺少某项能力 | 只使用受支持的客户端操作。主机只允许 `sftp`（只读）、`ownmesh-transfer`、`ownmesh-rfb` 与固定 exec 命令，且各自受授权约束 |
| `path_invalid` | 路径超出受管根、绝对路径/穿越、隐藏名称（`.ssh`）、内部临时/回收站名称、符号链接/重解析点、Windows 保留名称或非法路径段 | 在受管文件根内选择普通相对路径 |
| `destination_exists` | 上传/改名/复制的目标已存在 | 选择改名、跳过或取消。主机绝不覆盖 |
| `directory_copy_unsupported` / `directory_not_empty` | 1.x 不支持复制文件夹；拒绝删除非空目录 | 逐个复制文件；先清空目录，或使用回收站 |
| `transfer_not_found`、`unauthorized_binding`、`replay_rejected`、`invalid_state` | 传输 ID 对该主体未知、设备/根绑定错误、重放 commit/abort，或对已关闭记录执行操作 | 从文件列表重新开始传输；不要复用旧传输标识符 |
| `offset_mismatch`、`frame_sequence_error`、`size_exceeded`、`source_changed`、`digest_mismatch`、`chunk_size_unsupported` | 上传流不匹配、传输期间源发生变化、主机读回哈希不一致或分块大小错误 | 重新开始传输。失败时主机保持目标不变并删除其临时文件 |
| `no_space`、`io_error` | 主机磁盘已满或 I/O 错误 | 释放主机空间或检查主机存储；然后重试 |
| `clipboard_unavailable` | 主机未配置剪贴板助手，或桌面会话无法提供剪贴板 | 请运维者配置主机剪贴板助手；主机的剪贴板共享默认不启用 |
| `rotate_failed` | 桌面密码轮换失败（未配置轮换助手或助手拒绝） | 使用主机管理的密码轮换流程；助手二进制尚未随代理提供 |

## 传输过期与 lease 过期：两种不同的时钟

- **主机策略 lease：** 远程桌面与文件的短时授权，默认 120 秒（最长 300 秒），主机每 15 秒
  （最长 30 秒）刷新。它从请求开始时刻起用暂停感知单调时钟计量，绝不会因挂钟时间、迟到响应或
  刷新失败而延长。过期时主机关闭所有 SSH 会话、通道与中继；在取得新的已校验 lease 前拒绝新
  认证。host-agent 重启后，必须用持久化的固定值验证新的带 nonce lease，才会接受 SSH。
- **主机传输记录：** 未完成上传的主机记录/临时文件在 `transfer_ttl`（默认 24 小时，按挂钟）后
  过期。记录过期或缺失会让客户端显示"传输会话已过期——重新开始"；这不是 lease 问题，也无法继续。
- **签名清单 / 订阅配置：** 清单文档按 TTL 刷新（每个主体 15 分钟），订阅按
  `profiles.refresh_interval` 刷新（默认 1 小时，范围 15 分钟–24 小时）。清单数据过期时启动操作
  会被禁用并显示原因；绝不会静默回退到旧授权。

按症状逐步排查见[故障排查](../troubleshooting/README.md)。
