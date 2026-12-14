# 远程桌面与文件工作空间故障排查

[English](../../troubleshooting/remote-desktop-and-files.md) · 简体中文

覆盖远程桌面连接/策略错误、RFB 像素/编码/剪贴板失败、lease 过期、文件工作空间浏览/上传/下载、
续传与 `needs_reselect`。设计参考：[设计 07 §3.6–§3.7](../design/07-ux-and-interaction.md)、
[设计 03 §6–§7](../design/03-network-tunnels-traffic.md)、
[设计 10 §5.4、§5.6](../design/10-deployment-and-operations.md)、
[`contracts/protocol/transfer-framing.md`](../../../contracts/protocol/transfer-framing.md)；验收编号
UX-07、UX-08、UX-13、G2-11、G2-12。

> **当前状态。** 主机代理的 RFB 守卫、传输子系统、SFTP 与文件操作已实现，并在 Windows 上针对进程
> 内伪 VNC 后端测试。`apps/desktop/src-tauri` 下已有 Tauri 2 桌面外壳与测试，但真实
> TightVNC/TigerVNC 端到端、Tauri 打包、移动原生引擎与 Rust 传输/文件操作载荷尚未完成。下文许多
> 客户端症状描述的是设计行为，目前仅在主机代理/协议测试层面复现。

## 连接被禁用或在会话打开前失败

**可能原因**

- 没有授权：签名清单中该来源 → 目标的远程权限为禁用，来源或目标未激活，或目标没有有效的
  `targets` 记录（不是受管主机）。
- 目标离线或数据已过期，或客户端清单数据已过期（数据已过期的设备会禁用启动操作并给出原因）。
- 目标证书缺失/过期、revision 不严格高于上次接受的版本，或证书已撤销；`certificate_id` 绝不用于
  排序。
- 认证前 SSH 主机密钥不匹配（`HostKeyMismatch`）——固定是严格的，没有 TOFU 或 known_hosts 回退。
- Host-agent 未运行、没有有效主机策略 lease（`internal_origin` 错误、DNS/覆盖网络不可达、时钟
  偏差、固定状态损坏），或原始 VNC 未监听回环。
- 在 Web 控制台请求桌面：远程桌面仅桌面端/移动端提供；Web 深层链接显示说明页。

**安全诊断**

1. 在控制台检查权限（远程 = 仅查看或可控制）、设备状态与受管主机注册（`enroll-target`、证书
   revision）。
2. 在主机上确认 host-agent 进程运行、覆盖地址监听 `:22380`、原始 VNC 仅回环/代理可访问，且代理
   拥有新的策略 lease（见[服务器与维护](server-and-maintenance.md)）。
3. 客户端诊断显示脱敏错误码；采集主机代理审计事件（`auth_failure`、`channel_denied`、
   `policy_fetch_failed`、`lease_expired`）有助于关联。
4. 绝不要通过网络打开原始 VNC 或启动 shell/direct-tcpip 通道来测试；这些按设计会被拒绝。

**修复**

- 授予权限（Fresh）并等待清单/策略刷新；代理没有 lease 时重启它；主机密钥变化或证书无效时重新
  注册目标。参考：UX-07、UX-14、`services/host-agent` 的 `internal/agent` 与 `internal/policy`
  测试、[设计 04 §5–§6](../design/04-security-trust-model.md)。

## 桌面密码（VncAuth）失败

**可能原因**

- 桌面密码错误；主机 VNC 密码已修改；已保存凭据属于不同绑定（设备、账户、主机密钥、客户端密钥）
  或主机密钥已轮换。
- VNC 服务器只提供 "None" 安全性或未包含 VncAuth（守卫以 `insecure_security_type` 关闭）；这是
  服务器配置错误，不是客户端问题。
- 反复失败导致尝试次数过多（`too_many_auth_attempts`）。

**安全诊断与修复**

- 客户端内联显示"该桌面密码无效"并保留表单；从主机重新输入密码。已保存凭据只在你确认后清除。
  检查主机回环 VNC 服务器配置了 VncAuth，且代理的 `vnc_backend` 指向它。密码轮换助手二进制尚未随
  代理提供；未配置助手时 `ownmesh-rotate-v1` 返回 `rotate_failed`。
- 绝不要把 VNC 暴露到 LAN/覆盖网络，或把服务器切到 None 安全类型来"测试"。参考：UX-07、
  `apps/desktop/README.md`（`ownmesh-rfb`）、`packages/remote-go` 的 RFB 测试。

## RFB 错误：`unsupported_pixel_format`、`unsupported_encoding`、`unsupported_message`、`protocol_error`

这些是失败即关闭的协议守卫决定。客户端与主机代理执行同一基线：

- **像素格式：** 客户端必须发送恰好一个规范的 20 字节 `SetPixelFormat`（32 bpp、深度 24、小端、
  真彩色、最大值 255、位移 16/8/0、零填充）。其他任何格式都以 `unsupported_pixel_format` 关闭
  中继。这是协议基线而非用户画质设置；分辨率/色深/编码质量控制是 1.0 之后的计划。
- **编码：** 允许 Raw（0）、CopyRect（1）、Hextile（5）、Tight（7）、DesktopSize（−223）、
  ExtendedDesktopSize（−308）、Fence（−312），以及仅在远程 = 可控制且剪贴板共享开启时的扩展剪贴板
  伪编码 `0xC0A1E5CE`。Continuous Updates（−313）、ZRLE/TRLE、Tight JPEG/PNG、LastRect、
  SetColourMapEntries、EnableContinuousUpdates 与未知消息都会被拒绝（`unsupported_encoding` /
  `unsupported_message`）。Tight 过滤器 3–4 因不支持被拒绝；主机代理的 Tight 解析器要求每个矩形的
  zlib 流恰好解压到期望大小（使用跨矩形持久 zlib 或非常规 gradient 布局的服务器会以
  `protocol_error` 关闭）。
- **畸形输入：** 填充错误、矩形数 > 4096、矩形越界、每次更新 > 64 MiB、尺寸超出 1–8192 或像素 >
  9,000,000、桌面名 > 4096、fence > 64 字节，或非法 VncAuth/版本协商
  （`insecure_security_type`、`protocol_error`、`unsupported_message`）。

**安全诊断**

- 记录客户端原因卡片中的确切错误码与主机代理 `rfb_violation`/`rfb_close` 审计事件（主体、通道、
  远程模式、修订、code、reason）。比较客户端与主机代理版本。
- 验证主机的 VNC 服务器：必须是 RFB 3.8 + VncAuth，支持 Raw/Hextile/Tight，且不要求 Continuous
  Updates 或 ZRLE/JPEG/PNG。确认主机代理是当前构建（守卫是权威，客户端改动无法放宽它）。

**修复**

- 使用受支持的客户端与兼容的 VNC 服务器；两者都升级到当前构建。不要修改客户端来发送其他像素
  格式或额外编码，也不要削弱主机守卫。若特定服务器在 Tight 上触发 `protocol_error`，把服务器切到
  Hextile/Raw 或兼容编码集是受支持的变通方法。参考：UX-07、G2-12、`services/host-agent` 的
  `internal/rfb` 测试、`apps/desktop/third_party/novnc` 测试。

## 仅查看无法控制，或剪贴板被拒

- **仅查看：** 授权为仅查看。取得控制是显式的，授权不是"可控制"时会被拒绝；主机守卫以
  `policy_violation` 拒绝 `KeyEvent`/`PointerEvent`，并在降级时关闭（`policy_downgraded`）。修复：
  在权限中改为"可控制"（Fresh）并重连/刷新。
- **剪贴板：** 需要远程 = 可控制**且**剪贴板共享开启。客户端桥与主机守卫都会执行；没有这些授权的
  `ClientCutText`/`ServerCutText` 属于 `policy_violation`。文本必须是合法 UTF-8、无 NUL、≤ 64 KiB；
  超限或非法文本内联拒绝，绝不截断。剪贴板绝不在后台或仅查看会话中读取。
- **`clipboard_unavailable`：** 主机未配置 OS 剪贴板助手；默认主机助手按设计/配置不可用。运维者在
  主机上配置 `clipboard_helper`；不要期望没有它也能传输文本。剪贴板内容与凭据绝不记录。参考：
  UX-07、`services/host-agent` 的 `internal/execops` 与 `internal/rfb`、`apps/desktop` 的
  `ownmesh-rfb` 桥测试。

## 会话断开、"继续控制"或 lease 过期

**可能原因**

- 主机策略 lease 过期：默认 120 秒、最长 300 秒，每 15 秒（最长 30 秒）轮询；截止时间从获取开始
  用暂停感知单调时钟计量，绝不因挂钟跳变、迟到响应或刷新失败而延长。过期、时钟读取错误或单调
  时钟倒退时，主机即使有打开的会话也会关闭所有通道与中继（`lease_expired`）。
- 主机无法获取/校验策略：`internal.<domain>` 不可达（覆盖网络/DNS/Caddy internal vhost）、主机时钟
  偏差超过 5 分钟容差、固定密钥超出有效期、已立墓碑的密钥被重新公布（`key_resurrected`）、状态
  损坏/缺失，或控制面不可达。
- 权限修订变化移除或降级了你的授权（`policy_downgraded`）；目标被撤销/禁用。
- 网络切换或传输中断：客户端在前台尝试一次重连，重新获取清单、打开新通道 + lease，并暂停输入直到
  点击**继续控制**。若授权变化或 lease 过期，会话带说明结束。
- host-agent 重启后，必须用持久化固定值验证新的带 nonce lease 才能接受 SSH 认证（授权/对端/lease
  只在内存中）。

**安全诊断**

1. 客户端：记录会话是以策略/lease 原因结束还是传输中断；检查重连时是否显示"继续控制"。使用复制
   诊断。
2. 主机：检查代理日志中的 `lease_expired`、`policy_fetch_failed`、`policy_verification_failed`、
   `clock_step_detected`、`policy_revision_changed`；验证 `internal.<domain>` 的 DNS 解析、覆盖
   连接、NTP，并用 `meshctl host-agent verify-pins <path>` 检查 `policy-keys.json`（结构问题退出码 3）。
3. 运维者：确认控制面只在 internal vhost 上向已激活目标来源地址提供 `/internal/v1/host-policy`，
   签发带新 nonce 的 lease，且不复用 nonce（复用返回 `409`）。注意当前 M0.5 控制面没有验证过的
   真实 Caddy/Compose 运行时。

**修复**

- 恢复主机覆盖网络/DNS/NTP 与控制面可用性；重连并确认控制。lease 过期关闭会话是正确行为——不要
  尝试延长或绕过它。
- 若固定状态损坏或密钥无效，重新注册主机；绝不要强制回退到过时安装固定值或手动编辑固定值。参考：
  UX-07、G2-04、G2-12、`services/host-agent` 的 `internal/policy` 测试、
  [设计 04 §5–§6](../design/04-security-trust-model.md)。

## 文件工作空间只读 / 浏览失败

- **只读或禁用：** 文件权限为禁用/只读，目标不是受管主机，或缺少会话/授权。写操作、上传、改名、
  复制、回收站与恢复需要读写权限。本地窗格必须"选择文件夹"；应用绝不默认访问主目录。
- **`path_invalid`：** 路径超出受管根、绝对路径/穿越、隐藏名称（前导点、`.ssh`）、内部临时/回收站名
  （`.ownmesh-part-*`、`.ownmesh-trash*`）、符号链接/重解析点、Windows 保留名称、尾部点/空格、控制
  字符、反斜杠/冒号、路径段 > 240 字节或路径 > 2048 字节。修复：在受管文件根内使用普通相对路径。
- **`directory_copy_unsupported` / `directory_not_empty`：** 1.x 不递归复制文件夹；拒绝删除非空
  目录。逐个复制文件；先清空目录或使用回收站。
- **列表缺少隐藏条目：** 按策略隐藏；列表省略隐藏/内部/符号链接/非常规条目。
- 当前代码树限制：桌面/移动原生文件客户端尚未端到端接线；请用 host-agent 测试验证服务器行为。运维者
  验证 `files_root` 存在且代理账户可读（启动时缺失会创建），并确认代理策略 lease 新鲜。

参考：UX-08、UX-13、`services/host-agent` 的 `internal/sftp`、`internal/execops`、
`internal/transfer` 测试、`packages/remote-go` 的 `internal/files`、`internal/transfer` 测试。

## 上传或下载失败；主机传输过期

| 错误 / 状态 | 含义 | 处理 |
|---|---|---|
| `destination_exists` | 目标已存在；主机绝不覆盖 | 选择改名、跳过或取消；若目标在提交前出现，提交失败且不覆盖，并返回冲突提示 |
| "传输会话已过期——重新开始" | 主机传输记录/临时文件过期（`transfer_ttl` 默认 24 小时，挂钟）或缺失，或目标/大小/修改时间不再匹配 | 从零重新开始；不可续传。取消则移除项目 |
| "此传输无法继续" | 主机响应不匹配或恶意（错误主体/设备/根/临时文件、错误偏移/哈希）；失败即关闭且不泄露标识符 | 取消并重试；若反复出现请报告该主机 |
| `transfer_not_found` / `unauthorized_binding` | 传输 ID 对该主体未知（其他主体的 ID 也返回 `transfer_not_found`），或同一主体但设备/根不同 | 开始新传输；绝不复用其他设备/配置的传输 ID |
| `offset_mismatch`、`frame_sequence_error`、`size_exceeded`、`source_changed`、`digest_mismatch` | 上传流不匹配、源文件变化、主机 SHA-256 读回不一致或协议违规 | 重新开始传输；主机保持目标不变并删除其临时文件 |
| `no_space`、`io_error` | 主机磁盘已满或 I/O 错误 | 释放空间/检查主机存储后重试；项目显示失败并可重试 |
| `replay_rejected`、`invalid_state` | 重放已关闭记录的 commit/abort，或对过期/已关闭记录操作 | 开始新传输 |
| 已传输字节 > 0 时取消 | 需要确认；发送 `abort(transfer_id)` 让主机删除临时文件 | 确认取消；abort 阻止后续重命名 |
| 下载校验失败 | 客户端暂存校验失败；通过加密 locator 删除本地暂存 | 重试；检查本地磁盘空间 |

**当前代码树限制：** 桌面 Rust crate 实现了 SSH 通道允许列表但未实现传输/文件操作载荷；移动原生引擎
未链接。主机侧行为由 `services/host-agent` 的 `internal/transfer` 与 `internal/execops` 测试
（Windows）覆盖，传输客户端/管理器由 `packages/remote-go` 的 `internal/transfer` 测试覆盖。真实端到端
客户端属于 M0.5/M3–M5 项（[里程碑](../development/milestones-and-evidence.md)）。

## 项目显示 `needs_reselect`

**发生时机：** 重启或权限丢失后本地根无法解析，或其 URI/文件夹权限缺失；文件夹/文件被移动；日志
locator 无法解密；或日志记录过期（7 天清理）。客户端要求**重新选择**（再次选择文件夹/文件）或
取消，绝不显示加密日志路径或主机临时名。

**选择之后**

- 只有重新计算的绑定哈希、源大小/修改时间与已提交前缀摘要一致，且主机接受同一主体的
  `status`/`resume` 绑定与目标时才会继续。选错文件夹/文件会带提示从零重新开始——绝不静默追加到
  错误文件。取消会让项目保持暂停在 `needs_reselect`；移除则丢弃日志。
- 在你选择根之前，绝不显示日志元数据中的加密路径。损坏日志条目会被隔离；孤立本地暂存只通过日志
  locator 清理（绝不扫描任意文件夹）；无法解析 locator 时给出非阻塞的"部分残留文件未能自动清理"
  提示。

**安全诊断：** 检查原先选择的本地文件夹仍存在且应用仍持有平台选择器授权/URI 权限；重新选择完全
相同的文件夹与文件。不要编辑日志 JSON，也不要手动把暂存文件复制到目标。参考：UX-08、UX-13、
`packages/remote-go` 的 `internal/files` 测试、`apps/desktop` 的 `ownmesh-journal` 测试、
[设计 07 §3.7](../design/07-ux-and-interaction.md)。

## 队列、速率限制与后台行为

- 同时只有一个活动上传与一个活动下载；FIFO 深度 32。速率限制选择器（不限速 / 256 KiB/s / 1 MiB/s /
  4 MiB/s / 10 MiB/s）只限制负载流，不限制校验读回。失败项目不会阻塞队列控制。
- 传输进行中禁用远程变更操作；本地浏览仍可用。
- 在 Android/HarmonyOS 上，离开应用会在当前分块后暂停（"离开期间传输已暂停"并可继续）；桌面端在
  会话打开期间继续。
- 断网会暂停活动项目；继续需要重新建立会话、重新校验授权且主机接受同一主体绑定。主机传输过期则
  切换到"重新开始"提示。
- "校验中…"反映主机端 SHA-256 读回与原子不替换提交；百分比绝不回退。成功续传后只提示一次
  "已从 {N}% 继续"。参考：UX-08、UX-13、[设计 03 §7](../design/03-network-tunnels-traffic.md)。
