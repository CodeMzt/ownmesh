# 控制台、认证与设备故障排查

[English](../../troubleshooting/console-auth-and-devices.md) · 简体中文

覆盖访问管理控制台、登录与 TOTP、Fresh/step-up、会话与可信设备、权限、设备生命周期恢复以及恢复
隔离。设计参考：[设计 07 §2.3–§2.6、§2.4、§3.4–§3.5、§3.9](../design/07-ux-and-interaction.md)、
[设计 10 §4.6、§5.5–§5.6](../design/10-deployment-and-operations.md)、
[设计 04](../design/04-security-trust-model.md)；验收编号 UX-01、UX-04、UX-06、UX-11、UX-12、
UX-15 与 G2-10/G2-13（设计 14 §2）。

## 管理控制台不可达、403、404 或 502

**可能原因**

- 浏览器不在已加入覆盖网络的设备上（或走分流/局域网路径）：控制台要求主机 OS 覆盖网络加上
  `admin.<domain>` 的签名 DNS 规则。非覆盖主机上的浏览器无法访问——这是设计使然。
- `admin.<domain>` 被公网解析或解析到错误地址（公网记录即安全缺陷）；或设备上从未安装/刷新 DNS
  规则。
- Caddy 无法访问控制面：控制面未运行、`/run/ownmesh/control` 缺失/模式错误（`0750`
  `10001:ownmesh-http`）、Caddy 不在 `ownmesh-http` 组，或 `app.sock` 不存在（`0660`）。控制面
  没有面向 Caddy 的 TCP 端口。
- TLS 不匹配/证书过期、Caddy 卷过期，或请求打到了错误 vhost。
- 在公开门户上，`/` 和其他 `/api/*` 按设计返回 404；只提供 `/sub/*`、`/usage/*`、
  `GET /api/v1/well-known/mesh` 与 `GET /api/v1/bootstrap/<32 位小写十六进制>`。引导查询绝不在
  `admin` 或 `internal` 上提供。

**安全诊断**

1. 在已注册设备上确认覆盖网络已连接且存在覆盖地址；解析 `admin.<domain>`——必须通过签名覆盖 DNS
   规则解析到控制节点已采纳的覆盖地址，而不是公网 IP。
2. 区分故障类型：TLS 错误 / 连接被拒 / HTTP 403 / HTTP 404 / HTTP 502。连接层故障使用客户端诊断。
3. 运维者：检查控制面与 Caddy 日志；用 `meshctl config validate --strict --config ...` 与
   `meshctl doctor --config ... --state-root ... --security` 检查配置；查看 `/run/ownmesh/control`
   目录所有权与 `app.sock` 是否存在；确认控制面渲染了 `server.public_origin = https://admin.<domain>`。
   设计中的 `meshctl status`/`doctor overlay` 在当前 CLI 骨架未实现。
4. 不要通过调用 `127.0.0.1:8002`/`8003` 或添加公网 DNS/hosts 条目来测试。

**修复**

- 重新导入/注册有效 bundle，以应用两阶段 join/final 配置与签名 DNS 规则；重连覆盖网络。
- 移除任何公网 `admin`/`internal` DNS 记录。修复套接字目录所有权/组成员关系，并在目标部署中重启
   Caddy/控制面（尚未在 Compose 下验证）。参考：[设计 10 §5.6](../design/10-deployment-and-operations.md)、
  [设计 07 §2.5](../design/07-ux-and-interaction.md)、C-01。

## 登录失败或反复回到登录页

| 症状 / 错误码 | 可能原因 | 处理 |
|---|---|---|
| `invalid_credentials`（401） | 管理密码或验证码错误 | 仔细重新输入；TOTP 总是失败时检查设备与服务器时钟。连续失败会被限流 |
| `rate_limited`（429） | 共享持久登录/step-up 预算耗尽（滑动窗口） | 等待重试时间；界面会禁用提交。不要制造并行登录循环 |
| TOTP 总是被拒 | 时钟偏差超过 ±1 个时间步（30 秒）、种子不匹配或验证码被重放 | 修复客户端与服务端 NTP（`timedatectl`/NTP 状态）；只能从主机 shell 重新注册 TOTP。验证码一次性使用；等下一个时间步或用新验证码重试 |
| `source_not_enrolled`（403） | 密码登录来源不是已激活的已注册设备（Caddy 套接字上最右侧 `X-Forwarded-For` 不是覆盖设备地址） | 使用覆盖网络上的已注册设备；检查设备为 `active`（非 `disabled`/`revoked`） |
| `untrusted_proxy`（403） | 请求未经过受信任的 Caddy 套接字路径到达控制面 | 通过 Caddy 使用 `https://admin.<domain>`；不要直接调用回环监听 |
| `csrf_failed` / `origin_mismatch`（403） | CSRF token 缺失/不匹配（由会话 token 经 HKDF 派生）或 `Origin`/`Content-Type` 错误 | 刷新 admin 源后重新登录；不要使用来自其他源的旧标签页 |
| `verifier_upgrade_failed`（503） | 控制面无法在 auth-secrets 卷中原子升级/写入 `admin.verifier`（旧 scrypt → Argon2id）；不会创建会话 | 重试。若持续存在，运维者检查 auth-secrets 所有权/模式（`10001:10001`、目录 `0700`、文件 `0400`）、可写性与剩余空间；绝不回退旧校验器或把校验器移入只读根 |
| `session_invalid`（401） | 会话被撤销/过期、密码修改、启动时校验器摘要变化，或恢复对账 | 重新登录。这是唯一的全局失效路径；其他错误都会保留草稿与 step-up 对话框 |
| 设备密钥按钮缺失或被拒 | 该浏览器配置中密钥缺失、已撤销，或源变化 | 使用密码登录并重新注册设备密钥；若管理主机名变化，可信设备密钥必须重新注册 |

参考：`services/control-plane/tests/test_auth.py`、`test_cli.py`、UX-01、UX-11、
[设计 07 §2.3、§2.6](../design/07-ux-and-interaction.md)。只要存在 `admin.totp`，TOTP 就是强制
的；种子只能由运维者在主机上移除；没有配置开关。

## step-up / Fresh 问题

- **`fresh_login_required`（403）** 不是故障：操作敏感且会话不是 Fresh。敏感操作包括创建/注册、
  禁用/启用、撤销、重置注册、轮换 token、轮换凭据、注册目标主机、轮换主机密钥、保存访问规则、
  注册/撤销可信密钥，以及签名/密钥管理操作。完成 step-up 对话框（管理密码 + 如已配置的验证码）；
  原操作会带着保留的草稿重试一次。
- **仅可信设备会话永远不是 Fresh**，即使用设备密钥刚登录完；第一个敏感操作会触发 step-up。浏览、
  改名、偏好设置、会话撤销与重新检查从不弹出。
- **`step_up_failed`（403）**：密码错误或验证码错误/被重放；内联留在对话框内，不会退出登录，不会
  丢弃草稿，只清空密码字段。
- **`rate_limited`（429）**：共享登录/step-up 预算；显示倒计时并禁用验证；不会丢失退出登录状态、
  会话、CSRF 或草稿。
- **只有 `401 session_invalid`** 会关闭对话框并返回登录页。
- 协调备份冻结期间的 **`maintenance_in_progress`（503）**：显示共享维护提示并可重试，保留草稿，
  绝不退出登录。等待冻结结束；运维者可用 `meshctl backup thaw --freeze-id <hex>` 释放。
- `verifier_upgrade_failed`（503）内联显示运维处理提示；绝不回退到弱校验器。

诊断：记录错误码与触发操作；确认会话报告 `fresh:false`（可信设备登录或新鲜度过期）。运维者检查
控制面认证/限流日志与时钟。参考：`services/control-plane/tests/test_auth.py`、`test_hostpolicy.py`
（票据）、UX-11、G2-13、[设计 10 §5.5](../design/10-deployment-and-operations.md)。

## 权限无法保存，或剪贴板共享不可用

**可能原因**

- 规则未改动（有改动才可用保存），或会话不是 Fresh。
- 某个选择器为空：来源必须是 `kind ∈ {client,target}` 的已激活设备；目标必须是已激活且具有有效
  `targets` 记录、`kind ∈ {client,target}` 的设备。`infrastructure` 与 `proxy_only` 设备永不出现；
  设备绝不会被选作自己的目标（无自配对）。
- 剪贴板共享在远程桌面不是"可控制"时被强制关闭；它不是独立的第四项授权。
- 并发权限修改返回 `409`（策略修订冲突）：编辑器重新加载矩阵并保留你的草稿——请复查后重新保存。
- 目标的 host-agent 未运行、没有有效 lease，或客户端清单数据已过期（数据已过期的设备会禁用启动
  操作并给出原因）。

**安全诊断与修复**

- 被要求时完成 step-up；解决 409 冲突后保留草稿重新保存。
- 验证目标为 `active`、具有 `targets` 记录（已注册受管主机），且客户端已刷新清单（清单 TTL 15 分钟，
  刷新间隔可配置最长 24 小时）。
- 授权可见但操作仍失败时，在主机上检查策略 lease 与 `rfb_violation`/`channel_denied` 审计事件。
  绝不通过编辑数据库修复；权限是定向且默认拒绝的。参考：UX-06、UX-14、`test_devices_inventory.py`、
  `test_hostpolicy.py`、[设计 02 §7](../design/02-control-plane-data-api.md)。

## 设备被禁用、启用失败或需要重置注册

设计行为（设计 07 §3.5、G2-10、UX-12）：

- **禁用**保留 Headscale 节点、token 与密钥；`/sub` 与公开引导查询返回统一 404，客户端停止轮询；
  会话被撤销；出口与主机使用被拒绝。禁用期间已有授权仅作为数据保留。
- **启用**对 `proxy_only` 设备以及节点和地址仍有效的覆盖设备回到 `active`——随后控制台提供**创建
  重新授权 bundle**（轮换 token，Fresh）。由于客户端已停止轮询，它需要该 `reauth` bundle 才能恢复。
- 对节点缺失/无效的禁用覆盖设备执行**启用**会返回 `409 device_state_invalid` 与
  `recovery:"reset-enrollment"`。
- **重置注册**只允许从这类禁用覆盖设备执行（绝不 `proxy_only`，绝不 `revoked`）。它撤销
  token/凭据/密钥/证书/授权/会话、清除固定地址、删除无效节点，并把同一设备 ID/名称置回 `pending`；
  只返回元数据。随后**注册**签发新的一次性 `enroll` bundle。
- **撤销是终态**：没有启用/注册/重置注册。请创建并注册新设备。

**安全诊断**

1. 在控制台/API 中检查设备状态与审计日志中的最后一次生命周期操作。
2. 启用返回 `409` 时读取 `recovery` 字段。对节点无效的禁用设备，启用无法成功；不要循环重试，也
   绝不要在禁用状态下提供注册。
3. `reauth` bundle "没有作用"：它只能在设备启用后被消费；请在成功启用之后签发。
4. 对中断的重置，节点删除会排入控制面的 outbox；当前 M0.5 控制面没有 outbox 分发器，也没有真实
   Headscale 适配器，因此清理可能保持待处理。不要编辑数据库。

**修复：** 按状态路径处理（启用 → 轮换 token，或重置注册 → 注册）。当前 CLI `meshctl device ...` 是
占位命令（退出码 4）；请使用控制台操作。参考：`services/control-plane/tests/test_devices_inventory.py`、
`test_egress_ops.py`。

## 可信设备与登录会话

- **撤销密钥**（安全 → 可信设备）：需要 Fresh；立即结束该密钥授权的会话；确认框会说明。密钥达到
  上限 / 重复 / 配对挑战过期会回滚本地密钥并显示具体错误码。
- **下线其他会话**（安全 → 登录会话）：普通操作，无需 Fresh；请求进行中该行禁用。当前会话的退出
  登录在账户菜单中。
- 修改管理密码会撤销密码登录会话但保留可信设备；轮换 TOTP 立即使旧种子失效；启动时校验器摘要
  变化会撤销密码登录会话。若服务器重启后所有会话都消失，检查校验器文件是否变化或是否执行了恢复
  对账。
- 这些操作只影响单行/认证面；失败不会影响其他会话。

参考：UX-01、UX-11、`services/control-plane/tests/test_auth.py`、
[设计 04 §4](../design/04-security-trust-model.md)。

## 恢复隔离横幅或 `503 restore_quarantined`

**从备份恢复后这是预期状态。** 恢复后的实例保持隔离，直到运维者完成离线对账：

- 控制台显示持续存在、不可关闭的横幅；数据面、权限、可信密钥、设备生命周期、出口以及签名/密钥
  操作被禁用并显示原因；登录、只读视图与诊断仍可用。
- API 变更返回 `503 restore_quarantined`；`/readyz` 返回 `503 not_ready` 且 `mode:"quarantined"`；
  出口认证被拒绝；主机策略 lease 只下发短时空授权；门户配置与引导查询被阻止；管理 API 仅限
  `GET /api/v1/restore/status`。
- 客户端/主机失败即关闭并显示"服务器信任已变化或实例已恢复——请导入新的 bundle。"

**安全诊断与修复**

- 运维者：确认 `restore_state.quarantined=1` 或 `OWNMESH_RESTORE_QUARANTINE=1`，并运行
  `meshctl restore --quarantine --target-dir <restored-root> --admin-password-env VAR
  --confirm-node <id> ...`（见[备份与恢复](../self-hosting/backup-restore-and-keys.md)）。失败或
  Headscale 不可达会保持隔离并退出码 4；续跑标记让重试安全。只保留 `--confirm-node` 指定的
  Headscale 节点；组合恢复的出口 TLS/重新注册需手动。
- 解除后：所有会话/可信设备/token/证书/授权/主机策略被清除，已签发 bundle 被擦除，设备重置为
  `pending`（撤销保持撤销），目标与出口注册需要重新注册/登记。预期要签发新 bundle。
- 绝不手动清除隔离标志、删除 `.ownmesh-restore.json` 标记或编辑 `restore_state`。参考：
  `services/control-plane/tests/test_routing_quarantine.py`、`tools/meshctl/tests`、
  [设计 10 §5.2](../design/10-deployment-and-operations.md)、UX-15。
