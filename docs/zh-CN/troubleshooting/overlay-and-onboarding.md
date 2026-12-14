# 覆盖网络与上手故障排查

[English](../../troubleshooting/overlay-and-onboarding.md) · 简体中文

覆盖 VPN 连接、两阶段 join/final 上手、bundle 校验以及信任变化后的失败即关闭状态。设计参考：
[设计 07 §2.2、§2.5、§3.9](../design/07-ux-and-interaction.md)、
[设计 04 §4](../design/04-security-trust-model.md)、
[设计 10 §4.4、§5.6](../design/10-deployment-and-operations.md)、
[设计 09](../design/09-mobile-harmony-android.md)；验收编号 UX-02、UX-09、UX-12、UX-15、UX-16 与
M0.5 退出标准 1–2（设计 14 §2）。

## VPN 连不上 / 设备从未出现在覆盖网络中

**可能原因**

- 设备未注册，或 bundle 已过期、已被消费、或签发给其他设备；join 配置未携带 `X-OwnMesh-Bootstrap`
  被消费。
- Headscale 端点错误：join 配置的 `control_url` 必须等于 bundle 的 `headscale_url`
  （`https://hs.<domain>`），绝不能是 admin 源。
- DNS/端口/时钟：`hs.<domain>` 不可达，TCP 443 或 DERP/STUN UDP 被阻断，时钟偏差，或 DERP 中继
  不可达。
- Headscale 拒绝了一次性 membership key，或节点已存在但 final 配置从未获取/应用。
- 当前代码树限制：控制面没有真实 Headscale 适配器，原生客户端未打包，因此该流程目前无法对真实
  部署跑通。

**安全诊断**

1. 检查客户端报告的步骤（locator 检查 → 获取 → 确认 → join → final → 已连接）与确切错误码。使用
   **复制诊断**；不要分享 bundle。
2. 在设备/客户端主机上：确认 `https://hs.<domain>` 可公网解析且可达，UDP/TCP 443 与（如需要）
   UDP 3478 已放行，系统时钟已同步 NTP。
3. 查看配置：`phase=join` 必须携带 `tailscale` 端点 `control_url = https://hs.<domain>` 以及无
   路由的链路本地引导 TUN（`169.254.0.0/16`，无全局/覆盖/默认路由）。若它引用 `admin.<domain>`，
   请停止：这是配置/签发错误，不要继续。
4. 运维者：验证 `config validate --strict`（正确的 `instance.headscale_host`、覆盖前缀）、
   Headscale `127.0.0.1:8080/health`、Headscale 日志，以及 `hs` vhost 只暴露渲染出的 Headscale
   允许列表。检查控制面审计/日志中的 bundle 查询/获取与节点采纳。用 `meshctl doctor --config
   <deployment.toml> --state-root <root>` 做本地配置/状态检查（它无法检查真实监听、DNS 或容器）。
5. 在本仓库中，Headscale 加入只能通过单元/向量测试与 M0.5 干净主机运行验证（尚未执行）；不要仅凭
   配置渲染就声称流程可用。

**修复**

- 索取新 bundle 并导入；已消费的 bundle 无法复用（`bootstrap_consumed`）——请索取新 bundle（对
  `pending` 设备执行注册，对已激活设备轮换 token）。
- 修复 DNS/端口/NTP。对于节点缺失/无效的禁用覆盖设备，运维者执行**重置注册**（Fresh）→
  `pending` → **注册**（新 bundle）；绝不对禁用设备执行注册。
- 绝不绕过指纹、签名或 TLS 固定校验；不存在"仍然信任"路径。

## join 配置卡住 / final 配置未到达

**可能原因**

- join 配置已获取、节点已注册，但客户端仍在轮询订阅等待 `phase=final`（退避轮询预算最长 60 秒）；
  瞬时网络失败，Headscale 节点尚未采纳，或运维者的控制面仍在待就绪/未运行。
- bundle 已被第一次 `/sub` 请求消费，而手动重新导入同一 bundle 会返回 `409 bootstrap_consumed`；
  重试必须继续用持久 token 轮询。
- 采纳后设备未变为 `active`，或其 final 配置校验失败（见下一节），因此客户端保留旧配置。出口待
  就绪（`egress_available:false`）**不是** final 配置卡住：final 配置已以仅覆盖网络形式到达；出口
  会在之后的刷新中出现。
- 订阅返回 `404` 表示设备被禁用：客户端按设计停止轮询。

**安全诊断**

1. 区分客户端状态："正在等待 final 配置"（尚未获取到 final）、"已连接 · 仅覆盖网络"（final 已
   应用但无出口）、"此设备已被禁用"（`404`）。
2. 在客户端重试；它用已保存 token 继续轮询，绝不会重新消费 bundle。向运维者确认节点出现在
   Headscale 中且采纳的地址在配置前缀内。
3. 通过客户端诊断或控制面门户测试检查订阅响应结构；不要打印或分享完整订阅 URL/token。
4. 运维者：检查控制面日志（bundle 生命周期、门户查询、清单）以及注册的公开引导查询允许列表：
   `GET <portal>/api/v1/bootstrap/<32 位小写十六进制>` 只存在于公开 `mesh` vhost，绝不在
   admin/internal/ops/hs/egress。注意当前控制面暴露配置与 bundle 生命周期，但使用伪 Headscale
   适配器且没有 outbox 分发器。

**修复**

- 客户端：使用**重试**；若报告 `409 bootstrap_consumed`，向运维者索取新 bundle。不要手动清除应用
  数据或重置高水位标记。
- 运维者：若设备曾被禁用，先启用并签发 reauth bundle；验证覆盖前缀（`100.64.0.0/10` 内 `/16`–`/24`；
   `fd7a:115c:a1e0::/48` 内 `/48`–`/64`）与真实 Headscale 集成状态。若出口待就绪，见[出口](egress.md)。

## 配置校验错误（join 或 final）

**可能原因**

- join 配置：`control_url` 与 `headscale_url` 不同；路由/地址与覆盖网络、受管、出口或 LAN 网段
  重叠；存在默认路由；TUN 地址不在 `169.254.0.0/16` 内；存在不安全选项；缺少持久 `state_directory`。
- final 配置：采纳的 IPv4/IPv6 超出支持前缀，或与 Headscale 采纳的地址不符；状态目录/节点身份
  不同；TLS 固定值/出口出站校验缺失或无效；地址冲突。
- 来自代理/缓存的配置被篡改或截断，或客户端构建使用不同覆盖前缀。

**安全诊断**

- 客户端会指出失败步骤并提供重试/详情，而不暴露原始前缀内部细节。记录错误码与步骤（复制诊断），
  并比较运维者的部署覆盖 CIDR、生成的订阅模板与客户端配置的限制。
- 验证控制节点以有效渲染配置运行，且基础设施地址是从 Headscale 采纳的（绝不手工配置）。设计中的
  `meshctl doctor overlay`/`status` 检查在当前骨架未实现。

**修复**

- 用重新获取的配置重试。若持续存在，运维者必须修复覆盖 CIDR 配置、采纳真实 Headscale 地址并重新
  渲染模板；客户端失败即关闭，在此期间保留上一个有效配置。绝不手改配置或跳过校验。

## 引导与 locator 错误

| 错误 | 含义与可能原因 | 处理 |
|---|---|---|
| `bootstrap_invalid` | 本地 locator 校验或 bundle 校验失败：scheme/host/path 错误，缺少/多余/乱序的 `s`、`b`、`f`，非规范百分号编码，大写十六进制，截断指纹，旧式 `ownmesh://join/v1?b=...` 链接，locator > 512 字节，手动输入 > 8 KiB，schema/未知字段，源/`subscription_url` 不匹配，`bootstrap_id` 不匹配，bundle 过期或签名错误，或完整指纹不匹配 | 未保存任何状态。向运维者索取新 bundle。指纹不匹配时客户端显示"指纹不匹配——请勿继续"——请停止 |
| `bootstrap_fetch_failed` | locator 获取的网络/TLS/重定向/非 200/`429`/内容类型/超大响应，或统一的查询 `404` | 检查网络后显式重试（重新确认获取）。查询 404 使用中性消息：bundle 不可用——请索取新 bundle。不会自动重试 |
| `409 bootstrap_consumed` | 一次性 bundle 已被之前的 `/sub` 请求消费 | "Bundle 已被使用——请向运维者索取新 bundle。"重新导入无效 |
| 查询 `404` | 对未知、过期、已消费、被取代、已撤销、禁用或已擦除 bundle 以及格式错误路径的统一响应——有意不可区分 | 向运维者索取新 bundle；不要尝试区分状态 |
| 订阅 `/sub` `404` | 设备被禁用、撤销或 token 写错 | 禁用：启用 + reauth bundle，或启用返回恢复错误时重置注册。撤销：终态；注册新设备 |

**运维者侧检查：** 确认控制台 bundle 页面仍在 15 分钟有效期内并显示与客户端相同的指纹；检查公开
门户 vhost 上精确的引导查询路由（仅 `GET`、32 位小写十六进制）；确认设备为 `pending` 或 `active`
（禁用设备得到统一 404）。绝不记录或分享 bootstrap ID 或 bundle 字节；绝不手动重新生成存储字节。
设计与证据：[设计 10 §2.5](../design/10-deployment-and-operations.md)、
[`contracts/bootstrap/locator.md`](../../../contracts/bootstrap/locator.md)、控制面测试
`test_bootstrap_portal.py` 与 `test_trust_edges.py`、UX-02/UX-16。

## 指纹不匹配、信任锚不匹配或"服务器信任已变化"

**可能原因**

- locator/指纹复制错误，bundle 被重新签发（已签名字节不同），或使用了错误门户源（locator `s` 必须
  等于 bundle 的 `portal_origin`）。
- 设备连接到其他/配置错误的实例、错误证书/CA，或实例被恢复并对账；未知签发机构密钥、修订/序列
  回退或双签冲突都会失败即关闭。
- 移动/桌面客户端在 `trust_anchor_mismatch`（源、headscale_url、证书或 SSH 主机密钥不匹配）时失败
  即关闭。不存在"仍然信任"路径。

**安全诊断**

- 比较控制台与客户端的完整指纹（64 位小写十六进制；摘要为 8 组 4 位大写十六进制）与门户主机。在
  已注册设备上导入新 bundle 需要破坏性重新引导确认，并在新状态完整保存前保留旧信任。
- 若消息说明服务器信任变化或实例已恢复，运维者必须完成 `meshctl restore --quarantine` 并重新注册
  设备/主机；客户端无法自行重置本地高水位标记。

**修复**

- 在确认指纹后，通过本地渠道导入新签发的 bundle。移除过期的已保存 locator；不要编辑信任文件，
  不要关闭 TLS 校验，也不要用 hosts 文件绕过。若管理主机名变化，可信设备密钥必须在密码登录后
  重新注册。参考：UX-15、UX-16、[设计 04 §4](../design/04-security-trust-model.md)、
  [设计 07 §3.9](../design/07-ux-and-interaction.md)。

## 移动端 VPN 断开、停滞或无法启动（Android / HarmonyOS）

**可能原因**

- VPN 权限被拒绝或撤销；电池优化/进程回收；网络切换；系统后台限制；当前代码树中未链接原生 VPN
  内核（HarmonyOS `UnlinkedVpnController` 以 `vpn_kernel_not_linked` 失败即关闭；Android 尚未打包
  `libbox`），因此从本仓库构建的版本无法真正建立 VPN。
- 订阅 `404`（设备被禁用）会按设计停止重连尝试。

**安全诊断与修复**

- 检查网络页的步骤标签与诊断；允许 VPN 权限，若被拒绝则打开系统设置；在 Android 上把应用加入
  电池优化白名单；网络切换后重连（远程会话重连后需要"继续控制"）。
- 进程被回收后应用显示"连接已中断"并可重连；它不会静默循环（仅在用户启用自动重连时，5 分钟内最
  多自动尝试 3 次）。
- 对于 `404`，按禁用设备指引处理：运维者启用 + reauth bundle，或在启用返回
  `recovery:"reset-enrollment"` 时重置注册。
- 当前代码树构建若以 `native_not_linked`/`vpn_kernel_not_linked` 失败，属于预期的开发限制而非配置
  错误；见[构建](../development/building.md)。参考：UX-09、
  [设计 07 §2.5](../design/07-ux-and-interaction.md)、[设计 09](../design/09-mobile-harmony-android.md)。
