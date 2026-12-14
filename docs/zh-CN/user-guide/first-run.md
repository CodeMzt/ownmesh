# 首次使用：导入 bundle、加入网络并登录

[English](../../user-guide/first-run.md) · 简体中文

本页介绍设计中的首次使用流程：接收引导 bundle、确认指纹、应用两阶段覆盖网络配置
（join → final）、登录，以及添加更多设备或受管主机。内容依据
[设计 07 §2](../design/07-ux-and-interaction.md)、
[设计 10 §2.5](../design/10-deployment-and-operations.md) 与
[`contracts/bootstrap/locator.md`](../../../contracts/bootstrap/locator.md)。

> **状态。** 校验规则、locator、bundle 模式与服务端 bundle 生命周期已在 contracts 与控制面
> 测试套件中实现并测试。原生客户端（桌面端、Android、HarmonyOS）尚未打包，控制面当前使用
> 伪 Headscale 适配器，因此在真实部署上完整的 join → final 流程**尚未验证**。见
> [里程碑与证据](../development/milestones-and-evidence.md)。

## 1. 运维者给你的东西

运维者为某一台设备签发**引导 bundle**：一份很小的已签名 JSON 文档（≤ 8 KiB），有两种交付形式：

| 交付形式 | 内容 | 规则 |
|---|---|---|
| 短 locator（深链接 / QR） | `ownmesh://join/v1?s=<portal_origin>&b=<bootstrap_id>&f=<fingerprint>` | ASCII，≤ 512 字节，仅含顺序固定的 `s`、`b`、`f`。QR 码**只**为 `enroll` bundle 生成，且只包含 locator——绝不含 bundle、token 或 membership key |
| 完整 bundle JSON | 粘贴或文件导入 | ≤ 8 KiB；手动导入绝不发起网络请求 |

- bundle 是**一次性**的，有效期很短（≤ 15 分钟）。状态栏或控制台会显示到期倒计时。
- bundle 是**凭据**。请通过本地渠道传递（在控制台屏幕上展示 QR，或通过本地通道复制 JSON）。
  不要通过聊天、邮件或日志发送。
- `enroll` bundle 用于新设备（或经"重置注册"回到 `pending` 的设备）。`reauth` bundle 用于
  替换已注册设备的订阅 token，不包含 membership key；reauth 的 locator 不提供 QR。

## 2. 检查 locator 并获取 bundle

1. 打开 locator（扫描 QR 或跟随深链接），或粘贴/导入 JSON。
2. 对于 locator，客户端会在任何网络请求**之前**本地校验：scheme 为 `ownmesh`、host 为 `join`、
   path 为 `/v1`、仅含顺序正确的 `s`、`b`、`f`、规范化百分号编码、规范的 HTTPS 门户源、`b` 为
   32 位小写十六进制、`f` 为 64 位小写十六进制。其他任何情况——旧式 `ownmesh://join/v1?b=...`
   链接、多余参数、大写十六进制、截断的指纹、超过 512 字节——都会以 `bootstrap_invalid` 失败，
   不发起任何获取。
3. 检查页显示门户主机（来自 `s`）与指纹摘要：取 `f` 的前 16 字节，分成 8 组、每组 4 位大写
   十六进制；完整的 64 位 `f` 可复制。**获取之前，请将该摘要与服务端管理控制台上显示的指纹
   进行比对。**
4. 点击**获取 bundle**（Fetch bundle）。在此之前不会发出任何请求。客户端只请求
   `GET <s>/api/v1/bootstrap/<b>`，通过受保护的物理网络套接字发出，禁用重定向，不带 cookie、
   token 或请求体。非 200、重定向、`429`、内容类型错误或响应体超过 8 KiB 都归为
   `bootstrap_fetch_failed`。
5. 统一的 **404** 只显示一条中性消息："Bundle 不可用——它可能已过期、已被使用或已被替换。
  请向运维者索取新的 bundle。"服务端绝不透露 bundle 是过期、已消费、被取代，还是设备被禁用。
  不会自动重试；请索取新 bundle。
6. 瞬时失败（网络、TLS、`429`）会提供**重试**，仅在显式重新确认后重新执行获取。

手动导入 JSON 绝不发起请求。超过 8 KiB 的输入在解析前即以 `bootstrap_invalid` 拒绝。locator、
获取或校验失败都不会清除已有注册。

## 3. 确认完整 bundle 指纹

获取或手动导入后，客户端会校验 bundle（严格 schema、由包含的 `active`/`retiring` 签发机构密钥
签名、门户/源绑定、15 分钟有效期、8 KiB 上限），然后显示确认页，包括：

- 完整 bundle 指纹（及摘要）与签发机构密钥指纹；
- 门户主机与源主机、设备名称与 ID、到期时间、用途（"新设备"/"重新授权此设备"）；
- 加入覆盖网络时的 Headscale 主机（`hs.<domain>`）；
- 信任锚（以及实例使用内部 CA 时的 `control_ca`）。

点击**继续**（Continue）之前，请把完整指纹与控制台上显示的值比对。若不匹配，客户端显示
**"指纹不匹配——请勿继续"** 并且不保存任何内容。没有"仍然信任"选项。主要操作是**继续**与
**取消**；继续之前不会写入任何状态。

在已注册设备上导入新 bundle 属于破坏性的重新引导：需要确认（并解锁应用），只有新状态完整保存
后才会替换旧信任。任何检查失败都保留原有注册不变。

## 4. 应用：join → final

覆盖网络设备上的 `enroll` bundle 分两个阶段应用。点击继续后剩余步骤自动执行，只在出错或需要
决策时暂停。

1. **join 配置。** 客户端带上 `X-OwnMesh-Bootstrap: <bootstrap_id>` 头，从 `<s>/sub/<token>`
   获取 `phase=join`。这一次请求会原子地消费 bundle（之前的查询不会消费）。join 配置包含
   `control_url = https://hs.<domain>`、一次性 membership key、持久化状态目录，以及一个无路由的
   引导 TUN（使用 `169.254.0.0/16` 内的链路本地地址，不含全局、覆盖网络或默认路由）。
2. **注册节点。** 本地 VPN 使用 join 配置启动，向 Headscale 注册节点，并取得 Headscale 分配的
   地址。
3. **final 配置。** 客户端用持久 token 轮询订阅（支持 ETag、退避，最长 60 秒），直到
   `phase=final`。final 配置必须携带配置的覆盖前缀内已采纳的 IPv4/IPv6 地址、完整的覆盖/出口
   路由、TLS 固定值，以及同一状态目录——不产生第二个节点身份。校验通过后原子切换。
4. **出口待就绪。** 如果出口尚未完成设置，final 配置携带 `egress_available: false`。客户端显示
   "已连接 · 仅覆盖网络"，不显示出口；这是正常状态而非错误。后续刷新配置时会带上出口，无需
   重连或改变身份。
5. **待定 / 重试。** 如果 final 配置还没就绪，客户端显示"正在等待网络接纳此设备"并提供重试。
   重试继续用持久 token 轮询，绝不会要求你重新导入 bundle。若你尝试复用已消费的 bundle，服务端
   返回 `409 bootstrap_consumed`："Bundle 已被使用——请向运维者索取新 bundle。"
6. **设备被禁用。** 如果订阅返回 `404`，说明设备被禁用：客户端停止轮询，并提示需要运维者启用
   设备并签发重新授权 bundle。若启用返回 `409 device_state_invalid` 且
   `recovery: "reset-enrollment"`，运维者必须使用**重置注册**（Fresh）并签发新的 `enroll` bundle。

仅代理设备在单个阶段获得 final 配置。`reauth` bundle 不执行 join：客户端替换已保存的 token
并刷新现有 final 配置。

## 5. 登录管理控制台

1. 从已注册且已连接覆盖网络的设备打开 `https://admin.<domain>/`。该名称只通过签名 DNS 规则解析
   到控制节点已采纳的覆盖地址；绝不能有公网 DNS 记录。
2. 输入**管理密码**，如已配置 TOTP 再输入**验证码**。只要服务端存在 `admin.totp` 种子，TOTP
   就是强制的；没有开关。
3. 只有在管理密码 + 验证码的全新登录之后才提供**信任此设备**。它会注册一个不可导出的设备密钥
   （P-256），并说明任何能访问该浏览器或设备配置的人都可以使用它。
4. 之后的访问以**用本机密钥登录**为主要操作。可信设备会话永远不是 Fresh：浏览正常，但第一个
   敏感操作会打开 step-up 对话框。
5. **Step-up（Fresh 验证）。** 敏感操作需要 Fresh 会话。会话不是 Fresh 时，服务端返回
   `403 fresh_login_required`；客户端保留草稿，并要求输入管理密码与验证码（若已配置）。成功后
   原操作只重试一次。凭据错误或重放的验证码以内联方式返回 `403 step_up_failed`；触发限流时内联
   返回 `429 rate_limited`；两者都不会让你退出登录。只有真正失效或过期的会话
   （`401 session_invalid`）才返回登录页。
6. **可信设备**（安全 → 可信设备）列出已注册密钥及其标签、类型、创建时间与最近使用时间。
   撤销密钥需要 Fresh，并会结束该密钥授权的会话。你也可以在安全页结束其他登录会话。

密码登录要求请求来源是已激活且已注册的设备：非覆盖网络主机上的浏览器根本无法访问控制台。

## 6. 添加设备

设备 → **添加设备**需要 Fresh 会话。

| 字段 | 规则 |
|---|---|
| 名称 | 2–32 位小写字母、数字或连字符；不可变标识符，用于确认操作 |
| 类型 | 手机、平板、电脑、服务器或仅代理 |
| 显示标题 | 1–48 个可打印字符；之后可改名 |
| 平台 | 显示在列表和诊断信息中 |

创建完成后会显示**一次性 bundle 页面**，包含可复制的 locator、仅用于注册的 QR（只编码 locator）
与完整 bundle JSON（≤ 8 KiB），并带到期倒计时。关闭页面时会警告该 bundle 不会再次显示；控制台
之后也不会再显示它。保存下来的 locator 在 bundle 被消费、过期或被取代之前，可以重复获取相同的
已签发字节与指纹，但它不会消费 bundle——消费发生在第一次带头的 `/sub` 请求。订阅 token 绝不
出现在设备行、日志或诊断中。

## 7. 添加受管主机

**受管主机**是由共享 `host-agent`（Windows 或 Linux）提供远程桌面与文件的电脑。其能力来自有效
的 `targets` 记录，而不只取决于设备类型；双角色电脑既可以控制他人，也可以作为主机。

1. 在受管主机上安装已签名的 `host-agent` 包（目前尚无安装包；开发者可从 `services/host-agent`
   构建）。代理首次启动时生成自己的 Ed25519 SSH 主机密钥，绝不使用系统 OpenSSH、
   `authorized_keys` 或 `direct-tcpip`。
2. 通过带外方式读取主机密钥指纹（`host-agent -print-fingerprint`），并与主机本地显示的指纹比对。
3. 在控制台对已激活的 `client` 或 `target` 设备选择**注册受管主机**，填写平台、传输方式以及已
   核对过的 `SHA256:...` 主机密钥指纹。该操作需要 Fresh，会调用 `enroll-target`；服务端固定该
   指纹并返回已签名的目标证书，带单调递增的 `revision` 与 32 位十六进制的 `certificate_id`。
4. 确认原始 VNC 只能由代理通过回环访问，绝不可从局域网或覆盖网络访问。代理只暴露允许列表中的
   通道（`sftp`、`ownmesh-transfer`、`ownmesh-rfb` 与固定 exec 命令），并自行执行主机策略 lease。
5. **轮换主机密钥**会签发更高的证书 revision、撤销旧证书，并在策略 lease 时限内关闭受影响会话。
   客户端对同一目标只接受严格更新的证书 revision。
6. 代理本地只持久化策略公钥（`policy-keys.json`）与自己的主机密钥；授权、对端列表与 lease 只
   存在于内存。代理重启后，必须取得新的已校验策略 lease 才能接受 SSH。

## 目前可能遇到的缺口

- Web 浏览器无法安装 VPN 配置；Web 控制台只能在已加入覆盖网络的设备上使用。
- 尚无经过验证的发布客户端：桌面 Tauri 2 外壳尚未打包，Android debug 构建缺少原生 VPN/远程引擎，
  HarmonyOS 的原生桥/内核未链接。控制面的 Headscale 适配器仍是伪实现——因此在本仓库中无法对真实
  服务器跑通完整的 join → final 流程。
- 桌面端远程桌面与文件见[远程桌面与文件](remote-desktop-and-files.md)；真实端到端客户端接线尚未
  完成。
