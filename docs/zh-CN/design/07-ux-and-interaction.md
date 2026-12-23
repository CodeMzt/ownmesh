# 07 · UX 架构、流程与交互规则

状态：评审草案 · 方向：ADR-0008 · 依赖：`05-brand-identity-and-voice.md`、`06-design-system.md`

本文规定 OwnMesh 流程如何端到端运作、用户在每个状态下看到什么，以及键盘、触控和系统导航在 Web、桌面、HarmonyOS 和 Android 上的行为。

## 1. 导航模型

### 1.1 主结构

OwnMesh 在每个平台上有四个主页面：**概览（Overview）**、**设备（Devices）**、**流量（Traffic）**、**安全（Security）**。

| 平台 | 主导航 | 次要目的地 |
|---|---|---|
| Web 控制台（expanded） | 顶部居中胶囊导航，左侧品牌，右侧操作 | 浏览器中**不**提供远程桌面/文件 |
| 桌面应用（Windows/Linux） | 相同的顶部胶囊；窗口最小 840×580 | 设备详情 → 远程桌面 / 文件工作区（全窗口推入表面） |
| HarmonyOS / Android | 原生底部标签栏（4 个标签）；每个标签大标题；平板宽度下导航栏 + 双栏 | 从页眉连接药丸/首次运行流程推入网络/VPN 页面和引导；设备详情面板；远程/文件全屏推入表面 |
| 移动 Web（compact） | 浮动底部胶囊，4 个标签 | 无远程/文件；设备详情底部面板 |

- **网络/VPN** 页面不是第五个标签。概览页眉（断开时也在安全页眉）中的连接药丸显示 `VPN · Connected / Connecting / Offline` 并打开网络页面。这样保持四个安静的一级目的地，同时 VPN 状态一键可达。
- 仅桌面端功能在构建时从 Web 构建中隐藏（无路由、无代码块）；Web 上指向 `/remote/*` 或 `/files/*` 的深链打开 NotFound/"Available in the desktop app" 说明状态，不加载远程代码。
- 设备详情是上下文层：expanded 屏幕上为侧边/浮动卡片，compact 屏幕上为底部面板，Android/Harmony 平板上为检查器。它绝不成为第五个页面。
- 远程桌面和文件工作区是沉浸式推入表面，拥有自己的工具栏和显式 Back；激活时隐藏主导航（移动端）或覆盖工作区区域（桌面端）。

### 1.2 URL、历史记录与深链

| 路由 | 页面 | 说明 |
|---|---|---|
| `/` → `/overview` | 概览 | 登录后的默认页面 |
| `/devices` | 设备 | 可选 `?q=` 搜索，`?status=online\|proxy\|offline` |
| `/traffic` | 流量 | 可选 `?range=5m\|24h\|7d\|30d&source=all\|hy2\|socks` |
| `/security` | 安全 | 区块锚点 `#sessions`、`#trusted`、`#permissions` |
| `/device/:id` | 设备详情层 | 在当前页面上打开；Back 关闭该层 |
| `/remote/:id` / `/files/:id` | 仅桌面端工作区 | Web 构建返回 NotAvailable，不加载代码块 |
| `/login` | 登录 | 在安全的情况下，登录后保留原定深链 |
| `/network`（原生） | VPN/配置页面 | 从连接药丸推入；Back 返回上一个标签 |

- Web 使用 history 路由；Tauri 使用 hash 路由（`#/devices`），使打包资产能从应用协议解析；原生端使用平台导航栈，而非 URL。
- Web 上的后退/前进恢复页面 + 查询状态（筛选、范围）。打开浮层（设备详情、对话框）在 Web 上推入一条 history 记录，使浏览器后退先关闭顶层；Esc/关闭调用 `history.back()` 处理同一条记录，避免跳过页面。
- 登录后只接受同源内部路径作为 `returnTo`；忽略外部 URL 和登录循环目标。
- 刷新深链需要会话；未认证用户转到 `/login`，成功后返回。404 令牌页面绝不透露设备是否存在。
- 应用引导定位器深链仅使用 `ownmesh://join/v1?s=<percent-encoded canonical portal_origin>&b=<bootstrap_id>&f=<full 64-lowercase-hex fingerprint>`（04 §4.2）；查询只按固定顺序接受 `s`、`b`、`f`，使用规范百分号编码，URL ≤512 字节。定位器、二维码、引导包 JSON 和令牌绝不存储在 Web/页面 history、URL、默认剪贴板或日志中；定位器绝不自动获取，也绝不自动替换信任状态。

### 1.3 全局外壳与快捷键（expanded Web/桌面端）

- 顶栏：品牌标志/名称（点击 → 概览）、导航胶囊、服务状态药丸（打开健康弹出层：控制面、Headscale、出口、流量采集器、数据库）、刷新、主题、账户菜单（邮箱/设备名、可信设备、退出登录）。命令面板按钮仅在该 1.x 增强启用时出现（不是 1.0 发布门禁）。
- 1.0 快捷键：`1–4` 切换标签（在输入框、文本域、contenteditable 或远程捕获期间忽略）；`/` 聚焦设备搜索；`?` 快捷键面板；`Esc` 关闭最上层；`R` 在没有模态打开时刷新当前页。1.x 增强增加 `Ctrl/Cmd+K` 命令面板；1.0 验收场景不要求它。
- 破坏性快捷键绝不为单键。命令面板只列出当前允许的操作，禁用时给出原因，且绝不暴露秘密值。

## 2. 身份与引导旅程

### 2.1 首次运行的所有者（服务器 + 控制台）

1. 运维者按 `10-deployment-and-operations.md` 运行 `meshctl bootstrap`；它打印 `admin.<domain>` URL、密钥指纹，并写入第一个设备引导包 JSON 文件（≤8 KiB，0600）。
2. 第一台设备导入该引导包（2.2），连接，并打开管理源。
3. **登录：** 密码字段，需要 TOTP 时显示可选的验证码字段。"Trust this device" 仅在新的密码 + TOTP 登录后可用，并说明任何能访问此浏览器/设备配置文件的人都可以使用设备密钥；仅可信设备会话对敏感操作永远不是 Fresh（§2.6）。
4. Fresh 会话注册 P-256 设备密钥（WebCrypto 不可导出，IndexedDB）；后续访问将 "Sign in with this device" 作为主操作，当密钥缺失/被撤销或在新浏览器配置文件中时回退到密码。
5. 概览打开时有一台在线设备和一个下一步操作："Add a device" 或 "Enroll a managed host"。

### 2.2 客户端引导（引导包导入）

原生客户端（桌面、HarmonyOS、Android）支持；Web 上显示为说明（Web 依赖宿主 OS 的覆盖网络，无法安装配置）。

**交付格式。** 控制台通过二维码/深链提供紧凑定位器 `ownmesh://join/v1?s=<percent-encoded canonical portal_origin>&b=<bootstrap_id>&f=<full 64-lowercase-hex fingerprint>`（04 §4.2），并通过复制/文件导出提供完整引导包 JSON。定位器仅包含按固定顺序排列的 `s`、`b`、`f`，路径 `/v1`，规范百分号编码，`b` 为 32 位小写十六进制，`f` 为完整的 64 位小写十六进制 `OwnMesh bootstrap v1` 指纹，覆盖包括 `signature` 在内的完整已签名引导包；它是 ASCII ≤512 字节，绝不包含引导包、订阅令牌、成员密钥或其他凭据。二维码仅为 `purpose=enroll` 生成，使用纠错级别 Q 或 H，且必须在一个符号中容纳定位器。手动回退是粘贴或文件导入完整引导包 JSON，≤8 KiB（8192 字节），无定位器也无网络获取。旧式内嵌链接的引导包（`ownmesh://join/v1?b=<base64url...>`）以 `bootstrap_invalid` 拒绝，绝不获取。引导包为一次性且短时效（≤15 分钟）；订阅令牌绝不在控制台的一次性引导包页面之外显示，定位器/二维码/引导包数据绝不进入页面 history、URL、默认剪贴板或日志。

1. **进入与本地校验：** 扫描/打开定位器，或使用手动粘贴/文件回退。对定位器，在任何网络请求之前本地校验：scheme `ownmesh`、host `join`、路径准确为 `/v1`、查询准确为 `s`、`b`、`f` 且顺序如此，无重复/未知/缺失/重排参数，ASCII URL ≤512 字节，规范百分号编码（解码一次且重新编码必须完全一致），规范 HTTPS `s`（仅现有开发用 `insecure_http` 回环例外），`b` 准确 32 位小写十六进制，`f` 准确 64 位小写十六进制；拒绝片段、端口、userinfo、额外路径、非规范转义、超大或旧式定位器，以 `bootstrap_invalid` 拒绝且不发起任何获取。对手动回退，在解析前拒绝超过 8 KiB 的粘贴/导入输入并以 `bootstrap_invalid` 标记；手动 JSON 绝不发起获取。
2. **定位器复核与显式获取：** 显示目标门户主机（来自 `s`）和指纹摘要（`f` 的前 16 字节，8 组 4 位大写十六进制；完整 `f` 可复制），并提示 "Compare this code with the administration console before fetching."（获取前请将此码与管理控制台比对。）主按钮 **Fetch bundle**（"获取 bundle"）；次按钮 **Cancel**。在该显式确认前不发生任何请求，且除 `<s>/api/v1/bootstrap/<b>` 外不访问任何 URL。在已注册设备上，复核和最终确认包含破坏性重新引导警告，并要求当前应用解锁/PIN；旧信任保留到新状态完全存储。确认后，仅通过受保护的物理网络 socket（绝不用候选/当前隧道）获取 `GET <s>/api/v1/bootstrap/<b>`，禁用重定向和代理，使用系统信任库验证 TLS（或在已信任实例的重新引导时，使用其既有固定 CA），且不带 cookie、Authorization 头、令牌或请求体；拒绝非 200、重定向、`429`、无效内容类型和 >8 KiB 的响应体。查询是非消耗性的，在引导包进入终态之前每次重试都返回相同的已签发签名字节/指纹。统一的 404 显示一条中性消息："Bundle unavailable — it may have expired, been used, or been replaced. Ask the operator for a new bundle."，绝不区分过期/已用/被取代/已撤销/已禁用或任何设备状态；网络/TLS/重定向/404/429/无效响应/超大失败使用 `bootstrap_fetch_failed` 且不存储信任。瞬态失败后的重试是显式操作，重新执行已确认的获取（绝不是自动重试循环）；统一 404 之后的主操作是 Back / 请运维者提供新引导包。
3. **引导包校验与确认界面：** 获取或手动粘贴/文件后，按以下校验顺序应用：严格 JSON/schema/未知字段和 ≤8 KiB 上限 → `v=1` → 定位器绑定（`bundle.portal_origin == s`、`bundle.bootstrap_id == b`、覆盖包括 `signature` 的完整已签名引导包重新计算的完整指纹 == `f`；手动回退计算完整指纹但无定位器绑定）→ 规范 HTTPS `origin`（无路径）和 `subscription_url`（`/sub/{43-char token}`）→ `purpose`（`enroll`|`reauth`）和条件性 `headscale_url`（`https://hs.<domain>`，覆盖网络节点必需，且绝不等于仅覆盖网络的 `origin`）→ 带状态的规范权威密钥对象（`authority_keys`，`status ∈ {active,next,retiring,verify_only,retired}`，当 `kind=target` 时加上无状态的 `host_policy_keys`/`password_ticket_keys`）→ `bootstrap_id` 准确 32 位小写十六进制 → 过期窗口 → 在所含 `active`/`retiring` `authority_keys` 条目下的 Ed25519 签名 → 设备/kind 规则。`enroll` 为覆盖网络节点携带一次性 `membership_key`；`reauth` 不携带 `membership_key`，必须匹配此已注册设备，并在不重新注册的情况下替换其订阅令牌。失败显示一条可操作消息和稳定代码（`bootstrap_invalid`；指纹不匹配显示 "Fingerprint mismatch — do not continue"（指纹不匹配——请勿继续），绝不显示 "trust anyway"），且不存储部分信任。重放返回 `409 bootstrap_consumed`：显示 "Bundle already used — ask the operator to issue a new bundle"（引导包已被使用——请让运维者签发新引导包）；过期/未使用的引导包或查询不可用的引导包以相同的新引导包下一步校验失败，且不存储信任。确认界面显示完整引导包指纹（加摘要）、目标门户主机、源主机、设备名称/ID、过期时间、用途（`New device` / `Re-authorize this device`）、加入覆盖网络时的 Headscale 主机（`hs.<domain>`）、权威密钥指纹（8 组 4 位大写十六进制）和信任锚。文案："Compare this code with the one shown in the console before continuing."（继续前请将此码与控制台中显示的码比对。）主按钮 **Continue**；次按钮 **Cancel**。无自动连接，无 "trust anyway"。在已注册设备上（包括 `reauth` 导入），界面说明现有凭据被替换，而不是重新注册。
4. **应用（两阶段 join → final）：** 显式确认后，将锚/令牌/密钥存入平台安全存储（旧信任仅在此刻被替换）。`reauth` 引导包不执行 join：Rust 替换存储的令牌，用其刷新现有最终配置，并恢复正常同步。`enroll` 引导包通过受保护的物理网络 socket（尚无 VPN，拒绝重定向）从公共门户获取 `phase=join` 配置，发送 `X-OwnMesh-Bootstrap: <bootstrap_id>`；这次首次 `/sub` 请求原子地消耗引导包（此前的查询从未消耗它）。校验 `tailscale.control_url == headscale_url`（绝不与 `origin` 比较）、TLS/SPKI 固定、无不安全选项、持久 `state_directory`、sing-box 配置，以及一个无路由的引导 TUN 入站，承载来自 `169.254.0.0/16` 的仅链路地址，无全局/覆盖/局域网/默认路由（join 校验拒绝任何与覆盖/受管/出口/局域网范围重叠的地址/路由，除其显式仅链路地址外，并拒绝默认路由）；启动本地网络服务，如存在则用一次性 `membership_key` 注册节点；安装已签名 `dns_rules`；使用持久令牌和 ETag/`If-None-Match` 轮询订阅端点（退避，最多 60 秒）直到 `phase=final`；校验阶段特定的最终配置并原子切换（相同状态目录，无新成员密钥或节点身份）。最终配置必须（MUST）携带 Headscale 采纳的 IPv4/IPv6 地址，位于配置支持的覆盖前缀和允许范围内，完整覆盖/出口路由、TLS 固定和相同状态目录；有效的 IPv4 和 IPv6 采纳配置均被接受，而不匹配/越界/冲突地址失败关闭并保留先前配置。如果最终配置有 `egress_available:false`，则仅覆盖网络应用，无出口出站且无编造端点；出口可用后的配置刷新会校验新出口出站并原子替换。错误文案指名失败步骤，带 Retry/Details，且绝不在 UI 中暴露原始前缀术语。然后注册设备密钥并在仅覆盖网络的管理源登录。仅代理设备在一阶段收到最终配置。
5. **成功/等待：** 显示 "Connected" 及覆盖地址和设备名；进入概览。如果最终配置尚未就绪（设备仍为 `pending`），显示 "Waiting for the network to pick up this device" 配 Retry 和网络页面快捷入口。Retry 继续用持久令牌轮询，绝不重新导入或重新消耗引导包；没有单独的手动管理员审批步骤（02 §7.1 没有审批状态）。当最终配置为仅覆盖网络（`egress_available:false`），显示 "Connected · Overlay only" 和一条安静说明：出口仍在准备中（不提供虚假出口）；网络页面在刷新配置携带 `egress_available:true` 后显示出口。订阅 `404` 意味着设备被禁用：停止轮询并显示 "This device is disabled — ask the operator to enable it and issue a re-authorization bundle."。启用 `proxy_only` 设备或节点/地址仍有效的覆盖网络设备会使其恢复 active，但仍需要新的 `reauth` 引导包。如果启用返回 `409 device_state_invalid` 且 `recovery:"reset-enrollment"`（覆盖网络节点缺失/无效），UI 解释运维者必须使用 **Reset enrollment**（Fresh）→ pending → 新 `enroll` 引导包；绝不告诉用户去 Enroll 一个禁用设备。

引导页眉显示紧凑进度状态（定位器复核 → 获取 → 完整确认 → 加入 → 最终 → 已连接）；确认后的自动步骤绝不暂停等待确认，流程仅在定位器复核、显式获取、完整引导包确认、`bootstrap_consumed`、过期、禁用 `404`、检查失败或重置/重新注册时暂停。定位器 `bootstrap_invalid`（包括指纹不匹配和超大的手动输入）和 `bootstrap_fetch_failed`（网络/TLS/429/无效响应/超大，以及统一查询 404）状态绝不存储信任并保持任何现有注册不变；瞬态网络/TLS/429 失败提供 Retry（显式获取，需重新确认，绝不自动），而统一查询 404 仅显示中性的引导包不可用/新引导包指引，带 Back/Details（无设备状态，无重试循环）。

在已注册设备上，打开定位器或导入新引导包需要破坏性重新引导确认（以及当前应用解锁/PIN），并保留旧信任状态直到完整确认界面之后新状态完全存储；任何定位器校验、获取、引导包校验或确认失败都保留旧状态。定位器绝不自动替换状态。丢失或已消耗的引导包只能由运维者签发的引导包替换：`rotate-token` 撤销旧令牌并返回 `reauth` 引导包（通过定位器/深链或完整 JSON 文件/粘贴交付，不含二维码），而 `enroll` 仅在设备仍为 pending 时可用；二维码仅为注册显示。`reset-enrollment` 仅可从覆盖网络节点/地址无效或已移除的禁用覆盖网络设备执行：它把同一设备 id/名称返回 pending，撤销其凭据/密钥/证书/授权/会话，清除固定地址，并仅返回元数据；随后的 Enroll 签发新的一次性 `enroll` 引导包，作为全新注册导入（破坏性确认仅在新状态完全存储后才移除旧本地信任状态）。`rotate-credential` 仅返回元数据——无引导包、无二维码、无令牌——设备在下次同步时用其现有令牌刷新配置。

### 2.3 登录（Web/桌面端 UI）

- 未配对时密码字段自动聚焦；服务器要求时显示验证码字段（密码输入后，或服务器宣告 TOTP 时首次聚焦即显示）；存在密钥时设备密钥按钮为主操作。
- 错误状态：凭据错误（行内警报，除重复失败时清空密码外不清空字段）；限流（显示重试时间，禁用提交）；网络不可达（提供重试 + 诊断）；设备密钥被撤销（说明密钥已被移除，提供密码登录）；验证器升级写入失败（`503 verifier_upgrade_failed`：行内显示 "Couldn't update sign-in security on the server. Try again; if this persists, ask the operator to check the server secrets volume."（无法更新服务器上的登录安全设置。请重试；如果持续出现，请让运维者检查服务器 secrets 卷。）——绝不回退到旧验证器）；会话在使用中过期（带通知返回登录，并在安全时保留原定页面）。
- 设备密钥登录是可信设备会话：它永远不是 Fresh。浏览正常工作；第一个敏感操作打开二次验证对话框（§2.6），而不是让页面失败。
- 登录过程中，按钮显示 spinner + "Signing in…"，输入锁定。成功后转到原定页面，焦点在 `<h1>`；无庆祝动画。

### 2.4 可信设备

- 安全 → 可信设备列出活动密钥（设备名、类型、标签、创建时间、最后使用时间）。操作：撤销密钥（需要 Fresh；确认说明由该密钥授权的会话结束；二次验证对话框保留确认）。
- 注册新密钥或撤销现有密钥仅在 Fresh 会话或二次验证后发生（§2.6）；UI 引导用户在另一台设备上操作，不在 URL/history 中暴露二维码秘密。
- 配对注册失败回滚本地密钥并显示具体错误码（达到上限、重复、会话过期）。

### 2.5 移动端网络/VPN 页面

章节：**网络配置**（名称或实例、配置阶段 `Join`/`Final`、订阅上次刷新、出口可用性 `Available`/`Pending`、立即刷新）、**连接**（大状态：Connected/Connecting/Disconnected/Interrupted；主操作连接/断开；已连接时显示覆盖地址；当前出口）、**后台状态**（诚实说明："System may pause long low-traffic background tasks; reconnect if interrupted"（系统可能暂停长时间低流量的后台任务；如中断请重新连接）——不做虚假保活）、**诊断**（延迟、最后采样、VPN 引擎版本、复制诊断）。

- 连接：需要时请求 OS VPN 权限；为两阶段加入显示带耗时的步骤标签："Preparing profile"（准备配置）（从公共门户通过受保护的物理网络 socket 获取加入配置）、"Starting tunnel"（启动隧道）（VPN 启动并向 Headscale 注册）、"Waiting for final profile"（等待最终配置）（用持久令牌轮询，退避最多 60 秒）、"Applying profile"（应用配置）（校验阶段特定的实际 Headscale 分配 IPv4/IPv6 地址/路由并原子切换）、"Checking connection"（检查连接）。每步 30 秒超时（最终配置轮询使用其 60 秒预算）并提供 Retry/Details。加入配置消耗后的重试继续用持久令牌轮询，绝不要求用户重新导入引导包；如果尝试用已消耗的引导包重新导入，显示 "Bundle already used — ask the operator for a new bundle"（`409 bootstrap_consumed`）。断开立即执行，仅当有活动的远程/文件会话正在使用网络时才确认。
- **出口待定/仅覆盖网络：** 最终配置可能携带 `egress_available:false`，而出口设置仍在完成（干净启动时属正常，不是错误）。连接显示 "Connected · Overlay only"，无出口，也无虚假端点/占位符；流量/用量中依赖出口的值显示为不可用，而不是零。页面继续轮询/刷新配置（感知 ETag；在 `subscription_rev` 变化后或立即刷新时刷新），校验更新后的最终配置带 `egress_available:true` 和出口出站，原子应用，然后显示出口可用——无需重新连接提示或第二个节点身份。如果设置持续待定，显示诚实的待定状态并保持 Retry/Refresh 可用；绝不声称出口已连接。
- 设备禁用：如果订阅返回 `404`，显示 "This device is disabled" 并停止自动重连/轮询。运维者启用后，客户端必须导入新的 `reauth` 引导包才能恢复（设备在禁用期间已停止轮询；启用的 `proxy_only` 和有效覆盖网络设备同样适用）。如果启用报告 `409 device_state_invalid` 且 `recovery:"reset-enrollment"`，网络节点/地址已失效：显示运维者必须在控制台使用 **Reset enrollment**（Fresh），随后导入新的 `enroll` 引导包，且旧引导包/`reauth` 无法恢复；绝不在禁用时提供不可能的 Enroll。绝不在任何地方显示令牌。
- 如果 VPN 权限对话框被拒绝：解释 + 在支持处提供 "Open settings"。
- 如果系统回收 VPN 进程：下次打开时显示 "Connection interrupted" 配 Reconnect；不静默循环自动重启（仅当用户先前启用自动重连时，最多 3 次自动尝试 / 5 分钟，带抖动）。
- 网络切换：显示细微的 "Reconnecting…" 状态；远程/文件状态最多保留 5 秒；重连后，在注入输入前要求 "Continue control"。

### 2.6 Fresh 会话与二次验证

- **Fresh** 指由密码 + TOTP 生成的会话，其 `fresh_until` 在未来（默认 300 秒；部署配置 60–900 秒）。仅可信设备会话永远不是 Fresh。普通操作——浏览、改名、偏好设置、撤销会话、重新检查——绝不提示。敏感操作需要 Fresh：创建/注册、禁用/启用、撤销、重置注册、轮换令牌、轮换凭据、注册目标、轮换主机密钥、签发证书、保存访问规则、注册/撤销可信密钥，以及签名/密钥管理操作。
- **触发：** 提交操作时；如果会话不是 Fresh，服务器返回 `403 fresh_login_required`（当会话报告 `fresh:false` 时 UI 也可预先询问，例如仅可信设备登录后）。表单草稿——已输入的确认文本、已编辑的权限规则、选择器选择、对话框状态——被保留并冻结在对话框之后；不丢弃任何内容，也不部分应用。
- **二次验证对话框：** 标题 "Verify it's you"（验证你的身份）；正文解释 "This action changes access. Enter your admin password and verification code (if configured) to continue."（此操作会更改访问权限。请输入管理密码和验证码（如已配置）以继续。）对于仅可信设备会话，追加 "You're signed in with a trusted device. This action needs your password and verification code."（你正在使用可信设备登录。此操作需要你的密码和验证码。）字段：管理密码（自动聚焦，显示/隐藏）和验证码（仅当服务器要求 TOTP 时显示；移动端数字键盘，`one-time-code` autocomplete）。主按钮 **Verify**，次按钮 **Cancel**；没有 "trust this device" 或 "remember" 选项。
- **提交：** 忙碌锁定字段/按钮并显示 "Verifying…"；成功后关闭对话框，更新 `fresh_until`（保留会话 id/cookie，无导航或页面重载），并用保留的载荷恰好重试原操作一次。如果重试失败，常规操作错误出现在底层表单中，草稿保留。无效凭据或重放的 TOTP 返回 `403 step_up_failed`，在对话框内显示通用行内警报（"That password or verification code didn't work"（该密码或验证码不正确）），清空密码并将焦点返回密码框；限流返回 `429 rate_limited`，显示重试倒计时并禁用 Verify 直到重试时间；网络失败提供 Retry；`503 verifier_upgrade_failed` 在行内显示运维者操作消息，绝不回退到弱验证器。这些错误都不会清除会话/cookie/CSRF 依据、关闭对话框、跳转离开或丢失草稿或待处理操作；只有 `401 session_invalid`（会话确实无效/过期）关闭对话框、使会话过期并带通知返回登录。Cancel/Esc（非忙碌时）关闭对话框，不发送任何内容，不应用任何内容，草稿保持不变。一次只能打开一个二次验证对话框；焦点被捕获并恢复，有效时 Enter 提交。原生移动客户端使用相同的文案和字段，而非 OS 凭据面板。

## 3. 页面级交互

### 3.1 概览（设备岛屿）

- 首次访问：设备按服务器 `presentation.order` 和布局桶排列；枢纽是出口或控制节点；默认槽位避免标签碰撞。拖拽后出现 "Reset layout"，恢复默认位置（带 5 秒 toast + Undo）。
- 悬停/聚焦：节点卡片上浮 2 px / 显示焦点环；工具提示非必需；名称药丸始终可见。单击/轻触/Enter 选中：舞台缩放 1.0→1.18 并将枢纽向打开的检查器一侧偏移；除选中路径外连线淡出；流动粒子暂停。
- 选中详情卡片/面板：状态药丸、设备名称（显示标题）、型号/OS + 覆盖地址（复制按钮）、实时速率、连接信息（直连/中继/最后在线）、此源的权限摘要，操作：**Remote desktop**、**Files**、**Copy address**，以及溢出（在设备页面改名、设置出口）。离线、仅代理、未授权或数据过期时操作禁用并给出一行原因。
- 分页：当对等端超过容量（桌面默认 6 + 枢纽，移动 4–5 + 枢纽），舞台底部附近出现翻页箭头 + 圆点；面板打开时分页保持；增删设备重置到有效页并钳制焦点。
- 过期/离线：实时药丸切换为 "Data stale"；连线停止流动；离线节点使用弱化样式 + Offline 标签；轮询错误保留最后布局并显示带 Retry 的横幅。
- 单击空白 / Esc / Back：返回概览，关闭详情层，焦点恢复到原节点。在远程/文件浮层中，Esc 行为由浮层负责。
- 性能与减少动效按 06 §8.5。

### 3.2 设备

- 页眉：搜索字段（名称、标题、地址、平台）、状态筛选分段控件（全部 / 在线 / 仅代理 / 离线；计数）、主操作 "Add device"（expanded）或图标按钮（compact）。
- 列表除条件划分外不分组；行显示字形、标题/名称、平台 · 地址、速率、状态、溢出菜单。排序遵循服务器显示顺序然后名称。
- 行点击打开与概览相同的设备详情层。行内操作（桌面悬停/聚焦）：详情箭头；溢出菜单含 Copy address、Rename、Set egress（可管理时）、Revoke device。
- **搜索：** 对已加载清单即时客户端筛选（防抖 120 ms）；匹配本地化显示标题、设备名、地址、平台；空结果包含 Clear search；打开/关闭详情时保留搜索文本；深链 `?q=` 可恢复。
- **改名：** 行内对话框编辑显示标题（去除首尾空白后 1–48 个可打印 Unicode 字符；不可变设备标识符 `name` 为 2–32 个小写 slug 字符，仅在创建时设置），禁止控制字符；保存显示忙碌状态；服务器冲突时刷新列表并保留草稿供更正；成功后 toast + 各处更新标题，无需整页刷新。
- **设置出口：** 菜单含 Hysteria 2 / Mesh SOCKS5（仅当服务器表示 `can_change_egress`）；立即保存并显示乐观指示，然后服务器确认；离线或无权限时禁用并解释。
- **撤销：** 确认对话框说明立即失去网络、远程、文件、会话和可信密钥；要求输入准确的设备名称（区分大小写），匹配前确认按钮禁用；需要 Fresh，因此非 Fresh 会话打开二次验证对话框时不丢失已输入名称。服务器忙碌锁定对话框；成功后关闭对话框，从列表/岛屿移除设备，焦点恢复到下一行或 Add 按钮，显示 toast。错误保持对话框打开并给出行内解释。
- **活动：** 列表下方（桌面）或列表底部（移动）的紧凑最近设备事件区块（改名、出口、撤销、注册）；为空时隐藏；通过 "Load more" 分页；无无限滚动陷阱。
- **添加设备：** 面板/对话框含字段 Name、Kind（Phone/Tablet/Computer/Server/Proxy only）、Display title、Platform；创建后显示一次性引导包页面，含紧凑定位器（可复制深链）、仅编码该定位器的注册专用二维码（绝不含引导包/令牌/成员密钥）、复制/保存完整引导包 JSON（≤8 KiB）和过期倒计时；选项 "Copy locator"、"Copy bundle JSON"、"Show QR"（仅注册）、"Done"。控制台关闭后绝不再显示该引导包；保存的定位器可重新获取同一已签发引导包的字节/指纹，直到被消耗/过期/被取代/擦除，而消耗仍是在首次 `/sub` 时一次性完成，查询绝不消耗或延长它；终态（或任何不可服务状态）后，查询显示相同的中性指引 "Bundle unavailable — it may have expired, been used, or been replaced. Ask the operator for a new bundle."，不透露是哪种状态或任何设备状态。警告说明定位器/二维码/引导包是凭据，应在本地传输。
- 加载状态：首次加载 5 行骨架；刷新只在页眉按钮中显示小 spinner，绝不闪烁行；清单超过新鲜度上限时显示过期横幅。

### 3.3 流量

- 页眉：标题 "Traffic"；实时指标行（下载、上传、延迟（如有）、设备数/在线）作为四张指标卡；范围分段控件（5 分钟 / 24 小时 / 7 天 / 30 天）与图表页眉对齐；源筛选（All / HY2 / SOCKS5）在启用出口时作为细微菜单。
- 实时状态：数值以 2 秒节奏就地更新，使用等宽数字；过期时显示 warn 药丸 "Data stale · last update {time}" 并弱化保留最后数值；SSE 重连时显示非阻塞的 "Reconnecting live updates…" 芯片；失败后回退到轮询并显示可见的 "Live updates paused · retrying"（不静默）。
- 图表：按 06 §8.8 的面积/折线；指针/触控悬停显示十字线工具提示，含准确时间、下载、上传，缺口显示 "No sample"；键盘用户可 Tab 到图表并使用方向键；"Show data table" 切换暴露采样点的可访问表格。范围切换时在图表内显示骨架覆盖层，同时加载历史（保持当前范围可见直到新数据到达，然后切换；绝不闪现 "No traffic"）。
- 图表下方：expanded 双栏 / compact 堆叠区块：
  - **设备用量：** 行含设备字形/名称、总量（上传/下载）、份额计量条；点击打开设备详情；无采样时的空状态。
  - **配额周期**（配置时）：用量/配额进度，带源接口标签（"Interface counters · {cycle start}"）和过期指示；标签可配置，绝不硬编码日期/配额。UI 不使用 "billing" 术语（1.x 没有计费）。
- 缺口：折线段断开，表格行 "No sample"，工具提示缺口标签；绝不绘制为零。范围摘要仅针对观测数据给出总量，不完整时注明覆盖窗口。
- 标签页/应用隐藏或路由未挂载时暂停轮询/SSE；恢复时全新获取并带 Last-Event-ID；路由切换取消进行中的请求。

### 3.4 安全

子区块在桌面为三张分组卡片（页眉锚点链接），compact 为可滚动分段子导航或堆叠区块：

1. **登录会话：** 会话列表（当前设备高亮；设备名、源地址、认证方式、创建时间、最后使用时间）。操作：对其他会话 "Sign out"、"Sign out other sessions"；当前会话登出在账户菜单。撤销时仅该行在进行中禁用；成功后移除/标记该行并通过 live region 宣告；错误保留该行并带行内重试。
2. **可信设备：** 密钥列表含标签、类型、创建时间、最后使用时间；撤销密钥打开确认，说明由该密钥签名的会话立即结束。空状态解释如何从另一次登录添加。
3. **权限：** 源选择器列出每个 `kind ∈ {client,target}` 的活动设备（包括受管计算机）；目标选择器列出每个有 `targets` 行且 `kind ∈ {client,target}` 的活动设备。双角色计算机出现在两个列表中，但设备绝不会被提供为自身目标（无自配对），且 `infrastructure`/`proxy_only` 设备绝不出现在任一选择器中。规则编辑器有三个控件：远程桌面（Disabled / View only / Can control）、文件权限（Disabled / Read only / Read and write）、剪贴板共享（开关；仅当 remote = Can control 时可用，否则强制 false 并附辅助文本）。草稿状态是本地：更改源/目标/层级会设置 `dirty`；选择器在 dirty 时锁定以防意外跨目标保存；**Save permissions** 仅在 dirty 且 CSRF/会话有效时启用；**Discard** 恢复已保存规则。保存需要 Fresh：`403 fresh_login_required` 时在未改动的草稿上打开二次验证对话框，成功后重试保存一次。保存返回新矩阵；如果 `policy_revision` 冲突（409），显示冲突横幅，重新加载矩阵，保留草稿，请用户复核并再次保存。远程为禁用/仅查看时，剪贴板开关不是第四个独立授权。
   - **个人设备快捷设置。** 选中来源和目标后，提供“允许我操作这台电脑”快捷填充，同时选中远控、文本剪贴板和文件读写。保存前完整显示方向、目标和三项开关，允许单独改为只看、只读或关闭。点击快捷设置只改草稿。沿用一次保存和已有 Fresh 窗口，不新增角色、逐文件审批或每次连接时的主机确认。反向访问是独立规则。受管根目录、系统 VPN 授权和锁屏限制仍然生效。
   - 键盘：选择器为带 typeahead 的完整组合框；单选组使用方向键；开关用空格切换；Save/Discard 按顺序可达；仅在服务器成功后焦点移动到已保存确认。
   - 权限更改不使用乐观 UI；需要显式保存/确认。

### 3.5 设备管理（添加、注册、主机）

- 添加设备对话框字段实时校验；服务器错误行内映射（名称被占用、Headscale 不可用、操作不再匹配状态时 `409 device_state_invalid`）。设备可创建为源（`client`）、受管主机（`target`）或双角色计算机；添加设备、注册和所有生命周期操作都需要 Fresh，并通过二次验证对话框（§2.6），草稿保留。成功后出现一次性引导包页面，含注册专用二维码（仅定位器；绝不含引导包/令牌/成员密钥）、可复制定位器、复制/保存引导包 JSON、一次性警告和过期倒计时；关闭它需要确认 "You won't see this bundle again"（你不会再看到此引导包）。控制台之后不会再次显示它；保存的定位器可重新获取同一已签发引导包直到被消耗或过期（绝不消耗它；查询返回相同字节/指纹，终态后统一 404 中性指引），且令牌绝不显示在日志、诊断或设备行中。
- **引导包生命周期 UX：** 首次配置获取自动消耗 pending 引导包；之前的定位器查询获取绝不消耗或激活它，只有重新确认后的显式获取才会重试。如果服务器返回 `409 bootstrap_consumed`，引导/引导包页面显示 "Bundle already used — ask the operator to issue a new bundle" 并停止；过期或未使用的引导包以相同下一步校验失败，公共查询 404 显示 "Bundle unavailable — it may have expired, been used, or been replaced. Ask the operator for a new bundle." 而不区分状态；查询失败绝不清理或更改现有注册。控制台的设备操作是：
  - **Enroll**（Fresh；仅 `pending`；签发一次性 `enroll` 引导包，注册二维码编码紧凑定位器，或定位器/完整 JSON 复制，并进入正常 join→final 引导流程）；
  - **Rotate token**（Fresh；活动设备；立即撤销旧令牌并返回通过定位器/深链或完整 JSON 复制交付的一次性 `reauth` 引导包（无二维码）；禁用期间引导包无法被消耗直到启用，因此 UI 先引导 Enable/Reset enrollment，并在成功启用后提供 "Create reauthorization bundle"）；
  - **Rotate credential**（Fresh；活动设备；仅返回元数据——无引导包、无二维码、无令牌；设备在下次同步时用现有令牌刷新配置，控制台显示 "Credential rotated — device will refresh on next sync"）；
  - **Disable**（Fresh；确认说明立即失去网络、远程、文件和会话；设备的订阅返回 `404`，因此停止轮询；Headscale 节点/令牌/密钥保留）；
  - **Enable**（Fresh；允许用于无 Headscale 节点的禁用 `proxy_only` 设备，以及 Headscale 节点和采纳地址仍有效的禁用覆盖网络设备；两者都回到 `active`，但由于客户端在 `404` 时停止轮询，控制台显示成功通知和 **Create reauthorization bundle**（Fresh `rotate-token`），生成客户端所需的一次性 `reauth` 引导包）。对于节点/地址缺失或无效的禁用覆盖网络设备，服务器返回 `409 device_state_invalid` 且 `recovery:"reset-enrollment"`；对话框/横幅显示 **Reset enrollment**（Fresh），绝不提供不可能的 Enroll；
  - **Reset enrollment**（Fresh；仅允许从 Headscale 节点/地址无效/缺失的 `disabled` 覆盖网络设备，绝非 `proxy_only`，绝非 `revoked`；破坏性确认说明它撤销令牌/凭据/密钥/证书/授权/会话，清除固定地址，并将同一设备 id/名称返回 `pending`；仅返回元数据，无引导包）。成功后设备为 `pending`，常规 **Enroll** 操作（Fresh）签发新的一次性 `enroll` 引导包；客户端以破坏性确认导入并运行正常引导（旧凭据或引导包永远无法恢复已重置设备）；
  - **Revoke**（Fresh，输入名称确认，§3.2；`revoked` 为终态——不提供 Enable/Enroll/Reset enrollment；只能创建新设备）。

没有任何操作会显示订阅令牌。如果为 Enable 完成了 Fresh 二次验证，而响应是 `409 device_state_invalid` 且 `recovery:"reset-enrollment"`，对话框保留 Fresh 状态并切换到 Reset enrollment 确认，不丢失二次验证；如果选择 Reset enrollment 时会话不是 Fresh，§2.6 二次验证对话框在 Reset 确认之上打开并保留它。二次验证失败留在该对话框内行内显示（§2.6）；Reset enrollment 流程仅在二次验证成功后继续，且绝不会静默用重置替代不可能的 Enroll。

| 设备状态 | 提供的生命周期操作 | 备注 |
|---|---|---|
| `pending` | Enroll（Fresh）、Revoke | Enroll 返回一次性引导包；重新注册时现有引导包被取代 |
| `active` | Disable、Rotate token、Rotate credential、Revoke | 无 Enable/Reset enrollment；下方列出的主机操作是独立的 |
| `disabled`（`proxy_only` 或有效覆盖网络节点） | Enable（Fresh）、Revoke | Enable 后：Create reauthorization bundle（Fresh Rotate token）→ 一次性 reauth 引导包；绝不 Enroll |
| `disabled`（覆盖网络节点/地址缺失或无效） | Reset enrollment（Fresh）、Revoke；可尝试 Enable 并返回 `409 device_state_invalid` 恢复 | 禁用时绝不显示 Enroll；Reset → 相同 id/名称变 pending → Enroll → 新注册引导包 |
| `revoked` | 无 | 终态；为新身份创建新设备 |

- 主机注册使用受管主机（Windows 或 Linux，覆盖网络 `:22380`；原始 VNC 保持仅回环）上的共享主机代理和控制台操作 "Enroll managed host"，该操作对 `kind ∈ {client,target}` 的活动设备可用（双角色桌面既可控制其他设备，也可作为主机）。对话框收集主机平台/传输和运维者带外核验的 SSH 主机密钥指纹（`SHA256:...`），显示以供确认，并调用 `enroll-target`（02 §7.2）——需要 Fresh。服务器固定指纹并返回已签名的目标证书，带单调整数 `revision` 和 32 位十六进制 `certificate_id`；UI 显示证书修订号（ID 仅作为标识符显示，绝不作为排序值）。轮换主机密钥使用类似的 `rotate-host-key` 操作和破坏性确认；它签发更高的证书修订号，撤销旧证书，并在策略租约界限内关闭受影响的会话。主机的密码票据/主机策略密钥通过引导包、已签名清单和主机策略密钥公告数组交付；UI 绝不索要主机的 SSH 私钥或 VNC 密码。

### 3.6 远程桌面（桌面端、HarmonyOS、Android）

进入与权限检查：

1. 从设备详情启动；客户端在任何连接 UI 之前检查已签名清单授权（`remote ∈ view, control`）、在线状态、目标证书（修订号严格新于该目标上次接受的修订号；`certificate_id` 是标识符，不是排序键）以及该证书携带的 SSH 主机密钥。桌面端 Rust 核心在目标的覆盖网络 `:22380` 上打开主机代理 `ownmesh-rfb` 通道，使用进程内 SSH 和由 Rust 终止的 VncAuth；这一传输变化不改变下面的用户流程。如果无效/过期，路由到刷新后的清单或解释为何禁用。
2. 会话以**仅查看**模式打开；必须显式取得控制权。桌面端点击视口捕获输入；移动端轻触 "Control"（或在允许时轻触视口）在清晰提示后取得控制。持久芯片显示 "View only" 或 "Controlling"。
3. 密码/凭据提示为原生/可信核心：如果存在与确切绑定（设备、账户、主机密钥、客户端密钥）匹配的已保存凭据且用户选择启用，自动尝试；认证失败时行内显示 "That desktop password didn't work" 并保留表单（绝不跳出会话）；保存仅在认证成功后存储。
4. 连接进度：全视口中性画布，带步骤文案（"Connecting to {name}…"，然后到首帧前 "Waiting for the desktop…"），提供 Cancel；首帧标记已连接并显示 HUD。这些连接/首帧标签是主机代理通道/VNC 路径唯一可见的变化；超时/错误显示居中卡片，带原因和 Retry / Back；Retry 使用相同的授权检查恢复（如清单过期则重新获取）。

会话内交互：

- **输入归属：** 桌面端仅在已连接、窗口聚焦、页面可见且捕获保持时捕获键盘/鼠标。右 Ctrl 释放捕获；点击视口重新取得；切换离开、最小化或打开其他应用会释放捕获并释放卡住的键/按钮。移动端控制模式按 09 移动文档发送触控/指针手势；系统返回先关闭顶部菜单，如果控制活动再打开 "End session?"。
- **工具栏/HUD：** 连接芯片（直连/中继、延迟，以及可用时的实际 FPS）、查看/控制切换（重连期间和授权为仅查看时禁用）、**更新节奏** 菜单（Auto / Smooth / Balanced / Low bandwidth）。1.x 不与任何支持的服务器协商或启用 RFB Continuous Updates，因此这些预设调节增量 `FramebufferUpdateRequest` 消息和指针合并：Smooth 请求 60 次更新/秒，Balanced 30 次/秒，Low bandwidth 15 次/秒（请求节奏）；Auto 通过延迟/队列滞回在预设间切换并显示档位。标签说明**请求节奏**并单独显示**实际 FPS**（例如 "Smooth · 60/s requested · 42 fps achieved"）；实际 FPS 可能更低，绝不保证。RFB 路径仅无损（无 Tight 质量/压缩或 JPEG/PNG 子编码）；分辨率和编码质量控制明确属于 1.0 之后。客户端始终使用固定的规范 RFB 像素格式（32-bpp、24 位深度、小端、真彩、RGB 位移 16/8/0、最大 255）作为协议基线，而非用户质量控制；上述节奏预设是唯一类似质量的控件，绝不改变分辨率、深度或编码保真度。此外：多显示器显示选择器、全屏、剪贴板菜单（已授权/控制时）、"End session"。HUD 在全屏下自动隐藏，可通过顶部边缘/指针或菜单访问。
- **剪贴板：** 仅当 `remote=control` 且 `clipboard=true`。从远程复制：显式 "Copy from remote" 操作或键盘快捷键；本地剪贴板更新后显示 toast "Copied from remote"；如果请求开始后本地剪贴板已更改，保留本地值并告知。粘贴到远程：显式工具栏操作或快捷键；大小限制 64 KiB UTF-8；超限显示行内错误，不静默截断。绝不在后台或仅查看会话中读取剪贴板。Rust 桥和主机代理 RFB 守卫都在服务器侧强制控制 + 剪贴板要求；剪贴板语义与之前客户端相同。
- **重连：** 在前台且之前已连接并有已存凭据时，传输意外中断后尝试重连一次（传输恢复后最多 2 秒）；重新获取清单，打开新的主机代理通道和策略租约，并暂停输入（需要 "Continue control"）。如果相关授权变更/被撤销或租约过期，以解释结束；无关的清单刷新不结束会话。显式认证拒绝仅在用户确认/选择时清除匹配的已存凭据。
- **结束：** End session 立即断开（键释放、剪贴板停止、通道和回环 WebSocket 桥关闭）。在有文件传输或重连待处理时离开远程表面会要求确认；否则 Back 结束会话并将焦点返回到启动按钮。表面隐藏时不做后台像素流。

### 3.7 文件工作区（桌面端、HarmonyOS、Android）

- **布局：** 桌面双栏（本地 | 远程，分隔线可在 30–70% 调整，默认 48/52）；compact 单栏堆叠导航和本地/远程分段切换；Android SAF 文件夹选择器，HarmonyOS 文档选择器。
- **首次使用：** 本地栏显示 "Choose a folder"（不隐式访问主目录）；原生选择器在根注册表中创建不透明本地根（`local_root_id`），而不是向 WebView/日志暴露路径。远程栏在通过主机代理 SFTP 通道连接后从目标的主目录/共享根开始。如果缺少文件权限，工作区显示只读解释，不连接写操作。
- **浏览：** 路径面包屑/可编辑路径；后退/向上导航；隐藏文件按策略拒绝，尝试时给出解释；按名称/大小/修改时间排序，目录优先；长列表虚拟化/窗口化；加载骨架行；空文件夹状态；行内错误带 Retry；权限拒绝显示确切操作。
- **选择：** 单击/轻触选择；Ctrl/Cmd 点击切换；Shift 点击范围；长按/Ctrl+A 全选；移动端选择栏显示计数 + 操作。目录不与文件一起多选，超出单选；在栏间拖拽（桌面）或 "Upload/Download" 按钮仅传输文件（1.x 不递归复制文件夹；尝试时解释）。
- **传输队列：** 桌面底部可折叠托盘，移动端推入面板/标签。每项：文件名、方向、进度条和百分比、已传/总量、速度、ETA、状态（Queued / Transferring / Paused / Verifying / Completed / Failed / Canceled / Needs reselect），以及操作 Pause/Resume/Cancel/Retry、Remove completed。页眉显示整体速率限制选择器（Unlimited / 256 KiB/s / 1 MiB/s / 4 MiB/s / 10 MiB/s）、Pause all/Resume all。最多同时进行一个活动上传和一个活动下载；额外的文件在 FIFO 队列中等待（深度上限 32）。速率限制仅适用于载荷流式传输；校验回读/哈希不限速。失败项不阻塞队列控件。上传通过主机 `ownmesh-transfer` 子系统驱动（`begin`/`resume`/`write`/`commit`/`abort`/`status`）：主机分配不透明 `transfer_id` 并将临时基本名保存在其受保护状态中；UI 绝不显示或询问任何部分/临时/回收站路径。字节数 > 0 时取消确认并发送主机 `abort(transfer_id)`，使主机移除其临时文件；本地下载暂存通过其加密定位器移除。`Verifying` 反映主机侧回读/SHA-256 和原子不覆盖提交（或下载的客户端本地校验）；百分比绝不回跳。
- **冲突：** 同名目标始终拒绝覆盖：提示 Rename / Skip / Cancel；Rename 校验非法字符和长度；服务器侧不覆盖仍是权威（绝不只信客户端检查）。如果目标在提交前出现，主机提交失败且不覆盖，项目留在队列中并显示 Rename / Skip / Cancel 冲突提示。
- **续传、主机过期与根重新选择：** 中断的传输仅在客户端解析本地根注册表、解密日志定位器并校验 `binding_hash`、源大小/mtime 和前缀摘要后才重启。日志元数据绝不以存储路径或文件名显示为位置。对于上传，续传仅通过主机 `status`/`resume` 在相同已认证主体/设备绑定和目的地/根下使用加密的主机 `transfer_id`/续传能力；主机观测到的已提交前缀/大小必须匹配。如果主机传输记录过期或缺失，或前缀/大小/mtime 不再匹配，显示 "Transfer session expired — Restart" 配 **Restart** 和 **Cancel**，并从零重启；恶意或不匹配的主机响应失败关闭，显示通用 "This transfer can't be resumed" 错误，绝不透露其他传输的标识符或临时路径。如果本地文件夹/URI 权限缺失或过期（或文件夹/文件被移动），项目进入 **Needs reselect** 并显示 "Choose the folder again" / "Choose the file again" 配 **Reselect** 和 **Cancel**；用户选择根之前，绝不显示日志元数据中的加密路径。选择后，仅当重新计算的绑定哈希和前缀摘要匹配且主机接受同主体传输时才继续续传；错误或不匹配的选择从零重启并给通知（不静默续传错误文件）。取消使项目在 `needs_reselect` 中保持暂停；移除它丢弃日志。成功后 UI 标注一次 "Resumed from {percent}%"；校验显示 "Verifying…" 且无百分比回跳。
- **孤儿清理：** 主机按策略使主机传输记录/临时文件过期并清理；客户端启动/清理仅检查日志引用的本地暂存定位器，绝不探测主机临时路径。如果定位器无法解析（缺少根/权限），孤儿被标记为稍后清理，非阻塞通知说明某些部分文件无法自动清理。不进行任意递归文件夹扫描，也不静默删除引擎暂存命名空间之外的用户数据。
- **文件操作：** New folder、Rename（F2/双击行内或提示）、Move、Copy（仅文件）、Trash（按 03 §7.1 移入主机管理的隐藏回收站）和 Restore；提示规则来自 06/05；逐项错误汇总（最多显示 3 个 + "and N more"）；传输运行时禁用活动远程编辑，本地栏仍可用。远程变更使用主机代理在现有授权和策略租约下的固定 `file-op` 操作；原始 SFTP 和固定 `file-op` 拒绝隐藏/临时/内部名称，且无法访问其他传输的临时或回收站元数据；不覆盖在服务器侧强制；内部临时/回收站路径绝不向用户显示。
- **后台/生命周期：** 在 Android/HarmonyOS 上，离开应用在当前块后暂停并保留队列状态；返回时显示 "Transfer paused while away" 和 Resume。桌面端会话打开期间在后台持续运行。网络断开暂停活动项目，呈现重连状态，仅在重新建立会话、授权验证通过且主机接受同主体 `status`/`resume` 绑定后恢复；过期的主机传输将项目切换到上面的 Restart 提示。

### 3.8 通知、确认与恢复

- 已完成操作的全局 toast；降级状态的持久行内通知（过期、实时更新暂停、需要重连、未签名版本、不安全开发模式）。
- 确认对话框仅用于破坏性或难以撤销的操作（撤销设备/密钥/会话、丢弃有改动的权限、取消活动传输、有未完成工作时结束会话、重新引导）。措辞遵循 05 §5.5。
- 错误就地恢复：保留用户输入，聚焦第一个无效字段，瞬态时提供 Retry，绝不倾倒原始异常/JSON 载荷，除 `401 session_invalid` 外绝不自动登出（此时保留安全返回路径）。
- 跨 Web 和原生表面使用的错误码处理：`fresh_login_required` 打开二次验证对话框（§2.6），绝不是通用 toast；二次验证 `step_up_failed`（403）和 `rate_limited`（429）留在该对话框内，绝不登出或丢弃草稿；`session_invalid`（401，来自任何端点）是唯一的全局过期路径；`bootstrap_consumed` 显示 "Bundle already used — ask the operator to issue a new bundle"；定位器/解析/旧式/引导包 schema/签名/过期/绑定失败（`bootstrap_invalid`，包括 "Fingerprint mismatch — do not continue"）以及获取网络/TLS/429/无效响应/超大失败加统一查询 404（`bootstrap_fetch_failed`）停止引导，不存储信任，并保持任何旧注册不变；瞬态获取失败提供 Retry（仅在重新确认后显式获取）/ Back，而统一查询 404 显示中性的 "Bundle unavailable — it may have expired, been used, or been replaced. Ask the operator for a new bundle." 指引和 Back，无设备状态或自动重试；超过 8 KiB 的手动粘贴/文件在解析前以 `bootstrap_invalid` 拒绝，绝不触发获取；`verifier_upgrade_failed` 显示登录/二次验证恢复消息，绝不回退到旧验证器；`maintenance_in_progress`（503）显示唯一本地化维护通知 "OwnMesh is briefly paused for maintenance. Try again in a moment." 配 Retry，保留草稿，绝不登出，且绝不渲染为通用错误；`restore_quarantined`（503）显示恢复隔离通知，保留引导/设备状态，不存储信任；`device_state_invalid` 刷新设备/引导状态，当存在 `recovery:"reset-enrollment"` 时为禁用覆盖网络设备显示 **Reset enrollment**（Fresh）——绝不在禁用设备上提供 Enroll；重置到达 pending 后，Enroll 签发新引导包。未知代码使用本地化通用消息，仅详情中带代码。
- 复制诊断操作在启动/登录错误、网络和关于中可用：包括应用版本、平台、控制源主机、最后同步时间、VPN 状态和最近的已脱敏错误码。必须排除令牌、cookie、剪贴板内容、设备/覆盖地址、设备名、远程桌面凭据、个人文件路径、内部临时/回收站路径、主机传输 ID、引导定位器/二维码/引导包 JSON/引导 ID 和本地根路径；用户如选择分享，可在应用中另行读取地址和名称。

### 3.9 恢复隔离与信任变更状态

- **控制台隔离横幅：** 当控制面处于恢复隔离（引导状态）时，每个控制台页面顶部显示持久、不可关闭的横幅："Restored instance in quarantine — devices, hosts, and access changes are blocked until the operator finishes server reconciliation."（已恢复的实例处于隔离中——在运维者完成服务器对账之前，设备、主机和访问变更均被阻止。）数据面、授权/权限、可信密钥、设备生命周期、出口以及签名/密钥管理操作被禁用并给出一行原因（登录、只读视图和诊断仍可用）。UI 绝不提供解除隔离或重试被阻止的变更；运维者在服务器上运行 `meshctl restore --quarantine`。对账并刷新后横幅清除；所有设备和主机需要新引导包/重新授权，会话被撤销，控制台引导重新注册。
- **客户端/主机失败关闭状态：** 如果客户端验证清单时遇到以下情况——未经来自既有合格签名者的已认证追赶载荷而引入未知权威密钥、未授权的密钥状态转换/歧义（equivocation）、`revision`/`sequence` 低于已持久化值，或来自服务器的隔离/引导状态——则失败关闭：不启动远程/文件，不使用未签名 `/devices`，活动会话结束，应用显示 "Server trust changed or the instance was restored — import a new bundle."（服务器信任已变更或实例已恢复——请导入新引导包。）唯一操作是导入引导包/重新引导；没有 "trust anyway"，没有自动采纳新密钥，没有从见证者签名推导信任，也不重置本地高水位标记。在支持的接续/追赶窗口内的常规权威密钥轮换是透明的，绝不提示；失败关闭/新引导包状态仅适用于信任无法在支持窗口内恢复的情况（离线超过接续或退役窗口、equivocation、回滚或恢复隔离）。主机策略和密码票据固定值的持久化/轮换保持在主机代理内部，绝不提示用户。

## 4. 状态覆盖矩阵

| 表面 | 加载 | 空 | 错误 | 过期/离线 | 部分/冲突 |
|---|---|---|---|---|---|
| 启动/会话 | 品牌化外壳 | 不适用 | 不可达卡片 + Retry + 诊断 | 不适用 | 仅 `401 session_invalid` → 带通知去登录；二次验证 `403 step_up_failed`/`429` 留在对话框 |
| 登录 | 按钮 spinner + 锁定字段 | 不适用 | 按原因行内警报；429 重试时间 | 网络错误单独区分 | 流程中途会话过期按操作处理 |
| 概览 | 舞台骨架（不跳动） | "Add your first device" | 横幅 + Retry；保留旧布局 | 警告药丸，流动冻结，离线样式 | 轮询失败保留数据；SSE 重连芯片 |
| 设备 | 5 行骨架 | 首次运行空状态带操作 | 行内横幅 + Retry | 过期横幅 | 改名冲突刷新；撤销部分由服务器处理；禁用无效节点恢复提供 Reset enrollment |
| 流量 | 按区块的图表/卡片骨架 | 无采样消息带解释 | 区块级 Retry；实时暂停芯片 | 警告药丸 + 图表缺口 | 范围切换保留先前数据直到加载，然后切换 |
| 安全 | 按卡片的行骨架 | 每卡片具体空文案 | 卡片级 Retry；保存错误行内；二次验证行内错误（`step_up_failed`/429） | 权限冲突（409）重新加载 + 保留草稿 | 会话撤销行状态；dirty 锁定选择器；非 Fresh 保存打开二次验证 |
| 设备详情 | 使用列表数据；无额外 spinner | 不适用 | 行内通知 | 禁用操作带原因 | 操作在服务器响应后更新；禁用/撤销操作可用性遵循 §3.5 |
| 网络/VPN（原生） | 两阶段步骤标签（join/final） | 无配置 → 导入引导包 | OS 拒绝解释 + 设置；禁用 404 指引；引擎错误码；配置校验失败 Retry/Details | 断开/过期配置横幅；最终配置未就绪 → Retry；出口待定 → 仅覆盖网络 | 中断 → Reconnect；配置/出口可用性刷新原子应用；引导包重放 → 运维者提供新引导包；无效节点启用 → Reset enrollment |
| 远程桌面 | 带步骤的连接覆盖层 + Cancel | 不适用 | 原因卡片 + Retry/Back | 重连芯片；仅查看直到 Continue | 授权变更结束会话；认证失败行内 |
| 文件工作区 | 栏骨架；连接状态 | 空文件夹 + 选择器 CTA | 按栏/操作的行内错误；主机传输过期/不匹配重启提示 | 重连横幅；传输暂停；孤儿清理通知 | 冲突提示；逐项失败；校验阶段；`needs_reselect` 在续传前提示重新选择；过期主机传输 → Restart |
| 引导 | 定位器复核 → 获取引导包 → 完整确认 → 校验中 → 应用（join/final）步骤 | 不适用 | 具体失败检查 + Back；`bootstrap_invalid`（schema/签名/绑定/指纹不匹配/旧式/>8 KiB）和 `bootstrap_fetch_failed`（网络/TLS/429/无效响应/超大、统一查询 404）不存储信任；统一 404 显示中性引导包不可用指引且无设备状态；`bootstrap_consumed` 指引；禁用 `/sub` 404 指引；阶段配置校验 Retry/Details；`maintenance_in_progress` 使用共享维护通知配 Retry | 可手动粘贴/文件导入引导包 ≤8 KiB（无获取）；过期/未使用引导包 → 请求新引导包；瞬态获取 Retry 仅在显式确认后；无自动重试循环 | 现有注册/重新引导需要破坏性确认 + 解锁，失败时保留旧信任直到新状态完全存储；pending 最终配置 → Retry（不重新消耗）；reset-enrollment → pending → 新注册引导包 |
| 可信设备/权限 | 骨架行 | 指导性空状态 | Retry / 行内保存错误 | 禁用操作带原因 | 达到上限/重复/409 行内处理 |
| 二次验证 | 对话框校验中 | 不适用 | 行内通用 `step_up_failed` / 限流倒计时 / `verifier_upgrade_failed` 恢复；仅 `401 session_invalid` 返回登录 | 网络错误带 Retry | cookie/CSRF/草稿 + 待处理操作冻结；取消不应用任何内容；原操作重试一次 |
| 恢复隔离 | 会话/引导检查 | 不适用 | 解释服务器恢复；Retry；信任转换/equivocation 失败关闭 | 不适用 | 持久横幅；数据面/授权/签名操作禁用直到运维者解除 |

规则：只要存在先前有效数据，刷新绝不清空屏幕；在本地显示进度（按钮 spinner、细微进度条）并保留内容直到替换数据到达。

## 5. 平台特定行为

### 5.1 Web 控制台

- 感知滚动位置的粘性导航；路由变化后焦点移动到 `<h1>`（屏幕阅读器宣告），对话框内标签切换时不移动。
- 页面可见性暂停 SSE/轮询，恢复时重新校验；后台标签返回时显示正确状态且不重播动画。
- 1.x 无 service worker/PWA；离线页面解释网络要求。
- 浏览器 200% 缩放和窄宽度保留所有操作；系统主题变化实时应用，除非用户选择了显式主题。

### 5.2 桌面应用（Windows/Linux）

- 窗口关闭行为固定：如果有远程桌面或文件传输活动，关闭要求确认并在确认后结束会话；否则在有托盘时窗口隐藏到托盘（一次性通知解释如何退出），无托盘时立即退出。托盘菜单：Open OwnMesh、Network service status、Quit；无 appindicator 的 Linux 没有托盘并遵循立即退出行为。
- 单实例：第二次启动聚焦现有窗口，而不是打开第二个进程。
- 原生对话框（文件/文件夹选择器、密码提示、敏感轮换确认）在指定处使用 OS 组件；其他所有 UI 为共享 Web UI。
- OS 睡眠/锁定：输入捕获释放，活动远程会话显示 "Paused while the computer was asleep" 并提供重连；在用户重新取得控制前不发送输入。
- 仅桌面路由（Remote、Files、Local network status）仅存在于 Tauri 构建目标中；如果 Web 构建以某种方式请求这些路由，必须失败关闭。

### 5.3 HarmonyOS 与 Android（共享交互，原生执行）

- 底部导航保留每个标签的滚动/返回栈；根标签上的系统返回遵循平台惯例（应用退到后台；概览上再按一次退出），绝不困住用户；面板/模态内的返回先关闭顶层。
- 设备详情为原生底部面板（平板：侧边检查器或分屏）；面板内容内部滚动，常见手机尺寸下无需滚动即可到达主操作。
- 大标题随滚动折叠；概览/设备/流量支持下拉刷新（原生刷新指示器），具有相同的过期/刷新语义。
- 网络页面使用原生开关/按钮，48 px 行高；连接确认遵循 OS VPN 提示，绝不使用自定义假提示。后台限制得到诚实解释。
- 触感反馈如 06；通过系统设置尊重减少动效/触感。
- 旋转/调整大小保留当前页面、打开的面板和滚动位置；远程桌面方向变化触发视口调整大小而不中断会话。
- HarmonyOS 桌面卡片/小组件不在 1.0 产品表面范围内，除非平台发行说明中明确列出；Android 主屏幕小组件不在 1.x 中。

## 6. 验收场景（可追溯 ID）

| ID | 场景 | 平台 | 关键断言 |
|---|---|---|---|
| UX-01 | 用密码 + TOTP 登录、信任设备、重新加载并用设备密钥登录 | Web/桌面端 | Cookie/CSRF 处理、设备密钥不可导出、焦点 + 错误状态；设备密钥会话不是 Fresh，敏感操作提示二次验证 |
| UX-02 | 扫描/打开定位器（含显式 Fetch bundle 确认）以及手动粘贴/文件导入有效/过期/被篡改/已消耗/重新认证引导包；比对完整指纹；取消与错误路径；已注册设备重新引导 | 桌面端/Harmony/Android | 定位器仅解析 scheme `ownmesh`、host `join`、路径 `/v1` 及有序的 `s`/`b`/`f`，规范百分号编码，≤512 字节，二维码中无引导包/令牌/成员密钥；确认前不获取；获取不带 cookie/令牌/请求体，校验 `portal_origin==s`、`bootstrap_id==b`、覆盖完整已签名字节重新计算的完整指纹==`f`、≤8 KiB；查询非消耗性且重复查询返回相同签名字节/指纹；手动 JSON ≤8 KiB 绝不获取；完整确认前无信任；无部分状态；带状态的权威密钥 + 32 位十六进制 `bootstrap_id` + 在所含 active/retiring 密钥下的签名均被校验；指纹不匹配/404/过期/超大稳定错误（`bootstrap_invalid`/`bootstrap_fetch_failed`）；统一 404 显示中性不可用/新引导包消息且无设备状态；瞬态获取 Retry 仅在显式重新确认后；schema/签名/用途失败具体明确；重放显示 "already used" + 新引导包；reauth 无成员密钥；破坏性重新引导仅在新状态存储后清除旧信任 |
| UX-03 | 岛屿选择、拖拽、重置、分页、键盘导航、过期冻结、减少动效 | Web/桌面端 | 流量 tick 时几何 API 零写入；焦点恢复；布局持久化 |
| UX-04 | 设备搜索/筛选；改名冲突；撤销输入名称确认；禁用原因 | 全部 | 空状态、冲突草稿、移除后焦点、i18n 长度 |
| UX-05 | 流量范围切换、缺口渲染、过期/SSE 重连、键盘图表 + 数据表 | Web/桌面端/移动 Web | 无 "No data" 闪烁；缺口不为零；可访问工具提示/表格 |
| UX-06 | 权限编辑 dirty/取消/冲突/保存；剪贴板耦合；双角色源/目标选择器 | 全部 | dirty 时选择器锁定；409 保留草稿；无乐观保存；双角色设备在两个列表；绝不提供自配对；Fresh 保存提示二次验证并保留草稿 |
| UX-07 | 远程查看 → 控制 → 释放 → 显式剪贴板 → 重连 → 会话中撤销 | 桌面端/Harmony/Android | 查看模式不发送输入；认证错误留在表单；打包的已修补 noVNC 发送规范固定 SetPixelFormat（位移 16/8/0）且仅使用允许列表中的编码（无 Continuous Updates/EnableContinuousUpdates），正确解码红/绿/蓝，请求节奏 60/30/15 且标注请求节奏与实际 FPS；剪贴板门控；授权变更结束会话 |
| UX-08 | 文件上传/下载队列、暂停/继续/取消、冲突重命名/跳过、限速、重连/重启后续传、后台暂停、主机传输过期、日志 `needs_reselect` | 桌面端/Harmony/Android | 主机分配 `transfer_id`/临时文件并执行回读 + 不覆盖提交；不覆盖；逐项错误；不显示内部临时/回收站路径；取消时 `abort`；过期主机传输提示 Restart；恶意/不匹配传输失败关闭；缺失根提示重新选择，仅匹配绑定/前缀才续传 |
| UX-09 | 引导 VPN 权限拒绝/允许、两阶段 join/final 重试与校验、引导包重放、禁用 404 + 启用/reauth 或 Reset enrollment、进程回收、网络切换、配置/出口更新、断开 | Harmony/Android（桌面端适用时） | 诚实状态；重连 ≤5 s；无虚假后台声明；join 仅链路/final 采纳 IPv4+IPv6 被校验；final 轮询用令牌重试（不重新消耗）；出口待定 final 显示仅覆盖网络，然后刷新为出口可用且无虚假出口；禁用需要 reauth 引导包或 reset-enrollment→pending→新注册引导包 |
| UX-10 | 320/390/768/840/1240 px、浅色/深色、200% 缩放/字体、英文/中文最长字符串 | Web/桌面端/移动端 | 无横向页面溢出，无主操作裁切，焦点可见 |
| UX-11 | 非 Fresh/可信设备会话上的敏感操作：二次验证、错误密码、错误/重放 TOTP、限流、然后成功、取消、重试一次；普通操作不提示；禁用无效节点上的 Reset enrollment | Web/桌面端/Harmony/Android | 403 `fresh_login_required` 打开对话框并保留草稿；错误凭据 `403 step_up_failed` 和限流 `429` 留在行内，保留会话/cookie/CSRF/草稿，绝不登出；仅 `401 session_invalid` 返回登录；需要密码 + TOTP；仅可信设备文案解释验证；无部分应用；取消不发送任何内容；重试一次；Reset enrollment 需要 Fresh 并在失败时保留对话框/草稿 |
| UX-12 | 引导包生命周期：pending 消耗、公共查询非消耗、重放 409、过期、终态擦除、reauth 导入、rotate-token、rotate-credential 仅元数据、禁用、仅代理/有效覆盖网络启用 → reauth 引导包、无效节点启用 `409 device_state_invalid` → Reset enrollment → pending → 新注册引导包、revoked 终态 | 桌面端/Harmony/Android + Web 控制台 | 仅在带头的首次 `/sub` 原子消耗（查询绝不消耗、绝不延长过期，并返回相同签名字节/指纹）；"bundle already used" + 新引导包；消耗/过期/取代/撤销/擦除或设备不可服务后统一查询 404 中性不可用指引，无设备状态；一次性页面之后无令牌；reauth 替换令牌而不重新注册；禁用停止轮询；启用需要 reauth 引导包；绝不在禁用设备提供 Enroll；Reset enrollment（仅禁用覆盖网络无效节点）清除凭据/密钥/证书/授权/地址并将相同 id/名称返回 pending，然后 Enroll 产生新的一次性引导包；revoked 不提供生命周期恢复 |
| UX-16 | 紧凑定位器和公共引导查询安全：格式错误/重复/未知查询/重排参数/旧式链接/超大 URL；s/b/f 不匹配；指纹不匹配；查询统一 404/过期/已消耗/被取代/已擦除/已撤销/已禁用；网络/TLS/429/超大；跨重启/权威轮换的重复查询；手动 JSON 粘贴/文件 8 KiB；重新引导破坏性流程 | 桌面端/Harmony/Android（解析器在 Go/TS/Kotlin 中共享） | 单个 Q/H 二维码仅编码 ≤512 字节定位器；二维码中无引导包/令牌/成员密钥；在显式 "Fetch bundle" 前无网络；获取 GET 无 cookie/令牌/请求体/重定向/代理，通过受保护的物理 socket；重复查询返回相同签名字节/完整指纹且绝不消耗/延长；404 显示一条中性不可用/新引导包消息且无设备状态 oracle；瞬态失败 Retry 仅在显式重新确认后；任何不匹配/错误不存储信任并保持现有注册不变；手动 JSON 绝不获取且 >8 KiB 被拒绝；存储前完整确认；旧式定位器被拒绝；admin/internal/ops/egress 绝不提供查询 |
| UX-13 | 重启后日志重新选择、权限丢失、错误文件夹/文件、绑定/前缀不匹配、主机传输过期/不匹配、孤儿清理 | 桌面端（移动端可运行时） | 路径和临时标识符绝不从日志元数据/UI 显示；主机 `resume`/`status` 仅同主体；过期/不匹配主机传输显示 Restart 并从零重启；恶意响应通用失败关闭；`needs_reselect` 提示；仅匹配绑定/前缀才续传；有界清理通知 |
| UX-14 | 双角色权限和主机注册：同一计算机在源 + 目标列表、阻止自配对、排除 infrastructure/proxy-only、在 client/target 上 enroll-target、证书修订号 + `certificate_id`、轮换 | Web/桌面端（Windows/Linux 上的主机代理） | 绝不自我配对；合格双角色设备在两个选择器中；活动 client/target 可注册；轮换签发更高修订号；ID 显示为十六进制标识符而非顺序 |
| UX-15 | 恢复隔离横幅和被阻止的操作；客户端/主机在未知密钥/反向状态转换/equivocation/较低修订号时失败关闭；运维者对账后重新注册 | Web 控制台 + 桌面端 | 横幅持久/不可关闭；数据面/授权/签名操作禁用并给原因；客户端显示失败关闭并要求新引导包；接续/追赶支持窗口内的常规轮换自动恢复而不提示或需要引导包；无首次使用信任；见证者签名绝不扩大信任；高水位标记不重置 |

自动化映射和 CI 层次在 `12-quality-testing-release.md` 中定义；视觉令牌/组件按 `06-design-system.md` 测试。
