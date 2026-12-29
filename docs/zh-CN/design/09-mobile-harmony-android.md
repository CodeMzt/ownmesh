# 09 · 移动客户端：HarmonyOS 与 Android

状态：评审草案 · 负责人：移动端架构 · 依赖：`00-product-scope.md`、`01-system-architecture.md`、`02-control-plane-data-api.md`、`03-network-tunnels-traffic.md`、`04-security-trust-model.md`、`07-ux-and-interaction.md`、`11-performance-engineering.md`、`12-quality-testing-release.md`、`13-open-source-governance.md` · 适用版本：OwnMesh 1.x

本文档规定两个原生移动客户端：现有的 HarmonyOS 应用（经重组与通用化）与新的 Android 应用。它定义两者共享的边界、信任与协议规则、平台架构、交付里程碑、测试与性能测量参考。规范性关键词 MUST、SHOULD 与 MAY 遵循 RFC 2119。本文档与 `01-system-architecture.md` 不一致时，以 `01` 为准；API、信任与表格细节遵循 FastAPI 导出的 OpenAPI v1 契约、`04-security-trust-model.md` 与 `contracts/`。数值性能预算及其 Track/Gate 分类仅由 `11-performance-engineering.md` 规定；本文档定义移动端指标的测量方式。两个客户端均采用 GPL-3.0-or-later。UI 字符串目录与面向用户的文档在同一 PR 中双语更新；设计文档与 ADR 在 10 个工作日内保留简体中文镜像，1.0 发布时交付完整的英文/简体中文成对文档（`13-open-source-governance.md` §4）。

## 目录

1. [范围与共享移动原则](#1-范围与共享移动原则)
2. [共享契约、remote-go 与信任验证](#2-共享契约remote-go-与信任验证)
3. [HarmonyOS 目标架构](#3-harmonyos-目标架构)
4. [Android 目标架构](#4-android-目标架构)
5. [使用 libbox 与 VpnService 的 Android 网络](#5-使用-libbox-与-vpnservice-的-android-网络)
6. [Android 远程桌面、文件与密钥](#6-android-远程桌面文件与密钥)
7. [Android 里程碑与验收](#7-android-里程碑与验收)
8. [i18n、设计令牌、测试、CI 与性能](#8-i18n设计令牌测试ci-与性能)
9. [风险与待决事项](#9-风险与待决事项)

## 1. 范围与共享移动原则

两个应用都是同一自托管实例的第一方客户端。管理流量使用控制面 API v1，经组网隧道通过 HTTPS 访问仅组网的管理源 `admin.<domain>`；公共门户只能通过受保护的物理网络套接字访问。桌面像素、输入、剪贴板文本与文件字节通过组网 SSH（`:22380`）直接发往受管主机上共享的 `host-agent`，其允许列表内的通道包括强制执行策略的 RFB 中继。控制面 MUST NOT 代理远程像素或文件字节，移动客户端 MUST NOT 暴露任意主机/端口或 shell 访问。

共享原则：

- **原生 UI，原生生命周期。** HarmonyOS 使用 ArkTS/ArkUI，配合 HUKS、Asset Store 与 `VpnExtensionAbility`；Android 使用 Kotlin、Jetpack Compose、Android Keystore、`VpnService` 与 SAF。两个客户端均不为主要流程嵌入 WebView；WebView MAY 仅用于渲染随包附带的许可证文本。
- **同一引擎，同一契约。** 协议逻辑位于 `packages/remote-go`；API 形状、常量、黄金向量、设计令牌与术语位于 `contracts/`。UI 组件、导航、视图模型、生命周期、VPN 底层适配、安全存储与系统集成绝不共享。
- **运行时配置，绝不编译身份标识。** 引导包（04 §4.1、`contracts/bootstrap`）在注册引导时提供部署的 `origin`（仅组网管理源）、`subscription_url`/`token`（公共门户）、条件字段 `headscale_url`（组网设备）、目标权威 `authority_keys`（带状态字段的密钥对象）、`bootstrap_id`（32 个小写十六进制字符）以及已签名的 `dns_rules`。交付方式有两种：一是紧凑定位符 `ownmesh://join/v1?s=<percent-encoded canonical portal_origin>&b=<bootstrap_id>&f=<full 64-lowercase-hex bundle fingerprint>`（≤512 字节，仅按序包含 `s`/`b`/`f`，仅用于注册，使用单个 Q/H 级二维码，绝不包含引导包/令牌/成员密钥），用户显式确认后，在 `mesh.<domain>` 上通过公共且不消耗引导包的 `GET /api/v1/bootstrap/{bootstrap_id}` 解析；二是完整的引导包 JSON 粘贴/文件导入（≤8 KiB，不发起获取）。完整的签名引导包 JSON 在任何地方都 ≤8 KiB。客户端 MUST NOT 编译针对特定部署的控制域名、订阅 URL 模式、节点/出站名称、组网前缀、DNS 地址、TUN 地址、设备名称或信任锚。仅允许为开发夹具和品牌信息进行构建时注入。
- **服务器分配地址与两阶段注册引导。** OwnMesh 从不预分配组网地址。Headscale 从已配置的前缀中分配节点 IPv4/IPv6（IPv4 为 `100.64.0.0/10`；IPv6 为 `fd7a:115c:a1e0::/48` 内的 `/48–/64`）；控制面采纳并校验这些地址，客户端使用经验证的 final 配置中已采纳的地址，并根据签名清单显示这些地址。组网设备使用从公共门户获取的 join 配置完成注册：通过 VPN 向 Headscale 注册，轮询 final 配置（目标 ≤60 秒），验证后使用同一持久 Tailscale 状态目录和节点身份原子切换；`proxy_only` 设备在一个阶段内收到 final 订阅。当出口处于 `pending` 时，final 配置携带 `egress_available:false` 并省略出口出站/SOCKS 端点（仅组网）；客户端接受该配置，并在出口变为活动状态时刷新/重新连接。引导过程不存在循环依赖：管理源、DNS 规则与内部端点只有在组网隧道建立后才能访问。
- **失败关闭，本地解释。** 当授权、新鲜度或信任存在不确定性时，停止输入/流程，显示具体且可操作的状态，绝不提供“仍然信任”。
- **不编造数据，不制造流量。** 缺失的采样保持为缺口；过期快照标注其时间戳；客户端不 ping 控制面，不生成探测流量，也不上传遥测数据。
- **最小权限与显式用户操作。** 仅请求功能实际使用的权限；剪贴板和输入需要用户显式发起，并具备有效的 `control` 权限。

### 1.1 共享与平台自有的边界

```mermaid
flowchart LR
    subgraph Shared["本仓库共享"]
        RG["packages/remote-go<br/>SSH, RFB, SFTP, clipboard, rotate, transport"]
        CT["contracts/<br/>OpenAPI, protocol schemas, vectors, tokens, i18n"]
        GEN["生成器<br/>tokens, catalogs, API models"]
    end
    subgraph Harmony["HarmonyOS"]
        HA["ArkTS + ArkUI V2<br/>HUKS, Asset Store, RCP"]
        HB["C++ NAPI shim"] --> RG
        HV["VpnExtensionAbility<br/>singbox_harmony"]
        HA --> HB
        HA -->|"启动/停止 Want"| HV
    end
    subgraph Android["Android"]
        AA["Kotlin + Compose<br/>Keystore, DataStore"]
        AB["C++ JNI shim"] --> RG
        AV["VpnService in :vpn<br/>libbox built from pinned sing-box source"]
        AA --> AB
        AA -->|"绑定 + 快照"| AV
    end
    CT --> GEN
    GEN --> HA
    GEN --> AA
    CT --> RG
```

| 关注点 | 共享 | HarmonyOS | Android | 不共享 |
|---|---|---|---|---|
| 远程/文件引擎 | `packages/remote-go`（SSH、RFB、SFTP、剪贴板、rotate） | NAPI shim、`XComponent`/PixelMap 输出端 | JNI shim、`SurfaceView`/Bitmap 输出端 | UI 视图模型、线程编排 |
| API 与错误 | OpenAPI、生成的模型、problem-details 错误码 | ArkTS 模型 + RCP 客户端 | Kotlin 模型 + HTTP 客户端 | 会话存储（两端均仅存内存） |
| 设计令牌 | `contracts/design/tokens.json` + 生成器 | `color.json`/TS 令牌、ArkUI 样式 | Kotlin 令牌对象、Compose 主题 | 组件实现 |
| i18n | 共享的键目录与术语表 | Element 字符串资源 | `strings.xml` 资源 | 布局、复数包装、语言环境 UI |
| 生命周期 | 本文档中的状态机规则 | 扩展进程、UIAbility、dataTransfer 任务 | `:vpn` 进程、前台服务（FGS）、Doze、始终开启 | 调度实现 |
| VPN 内核 | 配置/配置校验规则 | `singbox_harmony` + 组网 + HUKS 密钥 | 由固定 sing-box 源码构建的 `libbox` AAR + VpnService + Keystore | 内核加载、TUN 创建 |
| 存储与选择器 | 绑定规则（例如桌面密码四元组） | HUKS、Asset Store、系统选择器 | Keystore、EncryptedFile、SAF、分享 Intent | 所有平台代码 |

### 1.2 离线、后台与流量纪律

- **新鲜度。** 当超过 8 秒没有收到有效采样时，服务器将实时快照标记为过期（`02` 中的 `egress.stale_after_s`）；客户端 MUST 遵守该标志。此外，客户端会在两个预期周期后将缓存副本老化过期，并且绝不在超过 10 秒后仍将缓存状态视为新鲜（5 秒轮询节奏在两个周期后过期；使用 SSE 时，在两个节拍丢失后过期）。清单每 15 秒刷新一次，45 秒后变为过期（`02` 中的 `mesh.inventory_refresh_s`/`mesh.inventory_stale_s`）；每个缓存快照都携带 `fetched_at`。过期数据 MUST 连同其时间戳一起显示，绝不显示为实时数据。需要实时状态的操作在数据过期或离线时禁用。
- **离线体验。** 区分“无网络”“TLS 或签名验证失败”“会话已过期”与“控制面不可用”。已缓存的签名清单 MAY 在过期前继续显示。签名、过期、主体、回滚或撤销校验失败时，清除相关缓存并失败关闭；恢复需要一份新的经验证清单。信任锚或引导包令牌失败需要重新进行注册引导（或在已禁用设备重新启用后导入新的 `reauth` 引导包；如果已禁用的组网设备其 Headscale 节点/地址无效，则需要运维者执行 Fresh 的 `reset-enrollment` 使其回到 `pending`，随后使用新的 `enroll` 引导包——绝不使用不可能成功的 `enable`/`enroll`）。这些失败绝不从宽处理。
- **后台。** 只有 VPN 扩展/服务可以继续运行。UI 离开前台时，暂停轮询、SSE、设备岛屿流动画和远程渲染；释放远程输入（所有按住的键/按钮都会收到抬起事件），恢复控制需要用户重新显式点击。Android 没有第二个前台服务：进入后台的文件传输在当前分块完成后暂停，返回前台或用户显式操作后继续。HarmonyOS 仅通过平台认可的 dataTransfer 持续任务继续传输；否则传输以可恢复的方式暂停。
- **不制造流量。** 除活跃的前台工作（定时订阅刷新以及前台/网络变化时的检查）或用户显式刷新外，客户端 MUST NOT 向控制面发送保活、DNS 探测、分析数据、崩溃上传或订阅刷新。Sing-box 的协议保活仅来自渲染后的配置。后台订阅刷新默认关闭。缺口为 null，绝不为零。
- **时钟合理性。** 检查来自控制面的时间戳的单调性与偏差；时间在未来的采样会被拒绝，而不是截断到当前时间。设备时钟误差较大时在设置中给出提示，而不是静默接受。

### 1.3 安全存储与权限模型

| 机密/状态 | HarmonyOS | Android | 绑定与生命周期规则 |
|---|---|---|---|
| 配对（管理）密钥，P-256 | HUKS 凭据加密（CE）的仅签名别名 | Android Keystore EC P-256，`PURPOSE_SIGN` | 不可导出；与 SSH 密钥使用不同别名；挑战字节按 04 §3.3/§5.4 与 `contracts/protocol/vectors/`；绝不备份 |
| SSH 客户端密钥，P-256 | HUKS 仅签名别名、签名回调 | Keystore 仅签名密钥、JNI 签名回调 | 不可导出；仅支持 `ecdsa-sha2-nistp256`；首次解锁前密钥不可用 |
| 目标权威公钥集 | Asset Store / 由 HUKS 支持的偏好存储 | Keystore 加密文件 + DataStore | 从引导包 `authority_keys` 固定为带 `status` 字段的规范密钥对象 `{kid, purpose:"target-authority", public_key, not_before, not_after, status}`；引导包只能播种 `active`/`retiring`（以及 `next`），且其签名必须在所包含的 `active`/`retiring` 密钥下验证通过。按 `kid` 持久化：不可变的 `public_key`、`status`/资格、`added_revision` 以及密钥状态单调性记录。仅可应用来自经验证的签名清单的更新：由既有合格签名者（持久化状态中的 `active` 或 `retiring`）认证的载荷，可以直接将此前未见的 `kid` 引入为 `active`、`retiring`、`verify_only` 或 `next`（或记录一个此前未见的 `retired` 墓碑）——这使离线客户端在错过公告/提升时能够完成经认证的追赶；对于已见过的 `kid`，仅应用向前推进的签名状态迁移（`next` → `active`，`active` → `retiring`，`active`/`retiring` → `verify_only`，任意 → `retired`）。签名仅为见证载体，绝不增加信任；在仅见证或不受信任的载荷中列为 `active`/`retiring` 的未知 `kid` 会被拒绝；`verify_only` 密钥仅可用于验证未过期的目标证书（≤180 天），`retired` 密钥为终态且永不再接受，`verify_only`/`retired` 墓碑及其公钥绑定永久保留且永不再提升或复用，现有 `kid` 的密钥材料/用途不可变；更改锚点本身需要经认证的重新注册引导并获得用户确认 |
| 订阅令牌、渲染后的配置 | Asset Store 指针 + `0600` 原子文件 | EncryptedFile/Keystore AES-GCM + 应用私有文件 | 注册引导后绝不记录或显示；join/final 的候选、上一份与已确认配置槽位以及持久 Tailscale 状态目录位于应用私有存储中，且保持同一节点身份；首次解锁前不可用 |
| 传输日志定位符与根注册表 | Asset Store AEAD 密钥 + 加密的应用私有注册表 | Keystore AES-GCM AEAD 密钥 + 加密文件 | 不透明根 ID 映射到 HarmonyOS 选择器授权或 Android 可持久化 SAF 树 URI；传输日志仅存储加密的相对路径和根 ID，以及用于可续传上传的、由主机签发的不透明 `transfer_id`，绝不存储明文路径/文件名或主机临时名称；随传输日志一同删除 |
| 桌面密码 | Asset Store，设备解锁后可访问，绝不同步 | AES-256-GCM Keystore 密钥、EncryptedFile、受 AAD 绑定 | 绑定到 §6.2 的四元组；仅在用户显式选择保存后存储；在明确的认证拒绝时清除 |
| 会话 Cookie / CSRF | 仅内存 | 仅内存 | 进程终止后使用配对密钥重新认证 |
| UI 偏好 | Preferences | DataStore | 不含机密；仅布局与语言环境 |
| 待处理的注册引导定位符/引导包 | 内存；不持久化 | 内存；不持久化 | 定位符在本地验证且永不持久化；二维码仅编码 ≤512 字节的定位符（绝不包含引导包/令牌/成员密钥）；获取的或手动的 JSON 引导包（≤8 KiB）在存储任何字段前于内存中验证，一次性使用，在取消/超时/进入后台时清除，且绝不放入历史/日志或隐式通过电子邮件发送 |

Android MUST 为机密存储禁用云备份和设备迁移（`allowBackup="false"` 或显式的数据提取排除规则）；HarmonyOS MUST 将机密存储排除在备份之外。开机时的 VPN 启动会失败关闭，直到首次解锁后凭据保护的存储可用为止。

权限规则在 UI 中执行，并在 Go 引擎中再次执行：

1. 权限为 `(remote ∈ deny/view/control, files ∈ deny/read/write, clipboard)`，其中剪贴板仅当 `remote=control` 时生效。权限来自经验证的签名清单（§2.3），绝不来自 `/devices`；会话在连接时捕获权限快照，刷新若改变了相关权限/目标/密钥内容，则断开活动会话。一台设备可以同时作为来源和受管主机：目标能力来自有效的 `targets` 行，设备 `kind ∈ {client, target}`。
2. 仅当 `remote=control`、会话位于前台且可见、设备已解锁，并且用户显式拥有控制权时，才接受输入。仅查看会话 MUST NOT 发送指针按钮、按键或剪贴板内容。
3. 剪贴板传输是显式操作，上限为 64 KiB UTF-8 且不含 NUL 字节，并需要 `remote=control` 与 `clipboard=true`。不存在自动剪贴板同步或后台剪贴板监听。
4. 连接需要经验证的目标证书和固定的 SSH 主机密钥，并终止于受管主机在其已采纳组网地址 `:22380` 上共享的 `host-agent`（仅公钥认证）。仅存在允许列表内的通道 `sftp`、`ownmesh-rfb`、`ownmesh-transfer`，以及固定的 `file-op`/剪贴板/密码轮换 exec；未实现 `shell`、任意 exec、`direct-tcpip` 以及 agent/X11/远程/Unix 转发。原始 VNC 仅绑定回环地址，且只能由主机代理访问；代理的 RFB 防护在签名策略租约下按 SSH 主体强制执行权限，主机代理根据该租约校验移动设备的 P-256 密钥。移动客户端不实现主机代理，也不评估或维护主机策略租约（有界单调租约语义由 02/04 负责）。
5. 运行时权限保持最小化；请求任何已发布功能都不使用的权限属于阻断评审的缺陷。
6. 敏感操作需要 Fresh 会话（`fresh_until > now`，由密码 + TOTP 生成）。仅可信密钥会话永远不是 Fresh；移动端二次验证对话框（§2.4）保留草稿，并在验证成功后重试该操作一次。来自二次验证的 `403 step_up_failed` 与 `429 rate_limited` 保留在对话框内；只有真正无效/过期会话返回的 `401 session_invalid` 才使会话过期并返回登录。

## 2. 共享契约、remote-go 与信任验证

### 2.1 契约与黄金向量

- `contracts/api/openapi.json` 由 FastAPI 导出，在 CI 中进行差异检查，并用于生成或校验 ArkTS、Kotlin 与 TypeScript 模型。客户端忽略未知响应字段，除非签名文档模式要求拒绝未知字段；新行为以公布的能力/版本字段为门控；错误通过经 i18n 映射的 problem-details 机器码处理，绝不依赖服务器返回的文字。
- `contracts/protocol/` 拥有版本化的模式与常量：请求信封限制、动作与错误名称、目标证明规范化、配对挑战格式、剪贴板分帧、主机自有的传输分帧（`ownmesh-transfer` 的 begin/resume/write/commit/abort/status）、文件上传/下载传输日志（加密定位符字段、不透明 `transfer_id` 与根注册表）、引导定位符语法及规范 `s`/`b`/`f` 绑定加公共查询契约、配置阶段状态机与分阶段地址校验、签名清单/票据/主机策略的 JSON 对象信封与密钥对象模式、密钥状态迁移状态机（包括对未见的后继 kid 的经认证追赶以及永久墓碑）、状态快照模式，以及 `contracts/version.json` 中的兼容性范围。持久化的 Android/Harmony 快照携带模式版本；读取端忽略未知的可选字段，并拒绝不受支持的主版本。
- 检入 `contracts/protocol/vectors/` 的黄金向量固定以下各项的确切字节：桌面密码派生（PBKDF2-HMAC-SHA256，600,000 次迭代，盐 `ownmesh/desktop/v1/<peer_id>`，`dkLen=6` 字节，经无填充 base64url 渲染为 8 个可打印 ASCII 字符，另含 8 个可打印 ASCII 字符的兼容路径）、VncAuth DES 挑战/响应、引导定位符解析/百分号编码/`s`/`b`/`f` 绑定与二维码容量向量、引导包规范化/指纹（覆盖包含 `signature` 的完整签名引导包，64 个小写十六进制字符）与签名（`purpose`、条件字段 `headscale_url`、32 个小写十六进制字符的 `bootstrap_id`、带状态字段的 `authority_keys`、在包含的 `active`/`retiring` 密钥下的签名）、8 KiB 引导包/响应上限、签名清单 JSON 对象信封与验证（初始签发、`content_digest` 不变的仅过期刷新、旧→双签重叠期且活跃密钥与每个即将退役密钥必须签名、`next` 提升、退役→`verify_only`、忽略附加的无效/有效已退役签名、剥离合法签名、拒绝 `verify_only`→`active`、经认证追赶——仅知 K0 的客户端错过 K1 公告：在重叠期内接受 K1 为 `active` 及其重新签发的证书，在 K0 变为 `verify_only`/`retired` 之后拒绝仅含 K0 的清单；仅由见证签名引入或缺少既有合格签名者的 K1 被拒绝；`verify_only`/`retired` 墓碑不可复活）、主机策略载荷对象（不含 `kid`）、包含全部活跃与即将退役密钥的主机策略信封、既有固定项接受/未知见证/未知字段规则、桌面密码票据响应 `{ticket:{payload, signatures}, expires_at}`、带 `revision` 和 `certificate_id` 的目标证书规范字节、每种用途的配对挑战消息字节、目标证明签名载荷与 Ed25519 验证、RFC 4252 ECDSA 签名转换（DER 转 P1363 以及转 SSH `mpint` r/s）、RFB Tight/Hextile/CopyRect/Raw 帧、完整握手→`SetPixelFormat`→`SetEncodings`→首帧轨迹（确切的规范像素格式，移位 16/8/0，仅允许列表内的编码，不含 Continuous Updates/`EnableContinuousUpdates`，正确的红/绿/蓝解码）与增量请求节奏状态、剪贴板分帧，以及 `ownmesh-transfer` 分帧和带加密定位符密钥派生的文件分块/传输日志哈希。清单的 `content_digest` 在 02 §4.6 / 04 §3.3 中统一定义为 `SHA-256(RFC8785(payload_object minus {sequence, issued_at, expires}))`；不存在其他签名字节哈希变体。
- Python、Rust、Go、Kotlin、ArkTS 与 TypeScript 中的测试使用同一组向量（`contracts/protocol/vectors/`）。移动客户端调用 Go 引擎完成加密与协议操作，因此 Kotlin/ArkTS 测试聚焦于边界转换、规范化与状态机；任何未经共享向量验证的重新实现均被禁止。

### 2.2 共享 Go 引擎模块与平台导出

`packages/remote-go` MUST 拆分为可独立测试的包，不得导入平台代码，并注入时钟、签名器、文件源/输出端与帧输出端：

| 包 | 职责 | MUST NOT |
|---|---|---|
| `internal/protocol` | 请求/响应信封、动作名称、限制、错误码、版本协商、有界解码器 | 导入平台代码或执行网络 I/O |
| `internal/transport` | 会话注册表、分发、截止时间、帧泵、平台端口（`Signer`、`FileSource`、`FileSink`、`SurfaceSink`、`Clock`） | 链接 JNI、NAPI、sing-box 或 UI 框架 |
| `internal/trust` | 定位符解析/规范校验与 `s`/`b`/`f` 绑定，引导包验证（`purpose`、条件字段 `headscale_url`、32 位十六进制 `bootstrap_id`、带状态字段的 `authority_keys`、在包含的 `active`/`retiring` 密钥下的签名、完整签名引导包 ≤8 KiB 以及包含 `signature` 的完整指纹），按主体的签名清单（JSON 对象信封、既有信任状态、见证签名绝不增加信任、允许既有 `active`/`retiring` 签名者引入未见后继 kid 的经认证追赶、仅向前推进的签名密钥状态迁移与永久 `verify_only`/`retired` 墓碑、`revision`/`sequence`、不含序号/时间戳的内容摘要），目标证书（`revision`、`certificate_id`），以及共享主机策略/票据信封解析 | 信任显示名称、进行预分配或信任未验证的密钥公告；执行网络 I/O；从未被签名的 `signatures` 列表派生信任；允许 `verify_only`/`retired` 密钥签名或被重新提升；仅从见证签名或缺少既有合格签名者时接受新 kid 为 `active`/`retiring`；复活或复用已入墓碑的 kid；允许 `next` 在激活前签署清单；接受 `portal_origin`/`bootstrap_id`/指纹未绑定到 `s`/`b`/`f` 或超过 8 KiB 的引导包；重新定义签名字节编码 |
| `internal/ssh` | 仅拨号到经验证目标在组网 `:22380` 上的主机代理、主机密钥算法限制与固定、使用设备密钥的仅公钥认证、允许列表内的通道请求（`sftp`、`ownmesh-rfb`、`ownmesh-transfer`、固定 exec）、通道限制 | 接受调用方提供的主机/端口或 `exchange`/`linux-ssh` 之外的传输方式；实现密码认证；请求 shell、任意 exec、`direct-tcpip` 或转发；记录机密 |
| `internal/rfb` | RFB 3.8、VncAuth、仅防护允许的编码（Raw 0、CopyRect 1、Hextile 5、仅过滤器类型 0–4 的 Tight 7、DesktopSize −223、ExtendedDesktopSize −308、Fence −312、仅在授予剪贴板时使用文本扩展）、使用规范固定 32-bpp true-colour 格式（移位 16/8/0）及匹配颜色解码的 `SetPixelFormat`、固定/经验证的 `SetPixelFormat` 与 `SetEncodings` 提议、增量 `FramebufferUpdateRequest` 节奏（1.x 从不协商或启用 Continuous Updates）、带脏矩形的双缓冲、输入编码 | 发送或接受非规范像素格式；提议或接受非允许列表编码（Continuous Updates −313、Tight JPEG/PNG 子编码、QualityLevel/CompressLevel、ZRLE/TRLE、未知编码）；遵循未检查的矩形尺寸；阻塞输入写入端；将请求节奏承诺为实际达到的帧率 |
| `internal/files` | 主机自有的 `ownmesh-transfer` 客户端（`begin`/`resume`/`write`/`commit`/`abort`/`status`）、SFTP 浏览/文件操作路径策略、符号链接拒绝、带传输日志的流式处理（加密定位符/根 ID 与 `needs_reselect`）、客户端本地下载临时文件、SHA-256、速率限制、暂停/取消/继续、借用/复制 fd 的 I/O | 发送 `.ownmesh-part-*`/`.ownmesh-trash*` 或任何主机临时路径；通过原始 SFTP 创建或重命名主机临时文件；覆盖或跟随链接；信任客户端存在性检查；在传输日志中存储明文路径/文件名或主机临时名称；关闭调用方拥有的 fd |
| `internal/clipboard` | UTF-8/NUL/64 KiB 校验、RFB CUT 与自定义分帧、到主机代理的固定剪贴板 exec（不接受调用方提供的命令） | 未经请求自动同步或读取剪贴板 |
| `internal/rotate` | 通过主机代理固定 exec 通道进行桌面密码轮换、一次性挑战与权限检查 | 绕过 `control` 权限或记录新密码 |

平台导出：Go 为每个 ABI 构建一个 C ABI 库（`libmeshremote.so`），使用 `-buildmode=c-shared`，采用固定的 NDK clang 工具链，并加上 `-trimpath` 与剥离符号。HarmonyOS 链接一个薄的 C++ NAPI shim（`libmeshremote`）；Android 链接一个薄的 C++ JNI shim 和一个 Kotlin 外观层。发布构建中的所有原生库 MUST 按 16 KiB 页对齐（`-Wl,-z,max-page-size=16384`，并在每个 `.so` 上验证），且仅为 64 位。

C ABI 规则：使用不透明句柄加代次（generation）管理会话生命周期；Go 指针绝不跨越边界；调用方拥有的缓冲区连同长度传入，并通过显式函数释放；回调只注册一次，在引擎线程上运行，绝不在持有引擎锁时运行，并在销毁后被拒绝；每个入口点都是线程安全的，并将 panic 恢复为错误码；消息与帧大小有界；关闭是幂等的。**文件描述符所有权：** Go 引擎在调用期间借用所提供的每个 fd，并在内部复制它（`dup`/`F_DUPFD_CLOEXEC`）；调用方保留所有权，并 MUST 在成功、失败和取消时关闭其 fd；引擎绝不关闭调用方的 fd。Android 的 JNI shim 分离 `ParcelFileDescriptor` 的 fd，将其传给引擎（引擎在内部复制它），并在 `finally` 块中关闭分离出的原始 fd（§6.1）。低频控制（连接、文件操作、剪贴板、rotate）使用带严格大小上限的版本化 JSON 信封；热路径（指针/按键批处理、帧元数据）使用紧凑的二进制布局。

移除仅用于 VNC 握手的第三方 `go-vnc` 分叉：该依赖仅用于 VNC 认证。MUST 用基于标准库 DES 原语、带黄金向量与模糊测试覆盖的仓库内 VncAuth 例程替换它，并在 1.0 前移除。若保留它，则需要有维护的上游发布、许可证/安全评审、声明条目和 ADR；默认计划是移除，且不引入新依赖。

引擎测试：`go test -race ./...`，使用进程内回环主机代理/SFTP/RFB/传输夹具、伪时钟与有界资源；为每个解码器提供模糊测试目标（协议 JSON、目标证明、Tight/Hextile/Fence、剪贴板、传输帧、文件传输日志、输入批处理器），附带检入的种子，每个 PR 运行短冒烟测试，每夜运行更长时间；针对回调期间销毁和会话拆除的确定性并发测试；C ABI 主机测试，以及针对 Android shim 的 ART `-Xcheck:jni`（或等效）运行；针对 HarmonyOS shim 的 NAPI 边界测试。JNI 边界单元测试使用伪引擎和回环夹具覆盖句柄校验、fd 所有权（引擎失败/取消绝不关闭调用方 fd；`finally` 中分离并关闭）、fd 复用、载荷上限、销毁后回调以及线程附加；信任测试使用轮换/密钥状态向量（初始签发、仅过期更新的摘要、活跃密钥与每个即将退役密钥共同签名的重叠期、提升、退役、忽略附加的已退役签名、剥离签名、禁止 `verify_only`→`active`、离线期间仅知 K0 而 K1 已公告/提升时的经认证追赶、拒绝仅见证或缺少既有签名者的引入、墓碑不可复活）、按主体回滚、禁止的密钥迁移、票据/主机策略信封（既有固定项见证/未知字段规则）以及证书修订排序；RFB 测试覆盖确切的规范 `SetPixelFormat` 字节/颜色解码、经防护允许列表的 `SetEncodings` 提议/接受、拒绝 Continuous Updates 与未知编码，以及请求节奏；传输测试覆盖上传/回读/继续/提交/中止、恶意对端访问另一主体的 `transfer_id`/临时文件，以及原始 SFTP 临时名称拒绝。

### 2.3 引导、目标证书与配置校验

移动端在 `join`、等待期间的轮询响应和 `final` 中都必须显式指定 TUN 的
`"stack": "gvisor"`。链路地址和已确认的 IPv4 地址保持 `/32`，已确认的 IPv6 地址保持
`/128`。两个客户端在交给原生引擎前拒绝缺失或其他栈值，原生构建必须启用
`with_gvisor`。固定版本的 [sing-tun 系统栈](https://github.com/SagerNet/sing-tun/blob/bca4bf029237/stack_system.go#L90-L104)
要求每个地址族的首个前缀中至少还存在一个地址，混合模式也依赖该条件。不得为满足启动条件
扩大设备获分配的前缀。仅通过配置解析无法证明 TUN 能启动。

**引导包。** 规范线上模式由 `contracts/bootstrap` 所有，并在 04 §4.1 中定义。交付方式可以是紧凑定位符 `ownmesh://join/v1?s=<percent-encoded canonical portal_origin>&b=<bootstrap_id>&f=<full 64-lowercase-hex bundle fingerprint>`（≤512 字节；仅路径 `/v1` 与按序查询 `s,b,f`；规范百分号编码；二维码仅用于 `purpose=enroll`，为单个 Q/H 级二维码符号，绝不嵌入引导包/令牌/成员密钥），在用户显式确认后，仅通过 `mesh.<domain>` 上的公共 `GET /api/v1/bootstrap/{bootstrap_id}` 解析；也可以是完整的粘贴/导入引导包 JSON（≤8 KiB，不使用定位符、不发起获取）；完整的签名引导包 JSON 在任何地方都 ≤8 KiB。旧版内嵌引导包的深度链接会被拒绝。引导包是一个签名的 JSON 对象。必填字段：`v`（=1）、`purpose`（`enroll` 或 `reauth`）、`instance_id`、`origin`（规范的仅组网 HTTPS 管理源，无路径）、`portal_origin`（规范的公共门户源）、`internal_origin`（规范的仅组网内部源）、`subscription_url`（`portal_origin` 上的规范 HTTPS URL，恰以 `/sub/{43-char token}` 结尾）、`token`、`device{id,name,kind}`、`authority_keys`（非空的带状态字段的规范密钥对象数组 `{kid,purpose:"target-authority",public_key,not_before,not_after,status}`，其中 `status ∈ {active,next,retiring,verify_only,retired}`；初始引导包只能播种 `active`、`retiring` 和/或 `next`，且引导包签名由所包含的 `active` 或 `retiring` 密钥生成）、`bootstrap_id`（恰为 32 个小写十六进制字符）、`issued_at`、`expires` 和 `signature`。条件/可选字段：`headscale_url`（规范的 `https://hs.<domain>`；对每台组网设备——种类 `client`、`target` 与 `infrastructure`——均为 REQUIRED，对 `proxy_only` 则不存在）、`membership_key`（一次性组网注册认证密钥；仅对 `purpose=enroll` 的组网设备存在，对 `reauth` 与 `proxy_only` 不存在）、`host_policy_keys` 与 `password_ticket_keys`（具有匹配 `purpose` 且无签名者状态字段的规范密钥对象 `{kid,purpose,public_key,not_before,not_after}` 数组，当设备是或将成为受管主机时为必填——通常是 `device.kind == "target"` 或有有效的 `targets` 行）、`dns_rules` 和 `control_ca`（base64url DER，仅在部署使用内部 CA 时必填）。四个源（`origin`、`portal_origin`、`internal_origin`、`headscale_url`）MUST 是互不相同的规范源（`headscale_url` 适用时）。`authority_keys` 使用带状态字段的密钥对象模式；`host_policy_keys` 与 `password_ticket_keys` 使用不含签名者状态字段的规范密钥对象 `{kid,purpose,public_key,not_before,not_after}`。`purpose=enroll` 对组网节点使用一次性 `membership_key`，对 `proxy_only` 不使用密钥；`purpose=reauth` 在已注册设备上签发时不带 `membership_key`，用于替换令牌。`device.kind` 为 `client`、`target`、`infrastructure`、`proxy_only` 之一；受管计算机使用 `kind:"target"`，激活后仍具备来源资格。旧版字段名与别名会被拒绝。`metadata`/`gates` 字段仅限于 04 中定义的字段，不能设置锚点、源、令牌或 DNS 规则。限制：完整签名引导包 JSON 在粘贴、文件导入和 `GET /api/v1/bootstrap/{bootstrap_id}` 响应中均 ≤8 KiB（8192 字节）；单独的定位符 ≤512 字节，仅按固定顺序包含 `s`/`b`/`f`，且不含引导包/令牌/成员密钥；签发有效期 ≤15 分钟；校验窗口 ≤20 分钟。公共查询仅返回 `status='issued'`、`erased_at IS NULL`、未过期且设备状态在 `{pending, active}` 中的引导包（已禁用设备在禁用期间得到统一 404），从不消耗引导包，并逐字返回存储的密封签名字节（服务器在返回前验证 `bundle_sha256` 与字节长度；字节永不重新生成），具有统一 404/no-store/无 ETag/无 Cookie/CORS，并且完整的成功引导包在存储前进入现有的完整指纹/字段确认界面。客户端 MUST 验证在 RFC 8785 规范 JSON（不含 `signature`）上、由所包含的 `authority_keys` 条目中状态为 `active` 或 `retiring` 的密钥生成的 Ed25519 签名，拒绝 `verify_only`/`retired` 引导包种子，强制模式与未知键拒绝、`kid`/签名编码（小写 `[a-z0-9_-]{1,32}` kid，无填充 base64url）、HTTPS 源规则与四源互异性、32 个小写十六进制字符的 `bootstrap_id`、`purpose`/`headscale_url`/`membership_key` 存在性规则、`subscription_url`/`token` 绑定、过期、大小限制，以及 04 §4.1–4.3 所述的指纹确认，然后才能信任任何内容；在确认前绝不获取载荷中的任何 URL。权威密钥集（含初始 `status`）、令牌、互不相同的源、`bootstrap_id` 与 `control_ca`（如存在）仅存储于平台安全存储；令牌与引导包载荷在日志中脱敏。

**引导包生命周期。** 引导包是一次性的。公共 `GET /api/v1/bootstrap/{bootstrap_id}` 查询仅在 `status='issued'`、`erased_at IS NULL`、未过期且设备状态为 `pending` 或 `active` 时提供完整的签名引导包 JSON（≤8 KiB）；它从不消耗或激活引导包，对其他所有状态返回统一 404（no-store/无 ETag/无 Cookie/CORS）（已禁用设备在禁用期间同样返回统一 404；密封数据块可保留至过期）。消耗仍由首次 `GET /sub/{token}` 完成，该请求 MUST 携带 `X-OwnMesh-Bootstrap: <bootstrap_id>`；服务器将引导包从 issued 原子转换为 consumed，擦除其密封存储字节（`erased_at`，密文置 NULL，仅保留审计元数据），并返回 join 配置。同一引导包 ID 的第二次使用返回 `409 bootstrap_consumed`：客户端停止该次注册引导尝试，不重试同一引导包，并要求运维者签发新的引导包（`enroll` 仅在设备仍为 pending 时允许；`rotate-token` 撤销旧令牌并返回 `reauth` 引导包）。消耗之后，配置阶段刷新仅由持久令牌授权。已过期或未使用的引导包校验失败，设备撤销会使未完结的引导包失效。密封引导包数据块在消耗、被取代（新引导包/令牌重置/注册重置）、过期清理器、撤销/重置以及恢复核对时被擦除；主密钥轮换会擦除所有未完结的旧纪元已签发数据块；在引导包已签发期间进行权威密钥轮换，不会改变存储的签名字节或指纹。`rotate-credential` 仅返回元数据（`{credential_epoch, subscription_rev}`），绝不返回引导包或令牌；设备使用现有令牌刷新其配置。`disable` 保留 Headscale 节点、令牌和密钥，撤销会话，并拒绝出口/主机访问；禁用期间 `/sub` 返回统一 `404`，因此客户端停止轮询并清除状态。`enable` 有明确分支：`proxy_only` 在没有任何 Headscale 节点的情况下即可从 `disabled` 启用，并将活动的令牌/凭据/密钥恢复为 `active`；具有有效现有 Headscale 节点和地址的组网设备允许启用并回到 `active`。两种情况下，客户端仍需要新的 `reauth` 引导包，因为它因 404 已停止轮询。Headscale 节点/地址缺失或无效的组网设备返回 `409 device_state_invalid`，并带 `recovery:"reset-enrollment"`；UI MUST NOT 提供不可能成功的 `enroll`。相反，运维者/UI 使用 Fresh 的 `reset-enrollment` 操作（仅允许从 `disabled` 执行，绝不从 `revoked` 执行）：它在同一事务中撤销令牌/凭据/密钥/证书/权限/会话，将节点删除/出口踢出/主机撤销加入队列，清除固定地址，设置 `status='pending'`（设备 ID/名称不变；审计 `reset-enrollment`），并仅返回元数据；随后运维者/UI 从 `pending` 调用 `enroll` 以获取新的一次性引导包。`revoked` 为终态。引导包签发/兑换、令牌摘要以及禁用/启用/`reset-enrollment` 语义遵循 `02`/`04`。

**定位符、获取与确认（移动端流程）。** 二维码扫描与深度链接打开仅接受 `ownmesh://join/v1?s=<percent-encoded canonical portal_origin>&b=<bootstrap_id>&f=<full fingerprint>`：协议/主机/路径恰为 `ownmesh`/`join`/`/v1`，查询恰为按该顺序排列的 `s,b,f`，无重复/未知/重排/额外参数，且 `b`/`f` 未被百分号编码，ASCII URL ≤512 字节，规范百分号编码（十六进制大写，解码一次并重新编码后完全一致），规范 HTTPS `s`（仅保留现有的开发用 `insecure_http` 回环例外），`b` 为 32 个小写十六进制字符，`f` 为 64 个小写十六进制字符；格式错误/超长/旧版定位符会在不访问网络的情况下以 `bootstrap_invalid` 失败。UI 首先显示目标门户主机（来自 `s`）和指纹摘要（`f` 的前 16 字节，显示为 8 组 4 个大写十六进制字符；完整 `f` 可复制），并要求在任何请求前显式确认**获取引导包**（“Fetch bundle”）；扫描/打开时不发生获取，除 `<s>/api/v1/bootstrap/<b>` 外，绝不联系定位符/引导包中的任何 URL。确认后，客户端通过受保护的物理网络套接字（绝不使用候选/当前 VPN 隧道）执行 `GET <s>/api/v1/bootstrap/<b>`，禁用重定向/代理，使用系统 TLS 信任（或在已信任实例重新引导时使用既有固定 CA），不携带 Cookie、Authorization、令牌或请求体，并设置严格的 8 KiB 响应上限；`404` 统一显示为不可用/已过期/已使用，网络/TLS/重定向/404/429/无效响应/超长错误均为 `bootstrap_fetch_failed`。在存储任何状态之前，它校验 JSON 模式/未知字段、≤8 KiB、在所包含的 `active`/`retiring` 密钥下的签名、`bundle.portal_origin == s`、`bundle.bootstrap_id == b`、覆盖包含 `signature` 的完整签名引导包重新计算的完整指纹 == `f`、过期时间以及 04 §4.1 的全部规则；任何不匹配（包括指纹不匹配）均为 `bootstrap_invalid`，且不存储任何信任。成功后，客户端进入现有的完整指纹/字段确认界面（04 §4.3）；只有显式确认才会存储引导包/锚点/令牌/密钥，并继续 join/final。手动 JSON 粘贴/文件导入上限为 8 KiB（更大者在解析前以 `bootstrap_invalid` 拒绝），执行相同的模式/签名/指纹校验，但没有定位符绑定且**不发起网络获取**，并进入相同的完整确认界面。已注册设备打开定位符/引导包时，需要破坏性重新引导确认以及当前应用解锁/PIN；旧信任仅在新状态完整存储后才被擦除，任何失败都保留旧信任。定位符/二维码/引导包数据在确认前绝不持久化，绝不放入历史/日志，二维码仅用于注册；手动回退为完整引导包 JSON（粘贴/文件 ≤8 KiB），无需定位符。

**主机策略与桌面密码票据信封。** 共享的线上规则是 JSON 对象信封 `{payload: <JSON object>, signatures:[{kid, signature}, ...]}`；`payload` 绝不是 base64 字符串。主机策略的签名对象为 `ASCII("OwnMesh host policy v1\n") || RFC8785(payload_object)`，载荷为 `{v, target_id, target, nonce, issued_at, expires_at, policy_revision, peers, grants, host_policy_keys, password_ticket_keys}`，且**载荷内没有 `kid` 字段**（kid 位于信封的签名列表中）；`host_policy_keys`/`password_ticket_keys` 内的密钥对象省略签名者状态。主机验证（由 02/04/08 所有，移动端不实现）仅当主机持久化的既有固定主机策略密钥集中至少有一个密钥对信封生成了有效签名时才接受该信封；来自未知/未固定 `kid` 的见证签名会被忽略，而畸形的签名编码、重复 `kid`、未知的信封/载荷字段、无效密钥对象或载荷/固定项不匹配会失败关闭。服务器签发不变式：活跃主机策略密钥 MUST 签署每个响应，且在重叠期内活跃密钥和每个即将退役密钥 MUST 签名；主机将固定的密钥绑定/状态/墓碑原子地持久化在受保护的节点本地状态中，权限/租约截止时间仅保存在内存中，且绝不在本地区分活跃密钥与上一任密钥。桌面密码票据授权响应为 `{ticket: {payload: {v:1, source_id, target_id, challenge, expires, issued_at}, signatures:[{kid, signature}]}, expires_at}`，其中每个票据签名覆盖 `ASCII("OwnMesh desktop password v1\n") || RFC8785(ticket.payload)`；重叠期内控制面 MUST 包含活跃密码票据密钥和每个即将退役密码票据密钥；主机使用相同的既有固定项接受规则（至少一个来自持久化既有固定密码票据密钥的有效签名；忽略未知/未固定见证；畸形/重复/未知字段失败关闭），并从经验证的双方/多方签名主机策略中学习新密钥。移动客户端不实现主机代理，也不评估/维护主机策略租约（02/04 负责这些语义、持久主机密钥固定项与有界单调租约），但共享这些信封/密钥对象定义与向量；不允许其他载荷编码。移动端登录/二次验证（§2.4）保持不变。

**签名清单与目标证书。** 安全决策使用 `GET /api/v1/inventory` 返回的按主体签名清单（Session 认证，仅组网管理虚拟主机），绝不使用显示元数据。`/devices` 仅是显示/读模型；其标题、排序、已采纳地址显示与 `name` 字段是不可信的展示数据，MUST NOT 用于授权远程、文件、剪贴板或连接操作。信封是 JSON 对象 `{payload: <JSON object>, signatures:[{kid, signature}, ...]}`；`payload` 绝不是 base64 字符串。载荷对象为 `{v:1, sequence, revision, issued_at, expires, subject_device_id, targets:[{target_id, name, addresses, transport, ssh_host_fingerprint, certificate:{document:{...,revision,certificate_id}, signature, kid}, grant:{remote, files, clipboard}}], revoked_targets:[...], authority_keys:[{kid, purpose:"target-authority", public_key, not_before, not_after, status}], host_policy_keys:[{kid,purpose,public_key,not_before,not_after}], password_ticket_keys:[{kid,purpose,public_key,not_before,not_after}]}`（02 §4.6/OpenAPI，04 §3.3，ADR-0011）。每个签名是对 `ASCII("OwnMesh inventory v1\n") || RFC8785(payload_object)` 的 Ed25519 签名，末尾无换行；`kid` 为小写 `[a-z0-9_-]{1,32}`，密钥/签名为无填充 base64url，拒绝未知字段与重复 kid，签名列表顺序不具语义意义。载荷中的 `authority_keys` 携带权威的、已签名的签名者元数据，`status ∈ {active, next, retiring, verify_only, retired}`；主机策略/密码票据密钥对象保持 `{kid, purpose, public_key, not_before, not_after}`，不带签名者状态字段。`revision` 是内容修订；`sequence` 是按主体的签发计数器，每次签发或过期刷新都会递增。`content_digest` 为 `SHA-256(RFC8785(payload_object minus {sequence, issued_at, expires}))`——包含 `v`、`revision`、`subject_device_id`、`targets`、`revoked_targets`、`authority_keys`、`host_policy_keys` 与 `password_ticket_keys`——在 02 §4.6 / 04 §3.3 中统一定义；修订不变时的仅过期刷新会保留它。客户端在每次使用前按以下顺序验证：

1. 使用 `If-None-Match` 对照 ETag `"rev-<revision>-seq-<sequence>"` 获取；304 仅在最后一个经验证文档未过期且会话有效时才保留该文档。通过仅组网的管理源获取；`401 session_invalid` 会在返回登录前触发一次配对密钥重新认证尝试（如 §3.2），`403 fresh_login_required` 会触发二次验证流程（§2.4），且不丢弃草稿。为另一主体进行的签发或过期刷新，绝不会使本主体的字节失效或重新签名。
2. 结构校验：拒绝非对象或 base64 字符串形式的 `payload`、未知字段、`signatures` 或 `authority_keys` 中的重复 `kid`、非小写或超长 kid、畸形/有歧义的 base64url 或密钥长度，以及任何密钥绑定既不在持久化信任状态中也不在已验证载荷中的签名。已知 `kid` 若密钥材料、用途或有效期不同，会被拒绝。校验密钥对象（唯一 `kid`、32 字节 Ed25519 公钥、有效窗口、匹配的 `purpose`）；`authority_keys` 使用带状态字段的模式，主机策略/密码票据数组省略签名者状态字段。
3. **仅使用客户端的既有信任状态**进行认证：要求至少有一个有效 Ed25519 签名——在密钥有效期内、由该持久化状态中有权签署清单的密钥生成（`active` 或 `retiring`，或仅在先前经验证的提升之后为 `next`）。信封的 `signatures` **仅是见证载体**，MUST NOT 用于派生或扩展信任；来自未授权、`retired` 或 `verify_only` 密钥的额外签名，无论有效与否，都在认证时被忽略，且绝不能增加资格。在目标权威重叠期内，**每个** `active` 和**每个** `retiring` 权威密钥 MUST 签署清单信封（强制双签/多签）。因此，由既有合格签名者（持久化状态中的 `active` 或 `retiring`）认证的载荷，可以直接将此前未见的 `kid` 引入为 `active`、`retiring`、`verify_only` 或 `next`，或记录一个此前未见的 `retired` 墓碑——这使错过 `next` 公告/提升的离线客户端能够完成经认证的追赶；客户端从该已验证载荷存储新的密钥绑定与状态，信任仅来自既有合格签名者，绝不来自信封见证或不受信任的载荷。在仅由见证签名验证或没有任何既有合格签名者验证的载荷中，列为 `active`/`retiring` 的未知 kid 会被拒绝；仅由 `verify_only`、`retired` 或未知密钥验证的文档也会被拒绝。仅知 K0 的客户端在 K1 为 active、K0 为 retiring 的重叠期内返回时，会验证由 K0 签署（全体签名者）的载荷，接受 K1，并接受 K1 重新签发的证书。
4. 检查载荷：`subject_device_id` 等于注册引导时存储的不可变设备 ID（与配对挑战中使用的 ID 相同，绝不是显示名称）；要求整数 `sequence ≥ 1` 且 `revision ≥ 0`；对照本地时钟检查 `issued_at`/`expires`（拒绝已过期文档、签发时间在未来超过 5 分钟的文档，以及按 §1.2 和 02/04 超出 20 分钟校验窗口的文档；仅在缓存未过期时允许离线使用）。然后原子地强制按主体单调性：持久化已接受的最高 `sequence`、`revision`、`content_digest` 与过期时间；拒绝更低的 `sequence` 或更低的 `revision`、相同 `sequence` 但签名字节不同、相同 `revision` 但内容摘要不同，以及 `revision` 更高但 sequence 不高于已持久化值的文档。仅当 `content_digest` 匹配时，才接受 `revision` 不变而 `sequence` 更高的文档（过期刷新）；相同 sequence 且规范字节完全相同的文档是幂等重放。绝不用较旧数据替换较新的已接受数据，也绝不将他人的签发视为失效信号。
5. 仅在签名与载荷验证通过后，才应用已验证载荷中的密钥迁移，并按 `kid` 持久化：`public_key`（一旦获知即不可变）、`status`/资格、`added_revision` 以及密钥状态单调性记录。此前未见的 `kid` 只能由按步骤 3 经既有 `active`/`retiring` 签名者认证的载荷直接引入为 `active`、`retiring`、`verify_only` 或 `next`（或记录为未见 `retired` 墓碑）；初始引导包可播种 `active`/`retiring`/`next`。对于任何已见过的 `kid`，仅允许向前迁移：`next → active`、`active → retiring`、`active|retiring → verify_only`、任意 → `retired`。拒绝 `verify_only|retired → active|next|retiring`（始终拒绝）、现有 `kid` 的密钥材料/用途变化、复用已入墓碑 `kid` 的新 `kid`、非单调状态，或在没有签名迁移的情况下移除仍有效的活跃签名者。`verify_only` 与 `retired` 永久保持为墓碑，包括其公钥绑定：后续任何文档都不得使它们再次成为签名者；失败关闭并报告自相矛盾。此前作为 `next` 出现的密钥，只有在由既有 `active`/`retiring` 签名者验证的载荷中才变为 `active`；`next` 在激活前不能签署清单，`verify_only` 仅验证未过期的证书。
6. 应用 `authority_keys` 状态语义：`active`/`retiring` 密钥签署清单与证书；`verify_only` 密钥仅可用于目标证书验证，直到其签署的证书过期（≤180 天），并在没有未过期证书依赖它们后被丢弃；`retired` 密钥为终态，永不再被接受用于签名或证书验证；`next` 密钥是已公告的后继密钥，在提升之前既不签署清单也不验证证书。仅从经验证的签名清单/主机策略公告数组中接受新增/更新的主机策略与密码票据密钥；绝不信任仅由未验证文档引入的密钥。
7. 在接受任何新操作之前，应用 `revoked_targets` 以及被撤回/替换的权限或证书；被撤销的目标即使已缓存也会被拒绝。比较已接受文档与新文档，仅当相关权限、目标、证书、主机密钥或身份内容发生变化时才关闭活动会话；无关的修订递增或另一主体的签发不会断开会话。
8. 对每个目标验证其内嵌证书：由 `certificate.kid` 对 `OwnMesh target-certificate v1\n` + RFC 8785 规范 JSON `{v:1, target_id, addresses, transport, ssh_host_fingerprint, not_before, not_after, revision, certificate_id}` 的签名。签名密钥必须是当前受信任的权威密钥，且其持久化状态对该证书为 `active`、`retiring` 或 `verify_only`（绝不是 `next` 或 `retired`）。`revision` 是 ≤2^53−1 的正整数，按目标单调递增，并在每次签发/重新签发时递增；`certificate_id` 是随机 128 位标识符，编码为 32 个小写十六进制字符，绝不用于排序。检查 `target_id`、地址、传输方式（`exchange` 或 `linux-ssh`；二者均连接到组网 `:22380` 上的主机代理）、SSH 主机指纹、有效期窗口，并且只接受严格高于该目标上次已接受修订的 `revision`（或完全相同的文档重放）；绝不比较 `certificate_id` 的值，也不将大于 2^53 的数字用于排序。显示 `name` 未签名，绝不是身份。在连接打开时，重新检查目标证书（`revision`、`certificate_id`、地址、传输方式）与固定的 SSH 主机密钥；任何不匹配都是硬失败。主机代理执行其自身的有界单调策略租约（02/04）；移动客户端不实现主机代理，也不评估主机策略租约。
9. 遇到无效签名、主体不匹配、过期、回滚、禁止的密钥状态迁移/自相矛盾、未知/过期签名密钥或目标不匹配时：失败关闭，清除缓存的目标材料，隐藏远程/文件操作，并终止活动会话。恢复需要一份新的经验证清单；如果问题出在信任锚或引导包令牌，则需要新的引导包/重新注册引导。恢复后的控制实例处于隔离状态，不能使用恢复前的清单静默恢复；客户端遇到未知密钥时失败关闭，并要求新的引导包。不存在“仍然信任”路径。

**SSH 传输。** 对所有受管主机，SSH 均为仅公钥认证：密码认证被禁用，且不受目标证书、权限或主机策略支持；移动客户端仅使用其 Keystore/HUKS P-256 密钥进行认证。每个会话都终止于受管主机在其已采纳组网地址 `:22380` 上共享的 `host-agent`；两个传输枚举值 `exchange` 与 `linux-ssh` 都解析到该端点以及相同的允许列表内通道。主机代理（移动客户端不实现）对照其每 15 秒（最长 30 秒）通过仅组网内部虚拟主机轮询的签名主机策略来校验设备密钥，接受其持久化的既有固定主机策略密钥下至少一个有效签名；来自未知/未固定 kid 的见证签名被忽略，畸形/重复/未知字段失败关闭（02/04/08）；主机策略的线上形式是 JSON 对象信封，其载荷对象不含 `kid` 字段，密钥对象不含签名者状态，验证时的签名对象为 `OwnMesh host policy v1\n` + 载荷对象的 RFC 8785 规范 JSON。其授权租约在含休眠的单调时钟上以签名时长限定（有界；`fetch_start + (expires_at − issued_at)`，默认 120 秒，最大 300 秒），绝不使用墙上时钟的 `expires_at`；租约到期会失败关闭并关闭所有通道/中继（02/04）。主机代理将策略/密码票据密钥固定项持久化在受保护的节点本地状态中，权限仅保留在内存中，并在重启后要求新租约；移动客户端不评估或维护主机策略租约。仅存在 `sftp`、`ownmesh-rfb`、`ownmesh-transfer` 以及固定的 `file-op`/剪贴板/密码轮换 exec；未实现 `shell`、任意 exec、`direct-tcpip` 与转发。代理的 RFB 防护按 SSH 主体强制执行查看/控制/剪贴板权限，并且 `SetPixelFormat` 仅允许规范的固定 32-bpp true-colour 格式（32 bpp、深度 24、小端、true-colour、最大值 255、移位 16/8/0、零填充），`SetEncodings` 仅允许防护允许列表内的编码/伪编码（Raw、CopyRect、Hextile、仅过滤器 0–4 的 Tight、DesktopSize、ExtendedDesktopSize、Fence，以及仅在授予剪贴板时使用文本扩展）；Continuous Updates（`EnableContinuousUpdates`）与未知编码会被拒绝，并关闭中继且审计。主机密钥算法限于证书声明的集合，优先使用 `ssh-ed25519` 与 NIST P-256/P-384/P-521，仅当旧目标要求时才使用 `rsa-sha2-512`/`rsa-sha2-256` 形式的 RSA。指纹以恒定时间比较；不匹配为硬失败。接受的主机密钥是由经验证清单中的签名目标证书绑定的指纹（`04` §3.3、§4.4、§5.6）。

**两阶段配置与地址分配。** OwnMesh 不预分配组网地址；配置绝不携带预分配的组网地址、固定 TUN 地址或设备索引。Headscale 是权威：它在 VPN 注册时从已配置前缀中分配节点 IPv4/IPv6，控制面采纳并校验确切的地址，对冲突或超出前缀的分配进行隔离。支持的前缀：IPv4 `overlay.ipv4_cidr` 包含在 `100.64.0.0/10` 内（默认 `100.64.0.0/16`，允许 /16–/24）；IPv6 `overlay.ipv6_cidr` 是包含在 `fd7a:115c:a1e0::/48` 内的 /48–/64（诸如 `fd00:64::/48` 的任意 ULA 前缀会被拒绝）。移动客户端在 TUN/组网配置中使用经验证的 final 配置中已采纳的地址；设备界面显示已采纳地址（或显式的待定/隔离状态），绝不显示预分配或由索引派生的值。当节点处于隔离状态（地址缺失、超出前缀或冲突）时，服务器不签发 final 配置或权限；客户端保持“待激活”状态，绝不虚构或复用地址，也绝不将状态显示为已连接。在出口为 `pending` 时渲染的 final 配置携带 `egress_available:false`，省略出口出站/SOCKS 端点以及任何出口更新策略，并作为有效的仅组网 final 配置被接受；当出口变为活动时，订阅修订递增会触发刷新和重新连接/重启，从而在不产生新节点身份的情况下获得出口。对于组网设备，注册引导分为两个阶段：

- **Join 阶段：** 客户端通过受保护的物理网络套接字并携带 `X-OwnMesh-Bootstrap` 从公共门户获取 join 配置（`phase=join`）。这是一个最小化的 sing-box 配置，包含一个 `tailscale` 端点（`control_url = headscale_url`、一次性 `auth_key`、持久 `state_directory`），以及一个无路由的引导 TUN 入站，其仅链路地址来自配置信封，位于 IPv4 链路本地范围 `169.254.0.0/16`，没有全局/组网路由，也没有默认路由；校验器禁止 join 地址或路由与组网/受管/出口/LAN 范围重叠，显式链路本地地址除外。配置为公共 `headscale_url` 主机声明解析器路径（`domain_resolver` 或生成的 `hosts` 条目），使加入过程不依赖环境 DNS。客户端校验 `control_url` 等于引导包的 `headscale_url`（绝不是 `origin` 或门户），启动隧道，并让节点向 Headscale 注册。
- **Final 阶段：** 客户端以退避方式轮询 `GET /sub/{token}`（目标 ≤60 秒），直到 `phase=final`，然后验证并原子切换。final 配置 MUST 在 TUN/组网配置中使用 Headscale 已采纳的 IPv4/IPv6 地址（必须位于已配置的受支持组网前缀内，并与服务器/清单/状态报告的已采纳地址匹配）、完整的组网路由、仅在 `egress_available:true` 时的出口路由、仅将 `admin.<domain>`/`internal.<domain>` 映射到已采纳控制节点地址的已签名 `dns_rules`，以及 TLS 固定值；它使用同一持久 Tailscale `state_directory` 和节点身份，不需要新的成员密钥，因此不会注册新节点。DNS 规则仅在签名验证之后安装，且绝不在组网建立之前安装。如果 60 秒内未观察到 final，客户端继续有界抖动轮询，显示“待激活”，绝不创建第二个节点或应用未经验证的配置。携带 `egress_available:false` 的 final 配置会被验证并以仅组网方式应用（无出口出站/SOCKS 端点或出口更新策略）；一旦 `egress_available:true`，出口配置刷新（ETag/304 语义）与重新连接/重启会应用出口。只有在 final 配置激活之后，客户端才通过组网打开 `origin`，使用密码 + TOTP 在 Fresh 会话中登录，并注册其配对密钥与 SSH 密钥。`proxy_only` 设备在一个阶段内收到 final 订阅，且绝不使用 Headscale；已注册的现有节点在重新连接时直接获取 final 配置。
- **主机侧加入：** 以主机服务方式运行组网的原生主机（控制/出口节点与桌面主机）在 join 配置中设置 `tailscale.system_interface=true`，使操作系统接口承载已采纳地址。DNS 规则与管理源仍为仅组网，只能通过隧道解析/访问，绝不通过公共 DNS 或物理套接字。

**出口服务拆分透明性。** 出口节点运行 `egress-proxy`（UID 10002：Hysteria 2 位于公共/通配 UDP 监听器，默认 `0.0.0.0:443/udp`；GOST SOCKS5 `21080/tcp` 与中继 `21100-21199/udp` 仅位于已采纳组网地址）和 `egress-ctl`（UID 10003：认证适配器；指标/健康 `9100/tcp` 位于已采纳组网地址；TLS/注册/续期）。公共 HY2 可达性独立于已采纳的组网身份，一个组网身份并不等于一个监听器地址。此拆分不改变移动订阅或 `egress_available` 契约：客户端仅使用渲染后的配置中的出口出站/SOCKS 端点（配置自有的选择器，不硬编码标签/地址），绝不使用出口 UID、指标或监听器绑定。

**通用配置校验。** 引导定位符查询仅在显式确认“获取引导包”后请求 `GET <s>/api/v1/bootstrap/<b>`，如 §2.3 所述（无 Cookie/令牌/请求体、禁用重定向/代理、≤8 KiB、统一 404、`s`/`b`/`f` 绑定），且从不消耗引导包。仅从引导包的 `subscription_url` 获取配置（公共门户源，不同于仅组网管理 `origin` 和 `headscale_url`），禁用重定向、验证 TLS、设置响应体大小上限，并使用 §5.2（Android）与 §3.3（HarmonyOS）所述的受保护物理网络路径；使用 `If-None-Match` 搭配已存储的强 ETag，因此 304 保留已确认配置。门户配置响应使用 `Cache-Control: private, no-cache` 与强 ETag；携带密钥的注册/令牌响应为 `no-store`。更新遵循配置的 `refresh_interval_seconds`（默认 1 小时；最小 15 分钟；最大 24 小时），带 ±5% 抖动，可在进入前台、网络变化或用户显式操作时检查，且仅在应用处于前台时运行；后台刷新默认关闭。校验配置版本受支持并绑定到本设备；组网配置恰含一个 mesh 端点，且其 Tailscale 控制 URL 等于注册引导时的 `headscale_url`（绝不是 `origin`）；配置报告预期的 `phase`（`join` 或 `final`）；final 配置仅在 `egress_available:true` 时才通过配置自有的选择器（而非硬编码标签或节点名称）声明其出口出站；携带 `egress_available:false` 的 final 配置 MUST 不包含出口出站/SOCKS 端点、出口路由或出口更新策略（仅组网；在出口待处理期间有效且 ETag 稳定）。对于组网阶段，校验是分阶段的。join 配置 MUST 携带一个无路由的引导 TUN，其接口地址来自配置信封，为 `169.254.0.0/16` 内的 IPv4 链路本地地址，没有全局/组网路由，也没有默认路由；校验器禁止 join 地址或路由与组网、受管、出口或 LAN 范围重叠，显式链路本地地址除外。final 配置 MUST 在组网/TUN 接口上使用 Headscale 已采纳的 IPv4/IPv6 地址，必须位于已配置的受支持组网前缀内（IPv4 在 `100.64.0.0/10` 内；IPv6 为 `fd7a:115c:a1e0::/48` 内的 `/48–/64`），并与服务器/清单/状态报告的已采纳地址匹配；超出前缀或不匹配的地址作为冲突被拒绝。它携带完整的组网 CIDR 和仅在出口可用时的出口路由、仅将仅组网管理名称（`admin.<domain>`、`internal.<domain>`）映射到已采纳控制节点地址的已签名 `dns_rules`（拒绝公共名称、通配符、外部解析器、超范围或预分配地址）、不含新的成员密钥，以及与 join 配置相同的持久 `state_directory`，从而在切换时保持节点身份。Join→final 切换必须同时通过 IPv4 与 IPv6 的校验；冲突、超出范围或不匹配的已采纳地址会被拒绝。要求出口使用 TLS，拒绝 `insecure`/跳过验证，在出口可用时要求非空的证书公钥固定值字段，并将文档送入固定的 sing-box 检查器。不得假定任何固定 DNS 地址、TUN 前缀、组网 CIDR、状态目录或域名。拒绝未知的必需功能，而不是忽略它们。来自 `/sub/*` 的统一 `404`（未知、已撤销、已禁用或已过期令牌）意味着令牌无效：停止所有订阅轮询，清除配置，断开连接，并要求新的引导包（启用后使用 `reauth`；对于节点无效的已禁用组网设备，由运维者执行 Fresh 的 `reset-enrollment` 然后 `enroll`）；没有其他状态码是撤销分支。首次配置兑换期间的 `409 bootstrap_consumed` 会停止该次注册引导尝试（见上文生命周期）。以 `0600` 权限原子写入候选配置，保留一份上一份配置用于回滚，并仅在核心成功启动后才提升候选配置。当刷新在出口激活后显示 `egress_available:true`（订阅修订递增）时，通过重新连接/重启暂存并应用该配置，而不改变组网身份；待出口配置（`egress_available:false`）保持为仅组网有效，绝不阻塞注册引导或 final 激活。

### 2.4 移动端的 Fresh 授权与二次验证

`Fresh` 指由密码 + TOTP 生成的会话，且 `fresh_until > now`（默认 300 秒，可配置 60–900 秒，`02`/`04`）。仅可信设备会话（未使用密码 + TOTP 的配对密钥登录）永远不是 Fresh，不能单独执行敏感操作。`02-control-plane-data-api.md` 与 `04-security-trust-model.md` 中的操作级授权表是规范性的；敏感操作包括设备创建/注册/禁用/启用/重置注册/撤销/轮换令牌/轮换凭据/注册目标/轮换主机密钥、访问规则写入、可信密钥注册/撤销，以及签名/密钥管理 API。普通写入（重新检查、改名、偏好设置、会话撤销）不要求 Fresh。交互定义由 `07-ux-and-interaction.md` §2.6 规定；移动客户端实现以下内容：

1. 当任何操作返回 `403 fresh_login_required` 时（包括在可信密钥重新认证或恢复清除之后），保留当前路由、选择与表单草稿；打开模态二次验证对话框，而不是替换会话或离开当前页面。对话框说明需要验证的操作，使用密码加可选 TOTP（与登录相同的字段），提交后清除密码，绝不记录或持久化密码，并为密码字段禁用自动填充/剪贴板粘贴建议。
2. 使用现有会话提交 `POST /api/v1/session/step-up`（与登录一样限速；保留会话 ID/Cookie）。成功后，将原始请求重试恰好一次并继续；不会发生第二次登录或配对密钥注册。
3. 按端点和稳定错误码分派二次验证错误。`POST /api/v1/session/step-up` 对错误密码/TOTP 或速率限制绝不返回 `401`：在存在有效会话时，错误凭据（包括错误或重放的 TOTP）→ `403 step_up_failed`（通用、不提供判定预言机、计入登录速率预算）；速率受限 → `429 rate_limited` 并带 `retry_after`；只有真正无效/过期的会话 → `401 session_invalid`。`403 step_up_failed` 或 `429 rate_limited` MUST 留在二次验证对话框/表单内，并保留会话 Cookie、CSRF 依据、路由、选择与草稿，使用户能够在纠正输入或等待后重试；绝不会使会话过期或离开页面。只有来自任何端点的 `401 session_invalid` 才触发全局过期并返回登录（清除草稿与受保护的 UI 状态）。通过 i18n 映射 problem 错误码，绝不回退到更弱的操作或“仍然信任”。
4. 取消时关闭对话框并保留草稿；该操作仍未执行，并显示原因。在重复失败或速率限制时，保持会话完好，绝不回退到更弱的操作或“仍然信任”。
5. 仅可信密钥会话会为敏感操作显示显式的“使用密码验证”入口，会话响应中的 `fresh` 标志决定是否需要对话框。新鲜度随 `fresh_until` 过期；下一次敏感操作会再次提示。退出登录会清除任何待处理的对话框状态。

## 3. HarmonyOS 目标架构

**先打通真实网络。** 复用现有配置校验、两阶段状态机和 Go 引擎。最先交付一份可装到平板的构建，完成验签、系统 VPN 授权、实际 TUN、后台恢复和出口分流。再用 HUKS 注册独立 SSH 密钥，从验签清单取得目标地址、端口和指纹，验证首帧与一份真实文件。文件选择器授权可复用，在权限失效时重新选择。手机复用同一实现。

诊断包可以不含内核。产品包必须加载所需运行库，排除测试身份、模拟网络及测试帧源。将当前“不得链接原生库”的静态断言限定到无内核诊断包。Android 同样按实际 APK 验证，必要时先测量功能完整包，再优化体积或提交明确的预算变更，不能通过关闭 SSH 获得功能验收。

### 3.1 模块与从单一 HAP 的迁移

HarmonyOS 应用保留一个可安装的入口 HAP，其 `module.json5` 声明 `EntryAbility`、网络状态卡片扩展以及非导出的 VPN 扩展能力（由系统启动扩展进程）。代码迁入编译进该 HAP 的本地 HAR 模块；扩展能力仍声明在入口 HAP 中，因为 HAR/HSP 模块无法声明能力。

```text
apps/harmony/
  entry/                 # HAP 外壳：能力、组合根、路由宿主
  libs/core-domain/      # 纯 TS：API 模型、权限逻辑、校验器、状态机
  libs/i18n/             # 生成的 en + zh-CN 目录、术语表、格式化器
  libs/ui-kit/           # 生成的令牌、共享组件、Canvas 原语
  libs/vpn-extension/    # 配置存储/校验器、VPN 状态机、内核适配器
  libs/remote/           # RemoteTransport、Surface/PixelMap 输出端、输入、剪贴板、会话
  libs/files/            # 选择器/分享接入、上传/下载编排
  features/{overview,devices,traffic,security,network,remote,files}/
  patches/               # 应用于固定内核快照的可评审 GPL 补丁
  build/                 # 参数化构建脚本与环境模式
```

| 步骤 | 变更 | 退出标准 |
|---|---|---|
| H0 | 将纯 TS 领域模块与 `entry` 内的 `@kit.*` 导入分离；在 Node 测试中直接导入它们，而不是提取源码字符串 | 领域测试无需模拟平台套件即可运行；无循环导入 |
| H1 | 将 `core-domain`、`i18n`、`ui-kit`（包括生成的令牌）抽取为 HAR 模块 | entry 仅使用公共 API；移除重复颜色；构建与内容检查保持不变 |
| H2 | 将 `remote` 与 `files` 及其原生绑定抽取为 HAR/原生模块 | UI 不持有任何 NAPI 句柄；会话在离开页面时释放；每个会话一个呈现线程 |
| H3 | 将配置校验、VPN 状态机与内核适配器移入 `vpn-extension` | UI 仅通过启动/停止 Want 以及已记录的快照/锁契约进行通信 |
| H4 | 拆分 `features/*`，添加路由注册表，删除手写页面索引与 `@State` 外壳 | 返回栈与深度链接路由由逻辑测试和模拟器冒烟测试覆盖 |

依赖方向：`features → {ui-kit, remote, files, core-domain, i18n}` 与 `vpn-extension → {core-domain, native core}`；`core-domain` MUST NOT 导入 ArkUI、HUKS、RCP 或原生绑定。

### 3.2 状态、路由与 PollingCoordinator

- **状态。** 使用 ArkUI V2 状态（`@ComponentV2`、`@Local`、`@Param`、`@ObservedV2`/`@Trace`、`AppStorageV2`、`PersistenceV2`）。每个功能拥有一个暴露不可变切片的 store；外壳仅保留会话、路由与生命周期状态。轮询结果在发布前按稳定标识符做差异比较，大型设备/流量数组绝不通过 `@Prop` 深拷贝传递，列表键为稳定 ID。
- **路由。** 一个注册表将类型化目标（概览、设备、流量、安全、网络、远程目标、文件目标、设置/许可证）映射到页面构建器和参数校验器。卡片、通知与外部 Want 目标通过同一注册表解析。单个返回栈驱动系统返回，拦截器顺序为：面板/对话框 → 远程输入所有权 → 编辑器 → 页面。未知目标回退并显示提示。进程被回收后绝不恢复远程会话；路由恢复到目标的详情页，并显示显式的重新连接状态。
- **PollingCoordinator。** 一个调度器拥有所有定时器。每个任务声明键、作用域（前台、页面可见、连接状态）、间隔和条件校验器；每个键同时最多只能有一个请求在途；失败时带抖动指数退避（上限 60 秒，遵守 `Retry-After`）；页面切换和进入后台会取消或暂停任务。流量流在可用时使用带 `Last-Event-ID` 的 SSE，并回退到条件 GET（`If-None-Match` → 304 保留数据），同时显示可见的“实时流不可用”指示。失败的流每个会话最多重试一次，随后停留在条件轮询。`401 session_invalid` 会在返回登录前触发一次配对密钥重新认证尝试；来自 `POST /api/v1/session/step-up` 的错误（`403 step_up_failed`、`429 rate_limited`）绝不会使会话过期，并保留在二次验证对话框内且保留草稿（§2.4）。`403 fresh_login_required` 打开二次验证对话框（§2.4），并在成功后重试该操作一次，不丢弃草稿。来自 `/sub/*` 的统一 `404` 停止所有轮询并要求新的引导包（或者，对于节点无效的已禁用组网设备，由运维者执行 `reset-enrollment` 后再使用新的 `enroll` 引导包）；`409 bootstrap_consumed` 停止注册引导尝试且绝不重试。一个复用的 HTTP 会话提供 keep-alive；在热路径上禁止每个请求新建会话。

### 3.3 VPN 内核与生命周期

- **固定内核。** HarmonyOS 内核使用固定的 `singbox_harmony` 快照、sing-box 版本、工具链与 NDK，并连同哈希记录在版本锁文件中。源码由脚本获取到被忽略的缓存中；可评审补丁位于 `patches/`，应用于干净的固定树，并在上下文不匹配时显式失败。上游升级会更改固定项并重新运行原生检查。Go 内存限制、GC 调优、流量总计与 `FreeOSMemory` 修剪是仅有的组网挂钩；导出符号仅限于 visibility、check、start、stop、stats、update-physical-net、trim、TUN 名称与私有文件辅助函数。
- **进程边界。** 内核仅在 VPN 扩展进程中运行；UI 进程从不加载内核库。内核出站套接字被豁免于 TUN，因此隧道永不自递归。join 配置、final 配置与阶段轮询的获取在受保护的物理网络套接字上运行，绝不通过候选或当前隧道；连接后，管理 API 流量与 DNS 规则/管理源解析使用组网，而不是内核的物理网络路径。join 与 final 配置共享同一持久 Tailscale `state_directory` 和节点身份；分阶段地址校验（§2.3）适用于 join 链路本地地址与已采纳的 final IPv4/IPv6 地址（包括 IPv6 前缀约束）。sing-box 与 remote-go 保持为独立的原生库，绝不在同一进程中共存。
- **内存。** Go 堆软限制与 GC 调优遵循 `11-performance-engineering.md` §5.4；修剪在启动后、内存压力事件时（限速）以及进入后台时运行。软限制不是硬上限：进程 RSS（原生 shim、Go 运行时、缓冲区）是被预算的指标，在调优前测量并按发布版本记录。VPN 进程内存上限/目标、冷启动、帧率、输入延迟与电池指标由 `11-performance-engineering.md` §4.3 所有并分类（硬件敏感指标在指定设备上 Track），此处不再重复。
- **状态与锁契约。** 扩展在私有存储中获取非阻塞锁租约；操作系统在进程结束时释放它。它发布原子状态快照（`state`、`profile_phase`、`profile_revision`、计数器、`updated_at`、代次），在阶段转换时执行 fsync，其他时候合并写入。UI 校验锁所有权与新鲜度（`running` 时 ≤10 秒），并区分已停止、运行中与已回收。过期锁意味着进程已被回收，绝不表示“仍然连接”。
- **启动/停止与恢复。** UI 通过扩展能力启动/停止，带事务代次与超时（启动 30 秒，停止 8 秒）；超时只能回滚其自身的代次。仅允许从已确认的 `stopped`/`failed` 状态启动。进程被回收后，UI 显示“连接已中断”并提供重新连接；显式用户偏好可在共享的自动重连预算内启用自动重启（任意 5 分钟窗口内最多三次带抖动的尝试，绝不循环）。UI 在进程终止时清除内存中的会话状态，并使用配对密钥重新认证。
- **长时任务与网络重绑定。** dataTransfer 持续任务附加到 UIAbility，仅在用户发起连接且扩展报告运行中/等待中之后才请求。如果系统取消它，则释放它且不自动重新请求；此后隧道仅依靠系统规则存活，UI 也如实说明。在默认网络、接口或能力变化时（合并处理），扩展将物理网络更新通知内核，在不失败的情况下处理“无默认网络”，并且除非引擎要求，绝不重启隧道。
- **订阅流程。** 适用 §5.5 的共享状态机：对 pending 的组网设备进行 join 配置注册引导（原子消耗引导头、VPN 注册、final 配置轮询 ≤60 秒、校验、使用同一状态目录与节点身份原子切换），对已注册设备与 `proxy_only` 设备直接使用 final 配置，在连接/更新前从门户通过受保护物理网络进行条件获取，通用校验，暂存候选配置，启动失败时回退到上一份配置一次，仅在成功启动后确认，统一 404 时清除并断开且要求新的引导包（重新启用后 `reauth`；当已禁用组网节点无效时，由运维者执行 `reset-enrollment` 然后 `enroll`），409 停止注册引导，以及撤销时清除。携带 `egress_available:false` 的 final 配置在出口待处理时被接受并以仅组网方式应用；当刷新在出口激活后显示 `egress_available:true` 时，通过重新连接/重启暂存并应用它，而不改变组网身份。会话中途不会在未经用户确认或安全撤销的情况下切换配置。订阅刷新默认 1 小时（最小 15 分钟，最大 24 小时），后台刷新默认禁用，且不生成额外探测流量。

### 3.4 设备岛屿渲染

设备岛屿由两个 Canvas 图层组成：静态设备层与动态流动层。设备层渲染到离屏缓存（`OffscreenCanvas` 或缓存的 `PixelMap`），仅在布局、选择、主题或设备呈现变化时重绘。选择和打开过渡使用属性动画与变换来对预渲染图层做动画，而不是每帧重新渲染整个图层。流动层仅绘制活动光束，复用缓存的渐变/精灵，避免在热循环中逐节点使用 `shadowBlur` 和创建渐变，并由显示帧回调而非 `setTimeout` 驱动，受刷新率限制，并在省电模式、低电量或页面隐藏时降至 30 fps。设备查找使用预构建的 `Map<id, Node>`；列表键为不含坐标的稳定 ID；拖动在手势期间偏移缓存节点，并只提交一次布局；未变化的轮询结果不重建节点。尊重减少动态效果设置，并保留文本/列表回退以满足无障碍需求。

### 3.5 远程桌面、输入、剪贴板与文件

鸿蒙与 Android 共用[手机和平板操作规则](07-ux-and-interaction.md)第 3.6 节。触控区域与远端画面共用固定视口。

- **帧路径。** 当格式与步幅匹配时，优先使用原生表面（`XComponent` + 专用呈现线程 + 零拷贝原生缓冲区）；否则回退到 PixelMap。回退路径显式限速（约 20 fps、降低分辨率），绝不每 16 ms 轮询；仅将脏矩形复制到表面。帧缓冲区有界（解码 + 发布 + 最多两个在途帧），并有硬内存上限与低内存时的修剪。RFB 认证后，客户端发送 `SetPixelFormat`（类型 0），使用规范的固定 32-bpp true-colour 格式（32 位每像素、深度 24、big-endian-flag 0、true-colour 1、红/绿/蓝最大值 255、移位 16/8/0、alpha 忽略/为零、确切长度 20、零填充），主机防护允许并校验该格式；该格式固定并在测试中验证，解码器仅接受该规范格式，并拒绝任何其他格式。`SetEncodings` 仅提议和接受防护允许的编码/伪编码：Raw (0)、CopyRect (1)、Hextile (5)、仅过滤器类型 0–4 的 Tight (7)、DesktopSize (−223)、ExtendedDesktopSize (−308)、Fence (−312)，以及仅在授予剪贴板时使用文本扩展；客户端 MUST NOT 提议或接受 Continuous Updates (−313)、Tight JPEG/PNG 子编码、QualityLevel/CompressLevel、ZRLE/TRLE 或未知编码。质量预设由请求节奏控制：1.x 从不提议或接受 RFB Continuous Updates (−313)，即使服务器公告支持，也绝不发送或启用 `EnableContinuousUpdates`（服务器消息仅可出于安全目的解析），并按协议忽略/关闭不支持的服务器提议；Smooth/Balanced/Low 以每秒 60/30/15 次请求更新的节奏发送增量 `FramebufferUpdateRequest`，Auto 仅在延迟/队列带滞回的情况下切换档位。实际达到的更新率可能低于请求值，并标注为请求节奏，绝不作为保证的帧率。
- **输入。** 输入按显示帧批处理：指针移动合并到帧内最新位置；按钮、滚轮与按键事件保持顺序且绝不丢弃；按住的键/按钮在失焦、会话关闭或进入后台时收到抬起事件。队列有界，在背压下仅允许丢弃冗余的指针移动。输入受 `control`、前台可见性、解锁状态与显式控制所有权门控。
- **剪贴板。** 仅通过显式按钮或快捷键操作；文本在 UI 和引擎中都校验为 UTF-8、无 NUL、至多 64 KiB。复制（远程到本地）在获取前记录本地剪贴板变更计数，如果期间本地剪贴板发生变化则丢弃写入。粘贴（本地到远程）仅在用户显式操作后读取本地剪贴板，并发送该快照，不再重新读取。仅当 `remote=control` 且 `clipboard=true` 时允许复制。
- **文件。** 使用系统文档/照片选择器作为来源，并将可读 fd 传给引擎，由引擎借用并复制；应用在成功、失败和取消时关闭自己的 fd。上传使用主机自有的 `ownmesh-transfer` 子系统（begin/resume/write/commit/abort/status；§6.4），绝不通过原始 SFTP 创建或重命名主机上的 `.ownmesh-part-*` 临时文件。下载在用户选择的根目录中的客户端本地临时文件（带加密定位符注册表）写入，校验大小与 SHA-256，执行 fsync，然后提交到目标，并拒绝覆盖非空目标。共享文件通过系统分享 Want 到达：限制为 16 个文件、30 分钟内存队列，校验 URI authority（绝不能是本应用自身的包名）并拒绝路径遍历或控制字符，仅在所需期间持有 URI 授权（分享 Intent 授权是瞬时的，绝不持久化）。为跨进程终止的可续传传输，用户选择的文件夹授权以不透明 `root_id` 记录在加密根注册表中；传输日志仅存储加密相对路径、根 ID 以及用于可续传上传的主机不透明 `transfer_id`（§6.4），绝不存储主机临时名称。授权缺失或过期会使传输日志进入 `needs_reselect`，UI 要求用户重新选择。不请求宽泛的存储权限。

### 3.6 密钥与 HAP 构建

HUKS 持有两个独立的不可导出 P-256 密钥（配对与 SSH），在设备首次解锁后可访问；签名转换由黄金向量覆盖。Asset Store 持有桌面密码绑定（账户、主机指纹、SSH 公钥点、目标设备 ID），其属性为设备解锁后可访问、绝不同步；还持有配置指针、传输日志定位符 AEAD 密钥，以及加密根注册表（不透明根 ID 映射到 HarmonyOS 选择器授权）；配置文件权限为 `0600` 并以原子方式替换。机密存储被排除在备份之外。

构建脚本 MUST NOT 包含绝对工具路径、用户目录名或签名路径。一条已记录的配置链——默认值、已提交的环境模式、被忽略的本地配置、然后是环境覆盖——提供 DevEco/SDK/NDK 路径、Go 工具链、上游缓存目录、输出目录、变体，以及绝不用于官方产物的可选本地测试签名材料。变体为 `release`（仅 arm64-v8a；默认未签名；可选签名仅用于本地非官方构建）与 `debug`（x86_64 模拟器加 arm64 设备）；内容检查器按变体校验预期的 ABI 集合，因此 release HAP 绝不携带模拟器二进制。检查器还校验扩展声明、权限、原生符号导出与品牌字符串、不存在密钥/证书/夹具、许可证文件以及版本一致性。

许可证与源码义务（针对 HAP）：每个源文件都带有 SPDX GPL-3.0-or-later 标识符；HAP 打包 `LICENSE`、完整的第三方声明（包括内核和 remote-go 的每个 Go 依赖）以及校验和的许可证 rawfiles；发布版附带 SBOM 和对应源码包，其中包含固定的上游提交、补丁、锁文件和构建说明。拉取请求 CI 在托管 runner 上运行静态检查、TypeScript/Node 领域测试、Go 引擎测试、令牌/目录生成检查、许可证/机密扫描以及产物内容检查（PR 检查是静态的，不需要标签产物）。每个发布标签 MUST 在自托管 Windows runner/构建机器上运行强制性的未签名 HAP 构建，产出未签名 HAP，附带 SHA-256 哈希、CycloneDX SBOM/来源证明、声明与对应源码清单；缺少标签构建证据即为 BLOCKED。可选的每夜冒烟构建/模拟器冒烟测试运行在单独的非门禁自托管通道上，该通道不持有任何签名材料。官方 HAP 签名仅在离线发布签名环境或组织 HSM/硬件令牌中进行，遵循 `13-open-source-governance.md` §6 与 ADR-0010 的发布签名保管规则：发布时由唯一维护者使用离线硬件令牌签名，任命第二名维护者后强制实行双人保管。发布作业在发布前验证签名、校验和与已签名发布清单。签名材料绝不进入普通 CI、PR runner 或仓库。

## 4. Android 目标架构

### 4.1 Gradle 项目与模块

新的 Android 客户端位于 `apps/android/`，使用固定的 Gradle wrapper（校验分发校验和），并以 `gradle/libs.versions.toml` 作为唯一的版本目录。`compileSdk` 与 `targetSdk` 为 36；`minSdk` 为 26。Kotlin 2.x、Compose 编译器插件、Compose BOM、Material3、Navigation Compose、Hilt、kotlinx.serialization 与 OkHttp/SSE 均在目录中固定。发布构建仅支持 arm64-v8a；调试构建增加 x86_64 供模拟器使用。

| 模块 | 内容 | 规则 |
|---|---|---|
| `app` | Activity、导航宿主、DI 图、构建变体、深度链接 | 唯一将各功能连接在一起的模块 |
| `core:designsystem` | 生成的令牌对象、Compose 主题、共享组件、图标 | 无业务逻辑或网络 |
| `core:model` | 生成/校验的 API DTO 与领域模型 | 无 Android 框架依赖 |
| `core:network` | HTTP 客户端、会话/CSRF 状态、条件 GET、SSE、PollingCoordinator、用于引导定位符查询的物理网络获取器（GET，无 Cookie/令牌/请求体，禁用重定向/代理，≤8 KiB，统一 404）以及 join/final 配置/阶段轮询 | 无 UI；不持久化会话机密；绝不向引导查询发送令牌/Cookie |
| `core:datastore` | DataStore 偏好设置、快照存储、应用私有文件、加密的传输日志根注册表（不透明根 ID、可持久化 SAF 树 URI）、客户端本地下载临时注册表与定位符存储 | 无原始机密；传输日志中无明文路径或主机临时名称 |
| `core:security` | Keystore 密钥、签名回调、EncryptedFile、引导定位符校验/规范解析与 `s`/`b`/`f` 绑定、包含 `signature` 的完整签名引导包指纹、8 KiB 上限与引导包解析（`purpose`、条件字段 `headscale_url`、32 位十六进制 `bootstrap_id`）、按主体清单验证（JSON 对象信封、带状态字段的 `authority_keys`、既有信任状态、忽略见证签名、仅允许既有合格签名者引入未见后继 kid 的经认证追赶、仅向前推进的密钥迁移与永久墓碑、`revision`/`sequence`、不含序号/时间戳的内容摘要）、目标证书校验（`revision`、`certificate_id`）、传输日志 AEAD 密钥 | 无 UI；失败关闭；绝不提升 `verify_only`/`retired` 密钥或复活已入墓碑的 kid |
| `core:vpn` | VpnService、FGS、绑定的 `SocketProtector` AIDL、libbox 绑定、带持久 Tailscale 状态目录的 join/final 配置存储、分阶段地址校验、`egress_available` pending/active 处理、VPN 状态机 | 绝不直接链接进功能模块 |
| `core:remote` | JNI shim（fd 分离与 `finally` 关闭）、引擎外观层、Surface/Bitmap 输出端、输入批处理器、剪贴板、`ownmesh-transfer` 客户端与文件 | 延迟加载原生库 |
| `feature:{onboarding,overview,devices,traffic,security,remote,files}` | Compose 屏幕与视图模型 | 仅依赖 `core:*` |

功能模块 MUST NOT 相互依赖，且 `core:*` 模块 MUST NOT 依赖 `feature:*`。JNI 类、序列化模型与原生方法名称由 release R8 规则保留；网络安全配置禁用明文流量；测试夹具与调试屏幕从发布版中排除，发布检查会断言这一点。

### 4.2 Compose、自适应导航与 i18n

- **设计。** Material3 仅作为行为脚手架使用；完整的 `ColorScheme`、排版、形状、间距、动效与层次来自生成的令牌：暖雪花石膏色浅色调、深曜石色深色表面与清爽的蓝色强调色，显式避免默认 Material 紫色，并禁用动态颜色以保持对比度与识别度。玻璃/材质仅限于导航和浮动层，并在减少透明度时使用纯色回退，远程视口始终使用深色令牌。
- **导航与自适应布局。** 紧凑宽度使用底部标签栏，包含四个顶级目标（概览、设备、流量、安全）以及上下文相关的远程/文件目标；中等宽度使用导航栏；扩展宽度使用导航栏加列表-详情双栏，用于设备、远程和文件。窗口大小类别处理可折叠设备和旋转。支持 targetSdk 36 的边到边 WindowInsets 与预测性返回。返回先释放输入所有权，再关闭会话/路由。类型化 Navigation Compose 路由覆盖引导定位符深度链接与卡片/通知目标；定位符深度链接严格按 §2.3 解析，在任何网络调用前要求显式“获取引导包”确认，绝不嵌入引导包/令牌，也绝不自动替换信任；UI 状态通过保存的状态在进程终止后存活，会话则不会。
- **远程/文件呈现。** 全屏沉浸式布局，带显式的“取得控制”入口、输入所有权指示器，以及仅在控制期间可选的保持屏幕常亮。通知与横幅区分仅查看、控制与已断开状态。
- **i18n。** 字符串资源从共享目录生成到 `values/strings.xml`（英文默认）与 `values-zh-rCN/strings.xml`；Android lint 会在硬编码可见文本上失败。字符串目录与面向用户的文档在同一 PR 中双语更新，而设计文档/ADR 在 10 个工作日内保留 zh-CN 镜像（`13-open-source-governance.md` §4）。格式化对字节、速率、时间戳与相对时间使用感知区域设置的格式化器；复数使用资源复数。应用内语言选择（系统、English、简体中文）应用按应用区域设置 API。API 错误通过机器码映射，缺失键会使构建失败。TalkBack 标签、48 dp 触控目标、动态字号与减少动态效果为必需项。

### 4.3 进程与服务拓扑

```mermaid
flowchart LR
    subgraph Main["主应用进程"]
        UI["Compose UI + 功能视图模型"]
        NET["core:network<br/>会话、CSRF、轮询、SSE"]
        REM["core:remote<br/>Kotlin 外观层 + C++ JNI shim"]
        SEC["core:security<br/>Android Keystore"]
        DS["core:datastore<br/>DataStore、EncryptedFile、传输日志根"]
    end
    subgraph Vpn["VPN 进程（:vpn）"]
        VS["VpnService + 唯一前台服务"]
        LB["由固定源码构建的 libbox"]
        PS["join/final 配置存储<br/>已确认 + 候选 + 状态目录"]
        SM["VPN 状态机"]
    end
    CP["控制面 v1 管理虚拟主机<br/>仅组网"]
    PORTAL["公共门户<br/>/sub, /usage, well-known, /api/v1/bootstrap/{32hex}<br/>受保护物理套接字"]
    HOST["受管主机<br/>services/host-agent :22380<br/>SSH 允许列表、RFB 防护、ownmesh-transfer"]
    SYS["Android 系统<br/>始终开启、通知、Doze"]
    UI --> NET --> CP
    NET -.->|"引导定位符查询/join/final 配置/阶段轮询/撤销获取<br/>VpnService.protect() 物理套接字"| PORTAL
    UI --> REM --> HOST
    UI --> SEC
    UI --> DS
    UI <-->|"绑定 AIDL + 状态快照"| VS
    VS --> SM
    VS --> LB
    VS --> PS
    SYS -->|"始终开启启动 / 撤销"| VS
```

VPN 服务运行在专用的 `:vpn` 进程中，使内核堆与原生崩溃影响面同 UI 隔离，服务可以独立重启，且回收行为符合操作系统对始终开启 VPN 的契约。UI 通过 AIDL 绑定，并同时读取持久化快照，因此状态可在绑定间隙中存活。远程引擎在主进程中通过 JNI 延迟加载；原生库在进程终止前无法卸载，因此会话会被显式销毁，引擎在退出登录后以最小内存空闲。跨进程流量仅携带状态、配置修订/阶段与错误码——绝不携带原始代理凭证或 SSH 密钥。管理 API 与 DNS/管理源流量使用组网隧道；只有引导定位符查询/配置/门户获取使用受保护的物理网络套接字。

## 5. 使用 libbox 与 VpnService 的 Android 网络

### 5.1 libbox 供应链与配置

- **固定依赖。** Android `libbox` AAR 在专用的可复现 CI/发布作业中由固定 sing-box 源码标签构建，使用固定的 Go、NDK 与 gomobile 工具链；不假定存在官方预构建 AAR。仅当存在针对确切固定标签的上游 AAR，且其摘要与构建元数据匹配固定项时，才 MAY 使用经验证的上游 AAR。AAR 绝不提交到仓库。其源码标签、Go/NDK/gomobile 版本与工具链摘要、补丁、构建参数及 SHA-256 记录在锁文件、Gradle 依赖验证元数据以及发布 SBOM/清单中；CI/发布作业生成 CycloneDX SBOM、校验和与许可证声明（GPL-3.0-or-later 以及完整的第三方声明随 APK 发布），任何补丁都会公开。
- **原生约束。** 发布版仅包含 arm64-v8a，调试版另含 x86_64。包中每个 `.so` 的 ELF `PT_LOAD` 段都必须按 16 KiB 页对齐，并剥离非预期的调试符号。原生库加载失败时须提示用户如何处理。
- **自托管 APK。** 完整版同时包含 libbox 和使用 Android 密钥库签名的 SSH。设置 `jniLibs.useLegacyPackaging = true`，用 DEFLATE 压缩原生库，安装时由 Android 提取。必须检查包内清单的 `android:extractNativeLibs=true` 和解压后每个 ELF 文件。arm64 发布 APK 仍不得超过 65 MiB。安装会保留 APK，提取的原生库还要占用约 65 MiB，另需为 ART 和应用数据预留空间。最新服务回调只能确认本机 VPN 已启动。对端可达性与 SSH 端到端连接仍须通过真机验证。
- **配置。** 控制面渲染 sing-box 配置；客户端校验它（配置阶段、分阶段 TUN/接口地址与路由、DNS、MTU、标签、入站数量、按 §2.3 的功能标志），将 TUN fd 与配置传给 `:vpn` 中的 libbox，并且不改写路由规则。join 配置包含 `tailscale` 端点（`control_url = headscale_url`）、一次性认证密钥、持久 `state_directory`，以及一个无路由的引导 TUN，其链路本地地址位于 `169.254.0.0/16`，没有全局/默认路由。final 配置使用位于已配置受支持前缀内、与服务器报告的已采纳地址匹配的 Headscale 已采纳 IPv4/IPv6 地址（IPv4 在 `100.64.0.0/10` 内；IPv6 为 `fd7a:115c:a1e0::/48` 内的 `/48–/64`）、完整的组网路由、仅在 `egress_available:true` 时的出口路由与出站、DNS 规则，以及 TLS 固定值，并使用相同的 `state_directory` 与节点身份。携带 `egress_available:false` 的 final 配置是有效的仅组网配置，不携带出口出站/SOCKS 端点或出口更新策略；当刷新稍后报告 `egress_available:true` 时，应用通过重新连接/重启暂存并应用它。客户端从不插入预分配或硬编码的组网地址。不支持的必需功能会拒绝该配置。任何 Clash/控制 API 均被禁用或仅绑定回环，绝不暴露；移动配置中不启用 API 密钥。固定内核的构建标签是固定的并已记录，运行时不加载任何插件。

### 5.2 VpnService、路由、DNS、MTU、始终开启

- **单一 VpnService。** `VpnService.Builder` 用经验证配置的 TUN 部分填充：IPv4/IPv6 地址（在 final 配置中为 Headscale 已采纳的组网地址，必须位于已配置的受支持前缀内，并与服务器报告的已采纳地址匹配）、DNS 服务器、MTU（配置值，默认 1280，接受范围 1280–1500）、本次连接模式的路由、会话名称和当前网络的计费标志。join 使用无路由的链路本地地址（`169.254.0.0/16`）。通过 final 校验后才使用已采纳的地址。默认仅组网，只安装对应的组网网段。用户主动开启且配置含有效出口时才使用全隧道和隧道 DNS。详见[移动端路由与 DNS](03-network-tunnels-traffic.md)。1.x 不使用按应用包含/排除列表与 `allowBypass()`（R2-09）；路由决策（直连/局域网/组网/出口）编译在经过验证的 sing-box 规则中，绝不在应用代码中。只有引导/join/final 配置/阶段轮询刷新的套接字在物理网络上使用 `VpnService.protect()`。`setBlocking` 根据 libbox 栈选择，并在仪器化测试中断言。`establish()` 返回 null 时报告为 `vpn_conflict` 或 `consent_required`，绝不忽略。
- **套接字路由。** 引导定位符查询（仅在显式确认后 `GET <s>/api/v1/bootstrap/<b>`；无 Cookie/令牌/请求体；禁用重定向/代理；≤8 KiB；受 `s`/`b`/`f` 绑定）、引导/join 配置、final 配置、阶段轮询、订阅/配置与撤销刷新下载，都在绑定到活动物理网络并使用 `VpnService.protect()` 保护的套接字上运行，且该套接字位于拥有 VpnService 的进程中（`:vpn` 执行获取，或向主进程获取器暴露绑定的 `SocketProtector` AIDL）；它们 MUST NEVER 穿越候选或当前隧道，且 MUST NOT 依赖组网 DNS 或正在校验的配置。这些获取的名称解析使用物理网络的解析器，绝不使用隧道的 DNS。管理 API 与 SSE 流量在连接后使用组网隧道，绝不使用受保护的物理套接字；门户/配置获取绝不使用组网。同一受保护物理网络路径用于：任何隧道建立之前的定位符引导查询与引导/join 注册引导（查询不发送 Cookie/令牌/请求体，且不消耗引导包）、join 隧道运行期间的 final 配置轮询，以及 VPN 活动或重建期间的订阅/配置/撤销刷新；引导 MUST NOT 建立或依赖隧道来完成获取。应用 MUST NOT 调用 `allowBypass()`，按应用分流在 1.x 中仍不在范围内。如果隧道未建立，管理流量不可用，而不是回退到物理网络。引擎出站套接字通过 libbox 的平台接口保护。测试 MUST 覆盖：引导定位符解析/拒绝重复/未知/额外查询/规范百分号编码、显式确认前不发起获取、查询 GET 无 Cookie/令牌/请求体且统一 404/超长拒绝、IPv4 与 IPv6 的 join → final 轮询、final 地址的冲突/不匹配拒绝（包括超出 `fd7a:115c:a1e0::/48` 的 IPv6）、出口待处理（`egress_available:false`）然后出口激活的刷新/重新连接、隧道断开与重建期间的配置/订阅刷新（包括坏候选与回滚），以及 409/404 处理。
- **DNS 与失败关闭行为。** 隧道 DNS 由配置驱动；如果配置无效或隧道未建立，隧道流量失败关闭，而不是回退到系统 DNS。物理网络配置获取仅使用上述物理网络解析器。DNS 规则与管理源保持仅组网：final 配置激活后，管理/内部名称仅通过隧道解析与连接，绝不通过公共 DNS 或受保护套接字。
- **始终开启兼容性。** 应用可被选为系统始终开启 VPN。系统可在没有 UI 的情况下启动服务：服务恢复最后确认的 final 配置并以幂等方式启动（没有已确认 final 配置的设备保持断开）；首次解锁前，凭据保护的存储不可用，因此 MUST NOT 建立连接，并必须通知“解锁以启动”，同时系统锁定会持续阻断流量。在始终开启模式下，同意已经授予，因此不显示 `VpnService.prepare`；`onRevoke` 会拆除全部状态。
- **单一 VPN 限制。** Android 允许一个活动的 VpnService。当另一个 VPN 接管或用户撤销我们时，`onRevoke` 触发或 `establish()` 失败；服务以具体原因转为已停止，并解释冲突，可选提供指向系统 VPN 设置的深度链接。它绝不与其他 VPN 对抗，也绝不循环重试。应用绝不通过程序方式切换始终开启。
- **网络变化。** 默认网络回调会更新底层网络、计费标志与 libbox 的物理接口；变化不会重启隧道，除非引擎要求，且只要流量仍在流动，状态机就不把这些变化计为重新连接尝试。接口丢失会以真实状态将隧道标记为服务受限。

### 5.3 前台服务、通知、权限

- **清单。** VPN 服务为非导出、受 `android.permission.BIND_VPN_SERVICE` 保护、位于 `:vpn`，并声明 `android:foregroundServiceType="specialUse"`，其 `PROPERTY_SPECIAL_USE_FGS_SUBTYPE` 属性描述用户发起的 VPN 隧道，同时声明 `FOREGROUND_SERVICE` 与 `FOREGROUND_SERVICE_SPECIAL_USE`。Android 14 起没有专用的 VPN 前台类型；`dataSync` 与 `connectedDevice` 错误描述了该工作并带有时间限制，而 `specialUse` 是持久、用户启动的 VpnService 的准确类别。这是唯一的前台服务，也是唯一声明的前台服务类型；不声明传输专用服务。如果应用通过商店分发，此选择需要商店政策论证，并记录在发布检查清单中。
- **生命周期。** 服务在每条启动路径上都在平台窗口内调用 `startForeground`。遵守后台启动限制（Android 12+）：UI 发起的连接从前台启动；始终开启启动由系统发起，并在 API 34–36 上测试。对于普通用户启动，服务不是 sticky；始终开启重启由系统驱动。`onTaskRemoved` 会在保留通知的同时保持活动 VPN 运行。不存在传输专用前台服务：应用进入后台时，文件传输在当前分块完成后暂停，并在返回前台或用户显式操作后继续（§6.4）。
- **通知通道。** `vpn_status` 使用低重要性、持续显示、无声音/振动，并仅在状态转换时更新（速率显示为可选，且至多每 30 秒一次）。`vpn_alerts` 对失败、冲突和撤销使用默认重要性，每次事件一个警报。通知显示状态、配置修订和“打开应用”操作；允许用户发起的断开/重新连接操作。不存在推广性或无关通知。
- **权限。** 清单仅请求 `INTERNET`、`ACCESS_NETWORK_STATE`、`FOREGROUND_SERVICE`、`FOREGROUND_SERVICE_SPECIAL_USE` 与 `POST_NOTIFICATIONS`；可选的应用锁 MAY 增加 `USE_BIOMETRIC`。不声明位置、存储、联系人、包可见性、悬浮窗或电池豁免权限，也不声明 dataSync 前台服务或权限（`FOREGROUND_SERVICE_DATA_SYNC`）。通知权限 SHOULD 在首次连接时结合理由按情境请求；如果被拒绝，服务仍运行，应用内 UI 说明状态可见性降低。VPN 同意仅使用 `VpnService.prepare`。

### 5.4 Doze、OEM 限制与真实状态

Doze 会在维护窗口期间推迟后台工作并限制网络；前台服务受支持，但无法免受厂商任务清理器的影响，OEM“电池优化”仍可能终止 VPN 进程。没有任何应用侧技巧能解决这一点。真实且受支持的路径是系统始终开启 VPN，加上可选的、由用户引导的电池不受限制状态。应用 MUST NOT 伪造保活、运行闹钟循环、持有不必要的唤醒锁，或反复提示豁免；当用户请求故障排查时，MAY 提供指向系统 VPN 与电池设置的单个显式深度链接。状态从新的服务快照报告；如果快照早于 10 秒或绑定丢失，UI 显示“状态未知”，而不是“已连接”。意外断开后，仅当用户启用了重新连接且应用处于前台或始终开启模式时，自动重新连接限于任意 5 分钟窗口内最多三次带抖动的尝试；否则 UI 提供手动重新连接。

### 5.5 订阅、回退与重新连接状态机

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> FetchingJoin: 带 enroll 引导包的待注册组网设备
    Idle --> FetchingFinal: 已注册或 proxy_only 连接 / 始终开启启动
    FetchingJoin --> Registering: 200 join 配置，引导头已消耗
    FetchingJoin --> Failed: 409 bootstrap_consumed / 404 / 校验失败
    Registering --> PollingFinal: join 配置已启动，节点正在注册
    PollingFinal --> PollingFinal: phase=join，带抖动退避
    PollingFinal --> Validating: 200 final 配置（目标 ≤60 秒）
    PollingFinal --> Failed: 404 令牌无效或已禁用
    FetchingFinal --> Validating: 200 final 配置
    FetchingFinal --> Idle: 304，使用已缓存的 final 配置
    FetchingFinal --> Failed: 404 令牌无效或已禁用
    Validating --> Preparing: 有效，分阶段地址，相同状态目录，已处理 egress_available
    Validating --> Failed: 无效或已撤销
    Preparing --> Connecting: 同意 + TUN fd
    Connecting --> Running: 引擎已启动，配置已确认
    Connecting --> Reconnecting: 启动失败，存在上一份配置
    Reconnecting --> Running: 上一份配置已启动
    Reconnecting --> Failed: 上一份配置失败或尝试次数耗尽
    Running --> Reconnecting: 意外断开且启用自动重连
    Running --> Stopped: 用户断开或 onRevoke
    Running --> FetchingFinal: 显式配置刷新或出口已激活
    Failed --> FetchingFinal: 瞬时失败的手动重试（绝不针对 404/409）
    Failed --> FetchingJoin: reset-enrollment 后使用新 enroll 引导包（pending 设备）
    Failed --> Idle: 已导入新的 reauth 引导包
    Stopped --> Idle
```

HarmonyOS 的 `vpn-extension` 与 Android 的 `core:vpn` 实现相同规则：

1. **两阶段注册引导。** 公共定位符查询仅在显式“获取引导包”确认后发起，并通过 `s`/`b`/`f` 校验（04 §4.2、§2.3）；它从不消耗引导包。对于待注册的组网设备，首次 `GET /sub/{token}` MUST 通过受保护的物理网络路径发送 `X-OwnMesh-Bootstrap: <bootstrap_id>` 并收到 `phase=join`，同时原子消耗引导包。校验 join 配置（`tailscale` 端点 `control_url == bundle.headscale_url`、一次性认证密钥、无预分配组网地址、无路由的引导 TUN 且其链路本地地址位于 `169.254.0.0/16`、无全局/默认路由、持久 `state_directory`），启动它，并让节点向 Headscale 注册。以抖动退避轮询 `GET /sub/{token}` 直到 `phase=final`（目标 ≤60 秒），校验 final 配置（位于已配置前缀内且与服务器报告的已采纳地址匹配的 Headscale 已采纳 IPv4/IPv6 地址、`control_url == headscale_url`、TLS 固定值、完整组网路由、仅在 `egress_available:true` 时的出口路由/出站、相同 `state_directory` 与节点身份），然后原子切换，并仅在核心启动后提升。`409 bootstrap_consumed` 停止注册引导尝试并要求新的引导包；如果 60 秒内未观察到 final，继续有界轮询并显示待激活，而不注册第二个节点。`proxy_only` 设备在一个阶段内收到 final 订阅；已注册设备直接获取 final 配置。Join→final 针对 IPv4 与 IPv6 进行测试；冲突、超出范围或不匹配的已采纳地址会被拒绝。
2. 通过受保护的物理网络路径（Android `VpnService.protect()`；HarmonyOS 在连接/更新前使用物理网络）从 `subscription_url` 进行条件获取，使用 `If-None-Match`，禁用重定向，验证 TLS，并设置大小上限。`304` 保留已确认配置；来自 `/sub/*` 的统一 `404`（未知、已撤销、已禁用或已过期令牌）停止所有轮询并要求新的引导包：清除所有配置，断开连接，并说明原因；没有其他状态码是撤销分支。网络/5xx 失败保留最后确认的配置，并按计划以抖动退避重试。
3. 使用通用校验器与内核检查器进行校验。暂存新的候选文件；绝不原地覆盖已确认配置。
4. 启动候选配置；失败时用上一份配置重试一次；成功时确认候选并删除被取代的配置。候选确认要求核心正在运行且候选仍是最新的。
5. 未经用户确认，绝不在会话中途切换配置，强制安全撤销和下述出口恢复迁移除外。Join→final 切换是在完整校验后、使用同一节点身份的注册引导迁移。网络变化会更新物理路径，只要流量仍在流动就不计为失败。
6. 自动重连限于任意 5 分钟窗口内最多三次带抖动的尝试（1 秒、2 秒、4 秒，封顶）；手动重试会重置计数器。进程终止恢复：始终开启路径由系统重启，并在存储解锁后恢复最后确认的 final 配置；UI 路径重新绑定并显示持久化快照。相同的 5 分钟内三次预算也约束跨进程终止的重启；耗尽后需要手动操作。
7. 禁用/启用与凭据轮换：禁用期间，`/sub` 返回统一 `404`，因此轮询停止且配置被清除。`enable` 分支：对于 `proxy_only` 设备，无需任何 Headscale 节点即可启用并恢复 `active`；对于具有有效现有 Headscale 节点/地址的组网设备，恢复 `active`；两者都需要导入新的 `reauth` 引导包，因为客户端已停止轮询。节点/地址缺失或无效的组网设备返回 `409 device_state_invalid` 并带 `recovery:"reset-enrollment"`：UI 绝不提供不可能成功的 `enroll`；它提供“重置注册”，该操作需要 Fresh 会话（密码 + TOTP 二次验证；登录或可信设备二次验证按 §2.4），调用 Fresh 的 `reset-enrollment` 操作（设备变为 `pending`，凭据/密钥/权限/会话被撤销），然后从 `pending` 调用 `enroll` 并导入新的一次性引导包。`revoked` 为终态。`rotate-credential` 仅返回元数据，并用现有令牌触发配置刷新；`rotate-token` 撤销旧令牌并要求导入返回的 `reauth` 引导包。
8. 出口待处理与恢复：当出口为 `pending` 时，final 配置携带 `egress_available:false` 并省略出口出站/SOCKS 端点与出口更新策略；它被验证并以仅组网方式应用，绝不阻塞 final 激活。当订阅刷新显示 `egress_available:true`（出口已激活；`subscription_rev`/ETag 变化）时，暂存刷新后的配置，并通过重新连接/重启应用它，保持相同的组网身份与 `state_directory`，不创建新节点。出口状态未变时，`304` 继续保留已确认配置。
9. 节奏：清单每 15 秒刷新一次，45 秒后过期；订阅刷新默认 1 小时（最小 15 分钟，最大 24 小时），默认仅前台；实时状态在超过 10 秒后绝不被视为新鲜（§1.2）。

## 6. Android 远程桌面、文件与密钥

### 6.1 JNI 桥与帧路径

- **分层。** Go 按 §2.2 导出 C ABI。`core:remote` 中一个薄的 C++ JNI shim 拥有 `JNI_OnLoad`、缓存的类/方法引用、句柄校验和线程附加；Kotlin 暴露返回类型化结果的 suspend 外观层。控制调用使用 JSON 信封；指针/按键输入使用由 Kotlin 以显示速率写入直接缓冲区的二进制批次，并通过每个批次一次 JNI 调用传递。输入顺序、冗余移动的合并以及保证的按键抬起投递遵循 §3.5，并在 Go 中强制执行。
- **RFB 像素格式与消息防护。** 移动端解码器与客户端使用规范的固定 32-bpp true-colour 格式，主机防护显式允许并校验 `SetPixelFormat`（移位 16/8/0），并且在查看和控制两种模式下都仅允许其编码允许列表：

  | 认证后客户端消息 | 防护规则 | 移动客户端行为 |
  |---|---|---|
  | `SetPixelFormat` (0) | 仅允许确切长度 20、零填充且格式固定：bits-per-pixel 32、depth 24、big-endian-flag 0、true-colour-flag 1、red/green/blue-max 255、red-shift 16、green-shift 8、blue-shift 0、alpha 忽略/为零；其他任何内容都会被拒绝，中继以审计关闭 | 在 VncAuth 后发送确切的此规范格式；解码器仅接受此格式；绝不请求其他格式 |
  | `SetEncodings` (2) | 仅允许防护允许列表：Raw (0)、CopyRect (1)、Hextile (5)、仅过滤器类型 0–4 的 Tight (7)、DesktopSize (−223)、ExtendedDesktopSize (−308)、Fence (−312)，以及仅在授予剪贴板时使用文本扩展；其他任何内容都会被拒绝 | 仅提议和接受该允许列表；绝不提议或接受 Continuous Updates (−313)、Tight JPEG/PNG 子编码、QualityLevel/CompressLevel、ZRLE/TRLE 或未知编码 |
  | `FramebufferUpdateRequest` (3) | 允许；有界；增量节奏 | 以质量预设节奏发送增量请求 |
  | `Fence` (248) | 允许 | 仅在服务器支持时使用 |
  | `KeyEvent` (4)、`PointerEvent` (5)、`ClientCutText` (6) | 受 `remote=control`、显式控制所有权与剪贴板权限门控 | 仅在拥有控制权且权限允许时发送 |
  | `EnableContinuousUpdates` (150) 及不支持的消息 | 拒绝；中继以策略违规审计关闭 | 在 1.x 中绝不发送或启用，即使服务器公告 Continuous Updates；按协议忽略/关闭 |
  | 服务器更新/编码 | 仅接受允许列表内的编码与规范像素格式；不支持的提议按协议忽略/关闭，违规会以审计关闭中继 | 解码器仅实现 Raw/CopyRect/Hextile/Tight（过滤器 0–4）及 DesktopSize/ExtendedDesktopSize/Fence/已授予的文本扩展；以红/绿/蓝移位 16/8/0 解码规范 32-bpp；拒绝其他所有内容 |

  移动原生解码器编译相同的规范像素格式与防护允许的编码；防护对每个客户端（桌面打补丁的 noVNC 与移动端原生解码器）保持严格，关闭中继并审计不支持的消息/编码/像素格式。测试通过实际主机代理防护，针对真实 TightVNC/TigerVNC 服务器运行原生解码器，并断言确切的 `SetPixelFormat` 字节（移位 16/8/0）、确切的 `SetEncodings` 允许列表、不存在 Continuous Updates 与 `EnableContinuousUpdates`、首帧中正确的红/绿/蓝，以及每个质量预设的请求节奏（60/30/15）。
- **fd 传递。** 打开操作通过 SAF 内容 URI 和返回 `ParcelFileDescriptor` 的 `ContentResolver.openFileDescriptor` 完成。引擎借用 fd 并在内部复制它们（§2.2）；调用方始终拥有并在成功、失败和取消时关闭其 fd，引擎绝不关闭调用方的 fd。JNI shim 使用 `detachFd()` 分离 PFD 的 fd，将其传给借用的引擎（引擎在内部复制它），并在 `finally` 块中关闭分离出的原始 fd；Kotlin 侧的 PFD 已被分离，不会被重复关闭。引擎侧的校验失败、错误和取消绝不关闭调用方 fd。fd 仅用于为其打开的操作。测试断言重复操作期间 fd 不增长，并在真实 JNI 边界覆盖引擎错误、取消、fd 复用与重复操作。
- **Surface 与回退。** `SurfaceView` 在表面创建时提供 `ANativeWindow`；专用呈现线程带超时等待引擎帧，锁定窗口，仅复制脏矩形，并在表面销毁时释放窗口。锁定失败、不支持的格式或尺寸变化会触发后台线程上的 Bitmap 回退（限速至约 20 fps 并缩小），同时显示可见的质量提示；回退使用有界位图，绝不逐帧分配。帧与窗口引用恰好释放一次，且不在主线程上运行阻塞的原生调用。
- **生命周期与错误。** 句柄是带代次校验的不透明整数；销毁后使用会返回类型化错误。引擎回调通过缓存的全局引用投递，并在关闭时清除。原生错误映射为 Kotlin 密封类结果（无效输入、权限、认证、传输、不支持、内部），仅携带消息码。异常绝不跨越 JNI。会话拆除是幂等的，带超时 join 引擎线程，关闭套接字/fd，并取消回调。原生句柄注册表跟踪活动会话与缓冲区；调试构建启用 JNI 检查，泄漏测试覆盖 fd 数量、原生堆与表面。

### 6.2 Keystore、SSH 签名与桌面密码

- **配对密钥。** 一个具有 `PURPOSE_SIGN`、`SHA256withECDSA`、无用户认证要求且不可备份的 Keystore EC P-256 密钥。挑战字节是 04 §3.3/§5.4 与 `contracts/protocol/vectors/` 中确切的 ASCII 契约：基础 `OwnMesh v1\n{origin}\n{purpose}\n{device_id}\n{nonce}`，使用单个 `\n` 分隔符且末尾无换行；`device_id` 是不可变的调用方设备 ID（绝不是显示名称）；`login` 仅使用基础部分；当注册 SSH 密钥时，`register` 追加 `\nssh-p256:{base64url(uncompressed P-256 point)}`；`desktop-password` 追加 `\n{target_id}\n{challenge}`（64 个小写十六进制字符）。`origin` 是注册引导时的运行时规范管理源，无尾斜杠，绝不是编译常量。Android 在由共享黄金向量覆盖的 DER 转 P1363 转换后，对恰好这些字节签名。该密钥与 SSH 密钥不同，注册/撤销需要 Fresh 会话（二次验证对话框 §2.4）；注册在服务器拒绝时回滚。
- **SSH 客户端密钥：决策。** 所选设计是 **Go 侧签名回调**：P-256 私钥以不可导出方式保留在 Android Keystore 中；Go 构建要签名的 RFC 4252 数据，通过 JNI 回调，Kotlin 用 `SHA256withECDSA` 签名，Go 在严格校验后将 DER 转换为 SSH 签名块（`ecdsa-sha2-nistp256`、`mpint` r/s）。这与 HUKS 路径一致，使私钥不进入进程内存，并且每次连接只增加一次签名。替代方案——用 AES-GCM 包裹 Go 生成的密钥——更简单，但会在应用内存中暴露私钥，因此作为默认方案被拒绝。它仅 MAY 在回调不可用的设备系列中作为有文档记录的、经 ADR 批准的备选方案使用，且仍将包裹密钥存储在 Keystore 密钥下。

| 选项 | 密钥暴露 | 复杂度与延迟 | 决策 |
|---|---|---|---|
| Keystore 签名回调 | 不可导出；签名需要设备密钥库 | 每次 SSH 连接一次 JNI 回调；转换由向量测试 | **已选定** |
| Keystore AES-GCM 包裹密钥 | 每个会话导出到进程内存 | Go 签名器简单；对内存泄露的抵抗力较弱 | 仅在有 ADR 时作为备选 |

- **SSH 约束。** 仅 `ecdsa-sha2-nistp256`；StrongBox 与密钥证明为可选项，绝不作为访问的必需条件；签名失败会以清晰消息失败关闭认证。首次解锁前密钥不可用；远程会话仅限前台。每个 SSH 连接都指向受管主机在组网 `:22380` 上共享的 `host-agent`；`exchange` 与 `linux-ssh` 两种传输都解析到该端点，代理根据其签名主机策略（按 02/04/08 使用其持久化的既有固定主机策略密钥）在 02/04 所有的有界单调策略租约下校验设备密钥。移动客户端不实现主机代理，也不评估/维护主机策略租约。退出登录会移除会话状态；密钥删除/撤销是显式的，需要通过二次验证对话框（§2.4）获得 Fresh 授权，并撤销服务器端的配对。
- **桌面密码。** 仅在用户显式选择保存的成功、由用户发起的连接之后保存。通过 EncryptedFile（或等效的认证文件包装器）使用 AES-256-GCM Keystore 密钥加密；AAD 绑定四元组 `(target_id, SSH account, SSH host key fingerprint, SSH client public-key point)` 以及格式版本。解密仅在目标证书（`revision`/`certificate_id`）和主机密钥校验之后进行，且仅用于满足连接或轮换流程；不匹配意味着“没有已保存密码”，绝不回退。在服务器明确拒绝认证（绝不因传输失败）、目标撤销或“忘记已保存密码”时清除。绝不记录、显示密码，也绝不将密码放入崩溃数据；轮换仅在服务器确认后才更新密码。

### 6.3 剪贴板

剪贴板是受 `remote=control` 与 `clipboard=true` 门控的显式功能。复制（远程到本地）获取远程剪贴板文本（引擎强制 64 KiB UTF-8、无 NUL），仅在用户显式操作后通过 `ClipboardManager` 写入，并带本地化标签与敏感内容标志，以抑制预览；如果获取开始后本地剪贴板发生变化，则丢弃写入。粘贴（本地到远程）仅在用户显式操作后读取本地剪贴板（遵守 Android 10+ 的后台剪贴板限制）并发送该快照，绝不再重新读取。不注册后台剪贴板监听器或自动同步；键盘快捷键触发相同的门控路径。失败会显示非敏感消息，绝不回显剪贴板内容。

### 6.4 文件与分享 Intent

- **选择器。** 上传使用 `ACTION_OPEN_DOCUMENT`/`OpenMultipleDocuments`（图像可选使用照片选择器）；下载使用 `ACTION_CREATE_DOCUMENT`，或让引擎在校验后流式写入用户选择的 URI。不请求存储权限。选择器仅授予所选 URI；单文件与分享 Intent 授权是瞬时的，绝不持久化超出其操作或队列生命周期。对于可续传传输，用户选择的文件夹/树授权通过 `takePersistableUriPermission` 获取，并以不透明 `root_id` 记录在加密根注册表中；注册表将根 ID 映射到可持久化 SAF 树 URI，并在传输日志删除时清除。
- **不覆盖。** 下载在用户选择的根目录中使用客户端本地临时文件，校验大小与 SHA-256，执行 fsync，然后仅在目标为空或新建时提交到所选目标；非空的现有目标会以清晰消息中止，写入一半的新目标会被删除。上传通过主机 `ownmesh-transfer` 子系统提交，该子系统验证主机侧 SHA-256 回读，并将主机拥有的临时文件原子地无替换重命名到目标；不覆盖 MUST 也在受管主机上强制执行（独占的最终创建/链接，而不是客户端预检查后覆盖重命名），客户端将拒绝视为终态，绝不用覆盖方式重试。
- **接收分享。** `ACTION_SEND`/`ACTION_SEND_MULTIPLE` 接受内容 URI，上限为 16 个文件、30 分钟内存队列；校验 URI scheme/authority（绝不能是本应用的包名），并拒绝路径遍历或控制字符。对于排队项，立即打开可读 fd 或复制到应用缓存，完成后释放，绝不持有授权超过所需时间。文本分享按产品规则作为单个小文件或剪贴板式条目处理，不自动进入剪贴板。
- **传输与传输日志。** 有界分块、速率上限（256 KiB/s 到 10 MiB/s 预设）、暂停/取消/继续以及完整性校验。上传使用主机代理允许列表内的 `ownmesh-transfer` 子系统，采用分帧 RPC（`begin`、`resume`、`write`、`commit`、`abort`、`status`）；客户端绝不发送 `.ownmesh-part-*` 或 `.ownmesh-trash*` 路径，也绝不通过原始 SFTP 创建/重命名主机临时文件。`begin(principal, dest_rel_dir, dest_name, size, source_mtime_ns, chunk_size)` 由主机绑定到已认证的 SSH 主体、当前文件写权限、目标根、目标（存在/不覆盖）以及源元数据；主机分配不透明的 128 位 `transfer_id` 和目标目录中随机化的 `.ownmesh-part-<uuid>` 临时文件（`0600`/独占），并返回 `transfer_id` 与服务器限制。`resume(transfer_id, source metadata)` 仅对同一已认证主体/设备绑定和同一目标/根接受；其他主体或临时 ID 会失败关闭且不提供预言机。`write(transfer_id, offset, bytes)` 流式传输有界分块；`commit(transfer_id)` 使主机关闭文件、回读/校验 SHA-256，并原子地无替换重命名到用户可见目标；`abort` 删除临时文件；`status` 返回进度/前缀摘要。主机传输记录按策略过期/清理，恶意访问另一传输的 `transfer_id`/临时文件/回收站会被拒绝。下载在用户选择的根目录中使用客户端本地临时文件（加密定位符注册表）；远端仅通过 SFTP/文件操作读取常规文件。传输日志模式存储 `local_root_id`、`local_rel_path_enc`、`remote_root_id`、`remote_rel_path_enc`、`transfer_id`（用于可续传上传的主机不透明传输标识符，绝不是路径）、`binding_hash`、`source_mtime_ns`、`source_size`、`chunk_ranges` 与 `prefix_sha256`；路径使用保存在 Android Keystore 中的应用本地 AEAD 密钥加密，传输日志中不写入任何明文路径/文件名或主机临时名称。重启时，继续操作解析不透明根、解密相对路径，并校验文件大小、mtime、前缀哈希与绑定哈希；主机续传会重新校验主体/设备/根/目标绑定。如果根或 SAF 授权缺失、过期或已撤销，传输日志变为 `needs_reselect`，UI 要求用户重新选择文件夹/文件；仅当重新计算的绑定哈希与前缀摘要匹配时才继续，否则从头重新开始。客户端本地孤儿清理仅扫描传输日志所引用根目录中由引擎生成的临时文件（有界，绝不进行任意递归扫描）；当定位符不可用时，传输日志/孤儿项被标记为稍后清理并展示给用户；主机清理遵循传输记录过期。文件描述符遵循 §6.1 的借用/复制规则。不存在传输专用前台服务：应用进入后台时，传输在当前分块完成后暂停，并在返回前台或用户显式操作后继续（§5.3）。远程目标路径校验仍在 Go 与主机代理中具有权威性（路径限制、符号链接/特殊文件拒绝、不接受调用方提供的命令）；UI 绝不将用户字符串当作 shell 片段。

## 7. Android 里程碑与验收

Android 客户端分三个阶段交付。每个阶段都可独立发布（由构建标志控制），以仓库外保存的已签核人工验收记录结束，并通过横切门禁：CI 通过、APK 内容检查、en/zh-CN 一致性、无个人值、SBOM 与声明已更新。

| 阶段 | 范围 | 验收证据 |
|---|---|---|
| **M1 — VPN、登录、概览、设备、流量、安全** | 项目脚手架、设计令牌、自适应导航，通过紧凑定位符注册引导（二维码/深度链接、显式的门户主机 + 指纹复核后“获取引导包”、`s`/`b`/`f` 绑定、URL ≤512 字节、单个 Q/H 级二维码、二维码中不含引导包/令牌/成员密钥）或手动 JSON 粘贴/文件 ≤8 KiB（不发起获取），存储前完成 §4.3 的完整指纹/字段确认，破坏性重新引导在新状态存储前保留旧信任，以及 `purpose`/`headscale_url`/32 位十六进制 `bootstrap_id`/8 KiB 校验，Keystore 配对与管理会话，敏感操作的二次验证对话框，概览/设备/流量（SSE + 条件轮询），安全列表与撤销操作，libbox + `VpnService` + FGS + 始终开启，join 配置的引导头消耗、VPN 注册、final 配置轮询 ≤60 秒以及使用已采纳地址和相同状态目录的原子切换，分阶段配置校验（join 仅链路 `169.254.0.0/16`，final 已采纳 IPv4/IPv6，包括 `fd7a:115c:a1e0::/48`），受保护物理网络配置获取，按主体签名清单验证（带状态字段的密钥、既有信任、仅允许既有合格签名者引入未见后继的经认证追赶、仅向前迁移与永久墓碑、内容摘要），校验/回滚，重新连接状态机，出口 `pending`（`egress_available:false`）处理与出口恢复刷新/重连，409/404 处理，启用后的 reauth 引导包，无需 Headscale 节点的 `proxy_only` 启用，无效节点组网设备的 `409 device_state_invalid` → “重置注册” Fresh 二次验证 → `pending` → 新的 `enroll` 引导包 | 在 API 26/34/36 上安装并登录；始终开启在解锁后启动，解锁前保持阻断；VPN 在熄屏 30 分钟且仍有流量，以及 Wi-Fi↔蜂窝切换时保持存活且无泄漏；`adb am kill` 恢复符合 §5.5；处理 VPN 冲突与撤销；join→final 注册引导以同一节点身份完成 IPv4 与 IPv6，冲突/不匹配的地址与不受支持的 IPv6 前缀被拒绝，409 重放停止注册引导；隧道断开/重建时配置刷新成功；待出口 final 配置以仅组网方式被接受，`egress_available:true` 刷新通过重连应用且不产生新节点；统一 404 停止轮询，启用后需要新的 `reauth` 引导包；无需编辑数据库即可到达 `proxy_only` 启用与无效节点 reset-enrollment→pending→新引导包路径；敏感操作拒绝仅可信密钥会话，二次验证的错误密码/重放 TOTP/限流错误保留在对话框内并保留草稿，只有 `401 session_invalid` 退出登录；移动性能指标按 `11-performance-engineering.md` §4.3 测量（Track vs Gate 分类由该文档所有；包大小门禁）；内容检查通过（权限、FGS 类型/属性、ABI、16 KiB 对齐、许可证、无 dataSync 服务）；无硬编码用户可见字符串 |
| **M2 — 文件** | JNI 桥与引擎生命周期、SFTP 浏览、SAF 上传/下载、可持久化树授权、主机 `ownmesh-transfer` 上传（begin/resume/write/commit/abort/status）且无客户端提供的临时路径、客户端本地下载临时文件、暂停/取消/继续、速率限制、分享 Intent 接收、不覆盖、完整性校验、带不透明 `transfer_id` 的加密传输日志定位符/根注册表、`needs_reselect` 流程、有界孤儿清理、fd 借用/复制所有权 | 1 GiB 上传与下载在暂停/继续和强制网络中断下完成；进入后台在当前分块后暂停，返回后继续；取消在 10 秒内回卷；主机和客户端都拒绝覆盖尝试；恶意对端访问另一主体的 `transfer_id`/临时文件或原始 SFTP `.ownmesh-part-*`/`.ownmesh-trash*` 路径被拒绝；验证主机 SHA-256 回读 + 原子无替换提交；100 次 fd/会话循环测试无增长，且引擎失败/取消绝不关闭调用方 fd；恶意 URI/路径夹具被拒绝；分享队列强制执行限制；传输期间进程终止可恢复、在 SAF 授权丢失时进入 `needs_reselect`，或按策略在界限内清理；传输日志不包含明文路径/文件名或主机临时名称 |
| **M3 — 远程桌面与剪贴板** | 通过 JNI 经 SSH 连接主机代理 `:22380` 的 RFB，固定/经验证的规范 `SetPixelFormat`（32-bpp true-colour，移位 16/8/0）和经防护允许列表的 `SetEncodings`（Raw/CopyRect/Hextile/过滤器 0–4 的 Tight/DesktopSize/ExtendedDesktopSize/Fence/已授予的文本扩展；无 Continuous Updates），经防护，Surface 渲染与 Bitmap 回退，输入批处理，剪贴板复制/粘贴，请求节奏的质量预设（无 Continuous Updates），桌面密码四元组存储，轮换流程，权限强制执行，有界自动重连（≤3 次尝试/5 分钟） | 在 Wi-Fi 上 30 分钟 1080p 会话无崩溃或原生泄漏；通过实际主机代理防护，针对真实 TightVNC/TigerVNC 服务器和移动原生解码器完成握手→`SetPixelFormat`→`SetEncodings`→首帧的完整轨迹，精确的 `SetPixelFormat` 字节（移位 16/8/0）、精确的允许列表 `SetEncodings`、无 Continuous Updates/`EnableContinuousUpdates`、首帧红/绿/蓝正确；恶意像素格式/编码、`EnableContinuousUpdates` 与不支持的消息以审计关闭中继；移动端帧率与输入延迟指标按 `11-performance-engineering.md` §4.3 跟踪；Smooth/Balanced/Low 请求节奏（60/30/15 次更新/秒）被仪器化，且实际达到速率单独标记；仅查看会话可证明不发送输入或剪贴板（仪器化断言）；会话中权限撤销会断开连接；进入后台释放输入；在 x86_64 模拟器上演练回退；TalkBack 通过；无障碍与内容检查通过 |

依赖顺序是刻意安排的：连接与管理先交付，不承担原生远程风险；文件在实时视频之前演练 JNI/fd 层；远程桌面最后落地，因为它承载最高的性能与平台集成风险。

## 8. i18n、设计令牌、测试、CI 与性能

### 8.1 设计令牌与 i18n 落地

`contracts/design/tokens.json` 是唯一的令牌来源：浅色与深色模式的语义颜色角色、4 dp 网格上的间距、圆角、排版比例、动效时长与缓动、层次、材质/玻璃角色、触控目标以及图标尺寸。生成器产出 HarmonyOS 颜色/浮点资源以及类型化 TS 映射，和输入 Compose `ColorScheme`、`Typography`、`Shapes` 的 Android Kotlin 令牌对象；Web CSS 由 Web 工作流生成。CI 检查生成文件是否最新，并在两种模式下校验对比度（正文文本至少 4.5:1，大文本/UI 组件 3:1）。两个平台都不得使用默认 Material 紫色，且动态颜色关闭。动效尊重减少动态效果；玻璃表面回退到纯色背景。

i18n 使用带共享术语表的 `contracts/i18n` 目录：键是命名空间的（`feature.component.action`），英文为默认目录，简体中文必须具有完整的键与占位符一致性，生成产出 HarmonyOS Element 字符串与 Android `strings.xml`。根据 `13-open-source-governance.md` §4，UI 字符串目录与面向用户的文档在同一 PR 中双语更新；设计文档与 ADR 可先以英文落地，但要求在 10 个工作日内完成 zh-CN 镜像，1.0 以完整的英文/简体中文成对文档为发布前提。服务器消息绝不直接渲染；problem-details 错误码通过目录映射。感知区域设置的格式化覆盖日期、相对时间、字节大小、速率与复数。长字符串与伪区域设置检查会防范截断；截图与 UI 测试使用两种语言环境。

### 8.2 测试矩阵

| 层级 | 运行位置 | 覆盖范围 | 门禁 |
|---|---|---|---|
| Go 单元、竞态、模糊测试 | 托管 runner；每夜自托管 | 引擎包、回环主机代理/SFTP/RFB/传输夹具、由 Python/Rust/Go/Kotlin/ArkTS/TS 使用的黄金向量、信任文档验证（带状态字段的 `authority_keys`、既有信任、见证签名规则、重叠期内每个活跃密钥与即将退役密钥强制签名、由既有合格签名者引入未见后继 kid 的经认证追赶（仅知 K0 的客户端错过 K1 公告，在重叠期内接受 K1 为 active 及其重新签发的证书，在 K0 变为 `verify_only`/`retired` 后拒绝仅含 K0 的清单；拒绝仅见证引入；墓碑永久）、仅向前密钥迁移（包括禁止 `verify_only`→`active`）、所有轮换向量、仅过期刷新时 `content_digest` 不变、不含 `kid` 的主机策略载荷对象、既有固定项接受/未知见证/未知字段规则、票据信封）、引导定位符解析/规范化/512 字节上限/按序 `s`/`b`/`f`/重复未知重排拒绝、包含 `signature` 的完整签名引导包指纹、单个 Q/H 级二维码容量、公共查询校验（`s`/`b`/`f` 绑定、status=issued/未擦除/未过期/设备 pending 或 active、已禁用→404、404、无 Cookie/令牌、≤8 KiB、禁用重定向）、手动 JSON 不发起获取，以及引导包校验（`purpose`、`headscale_url`、32 位十六进制 `bootstrap_id`、在包含的 `active`/`retiring` 密钥下的签名）、按主体回滚、证书修订排序、传输日志定位符加密/`needs_reselect`、`ownmesh-transfer` 上传/回读/继续/提交/中止以及跨主体/恶意临时文件拒绝、RFB `SetPixelFormat`/`SetEncodings` 防护允许列表、拒绝 Continuous Updates/未知编码、请求节奏、与真实 TightVNC/TigerVNC 的实际主机防护互操作及正确 RGB、每个解码器的模糊冒烟测试 | PR 阻断（`-race`），每夜更长的模糊测试 |
| C ABI / JNI / NAPI 边界 | 主机 C++ 测试；Android 仪器化测试；HarmonyOS 原生测试 | 无效句柄、超大载荷、销毁后回调、线程附加、fd 借用/复制（引擎绝不关闭调用方 fd；分离 + `finally` 关闭）、fd 复用、签名转换 | 在 CI 中存在目标工具链处阻断；发布检查清单中必需 |
| Node/TS 纯逻辑 | 托管 runner | 领域规则、分阶段校验器（join 仅链路 `169.254.0.0/16` 无路由；final 已采纳 IPv4/IPv6 位于前缀内，包括 `fd7a:115c:a1e0::/48`；`control_url == headscale_url`；`egress_available` true/false 待处理；冲突/不匹配拒绝）、PollingCoordinator、生成的目录/令牌、引导定位符解析/规范化/拒绝（重复/未知/缺失/重排参数、旧版链接）与 `s`/`b`/`f` 绑定、完整签名引导包指纹、8 KiB 手动/获取上限、显式获取前确认、引导包解析（`purpose`、条件字段 `headscale_url`、32 位十六进制 `bootstrap_id`、带状态字段的 `authority_keys`、active/retiring 签名）、签名清单 JSON 对象信封/既有信任/经认证追赶/墓碑/状态迁移/revision/sequence/content-digest 逻辑、票据信封、目标证书 `revision`/`certificate_id` 校验、禁用/启用/reset-enrollment UI 状态逻辑、二次验证错误分派（`403 step_up_failed`/429 内联 vs `401 session_invalid`） | 阻断 |
| Kotlin JVM + Robolectric + Compose UI | 托管 runner | 视图模型、状态机、导航/深度链接（严格引导定位符解析、复核 → 显式“获取引导包” → 校验 → 完整确认、错误/无信任状态）、自适应布局、i18n、剪贴板门控、令牌对比度、两阶段注册引导/轮询（IPv4/IPv6 join→final）、待出口 final 配置与刷新/重连、409/404 处理、`proxy_only` 启用、无效节点组网设备的“重置注册” Fresh 二次验证 → pending → 新引导包分支（绝不提供不可能的 `enroll`）、保留草稿的 Fresh 二次验证对话框（`403 step_up_failed`/429 内联，仅 `401 session_invalid` 全局过期）、签名清单（包括经认证追赶与墓碑）与订阅处理、传输日志根注册表/`needs_reselect` UI、带不透明 `transfer_id` 且无主机临时名称的传输日志 | 阻断 |
| Android 仪器化测试 | CI 中的模拟器（x86_64）；手动 arm64 设备 | 使用回环夹具的 JNI、Surface/回退、VpnService 建立、显式确认后的引导定位符查询（受保护套接字、无 Cookie/令牌/请求体、`s`/`b`/`f` 绑定、统一 404、>8 KiB 拒绝、指纹不匹配不建立信任）、带冲突/不匹配拒绝和持久状态目录的 IPv4/IPv6 join→final 配置切换、出口 pending→active 刷新/重连、通过实际主机代理防护针对真实 TightVNC/TigerVNC 服务器完成 RFB 握手→`SetPixelFormat`→`SetEncodings`→首帧轨迹（精确规范格式字节，移位 16/8/0；精确允许列表编码；无 Continuous Updates/`EnableContinuousUpdates`；首帧红/绿/蓝正确；请求节奏；恶意格式/编码被关闭）、FGS 类型、始终开启、fd/原生泄漏、隧道断开/重建时的受保护物理获取、SAF 可持久化授权丢失 → `needs_reselect`、后台传输暂停/继续、恶意临时文件/`transfer_id` 拒绝、清单不含任何 dataSync 服务 | 发布分支上模拟器阻断；设备检查在人工验收中 |
| HarmonyOS 逻辑与 UI | CI 中的 Node 测试；模拟器/自托管 runner | 纯 TS 模块、HUKS 签名、引导定位符复核/显式获取确认/`s`-`b`-`f` 绑定/8 KiB 校验、带状态/密钥状态规则的签名清单验证（包括未见后继的经认证追赶与永久墓碑）、join/final 配置注册引导（仅链路 join、已采纳 IPv4/IPv6、`egress_available` 待处理）以及连接/更新前的物理网络门户获取、带 403/429 内联 vs 401 的二次验证流程、传输日志根注册表/`transfer_id`/`needs_reselect`、HAP 内容检查、模拟器上的 UI 冒烟测试 | Node 检查阻断；UI 冒烟测试在存在 runner 处运行 |
| 人工设备验收 | 两个平台的真实手机/平板 | 真实 VPN、定位符扫描 → 门户主机/指纹复核 → 显式获取引导包 → 完整确认、手动 JSON 粘贴/文件 ≤8 KiB、统一 404/指纹不匹配/>8 KiB 失败且不存储信任、破坏性重新引导在失败时保留旧状态、IPv4 与 IPv6 的 join→final 注册引导、单一节点身份、出口待处理然后激活、Wi-Fi/蜂窝切换、锁定/后台、OEM 省电程序、SSH 目标、使用规范 `SetPixelFormat`（移位 16/8/0）、防护允许列表 `SetEncodings` 与请求节奏预设连接真实 TightVNC/TigerVNC 且颜色正确的 RFB、文件（包括传输继续/进程终止/`needs_reselect`）、隧道断开/重建时的配置刷新、409 重放停止、`proxy_only` 启用与 reset-enrollment 恢复、撤销与重新引导/reauth、二次验证错误密码/重放 TOTP/限流下保留草稿并成功 | 发布阻断项；记录保存在仓库外 |

夹具是合成的并由契约生成；测试输入或截图中不出现任何个人主机、地址或姓名。Robolectric 不执行真实 Keystore 加密，因此配对/签名行为由设备上的仪器化测试覆盖，而 JVM 测试使用注入的伪签名器。

强制性负向测试覆盖引导定位符与公共查询：畸形的 scheme/主机/路径、缺失/重复/未知/重排/空的查询参数、额外路径/端口/片段/userinfo、非规范/小写/双重百分号编码、旧版 `?b=<base64url...>` 在获取前被拒绝、URL >512 字节、在 Q/H 容量下的二维码且不含引导包/令牌/成员密钥、`s` 非 HTTPS（现有开发回环除外）、`b` 不是 32 位十六进制、`f` 不是 64 位十六进制、在显式确认前绝不获取任意 URL、查询 GET 无 Cookie/令牌/请求体且通过受保护物理套接字、对未知/已过期/已消耗/已被取代/已撤销/已禁用/已擦除/未签发状态统一返回 404（不区分状态）、>8 KiB 粘贴/文件/响应被拒绝、`bundle.portal_origin != s`、`bootstrap_id != b`、完整指纹不匹配（包括省略/更改 `signature`）、手动 JSON 绝不发起获取、完整确认前不存储任何信任、破坏性重新引导仅在新状态存储后擦除旧信任。强制性负向测试覆盖签名清单：错误签名；仅由已退役/`verify_only`/未知密钥签名；附加的无效或有效已退役签名被忽略；在没有预信任有效签名时剥离签名（在重叠期内移除冗余合法签名仍能验证）；错误的 `subject_device_id`；已过期文档；更低的 sequence/revision；相等但字节不同；相同 revision 但内容摘要不同；更高 sequence 但内容摘要不匹配；相同 revision 的仅过期刷新在 `content_digest` 不变时被接受；重叠载荷缺少任何 active 或任何 retiring 签名被拒绝；仅知 K0 的客户端仅从由既有合格签名者认证的载荷中接受直接引入为 `active`/`retiring`/`verify_only`/`next` 的 K1（或未见 `retired` 墓碑），并拒绝由无签名见证、由 `verify_only`/`retired` 密钥或任何缺少既有合格签名者的载荷引入的 K1；在 K0 签名的重叠载荷中以 `active` 引入的 K1 会验证 K1 重新签发的证书；在 K0 转为 `verify_only`/`retired` 后，稍后仅含 K0 的清单被拒绝；先前已见的 `verify_only`/`retired`→`active`/`next`/`retiring` 以自相矛盾被拒绝；已入墓碑的 kid 不能被复活或由新密钥复用；现有 `kid` 的密钥变更被拒绝；已知 `kid` 的密钥材料/用途/有效期不同被拒绝；在没有签名迁移的情况下移除活跃签名者被拒绝；包含 `kid` 的主机策略载荷或带 base64 载荷的票据被拒绝；被撤销目标、不受信任的显示名称和另一主体的签发不会关闭会话；`verify_only`/`retired` 密钥的证书验证行为（`verify_only` 仅允许未过期证书，`retired` 永不接受）。目标证书：更低/相等的 `revision`、随机 `certificate_id` 排序、大于 2^53 的数字，以及 `next` 密钥证书签名拒绝。引导包：错误的 `purpose`/缺少 `headscale_url`/存在性不匹配、非 32 位十六进制的 `bootstrap_id`、拒绝 `verify_only`/`retired` 的 `authority_keys` 种子、仅由 `next`/`verify_only` 签名的引导包被拒绝。生命周期：待注册配置缺少或重放引导头（`409`）、统一订阅 `404` 并停止轮询且重新启用需要 `reauth` 引导包、`proxy_only` 启用无需任何 Headscale 节点、组网无效节点 `enable` 返回 `409 device_state_invalid` 且带 `recovery:"reset-enrollment"` 以及 UI 提供“重置注册”而不是不可能的 `enroll`、`reset-enrollment` 从 `revoked` 被拒绝、`reset-enrollment` → `pending` → 新 `enroll` 引导包完成。配置：join 的 `control_url` 错误、预分配的组网地址、非链路本地 TUN 地址、默认/全局路由或状态目录变化；join 仅链路地址与组网/受管/出口/LAN 范围重叠被拒绝；final 的超出前缀或不匹配的已采纳 IPv4/IPv6 地址（包括超出 `fd7a:115c:a1e0::/48` 的 IPv6）或路由重叠被拒绝；IPv4 与 IPv6 的 join→final 冲突/不匹配被拒绝；待出口 final 配置包含出口出站/SOCKS 端点或缺失 `egress_available:false` 被拒绝，而有效的 `egress_available:false` final 配置被接受，随后 `egress_available:true` 刷新通过重连应用；隧道断开或重建期间通过受保护物理套接字刷新配置。认证：二次验证错误密码或重放 TOTP → `403 step_up_failed`，限流 → `429 rate_limited`，均保持在对话框内并保留会话/CSRF/草稿；只有 `401 session_invalid` 使登录过期；仅可信密钥/过期会话被拒绝且草稿保留。RFB：公告 Continuous Updates 的服务器仍由增量请求节奏驱动，且绝不收到 `EnableContinuousUpdates`；`SetEncodings` 绝不提议或接受 Continuous Updates (−313)、Tight JPEG/PNG、QualityLevel/CompressLevel、ZRLE/TRLE 或未知编码；畸形或非规范的 `SetPixelFormat`（错误长度、非零填充、错误的端序/深度/最大值/移位）被拒绝并关闭中继；原生解码器测试通过实际主机防护针对真实 TightVNC/TigerVNC 断言精确的 `SetPixelFormat` 字节（移位 16/8/0）、精确的 `SetEncodings` 允许列表、正确的红/绿/蓝以及请求节奏。文件/传输：缺失/过期的 SAF 授权进入 `needs_reselect`，绑定哈希不匹配被拒绝；原始 SFTP `.ownmesh-part-*`/`.ownmesh-trash*` 路径与跨主体 `transfer_id` 访问被拒绝。清单：不存在任何 dataSync 服务或权限。

### 8.3 构建、CI 与发布产物

拉取请求 CI 运行生成器漂移检查、契约校验与黄金向量、Go 测试/竞态/模糊冒烟、Node/TS 测试、Android JVM/Robolectric/Compose 测试、lint/格式、依赖验证、主机代理原生测试（Ubuntu 与 Windows 作业；`12-quality-testing-release.md` §5.1、`13-open-source-governance.md` §5）、许可证/机密扫描，以及调试 APK 内容检查。Android 作业还使用固定的 Go/NDK/gomobile 工具链从固定 sing-box 源码标签构建 `libbox`，并在验证元数据中记录源码标签、补丁、工具链摘要与 SHA-256；它不假定存在上游预构建 AAR。HarmonyOS 拉取请求 CI 在托管 runner 上运行静态检查、领域测试、Go 测试和基于 shell 的内容检查（PR 检查是静态的）；未签名 HAP 构建对每个发布标签在自托管 Windows runner/构建机器（不持有签名材料）上都是强制性的，而可选的每夜冒烟构建与模拟器冒烟测试是单独的非门禁通道。每夜作业在存在自托管硬件的地方运行模糊测试器、模拟器仪器化测试与设备基准测试。

发布 CI 从干净的标签构建，产出未签名产物以及 SHA-256 哈希、CycloneDX SBOM/来源证明、第三方声明，并且——对于 HarmonyOS——包含固定上游提交、补丁、锁文件和构建说明的对应源码包；Android 映射文件按策略私下保留。Android 与 HarmonyOS 签名材料仅存在于离线发布签名环境（气隙工作站或组织 HSM/硬件令牌）中，绝不进入普通 CI、PR runner 或仓库。保管遵循 `13-open-source-governance.md` §6 与 ADR-0010：发布时由唯一维护者使用离线硬件令牌签名，任命第二名维护者后强制实行双人保管（在仅有一名维护者时，任何发布记录都不得声称双人保管）。离线环境签署 arm64-v8a APK（或 App Bundle）与发布 HAP，以及覆盖产物哈希的 Ed25519 发布清单；CI 发布作业仅验证签名、校验和、来源证明与已签名清单，然后发布。对未签名产物的内容检查验证 ABI 集合、权限、导出组件、FGS 类型、原生对齐/符号、不存在调试/测试夹具或密钥、许可证校验和以及版本一致性。签名材料、设备标识符与验收记录绝不进入仓库。HarmonyOS 未签名 HAP 标签构建对每个发布标签都是强制性的（缺少标签构建证据即为 BLOCKED）；PR 检查保持静态，可选的每夜冒烟构建与发布门禁不同。没有完成的人工验收记录和许可证评审，任何 APK/HAP 都不被接受发布。

### 8.4 性能测量与账本引用

数值预算及其 Track/Gate 分类仅由 `11-performance-engineering.md`（ADR-0007）所有；本节不重复数值，也不声明发布门禁。硬件敏感的移动指标——VPN 进程内存（RSS/PSS）、冷启动、帧率、输入延迟与后台电池——为**在指定设备上 Track**；包大小与 API/服务指标为 **Gate**。超过 10% 的回归需要书面豁免（见 `00-product-scope.md` 原则 6）。“参考设备”指在各发布版本间一致使用的、有文档记录的中端 arm64 手机；测量结果连同方法与构建标识符保存在仓库外。

| 指标 | 账本所有者与分类 | 此处拥有的测量 |
|---|---|---|
| VPN 进程内存 | `11-performance-engineering.md` §4.3，在指定设备上 Track | `dumpsys meminfo`、smaps/VmHWM、连接 10 分钟和空闲 30 分钟后的 HarmonyOS 内存转储；绝不将 Go 堆报告为进程内存；Go 堆软限制是 `11` §5.4 中的调优值 |
| 冷启动 | `11` §4.3，在指定设备上跟踪 | Macrobenchmark、Perfetto、DevEco profiler；发布构建，无调试器 |
| 帧率 | `11` §4.3，在指定设备上 Track | 帧时序轨迹、gfxinfo、DevEco profiler；设备岛屿与远程 1080p 分开测量；记录后台/低电量行为；RFB 请求节奏（60/30/15 次更新/秒）与实际达到速率分开报告 |
| 输入延迟 | `11` §4.3，在指定设备上 Track | 输入时间戳与首个受影响帧关联；客户端新增的指针批处理与端到端（glass-to-glass）分开测量；基于摄像头的实验室检查为可选 |
| 包大小 | `11` §4.3，Gate | CI 产物大小与按 ABI 的差异；排除调试模拟器二进制 |
| 后台电池 | `11` §4.3，在指定设备上 Track | Battery Historian/`dumpsys batterystats`、HarmonyOS 功耗分析器、代理侧请求日志；进入后台时零控制面请求 |

## 9. 风险与待决事项

| 风险/问题 | 当前立场 | 解决路径 |
|---|---|---|
| `libbox` 固定源码构建可复现性与 16 KiB 对齐 | 在 CI/发布中使用固定的 Go/NDK/gomobile 从固定 sing-box 标签构建；不假定官方 AAR；经验证的上游 AAR 仅对确切固定标签可选 | 在内容检查中按发布验证；在发行说明中公布校验和、SBOM、声明与构建作业 |
| Keystore 签名回调在不同 OEM 与 API 级别间的差异 | SSH 选择回调；AES-GCM 包裹仅为有文档记录的备选 | M3 中的设备实验室矩阵；若启用备选则编写 ADR |
| API 34–36 与厂商 ROM 上的始终开启和 FGS 启动行为 | 显式测试；解锁前失败关闭；无自动循环 | 扩展人工矩阵；保持真实的“未知”状态 |
| 同一包中的两个 Go 运行时（libbox 与 remote-go） | `:vpn` 与主进程将它们隔离；remote-go 延迟加载 | 仅当内存数据证明必要时考虑专用远程进程 |
| Headscale 地址采纳与冲突隔离 | 控制面采纳确切分配的地址，校验前缀/唯一性，隔离冲突；客户端绝不预分配或硬编码组网地址，并显示清单中的已采纳地址。校验是分阶段的：join 使用仅链路 `169.254.0.0/16` 的无路由 TUN；final 使用位于 `100.64.0.0/10` / `fd7a:115c:a1e0::/48`（/48–/64）内且与已采纳地址匹配的已采纳 IPv4/IPv6；冲突/不匹配被拒绝 | 真实固定 Headscale 垂直切片；UI 冲突状态与运维解决路径；IPv4/IPv6 join→final 与冲突拒绝测试 |
| 干净启动/拆分时出口待处理或降级 | 出口以 `pending` 启动；final 配置携带 `egress_available:false` 并省略出口出站/SOCKS（仅组网，ETag 稳定）；客户端接受并激活 final，然后在 `egress_available:true` 时以相同组网身份刷新并重新连接。`egress-proxy`/`egress-ctl` 拆分（HY2 公共通配 `0.0.0.0:443/udp`，SOCKS `21080` 与指标 `9100` 仅组网）不改变订阅/`egress_available` 接口 | 针对真实拆分干净启动栈与出口注册重试进行测试；UI 根据服务健康显示出口待处理/活动 |
| 禁用/启用与 reset-enrollment 恢复 | `proxy_only` 启用无需 Headscale 节点；有效组网节点启用允许；两者都需要 `reauth` 引导包。无效组网节点 → `409 device_state_invalid` `recovery:"reset-enrollment"`；UI 提供“重置注册”（Fresh 二次验证）→ `pending` → 新的 `enroll` 引导包；绝不提供不可能的 `enroll`；`revoked` 终态 | 针对 `proxy_only` 启用、有效组网启用、无效节点 reset→enroll、revoked 终态的状态机与设备验收测试 |
| 两阶段注册引导延迟与首次响应丢失 | 公共引导查询不消耗（仅 `status='issued'`、`erased_at IS NULL`、未过期、设备 `pending`/`active`；已禁用和其他所有状态返回统一 404）；join 配置需要引导头，且仅在 `/sub` 上消耗；重放返回 `409`；final 配置轮询目标 ≤60 秒，带退避与“待激活”状态；消耗前丢失的首次响应可从仍有效的定位符重试，消耗后需要新引导包 | 在设备验收中测量 join→final 延迟；测试不消耗查询、409、待出口 final、指纹不匹配/不存储信任，以及启用→reauth 流程 |
| 会话中的配置更新与撤销策略 | 注册引导 join→final、待出口激活与刷新切换仅在完整校验后进行；除安全撤销和出口恢复迁移（相同组网身份）外，未经确认不在会话中途切换 | 与 `01`/`02` 对齐；监控待激活、出口恢复与撤销时序 |
| Fresh 二次验证摩擦或中断 | 对话框保留草稿并重试一次；`403 step_up_failed`/`429 rate_limited` 保持内联并保留会话/CSRF/草稿；只有 `401 session_invalid` 使登录过期；仅可信密钥会话显示验证入口；Fresh 过期会再次提示 | 两个平台上的 UX 测试；错误密码、重放 TOTP、限流后成功且保留草稿 |
| SAF/Harmony 选择器授权丢失、文件改名、孤儿清理 | 传输日志仅存储加密定位符、不透明根 ID 与主机不透明 `transfer_id`（绝不存储主机临时名称）；上传使用 `ownmesh-transfer`；下载在用户选择的根目录中使用客户端本地临时文件；授权丢失产生 `needs_reselect`，并带绑定哈希/前缀校验；有界客户端孤儿清理与主机传输过期 | 授权丢失、目录改名、错误重新选择、进程终止以及恶意临时/传输访问的测试 |
| RFB 像素格式、消息防护与请求节奏 | 客户端发送固定的规范 32-bpp true-colour `SetPixelFormat`（长度 20、零填充、移位 16/8/0），并且仅发送防护允许列表内的 `SetEncodings`（Raw/CopyRect/Hextile/Tight 过滤器 0–4/DesktopSize/ExtendedDesktopSize/Fence/已授予的文本扩展）；任何其他格式/编码或不支持消息都会关闭中继；1.x 从不提议或接受 Continuous Updates，也从不发送 `EnableContinuousUpdates`；Smooth/Balanced/Low 请求 60/30/15 次更新/秒，Auto 带滞回；实际达到速率可能更低，并标注为请求节奏 | 通过实际主机防护结合真实 TightVNC/TigerVNC 与原生解码器完成握手→`SetPixelFormat`→`SetEncodings`→首帧轨迹，精确线上字节、正确 RGB、恶意格式/编码/Continuous Updates 测试；分别报告请求与实际节奏 |
| 错过的权威公告与墓碑 | 经认证追赶：由既有合格签名者（持久化状态中的 `active`/`retiring`）认证的载荷可以将未见 kid 引入为 `active`/`retiring`/`verify_only`/`next`，或记录未见 `retired` 墓碑；已见 kid 仅向前迁移，`verify_only`/`retired` 是带不可变密钥绑定的永久墓碑，重叠期要求活跃密钥与每个即将退役密钥签名 | 仅知 K0 的轮换向量与跨语言黄金测试；拒绝仅见证引入；墓碑不可复活模糊测试；自相矛盾失败关闭 |
| Android 生命周期限制下的后台文件传输 | 进入后台时在当前分块后暂停，并在用户操作后继续；无 dataSync 前台服务 | 仅当用户证据要求用户可见的后台机制时，通过新 ADR 重新评估 |
| ArkTS/Kotlin/TS 中重复的校验器 | 黄金向量与契约测试是防线；引擎拥有运行时加密 | 如观察到漂移，则从契约生成校验器 |
| HarmonyOS 迁移工作量与单 HAP 交付 | HAR 抽取按 H0–H4 分阶段；1.x 保持一个 HAP | 仅为独立发布节奏重新考虑多 HAP |
