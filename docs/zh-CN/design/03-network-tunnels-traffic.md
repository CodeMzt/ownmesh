# 03 · 网络、隧道与流量

状态：评审草案 · 负责人：网络与数据平面 · 依赖：`00-product-scope.md`、`01-system-architecture.md`

本文档定义 OwnMesh 与部署方式无关的网络设计：Overlay 连接、可选出口、远程桌面与文件数据平面、订阅/配置下发、移动 VPN 内核、流量计量，以及共享 Go 远程引擎。身份、授权计算与主机策略签名在 `02` 中规定；性能预算在 `11-performance-engineering.md` 中批准。下文所有具体值均为占位符（`example.test`、`100.64.0.x`、`<...>`）；产品源码中不编译任何特定部署的域名、地址、设备名、端口或密钥。

## 目录

1. [范围与不变量](#1-范围与不变量) · 2. [网络平面与流量矩阵](#2-网络平面与流量矩阵) · 3. [订阅与配置流水线](#3-订阅与配置流水线) · 4. [移动 VPN 内核](#4-移动-vpn-内核) · 5. [流量采样与统计](#5-流量采样与统计)
6. [远程桌面传输](#6-远程桌面传输) · 7. [文件传输](#7-文件传输) · 8. [共享 Go 远程引擎](#8-共享-go-远程引擎) · 9. [预算、故障、测试与安全](#9-预算故障测试与安全) · 10. [已解决决策与实现后续事项](#10-已解决决策与实现后续事项)

## 1. 范围与不变量

| 平面 | 用途 | 组件 | 绝不承载 |
|---|---|---|---|
| **Overlay** | 已注册设备之间的私有 L3 成员关系与可达性 | Headscale（控制 + 内嵌 DERP）、DERP 中继、sing-box `tailscale` 端点 / TUN | 明文可见的应用负载；DERP 只能看到加密的 Overlay 数据包 |
| **出口** | 为主动启用的设备提供可选公网出站代理 | `egress-proxy`（UID 10002：Hysteria 2 UDP，GOST SOCKS5 TCP + UDP 中继）与 `egress-ctl`（UID 10003：认证适配器、流量/指标/健康适配器、TLS 管理器/pin 暂存/注册） | Overlay 管理流量、私有网络目标、未认证的流 |
| **远程数据平面** | 面向受管主机的桌面与文件访问 | 共享 Go 主机代理（进程内 SSH 服务器，Overlay `:22380`）、路径受限的 SFTP、主机自有的 `ownmesh-transfer` 子系统、带主机侧 RFB 策略守卫的 `ownmesh-rfb` 中继，以及固定的 `file-op`/剪贴板/密码轮换 exec | 控制面上的密码、像素或文件；shell、任意 exec、通用转发 |
| **遥测** | 每台设备的出口流量、速率、配额与缺口 | 出口适配器、单写入者收集器、查询服务、SSE 集线器 | 目标 URL、负载内容、凭证 |

以下不变量具有规范性：

1. 控制面绝不能代理像素、按键、剪贴板文本或文件字节，也绝不能绑定 VNC 或主机文件服务。移除出口后，产品仍必须保留完整的 Overlay、远程桌面与文件传输能力。
2. Overlay 控制与 DERP 元数据是仅有的 Overlay 控制面依赖；Overlay 数据路径应优先使用直连 UDP，并且可以回退到 DERP。DERP 中继绝不能读取或修改负载。
3. 原始 VNC 必须仅绑定回环地址（`127.0.0.1:5900`），并且必须只能由主机代理服务身份访问（Unix 套接字，或限制为代理 UID/组的回环 TCP；主机防火墙阻止来自 Overlay 和局域网的 5900 端口）。任何客户端都无法访问原始 VNC。受管主机的 SSH 端点是共享 Go 主机代理（`services/host-agent`，同一套代码通过平台适配器支持 Windows 与 Linux），仅监听主机由 Headscale 分配的 Overlay 地址 `:22380`；它取代系统 OpenSSH、强制命令门控与 `authorized_keys`，且不存在监听 `:22` 的 Linux 主机 SSH。它仅提供以下通道：路径受限的 `sftp` 子系统、主机自有的 `ownmesh-transfer` 子系统（§7）、`ownmesh-rfb` RFB 中继子系统，以及固定的 `file-op`/剪贴板/密码轮换 exec 请求；不实现 shell、任意 exec、agent/X11 转发、远程/Unix 转发或通用 `direct-tcpip`。每个通道都归经过认证的 SSH 主体所有，并由代理跟踪。密码主机管道与审批服务仅绑定回环/命名管道。SSH 仅支持公钥认证；密码认证被禁用，且在目标证书、授权或主机策略中均不受支持。每次远程连接都必须在认证前验证目标证书（`target_id`、地址、传输方式、`ssh_host_fingerprint`、`revision`、`certificate_id`）以及固定的 SSH 主机密钥；任何不匹配都是硬失败，不存在“仍然信任”的路径。
4. 当控制面不可达或授权已过期时，代理认证、订阅访问与流量采集必须故障关闭。缺失的采样必须表示为 `null` 缺口，绝不为零；系统绝不能生成合成流量来维持隧道存活。
5. 订阅令牌、出口凭证、设备密钥与服务令牌必须使用不同的派生域或独立随机性；`egress.service_token`（出口 → 控制面认证）与 `egress.metrics_token`（控制面 → 出口指标/踢出）是相互独立的令牌。明文代理凭证与个人部署默认值绝不能存储在源码或数据库中。
6. 端口表中的每个值都可以在单一部署配置中配置，并传播到生成的 sing-box 配置、Headscale 策略、容器清单和主机安装程序。代码绝不能对某个部署的主机名或 IP 前缀做特例处理。
7. SHOULD/MAY 条目描述 1.x 基线允许的简化；任何被省略的 SHOULD 条目都必须记录在发布说明或 ADR 中。
8. 主机授权是可续期的已签名策略租约，绝不是本地 SSH 密钥文件。主机代理每 15 秒（最长 30 秒）轮询主机策略端点。每次获取都使用新的 nonce，并基于包含挂起时间的单调时钟记录 `fetch_start`（Linux `CLOCK_BOOTTIME`；Windows `GetTickCount64`，包含睡眠/休眠；其他机制仅在明确验证为包含挂起时间后才可使用）。响应携带的签名时长满足 `0 < expires_at - issued_at <= host_policy_ttl_s <= 300 s`（默认 120 秒），租约截止时间为 `fetch_start + (expires_at - issued_at)`。截止时间绝不会因接收时间、墙上时钟 `now` 或墙上时钟 `expires_at` 而重置或延长；只有携带新 nonce 的请求成功后才会开始新的截止时间。主机代理仅在到达该单调截止时间之前授权新的 SSH 认证以及所有活动通道/中继。墙上时钟跳变不影响租约生命周期；检测到时钟跳变、从挂起恢复或刷新失败时，代理立即评估截止时间，若已过期，则在任何后续 I/O 之前关闭所有 OwnMesh SSH 通道/中继。没有包含挂起时间的单调时钟的平台在恢复时关闭所有通道，并要求刷新成功后才能接受 I/O。到期时，所有 OwnMesh SSH 认证、通道和中继都会关闭（故障关闭）。主机代理绝不能写入 `authorized_keys` 或任何按用户的 SSH 授权行。

## 2. 网络平面与流量矩阵

### 2.1 分层图

```mermaid
flowchart LR
    subgraph Devices["已注册的客户端设备"]
        UI["管理 UI / 原生应用"]
        CORE["sing-box 核心<br/>TUN 或用户态端点"]
        REMOTE["远程引擎<br/>进程内 SSH · RFB · SFTP"]
    end
    subgraph PublicEdge["公网边缘（仅 mesh、hs、egress）"]
        CADDY["Caddy :80/:443 tcp h1 h2（admin off，无 HTTP/3/QUIC）<br/>mesh：门户 + 发现 + 引导查询<br/>hs：仅固定版本的 node-control/Noise/DERP"]
        DERP["DERP 中继 / STUN<br/>3478/udp 公网"]
    end
    subgraph OverlayEdge["仅 Overlay 的虚拟主机（无公网 DNS）"]
        ADMIN["admin.<domain><br/>管理 UI + /api/v1/*"]
        INTERNAL["internal.<domain><br/>/internal/v1/*"]
    end
    subgraph ControlNode["控制节点"]
        CP["控制面<br/>Caddy 经 Unix app.sock<br/>127.0.0.1:8002 出口认证<br/>127.0.0.1:8003 运维"]
        HS["Headscale<br/>127.0.0.1:8080 回环 API<br/>50443 gRPC 仅运维私有或禁用"]
        COL["流量收集器<br/>单一 SQLite 写入者"]
    end
    subgraph EgressNode["出口节点（采纳的 Overlay 身份；HY2 公网绑定独立）"]
        HY2["egress-proxy UID 10002<br/>Hysteria 2 0.0.0.0:443/udp 公网"]
        SOCKS["egress-proxy UID 10002<br/>GOST SOCKS5 Overlay 21080/tcp · 21100-21199/udp"]
        AUTH["egress-ctl UID 10003<br/>认证适配器 · UDS auth.sock（/auth/hy2）+ gost-auth.sock（gRPC）"]
        MET["egress-ctl UID 10003<br/>/traffic + /metrics + /healthz Overlay :9100 · 可选 proxy-stats.sock · TLS 管理"]
    end
    subgraph Host["受管主机"]
        AGENT["services/host-agent<br/>进程内 SSH :22380<br/>sftp · ownmesh-transfer · ownmesh-rfb 守卫 · 固定 exec"]
        VNC["原始 VNC 服务器<br/>127.0.0.1:5900<br/>仅主机代理身份"]
        SFTP["SFTP 根<br/>主目录或 /Shared"]
    end

    UI -->|"仅 Overlay 的 HTTPS：管理 UI + /api/v1/*"| ADMIN
    UI -->|"HTTPS 公网：/sub、/usage、well-known、bootstrap/{id}"| CADDY
    UI -->|"Overlay HTTPS：仅 /internal"| INTERNAL
    ADMIN -->|"unix app.sock"| CP
    INTERNAL -->|"unix app.sock"| CP
    CADDY -->|"unix app.sock"| CP
    CADDY -->|"仅固定版本的 Tailscale node-control/Noise/DERP 路由"| HS
    HS <-->|WireGuard / DERP| CORE
    CORE -->|HY2 UDP| HY2
    CORE -->|经 Overlay 的 SOCKS| SOCKS
    AUTH -->|UDS auth.sock /auth/hy2，对端 UID 10002| HY2
    AUTH -->|UDS gost-auth.sock gRPC 插件，对端 UID 10002| SOCKS
    MET -->|以 proxy-owned secret 轮询回环 127.0.0.1:21090/21091| HY2
    MET -->|以 proxy-owned secret 轮询回环 127.0.0.1:21090/21091| SOCKS
    AUTH -->|egress.service_token，故障关闭| CP
    COL -->|egress.metrics_token + 来源白名单| MET
    COL --> CP
    REMOTE -->|"经 Overlay 的 SSH :22380"| AGENT
    AGENT -->|"ownmesh-rfb 子系统 + 策略守卫"| VNC
    AGENT --> SFTP
    AGENT -->|"每 15 秒（最长 30 秒）轮询已签名主机策略租约"| INTERNAL
    HS -.->|策略 + 清单| CP
    CP -->|节点 / 预认证 API| HS
```

公网仅暴露 `mesh.<domain>`（提供集合严格限定为 `/sub/*`、`/usage/*`、`GET /api/v1/well-known/mesh`、`GET /api/v1/bootstrap/{32 lowercase hex}` 以及 ACME 质询）、`hs.<domain>`（仅固定版本 Headscale 的 Tailscale node-control/Noise/DERP HTTP 路由；不含管理 gRPC、API、指标、调试或 swagger）以及 `egress.<domain>` UDP（由 `egress-proxy` 所有的 Hysteria 2，监听公网/通配 `0.0.0.0:443/udp`，不是 Caddy）；其他所有公开 `/` 与 `/api/*` 路径均返回 404，管理、内部与运维端点永远不会公开可达。Caddy 为每个虚拟主机显式配置 `protocols h1 h2`（TLS 上的 HTTP/2；不启用 HTTP/3/QUIC），且绝不能开放 UDP 443，该端口归 HY2 所有。一个 Overlay 身份并不等于一个监听地址：被 Headscale 采纳的 Overlay 地址承载 SOCKS/中继/指标/仅 Overlay 服务，而 HY2 使用独立的公网/通配 UDP 绑定。四个源已冻结且彼此不同：`headscale_url = https://hs.<domain>`（公网）、`origin = https://admin.<domain>`（仅 Overlay 的管理 UI 加 `/api/v1/*`）、`portal_origin = https://mesh.<domain>`（公开门户）与 `internal_origin = https://internal.<domain>`（仅 Overlay 的主机策略与拆分出口认证）。仅 Overlay 的名称没有公网 DNS 记录。Tailscale `control_url` 必须等于引导包中的 `headscale_url`，绝不会与 `origin` 做校验。Overlay 控制 URL、DERP 映射、Overlay 前缀与出口策略来自引导包和生成的配置。

订阅渲染分为两个阶段。`join` 配置（`phase=join`）保持最小化：包含一个 `tailscale` 端点（`control_url = bundle.headscale_url`、一次性 `auth_key` 和持久 `state_directory`），以及一个无路由的引导 TUN 入站，其地址仅为 `169.254.0.0/16` 中的链路本地地址。它负责向 Headscale 注册节点并拉起 Overlay 客户端；不要求 `admin.<domain>`/`internal.<domain>` DNS，也不需要任何预分配的接口地址。校验按阶段区分（G2-06）：join 地址/路由绝不能与 Overlay、受管、出口或局域网网段重叠（显式链路本地地址除外），且不携带默认/Overlay 路由；final 地址必须是位于所配置受支持 Overlay 前缀内的 Headscale 采纳 IPv4/IPv6 地址，必须与清单/状态报告的采纳地址一致，并且绝不会因“与 Overlay 重叠”而被拒绝。`overlay.ipv4_cidr` 必须包含于 `100.64.0.0/10`（默认 `100.64.0.0/16`，允许 `/16`–`/24`）；`overlay.ipv6_cidr` 必须是包含于 `fd7a:115c:a1e0::/48` 的 `/48`–`/64`（默认 `fd7a:115c:a1e0::/48`）；诸如 `fd00:64::/48` 之类的任意 ULA 前缀会在配置校验时被拒绝。控制面在注册后采纳 Headscale 分配的地址，对照配置前缀与唯一性进行检查，并隔离冲突。随后渲染 `final` 配置（`phase=final`）：TUN/接口配置中使用采纳的 Overlay 地址，包含完整的 Overlay/出口路由与 TLS pin，以及已签名的 `dns_rules`，将 `admin.<domain>` 与 `internal.<domain>` 映射到采纳的控制节点 Overlay 地址（通过生成的解析器路径解析，绝不使用环境 DNS）。原生主机设置 `tailscale.system_interface=true`；仅代理设备在一个阶段内获得 final 配置；已注册的节点直接获取 final 配置。当 `egress.phase=pending`（已启用出口但尚未注册）时，渲染出的配置省略出口出站/SOCKS 端点并携带 `egress_available:false`；该仅 Overlay 变体具有稳定的 ETag，控制面健康检查报告出口待注册，收集器不轮询出口端点。经认证的出口注册会原子地安装采纳的地址和 TLS pin，设置 `egress.phase=active`，递增 `subscription_rev`，使已渲染配置失效，并开始采集（§2.4）。OwnMesh 从不预分配 Overlay 地址、固定控制/出口地址或设备地址索引。控制节点、出口节点及任何其他基础设施节点的地址只有在各节点加入 Headscale 后才能发现；控制面采纳并校验这些地址，再将其渲染进 DNS 规则、端点和订阅模板，而不是在运维配置或数据库中预先指定。

### 2.2 流量矩阵

| # | 路径 | 平面 | 传输 / 默认端口 | 暴露面 | 认证 | 负载 | 禁止事项 |
|---|---|---|---|---|---|---|---|
| T1 | 客户端 → Caddy → 仅 Overlay 的 `admin.<domain>` → 控制 API | 管理 | 经仅 Overlay 虚拟主机的 HTTPS 443/tcp | 仅 Overlay；无公网 DNS | TLS + 会话 cookie + CSRF | 管理 UI、已签名清单、授权、操作、流量查询、SSE | 公网暴露、像素、文件、日志中的凭证 |
| T2 | 设备 → 公开 `mesh.<domain>` 的 `/sub/{token}`、`/usage/{token}` | 管理 | HTTPS 443/tcp | 公开 | 路径中的 256 位订阅令牌，按原始 32 字节 SHA-256 存储 | 每设备配置与配额响应头 | 令牌日志、共享缓存、查询字符串令牌、管理路由 |
| T2a | 客户端 → 公开 `/api/v1/well-known/mesh` | 管理 | HTTPS 443/tcp | 公开 | 无；仅用于便利发现（`public, max-age=300`） | 权威元数据、端点名称、契约版本 | 信任锚、清单、令牌 |
| T2b | 客户端 → 公开 `GET /api/v1/bootstrap/{32 lowercase hex}` | 管理 | HTTPS 443/tcp | 公开 | 无；未认证、无 cookie/CORS、`no-store`、非消费式；`bootstrap_id` 为 128 位能力值，日志中脱敏 | 为已签发、未过期且设备处于 pending/active 的引导包存储的精确保留签名字节（相同签名/指纹），≤8 KiB；其他情况统一返回 404 | 修改/消费引导包；提供已禁用/已过期/已擦除的引导包；信封中出现令牌/成员密钥；缓存或预言机 |
| T3 | 设备 ↔ `hs.<domain>` Headscale / DERP | Overlay | WireGuard（直连 UDP 或 DERP TLS）；位于 Caddy 后 Headscale 8080/tcp 上固定版本 Tailscale 的 node-control/Noise/DERP HTTP 路由；Headscale gRPC 50443/tcp 仅运维私有或禁用；STUN 3478/udp 可选 | 公网边缘 | 预认证密钥、节点密钥 | 加密的 Overlay 数据包 | DERP 上的明文应用数据；公开的 Headscale 管理 gRPC/API/指标/调试 |
| T4 | 设备 → Hysteria 2（`egress-proxy` UID 10002） | 出口 | 公网/通配 `0.0.0.0:443/udp` 上的 QUIC/UDP 443/udp（默认） | 公开 | 设备 ID + 经 `/run/ownmesh/egress/auth.sock`（`/auth/hy2`）上的 `egress-ctl` 认证适配器校验的派生凭证 | 代理的 Internet 流量（仅公网 Internet） | 私有、回环、链路本地、CGNAT/Overlay、组播、元数据、25 端口 |
| T5 | 设备 → GOST SOCKS5（`egress-proxy` UID 10002） | 出口 | 出口节点由 Headscale 采纳的 Overlay 地址上的 TCP 21080 + UDP 中继 21100–21199/udp | 仅 Overlay | 用户名 = 设备 ID，密码 = 经 GOST gRPC 插件套接字 `gost-auth.sock` 由 `egress-ctl` 校验的派生凭证 | 代理的 Internet 流量 | 与 T4 相同的出口 ACL/防火墙 |
| T6 | `egress-ctl` 认证适配器 → 控制面 | 内部 | 单机 `http://127.0.0.1:8002/internal/v1/egress/auth`（仅回环，Bearer 令牌）；拆分时经 Overlay 到 `internal.<domain>` TCP 443 的 HTTPS | 回环/Overlay | `egress.service_token`（仅由 `egress-ctl` 持有）+ 来源白名单；重建请求；UDS auth.sock/gost-auth.sock 仅接受对端 UID 10002（可选 proxy-stats.sock 仅辅助/诊断） | 允许/拒绝决策与设备 ID | 转发调用方请求头、任意路径、使用 `egress.metrics_token`、代理访问令牌 |
| T7 | 收集器 → 出口指标（`egress-ctl` UID 10003） | 内部 | 经 Overlay 到出口节点采纳地址的 HTTPS，9100/tcp，固定 P-256 SPKI | 仅 Overlay（无公网入站） | `egress.metrics_token`（仅由控制面和 `egress-ctl` 持有）+ 收集器地址白名单 | 计数器、代数、配额快照 | 目标标签、负载、使用 `egress.service_token` |
| T8 | 主机代理 → 控制面主机策略 | 内部 | 经 Overlay 通过 `internal.<domain>` 的 HTTPS；`GET /internal/v1/host-policy?nonce=<32 lowercase hex>`；响应 `{payload:<object>, signatures:[{kid,signature},...]}`；签名覆盖 `OwnMesh host policy v1\n` + RFC 8785(payload object)，负载内不含 `kid` | 仅 Overlay | 目标认证（来源 Overlay 地址属于活动 `targets` 行，或在有界排空窗口内属于刚刚被禁用/撤销的目标）；TLS 已验证；无会话 cookie，无按目标的主机凭证；须在已持久化、预先存在的固定主机策略密钥下验证至少一个有效签名（未知/未固定的见证签名被忽略；签名格式错误、重复 kid、未知字段/密钥材料或负载/pin 不匹配均故障关闭）；固定主机策略/密码票据密钥绑定、状态与墓碑持久化在主机代理的 `policy-keys.json` 中（不含私钥材料） | 已签名策略对象（`policy_revision`、授权、允许的设备公钥、密钥公告）与单调租约截止时间 `fetch_start + (expires_at - issued_at)`，满足 `0 < expires_at - issued_at <= host_policy_ttl_s <= 300 s`（默认 120 秒） | Shell 命令、密钥、会话 cookie、`authorized_keys` 材料 |
| T9 | 客户端 → 受管主机代理 SSH | 远程数据 | Windows 与 Linux 上 Overlay `:22380` | 仅 Overlay | 已签名目标证书（`target_id`、传输方式、`revision`、`certificate_id`）+ 固定主机密钥 + 设备 SSH 公钥；仅公钥认证 | RFB 中继流（`ownmesh-rfb`）、SFTP 字节、`ownmesh-transfer` 分帧 RPC、固定 exec 请求 | 密码认证、shell、任意 exec、通用 `direct-tcpip`、监听器、agent/X11/远程/Unix 转发、原始 VNC |
| T10 | 主机代理 `ownmesh-rfb` → 原始 VNC | 远程数据 | 仅主机代理身份可访问的回环/Unix 套接字 | 仅主机代理服务身份 | VncAuth 由中继端到端转发（在客户端可信核心中终结）；主机 RFB 策略守卫解析认证后消息 | RFB 帧，以及策略允许时的剪贴板文本 | LAN/公网/Overlay 上的任何监听器、客户端可直连的原始 VNC、仅查看模式下的输入、未授权时的剪贴板 |
| T11 | 主机代理 `sftp`/`ownmesh-transfer` → SFTP 根 | 远程数据 | SSH 子系统，路径受限；传输 begin/resume/write/commit/abort/status | 仅 Overlay | SSH 认证 + 已验证的策略租约 + `files` 授权；传输绑定到已认证的主体/设备、目标根与来源元数据 | 文件字节、列表、固定 file-op 变更、主机自有的不透明 `transfer_id` 与临时 `.ownmesh-part-*` | 主目录 / `/Shared` 之外的路径、符号链接、ADS、任意 exec；客户端提供的 `.ownmesh-part-*`/`.ownmesh-trash*` 名称；访问其他主体的传输/临时文件 |
| T12 | 主机代理固定 exec → file-op/剪贴板/密码轮换辅助程序 | 远程数据 | 仅固定的 exec 请求名称 | 仅 Overlay | SSH 认证 + 已验证的策略租约 + 匹配的授权/已签名票据 | 文件变更 RPC、≤ 64 KiB 的文本、轮换票据 | 渲染器提供的命令/参数/路径；客户端提供的 `.ownmesh-part-*`/`.ownmesh-trash*` 名称（主机内部回收站/临时文件的选择仅依据主机自有的路径/ID） |
| T13 | 客户端 → 控制面流量 API / SSE | 管理 | 经 `admin.<domain>` 的 Overlay HTTPS | 仅 Overlay | 会话 cookie；每个 SSE tick 重新校验 | 速率、总量、缺口（`null`）、SSE `invalidate`/`reset` | 其他所有者的数据；无界重放缓冲区；公网访问 |

### 2.3 监听器、端口与暴露面

默认值仅作示例；部署配置（`ports.*`、`egress.*`、`overlay.*`）下的键才是权威。凡未列为公开的监听器，都必须受 Overlay ACL 与主机防火墙保护，并且应绑定具体的 Overlay 或回环地址，而不是 `0.0.0.0`。

| 组件 | 默认绑定 | 协议 / 端口 | 暴露面 | 说明 |
|---|---|---|---|---|
| Caddy 入口 | `0.0.0.0` | 80/tcp、443/tcp，显式 `protocols h1 h2`（无 HTTP/3/QUIC，无 UDP 443） | 公网 | 拥有公开虚拟主机 `mesh.<domain>`（提供集合严格限定为 `/sub/*`、`/usage/*`、`GET /api/v1/well-known/mesh`、`GET /api/v1/bootstrap/{32 lowercase hex}`、ACME）和 `hs.<domain>`（仅固定 Headscale 版本生成的白名单：Tailscale node-control/Noise 升级、key/node-map 与 `/derp*` 路由，以及仅当白名单测试要求时的健康检查）。`hs.<domain>` 上其他任何路径或方法——包括 `/headscale.v1.HeadscaleService/*`、`/api/v1`、`/metrics`、`/debug`、`/swagger` 和未知路径——一律返回 404。`egress.<domain>` 是 `egress-proxy` 所有、监听公网/通配 UDP 443 的 Hysteria 2，不是 Caddy 虚拟主机；Caddy 绝不能开放 UDP 443。仅 Overlay 的虚拟主机 `admin.<domain>`/`internal.<domain>` 没有公网 DNS。公开 `/` 以及其他所有 `/api/*` 路径（管理/内部/运维）返回 404 |
| Caddy 管理 API | 禁用 | `admin off` | — | 任何配置中都没有配置 API 和 `127.0.0.1:2019` 监听器（G2-02）；`meshctl`/运维人员校验渲染配置（`caddy validate`）、原子替换配置文件并重启 Caddy；健康检查使用公网/Overlay HTTPS 虚拟主机和 `meshctl status` |
| 控制面应用套接字 | `/run/ownmesh/control/app.sock`（目录 `0750`，属主 `10001:ownmesh-http`；套接字 `0660`；Caddy UID/GID `20001:20001` 属于附加组 `ownmesh-http`） | Unix 套接字 | 仅 Caddy | 无面向 Caddy 的 TCP 端口。Caddy 将 `admin`、`internal`、`mesh` 与控制路由代理到这里；仅来自该套接字的 `Host` 与 `X-Forwarded-For/Proto` 受信任 |
| 控制面出口认证监听器 | `127.0.0.1` | 8002/tcp | 回环 | 仅 Bearer `egress.service_token`；忽略转发请求头；绝不经 Caddy 路由 |
| 控制面运维监听器 | `127.0.0.1` | 8003/tcp | 回环 | `/healthz`、`/readyz`、`/metrics`，以及主机辅助运维端点 `POST /ops/v1/maintenance/freeze`、`POST /ops/v1/maintenance/thaw`、`POST /ops/v1/egress/join-tokens`，使用 Bearer `secrets.dir/ops.token` 认证（`0400`、`10001:10001`；root/运维备份辅助程序可读）；绝不经 Caddy 路由 |
| Headscale HTTP API / DERP 中继 | `127.0.0.1` | 8080/tcp | 回环，经 Caddy `hs.<domain>` | `hs.<domain>` 上仅提供固定版本 Tailscale 的 node-control/Noise/DERP HTTP 路由；控制适配器使用回环 HTTP API；Headscale 管理 API、指标、调试与 swagger 端点绝不公开暴露 |
| Headscale gRPC | `127.0.0.1` | 50443/tcp | 仅运维私有；未使用时禁用 | 绝不经 Caddy 代理，也绝不公开；`hs.<domain>` 上 `/headscale.v1.HeadscaleService/*` 及所有管理 gRPC 路径返回 404 |
| DERP STUN | `0.0.0.0` | 3478/udp（可选） | 公网 | 未使用时禁用或限制；DERP 映射来自配置 |
| Hysteria 2（`egress-proxy`） | `0.0.0.0` | 443/udp（公网/通配默认） | 公网 | 归 `egress-proxy` UID/GID `10002:10002` 所有；从 `egress-tls/hy2/` 只读读取专用 TLS 证书/密钥；仅 UDP；绑定所配置的公网/通配地址——Overlay 身份 ≠ 监听地址；公网客户端可达 |
| HY2/GOST 回环统计 API | `127.0.0.1:21090/tcp`（HY2 trafficStats）与 `127.0.0.1:21091/tcp`（GOST API/metrics），固定回环默认值；每个 API 的独立随机 secret 仅保存在 proxy-owned `0400` 配置中 | 回环 TCP | 仅出口节点 | 仅由 `egress-proxy`（10002）在 `127.0.0.1` 上绑定，`egress-ctl`（10003）携带 secret 轮询；客户端无法经代理访问它们，因为代理发起的客户端连接被拒绝发往回环；`proxy-stats.sock`（`/run/ownmesh/egress/proxy-stats.sock`，ctl 拥有的目录/套接字，对端 UID 检查）是可选推送/诊断通道，非唯一统计来源 |
| GOST 认证插件套接字 | `/run/ownmesh/egress/gost-auth.sock`（目录 `0750` 属主 `10003:ownmesh-egress`，套接字 `0660`，组包含代理 UID 10002） | Unix 套接字 | 仅出口节点 | 由 `egress-ctl` 为 GOST 的 gRPC Authenticator 提供；代理以本地套接字访问，无 IP 回环出站；绝不向客户端暴露 |
| GOST SOCKS5 + UDP 中继（`egress-proxy`） | `<egress-overlay-ip>`（由 Headscale 采纳） | 21080/tcp、21100–21199/udp | 仅 Overlay | 归 `egress-proxy` UID/GID `10002:10002` 所有；SOCKS 认证经 GOST gRPC 插件套接字 `gost-auth.sock` 委托给 `egress-ctl`；Headscale ACL 仅授权给已授权设备 |
| 出口认证适配器（`egress-ctl`） | 本地 Unix 套接字 `/run/ownmesh/egress/auth.sock`（目录 `0750` 属主 `10003:ownmesh-egress`，套接字 `0660`，ctl 仅接受对端 UID 10002） | Unix 套接字 | 仅出口节点 | 归 `egress-ctl` UID/GID `10003:10003` 所有；HY2 命令 helper 端点仅接受 POST `/auth/hy2`，请求体 ≤ 4 KiB；GOST 认证由 `gost-auth.sock` 上独立 gRPC 插件提供（组 `ownmesh-egress` 包含代理 10002）；两者均使用 `egress.service_token` 调用控制面出口认证监听器（单机 `127.0.0.1:8002` 或拆分 `internal.<domain>` TCP 443）；代理绝不向客户端暴露这些套接字；无公网入站 |
| 出口 TLS 重载控制套接字（`egress-proxy`） | `/run/ownmesh/egress/proxy/control.sock`（子目录 `0750` 属主 `10002:ownmesh-egress`，套接字 `0660`，代理仅接受对端 UID 10003） | Unix 套接字 | 仅出口节点 | 由提供方拥有的可写子目录 `/run/ownmesh/egress/proxy` 使 `egress-proxy` 能在 UID 10002 下创建/重绑其套接字；父目录 `/run/ownmesh/egress` 为 `0750` `10003:ownmesh-egress`（组可穿越）；`egress-ctl` 通过组穿越连接以发出 TLS 重载信号；绝不暴露给客户端 |
| 出口流量/指标/健康适配器（`egress-ctl`） | `<egress-overlay-ip>`（由 Headscale 采纳） | 9100/tcp | 仅 Overlay（无公网入站） | 归 `egress-ctl` UID/GID `10003:10003` 所有；使用出口 P-256 证书的 HTTPS（SPKI pin 来自出口加入流程）；供控制采集器的 `GET /traffic` JSON `{at, generation, counters, clock, cycle, earlier[]}`、供运维的 `GET /metrics` Prometheus 文本、`GET /healthz` 存活检查；每个请求都要求 `egress.metrics_token`（常量时间比较）且 `Cache-Control: no-store`；同一令牌授权踢出/管理调用；出口节点唯一的入站网络监听器；`egress.metrics_url = https://<adopted-egress-overlay-address>:9100/traffic` |
| 主机代理 SSH 端点 | `<host-overlay-ip>` | 22380/tcp | 仅 Overlay（Headscale ACL + 主机防火墙） | Windows 与 Linux 上共享 Go `services/host-agent`；进程内 `x/crypto/ssh` 服务器；仅白名单的 `sftp`、`ownmesh-transfer`、`ownmesh-rfb` 与固定 exec；经策略租约授权 |
| 原始 VNC 服务器 | `127.0.0.1:5900` 或主机代理自有的 Unix 套接字 | 回环 TCP / Unix | 仅主机代理服务身份 | VncAuth；主机防火墙阻止来自 Overlay/局域网的 5900；客户端无法直接访问 |
| Windows 密码主机管道与审批服务 | 回环 / 命名管道 | — | 仅回环/本地 | 管道 ACL 为 SYSTEM 加上所配置的用户 SID；无网络监听器 |
| 桌面本地 RFB 桥 | `127.0.0.1` 临时端口 | 回环 WebSocket（RFB） | 仅回环，会话作用域 | 一次性 256 位令牌（30 秒兑换，日志中脱敏）、严格校验 Host/Origin、单客户端；断开连接或策略变化时关闭（`04` §4.7、ADR-0009） |
| 移动应用 | 无 | — | — | 无监听套接字；引导/订阅获取使用受保护的物理网络套接字，管理流量使用 Overlay |

一个 Overlay 身份并不等于一个监听地址（G3-06）：每个服务采纳的 Overlay 地址承载仅 Overlay 的监听器（SOCKS/中继 `21080/tcp` + `21100-21199/udp`、ctl 流量/指标/健康 `:9100/tcp`、Overlay 客户端服务），而 Hysteria 2 绑定独立的公网/通配 UDP 监听器 `0.0.0.0:443/udp`。由于 Caddy 与 HY2 共享主机网络，Caddy 被显式配置为 `protocols h1 h2`（仅 TCP 80/443，不启用 HTTP/3/QUIC）；UDP 443 由 `egress-proxy` 独占。测试会同时启动 Caddy 与 HY2，并断言套接字归属（`ss`/进程）以及两种配置中 Caddy 均未占用 UDP 443。

完整的内部监听器/Compose 端口矩阵（主机网络配置、健康检查、来源白名单）由 `10-deployment-and-operations.md` 负责；本表固定的是上文可外部观测的绑定与数据平面绑定。

### 2.4 出口平面行为

- **生命周期（`egress.phase`）。** 出口状态以 `pending`、`active` 或 `degraded` 持久化在控制数据库的 `egress_registration` 表中（G2-07）。带有 `features.egress=true` 的全新控制节点（单机或拆分）以 `pending` 启动：启动时不要求 `egress.metrics_url`、SPKI pin 与 SOCKS 端点；配置省略出口出站/SOCKS 端点并携带 `egress_available:false`（仅 Overlay 运行，ETag 稳定）；控制面健康检查显示出口待注册；在变为 `active` 之前不会发生收集器轮询。出口加入时的经认证注册会将其置为 `active`：在出口获得其 Headscale 采纳地址与 TLS 密钥/证书后，`meshctl egress join`/出口代理调用 `POST /internal/v1/egress/register`（一次性加入令牌加服务身份；控制面仅存储 `egress_join_tokens` 哈希），上报采纳的 Overlay 地址、TLS SPKI pin/证书、指标端口与节点 ID。控制面验证该地址属于出口 Headscale 节点并匹配预期传输方式，原子存储端点/pin，设置 `egress_registration.phase=active`，递增 `subscription_rev`，使已渲染配置失效，并开始采集（下一次渲染携带出口出站与 `egress_available:true`）。注册失败保持 `pending` 并安全重试；绝不会编造占位 URL 或地址。`degraded` 表示已注册但健康、认证或采集失败：最后安装的端点/pin 与出站保留在配置中，认证故障关闭，健康检查报告降级，流量缺口遵循 §5。**单机身份：** 服务器主机（`control` 基础设施设备）只有一个 Overlay 身份；`egress-proxy`/`egress-ctl` 同机部署，在同一采纳的 Overlay 地址上绑定 SOCKS/流量/指标，不再加入第二个 Overlay 身份；HY2 绑定独立的公网/通配配置 UDP 地址（默认 `0.0.0.0:443/udp`）。**拆分：** 控制节点与出口节点是拥有不同采纳地址的独立基础设施设备；出口节点的 HY2 仍使用公网/通配绑定，SOCKS/流量/指标绑定出口节点采纳的 Overlay 地址。
- **出口进程拆分、UID 防火墙与 TLS 归属（G3-04、G3-06）。** 无论单机还是拆分配置，出口节点都运行两个进程/服务。**`egress-proxy`（UID/GID `10002:10002`）** 仅运行 HY2 与 GOST SOCKS5；它没有控制面服务/指标令牌、没有 API 令牌、没有控制面凭证，只读取自身配置以及从 `egress-tls/hy2/` 只读的 HY2 证书/私钥。它通过命令 helper 在 `/run/ownmesh/egress/auth.sock`（`/auth/hy2`）认证 HY2 客户端，通过 `/run/ownmesh/egress/gost-auth.sock` 上的 gRPC 插件认证 GOST 客户端，并以 proxy-owned `0400` 配置中的独立随机 secret 绑定仅回环统计 API `127.0.0.1:21090/tcp`（HY2 trafficStats）和 `127.0.0.1:21091/tcp`（GOST API/metrics）（运行时目录 `/run/ownmesh/egress` 权限 `0750`、属主 `10003:ownmesh-egress`，组包含 UID 10002；`auth.sock`/`gost-auth.sock` 为 ctl 创建的 `0660` 套接字，`egress-ctl` 只接受对端 UID 10002，GOST 套接字按组仅限代理访问；可选 `proxy-stats.sock` 仅辅助/诊断，非唯一统计来源；`egress-proxy` 拥有可写的 `/run/ownmesh/egress/proxy`，`0750` `10002:ownmesh-egress`，在其中创建/重绑 `control.sock` `0660` 并只接受对端 UID 10003；代理绝不向客户端暴露这些套接字）。其按 UID 的防火墙拒绝所有回环、RFC1918 私有、链路本地、CGNAT/Overlay、组播、元数据（`169.254.169.254`/`169.254.0.0/16`）、主机本地目标以及 25 端口；只允许公网 Internet 目标。绑定自身回环统计 API 仅入站到 127.0.0.1，不给予客户端流量任何回环路径。**`egress-ctl`（UID/GID `10003:10003`）** 运行认证适配器、流量/指标/健康适配器、TLS 管理器、注册/pin 暂存与 TLS 续期；它拥有可写的运行时/状态与 `egress-tls` 目录，并持有 `egress.service_token`/`egress.metrics_token`。其出站白名单仅包括：单机出口认证使用的回环 `127.0.0.1:8002`（或 `[::1]:8002`）、用于携带各自 secret 轮询本地 HY2/GOST 统计 API 的回环 `127.0.0.1:21090` 和 `127.0.0.1:21091`、拆分时出口认证/注册/TLS 端点使用的 Overlay 控制面 `internal.<domain>` TCP 443，以及所配置的 DNS 解析器（UDP/TCP 53）；没有其他私有/回环/链路本地/CGNAT/元数据目标。其入站仅有采纳的 Overlay 地址上的 HTTPS `:9100/tcp`（供控制采集器的 `GET /traffic` JSON `{at, generation, counters, clock, cycle, earlier[]}`、供运维的 `GET /metrics` Prometheus 文本、`GET /healthz` 存活检查；每个请求 Bearer `egress.metrics_token` 常量时间校验，`no-store`）和本地 UDS 套接字（`auth.sock`、`gost-auth.sock`、可选 `proxy-stats.sock`，以及连接 `/run/ownmesh/egress/proxy/control.sock`）；无公网入站。**`egress-tls`** 归 `egress-ctl` 所有（`0750` `10003:ownmesh-egress`，组包含代理 UID 10002）：`hy2/` 的证书+密钥对代理组可读（密钥 `0440`，证书 `0444`），`metrics/` 仅 `egress-ctl` 可读（目录 `0700`，密钥 `0400`，证书 `0644`）。轮换时，`egress-ctl` 以 temp+fsync+原子重命名生成新密钥和证书，并通过经认证的 `POST /internal/v1/egress/tls` 端点（暂存/退役 pin，服务令牌）向控制面暂存新 SPKI pin；控制面将新 pin 加入订阅 pin 集合（轮换期间两个 pin 均被接受），递增 `subscription_rev`，并在监听器切换之前渲染配置。旧 pin 排空窗口（文档规定为 ≥ 一个刷新间隔或运维显式确认）之后，`egress-ctl` 原子替换证书/密钥，通过 UDS 通知代理重载，并调用 TLS 端点退役旧 pin；控制面移除旧 pin，并清理旧密钥/证书文件。任何暂存/重载处于待处理或失败状态时，旧密钥对保持生效。原子密钥对安装与重载在只读 rootfs 和真实服务 UID 下的单机与拆分配置中均有测试；测试验证 `egress-ctl`（10003）只能访问回环 8002、回环统计 `21090`/`21091`（携带 secret），或 Overlay 443/DNS，且生产 UID 防火墙规则允许注册/TLS 暂存和公网 HY2 认证成功，同时拒绝来自 `egress-proxy`（10002）的所有私有/Overlay/元数据/控制面目标。
- **Hysteria 2（`egress-proxy`）** 在所配置的公网/通配监听器（默认 `0.0.0.0:443/udp`；公网可达性与采纳的 Overlay 身份无关）上终结公网 UDP，每个新会话都通过 `auth.sock`（`/auth/hy2`）上的命令 helper 向 `egress-ctl` 认证，且不持有任何控制面凭证。除按 UID 防火墙外，它还执行自身 ACL：默认拒绝 RFC1918、回环、链路本地、组播、CGNAT/Overlay 前缀、元数据地址与 TCP/25；仅允许公网 Internet。ACL 列表由配置生成，并由策略测试覆盖。
- **GOST SOCKS5（`egress-proxy`）** 仅监听出口节点由 Headscale 采纳的 Overlay 地址（单机：控制节点采纳的地址；拆分：出口节点采纳的地址）；配置中不预分配或固定任何地址。SOCKS 认证经 `gost-auth.sock` 上的 GOST gRPC 插件委托给 `egress-ctl`；UDP 关联限制在所配置的中继端口范围内。按设备的会话拆除必须通过用于轮换与撤销期间的内部经认证管理端点提供（控制面 → `egress-ctl`，携带 `egress.metrics_token`；`egress-ctl` 通过 UDS 通知代理）。
- **认证适配器（`egress-ctl`）** 仅在 `/run/ownmesh/egress/auth.sock` 接受 HY2 命令 helper 请求（只接受对端 UID 10002）的单一 POST 路径 `/auth/hy2`，并在 `/run/ownmesh/egress/gost-auth.sock` 接受 GOST gRPC Authenticator 请求（由 ctl 提供；目录 `0750` `10003:ownmesh-egress`，套接字 `0660`，组 `ownmesh-egress` 包含代理 10002；无 IP 回环）。两者均要求有界请求体（HTTP 上 `Content-Length` 在 `1..4096` 范围内且不带 `Transfer-Encoding`），仅提取白名单字段，并使用 `egress.service_token` 与有界超时（应 ≤ 2 秒）向控制面出口认证端点（单机为回环上的 `http://127.0.0.1:8002/internal/v1/egress/auth`；拆分为经 Overlay 通过 `internal.<domain>` 的 HTTPS）重建一个全新请求。它不转发任何调用方请求头。控制面按设备当前 epoch 重新计算预期凭证并以常量时间比较；控制面不可达即拒绝。代理绝不会收到 `egress.service_token`、`egress.metrics_token` 或任何控制面凭证。
- **指标适配器（`egress-ctl`）** 以每个 API 的 secret 轮询仅回环的 HY2 trafficStats API（`127.0.0.1:21090`）和 GOST API/metrics（`127.0.0.1:21091`），使用服务范围的标签过滤；在读取前后验证进程身份（systemd 部署上的 `/proc` cgroup `cgroup.procs` 或所配置的进程标识符），并在内存中保存 8 个采样的环形缓冲；`proxy-stats.sock` 可补充诊断，但为可选且非唯一统计来源。它在出口 Overlay 地址的 9100/tcp 上提供：供控制采集器的 `GET /traffic` JSON `{at, generation, counters, clock, cycle, earlier[]}`、供运维的 `GET /metrics` Prometheus 文本、`GET /healthz` 存活检查；每个请求都要求 `egress.metrics_token`（常量时间比较），响应带 `Cache-Control: no-store`。`egress.metrics_url = https://<adopted-egress-overlay-address>:9100/traffic`；绝不采集目标标签。vnStat 快照每 60 秒刷新一次。
- **服务隔离：** 跨节点控制调用使用 Overlay（单机认证使用回环），采用 mTLS 或服务令牌；旧式的单一反向 SSH 通道被带来源白名单的直连调用取代。`egress.service_token`（`egress-ctl` → 控制面认证/注册/TLS）与 `egress.metrics_token`（控制面 → `egress-ctl` 流量/指标/踢出）相互独立，仅由 `egress-ctl`（以及适用时的控制面）持有，绝不由 `egress-proxy` 持有；在轮换期间各自支持重叠值，错误令牌返回 401。失败返回 `ok:false` 或 problem-details 错误；不存在回退凭证路径。

### 2.5 远程数据平面行为

源与目标的资格遵循 `04` §5.5：任何 `kind ∈ {client, target}` 的活动设备都可以是授权源，目标还额外要求存在活动的 `targets` 行（仅凭该行决定受管主机能力）且 `kind ∈ {client, target}`；`infrastructure` 与 `proxy_only` 设备永远不能作为源或目标。受管桌面使用 `kind:"target"`（包括主机密钥对象），并且仍为可作源的设备；`enroll-target`/`rotate-host-key` 对活动的 `client` 或 `target` 设备均允许。

客户端仅从经过验证的已签名清单解析目标。目标证书为 `{v:1, target_id, addresses, transport, ssh_host_fingerprint, not_before, not_after, revision, certificate_id}`，并依据 `authority_keys` 中当前受信任且未过期的密钥进行验证，该密钥的已签名/受信任状态必须允许证书验证（`active`、`retiring` 或 `verify_only`；绝不能是 `retired` 或 `next`），详见 `04` §3.3/§4.4。`revision` 是按目标单调递增的整数（≤ 2^53-1），每次签发/重新签发都会增加；客户端仅当证书的 `revision` 严格高于该目标上次接受的 `revision`（或为完全相同文档的重放）时才接受。`certificate_id` 是随机 128 位标识符，编码为 32 个小写十六进制字符，绝不按数值比较；客户端也绝不比较随机 ID 或大于 2^53 的整数。`transport` ∈ `exchange`/`linux-ssh` 仍是描述符词汇；两者都由同一主机代理在 `:22380` 上提供。显示名称不参与签名。

客户端仅拨号目标采纳的 Overlay 地址的 `:22380`，使用较短的连接超时（应 8 秒）、仅公钥的 SSH（密码认证被禁用且不提供）、限制为策略固定集合的主机密钥算法、`StrictHostKeyChecking` 语义、不允许 agent/X11 转发、不允许监听器、不允许 shell、不允许通用 `direct-tcpip`。主机代理仅接受：用于已授权 `files` 授权的路径受限 `sftp` 子系统（包括用于受管变更的固定 `file-op` exec 请求）；用于带 `remote` 授权且受 RFB 策略守卫约束（§6.1）的 `ownmesh-rfb` 子系统；以及固定的剪贴板/密码轮换 exec 请求。任何其他通道、请求类型、目标或子系统都必须在分配前被拒绝。每个通道都归经过认证的 SSH 主体所有，由代理跟踪，并且仅由当前已验证的策略租约授权（§6.5）。原始 VNC 仅限回环，且只能由主机代理身份访问；任何客户端都无法访问。每个会话都限定在其被授予的能力范围内，主机代理必须执行连接、空闲和生命周期上限（§8.2：≤8 个连接、握手 ≤ 10 秒、空闲 ≤ 3 分钟、生命周期 ≤ 8 小时）。

## 3. 订阅与配置流水线

### 3.1 下发流程

```mermaid
sequenceDiagram
    participant Owner
    participant CP as 控制面
    participant HS as Headscale
    participant Dev as 设备
    participant EG as 出口

    Owner->>CP: 创建/注册设备（平台、kind、purpose=enroll|reauth、出口偏好）
    CP->>HS: 创建用户 + 一次性预认证密钥（enroll、Overlay 节点）
    CP-->>Owner: 引导包（v、purpose、headscale_url、origin、subscription_url、token、device.kind、authority_keys[{...,status}]、条件性的 membership_key/dns_rules/control_ca、bootstrap_id 32 位小写十六进制、issued_at、expires、由所包含的 active/retiring 授权密钥签名）
    Dev->>Dev: 带外验证指纹，存储信任状态
    Dev->>CP: 通过受保护的物理套接字 GET /sub/{token}，携带 X-OwnMesh-Bootstrap: <bootstrap_id>（待激活设备）
    CP->>CP: 校验引导包/设备；原子消费引导；渲染 join 配置
    CP-->>Dev: 200 join 配置（phase=join；control_url = headscale_url；一次性 auth_key；无路由引导 TUN）
    Dev->>Dev: 模式/语义检查，启动 VPN，向 Headscale 注册节点
    HS-->>CP: 观察到带有 Headscale 分配地址的节点
    CP->>CP: 采纳/校验地址（前缀边界、唯一性）；隔离冲突
    Dev->>CP: GET /sub/{token}（持久令牌；带退避轮询 ≤60 s）
    CP-->>Dev: 200 final 配置（phase=final；采纳地址、路由、dns_rules、pin）或 304
    Dev->>Dev: 校验，原子切换到 final 配置（相同状态目录，无新节点身份）
    Dev->>CP: 登录 + 经 Overlay 通过 admin.<domain> 调用 GET /api/v1/inventory
    CP-->>Dev: 已签名清单信封（按主体的 sequence/revision、目标、授权、带签名状态的授权密钥）
    EG->>EG: egress-ctl 通过 Headscale 加入 Overlay；采纳地址；在可写 egress-tls 中生成 TLS 密钥对（hy2/ 对 egress-proxy 组可读）
    EG->>CP: egress-ctl POST /internal/v1/egress/register（一次性加入令牌 + 服务身份；采纳地址、SPKI pin、指标端口、节点 ID）
    CP->>CP: 校验地址属于出口节点；存储端点/pin；phase=active；递增 subscription_rev；使渲染失效；启动收集器
    Dev->>EG: HY2 / SOCKS 使用派生凭证认证
    EG->>CP: egress-ctl 内部认证检查（egress.service_token，超时；HY2 经 auth.sock /auth/hy2，GOST 经 gost-auth.sock gRPC）
    CP-->>EG: 允许/拒绝 + 设备 ID
```

### 3.2 按设备订阅

- 每台设备有一个订阅令牌：256 位随机数，URL 安全的 base64（43 个字符），仅存储为原始 32 字节 SHA-256 摘要（`BLOB(32)`），恰好绑定一台设备，通过路径下发（`/sub/{token}`、`/usage/{token}`）。令牌绝不能出现在查询字符串、日志、Referer 或错误响应体中。响应设置 `Cache-Control: private, no-cache` 及强 `ETag` 与 `Referrer-Policy: no-referrer`；令牌本身就是凭证。引导包中的 `bootstrap_id` 以及 `X-OwnMesh-Bootstrap` 始终恰好为 32 个小写十六进制字符（128 位）。
- 未知、已撤销、已禁用和已过期的令牌对 `/sub/*` 和 `/usage/*` 必须返回相同的统一 `404 not_found`（恒定行为；绝不返回 401、403 或 410）。令牌轮换立即撤销旧令牌：没有重叠窗口，只接受当前令牌的摘要；已撤销的行仅作历史记录。收到 404 的客户端必须停止轮询、关闭活动远程会话，并要求新引导包（运维重新启用后为 `reauth` 引导包）。撤销会触发 Overlay 节点移除（Headscale 节点删除，失败时以过期作为回退）、出口 epoch 轮换与会话终止，以及通过策略 revision/租约触发的宿主侧关闭（§6.5）。禁用会保留 Headscale 节点、令牌和密钥，撤销会话，拒绝出口/主机访问，并在禁用期间对 `/sub` 返回统一 404。`enable` 按设备分支处理（G2-10）：`proxy_only` 设备没有 Headscale 节点，可直接从 `disabled` 转为 `active`（恢复令牌/凭证/密钥；由于客户端在收到 404 后已停止轮询，需要 `reauth` 引导包）；具有有效现有 Headscale 节点/地址的 Overlay 设备启用为 `active` 并需要 `reauth` 引导包；节点/地址已被移除或无效的 Overlay 设备返回 `409 device_state_invalid`，附带 `recovery:"reset-enrollment"`。全新的 `reset-enrollment` 仅允许用于节点无效或已被移除的 `disabled` Overlay 设备（绝不用于 `revoked`）：在一个事务中撤销令牌、凭证、密钥、证书、授权和会话；将 `headscale_delete_node`、`egress_kick` 和 `host_revoke` 入队；清除固定的地址；将 `status='pending'` 并保留相同的设备 ID 和名称（审计 `reset-enrollment`）；同时递增 revision。它仅返回元数据；随后运维/UI 从 `pending` 调用 `enroll` 获取新的一次性引导包（CLI 可组合 `meshctl device reset-enrollment --enroll`，但 API 语义是先 reset→pending，再 enroll）。
- **引导包生命周期。** `bootstrap_bundles(bootstrap_id PK, device_id, purpose CHECK('enroll','reauth'), issued_at, expires_at, consumed_at, consumed_request_id, payload_hash, status, bundle_ciphertext BLOB, bundle_nonce BLOB(12), bundle_aead TEXT NOT NULL CHECK(bundle_aead='aes-256-gcm'), bundle_key_epoch INTEGER NOT NULL, bundle_sha256 BLOB(32) NOT NULL, bundle_bytes INTEGER NOT NULL CHECK(bundle_bytes <= 8192), erased_at TEXT)`。在与创建引导包行相同的 `BEGIN IMMEDIATE` 事务中，且在展示引导包或返回其定位符之前，精确的规范签名引导包字节只密封一次：`bundle_ciphertext` 是对精确签名字节的 AES-256-GCM 密文，使用 96 位 CSPRNG nonce，密钥为 `HKDF-SHA256(ikm=instance master key, salt=UTF8("OwnMesh bootstrap-store v1"), info=UTF8(instance_id || "\n" || bootstrap_id), L=32)`，AAD 为 `UTF8("OwnMesh bootstrap-store v1\n" || instance_id || "\n" || bootstrap_id || "\n" || device_id || "\n" || purpose || "\n" || expires_at || "\n" || bundle_sha256_hex)`。签名字节绝不重新生成：`GET /api/v1/bootstrap/{bootstrap_id}` 使用当前主 epoch 解密，验证 `bundle_sha256` 与 `bundle_bytes`，仅在 `status='issued'`、`erased_at IS NULL`、`expires_at > now` 且设备为 `pending`/`active` 时原样返回存储的字节（相同签名/指纹；已禁用返回统一 404）；它绝不消费或修改引导包。没有有效密封 blob 的引导包行绝不能以 `issued` 状态存在。已签发的引导包最多存活 15 分钟；在首次 `/sub` 消费、被取代（新引导包/令牌重置/注册重置）、过期清理、撤销/重置注册以及恢复隔离协调时，擦除是终结性且原子的（`erased_at=now`，密文置 NULL，仅保留审计元数据）；禁用会保留 blob 直到过期，但在禁用期间检索返回统一 404。主密钥轮换会更改 `bundle_key_epoch`，并在同一轮换事务中取代/擦除每个未完成的已签发引导包 blob；在引导包已签发期间轮换授权密钥不会改变存储的字节或指纹。引导包携带 `purpose`：`enroll`（Overlay 节点带一次性 `membership_key`；`proxy_only` 引导包不带）或 `reauth`（不带 `membership_key`，用于已注册设备的令牌替换）。待激活设备的 `GET /sub/{token}` 需要 `X-OwnMesh-Bootstrap: <bootstrap_id>`（32 个小写十六进制），并在返回 join 配置的同时原子地将引导包从 issued 转为 consumed；同一引导包 ID 第二次使用返回 `409 bootstrap_consumed`；过期或未使用的引导包校验失败。消费之后，配置阶段刷新仅凭持久令牌即可授权。`rotate-token` 撤销旧令牌并返回 `reauth` 引导包；`enroll` 仅在设备仍为 pending 时签发新引导包；`reset-enrollment` 将节点无效/缺失的 disabled Overlay 设备移回 `pending`，从而使 `enroll` 可达。`rotate-credential` 仅返回元数据（`{credential_epoch, subscription_rev}`），绝不返回引导包或令牌；设备使用现有令牌刷新配置。
- 请求限制：仅 GET/HEAD；客户端连接超时建议 7 秒、读取超时 20 秒；绝不能跟随重定向；客户端接受的最大响应体为 8 MiB；`If-None-Match` 匹配时返回 304。非 200 响应只映射为统一的 `not_found`（停止并重新注册）、`rate_limited`（退避）、`unavailable`（带退避重试）或 `invalid_profile`（保留当前配置）。

### 3.3 策略、模板与归属

`packages/policy` 是路由语义的唯一来源：带上游来源哈希的规则集数据、DNS 策略、出站顺序、平台模板，以及生成版本化 JSON 产物的编译器。模板绝不能包含凭证、设备名、部署域名或 IP 前缀。控制面将固定的已编译产物作为数据（或生成的库）使用，仅执行按设备的占位符替换以及平台/出口选择。它绝不能导入应用代码；旧版导入 `client.render` 的 `mesh/profile.py` 渲染器已被移除，CI 强制禁止依赖以该方向跨越 app/control 目录树。

| 产物 | 所有者 | 身份 / 输入 | 缓存键 |
|---|---|---|---|
| 策略产物 | `packages/policy` + contracts | 策略 revision、规则集哈希 | 由控制面发布版本固定 |
| 模板（sing-box / Clash） | `packages/policy` | 模板版本、平台 kind | 包含在渲染缓存键中 |
| 按设备渲染 | 控制面 | 设备 ID、平台、出口偏好/可用性、凭证 epoch、pin 集合、订阅 revision | `(device_id, profile_kind, platform, template_version, policy_version, egress_pref, egress_available, credential_epoch, pin_set, subscription_rev)` |
| 移动 TUN 信封 | 控制面 | `phase`、Headscale 采纳的 Overlay 地址或引导链路本地地址、服务器 TUN 参数 | 与配置相同的键（信封属于配置元数据的一部分） |

移动信封（`profile.schema_version`、`kind`、`device_id`、`phase`、`vpn{ipv4_cidr, ipv6_cidr, dns4, dns6, mtu}`、`refresh_interval_seconds`、`egress_available`）在 `phase=final` 时必须与所配置受支持前缀内由 Headscale 采纳的 Overlay 地址一起发出，在 `phase=join` 时必须与 `169.254.0.0/16` 的链路本地引导地址一起发出，并且必须与同一配置中的 sing-box `tun` 入站保持一致；不一致时客户端拒绝。`egress.phase=pending` 时 `egress_available` 为 `false`，客户端在该次渲染中省略出口出站/端点（仅 Overlay 运行）。join 配置使用无路由的引导 TUN 入站，采用链路本地地址，且不与默认/Overlay/受管/出口/局域网网段重叠；final 配置使用采纳的地址（必须位于 Overlay 前缀内并与清单/状态中的采纳地址一致，绝不会因与 Overlay 重叠而被拒绝），加上完整的 Overlay/出口路由和固定的 TLS。OwnMesh 绝不能预分配地址或单独的 TUN 地址池；Headscale 是 Overlay 地址分配的权威，冲突会被隔离。原生主机设置 `tailscale.system_interface=true`；仅代理设备在单一阶段内获得 final 配置（出口待注册时不带出口出站且 `egress_available:false`）。移动应用把 TUN 地址、DNS 服务器、MTU 和控制面主机名硬编码的旧流程已被移除；主机名特例改为由配置驱动的 DNS/hosts 条目。

### 3.4 输出格式

- **sing-box JSON（主要格式）**：面向 `desktop`、`mobile`、`host` 以及可选兼容 kind 的配置种类，各自在适用时带有 `phase=join|final`。出站标签保持中性且稳定（`overlay`、`egress-hy2`、`egress-socks`，选择器 `egress`）；出口选择是一个列表，绝不通过主机名比较。需要旧标签或字段名的旧客户端仅通过配置中标记、并由黄金夹具覆盖的显式兼容模板提供服务。
- **Clash/Meta YAML（兼容性；在成本可控时应保留，可通过 ADR 移除）**：仅代理的 `clash-meta` 配置种类，仅包含 Hysteria 2，由同一策略数据生成，证书指纹派生自同一固定证书对。它绝不能为仅代理主体包含 Overlay 端点、TUN 路由或 SOCKS 凭证。当 `egress.phase=pending` 时，不发出 Hysteria 2 出站，配置携带 `egress_available:false`（客户端显示“出口待注册”；在经认证注册递增 `subscription_rev` 之前，渲染保持 ETag 稳定）。YAML 使用 JSON 流式标量输出以避免注入；规则经过 schema 校验，并在 CI 中使用固定版本的 mihomo/sing-box 解析器检查输出。
- 配置在 Overlay 加入稳定后绝不能包含明文管理凭证、设备私钥或注册密钥。一次性预认证密钥只能出现在 `phase=join` 的注册渲染中，并且一旦消费就必须从 `phase=final` 渲染中移除。

### 3.5 校验

只有通过全部检查后，配置才可缓存并提供服务：

1. **JSON Schema** 校验：按 kind/schema 版本校验信封和配置，信封拒绝未知字段，并严格校验 bool/number 类型。
2. **语义校验**：恰好一个类型为 `tailscale` 的 Overlay 端点；`control_url` 等于引导包的 `headscale_url`（`https://hs.<domain>`，公网），不含路径/查询/userinfo，且绝不与 `origin`（`https://admin.<domain>`，仅 Overlay）做校验；启用 TLS 并验证（不允许 `insecure`），使用系统根证书，或在部署使用内部 CA 时使用引导包中固定的 `control_ca`；HY2 pin 为一个（轮换期间为两个）base64 编码的 32 字节 SPKI SHA-256 哈希；出口出站/SOCKS 端点仅在 `egress_available=true` 时存在，`egress_available=false` 时省略；所有引用的出站/DNS 标签都存在；规则集引用可解析；除当前设备的派生凭证外没有明文密钥。
   - `phase=join` 配置包含无路由的引导 TUN 入站，其地址仅为 `169.254.0.0/16` 中的链路本地地址（无默认/Overlay 路由；除显式链路本地地址外，地址/路由绝不能与 Overlay、受管、出口或局域网网段重叠）、持久 Tailscale 状态目录和一次性 `auth_key`；它绝不能要求 `admin.<domain>`/`internal.<domain>` DNS，也不携带预分配的接口地址，并且必须为 `hs.<domain>` 声明解析器路径，使加入流程不依赖环境 DNS。
   - `phase=final` 配置仅在 TUN/接口配置中包含 Headscale 采纳的 IPv4/IPv6 Overlay 地址、完整的 Overlay/出口路由、TLS pin，以及已签名的 `dns_rules`：通过生成的 `hosts`/解析器条目将 `admin.<domain>`/`internal.<domain>` 映射到采纳的控制节点 Overlay 地址；它不携带注册密钥，并复用同一 Tailscale 状态目录（不产生新的节点身份）。final 地址必须位于所配置的受支持 Overlay 前缀内（`overlay.ipv4_cidr` 在 `100.64.0.0/10` 内，`/16`–`/24`；`overlay.ipv6_cidr` 为 `fd7a:115c:a1e0::/48` 内的 `/48`–`/64`），并且必须与清单/状态报告的采纳地址一致；它们必须位于 Overlay 前缀中，绝不会因“与 Overlay 重叠”而被拒绝。原生主机使用 `tailscale.system_interface=true`。仅代理设备在单一阶段内获得 final 配置。
3. **引擎检查**：在请求路径之外执行 `sing-box check -c <profile>`，或针对缓存结果执行，使用与最低支持客户端版本匹配的固定二进制版本矩阵；在沙箱中运行，具备 5 秒超时、文件大小限制、无网络访问和最小环境。启用兼容 kind 时，Clash 输出使用 `mihomo -t`。
4. **策略检查**：在发布前使用 `headscale policy check --file` 以及正向/负向访问测试校验 Headscale ACL 生成（见 `02`/`04`）。任何校验失败的控制面发布或策略 revision 必须在启动时被拒绝。
5. **故障处理**：渲染/校验失败返回带 problem code 的 503；之前缓存的渲染仅在其策略 revision 仍获批时继续提供服务，否则设备故障关闭。客户端侧失败保留当前配置并报告诊断码。

### 3.6 缓存、ETag 与轮询

- 渲染缓存：按 §3.3 的键建立有界 LRU；值为不可变字符串及其强响应体 ETag（`"<base64url_nopad(SHA-256(exact bytes))>"`）。缓存的 200 响应为 `private, no-cache` 并带 `ETag`；`If-None-Match` 匹配时返回 304，无响应体且 ETag 相同；含密钥的响应（注册引导包、令牌、会话/CSRF、错误）为 `no-store`。仅当最新流量快照在配置阈值下未过期且包含当前周期的字节数时才包含 `Subscription-Userinfo`；过期时省略，而不是显示零。
- 缓存命中与冷渲染的延迟预算由 `11` 负责；引擎检查按配置哈希做记忆化。策略 revision、模板版本、平台、出口偏好/可用性、凭证 epoch、pin 集合、订阅 revision 或令牌的变化都会触发立即失效。出口待注册期间，不含出口的渲染保持稳定 ETag；经认证的出口注册递增 `subscription_rev` 使其失效，从而使活动配置获得出口出站与 pin。
- 客户端轮询必须发送 `If-None-Match`，绝不能跟随重定向，并应按 `refresh_interval_seconds`（默认 1 小时，最小 15 分钟，最大 24 小时，由服务端按 `02`/`10` 强制）带 ±5% 抖动检查；在应用回到前台、网络变化和用户操作时额外检查。引导期间，待激活设备必须携带 `X-OwnMesh-Bootstrap` 获取首个配置（原子消费引导包），随后启动 VPN，仅凭持久令牌带退避地轮询订阅直到 `phase=final`（≤60 秒）；同一 bootstrap ID 第二次使用返回 `409 bootstrap_consumed`。已注册节点直接获取 final 配置；仅代理设备在单一阶段内获得 final 配置。304 绝不能重启 VPN 或重新渲染。变化的 200 响应体按 §4.5 所述进行校验和应用；join→final 转换保留 Tailscale 状态目录和节点身份，并仅在通过校验后原子切换。订阅/配置获取必须使用受保护的物理网络套接字，绝不能使用它们所管理的隧道：Android 对每个引导/订阅套接字调用 `VpnService.protect`，HarmonyOS 在建立 VPN/刷新之前在物理网络上向门户获取，桌面端禁用代理和重定向。统一 404 会停止周期轮询、关闭活动远程会话，并呈现重新注册/重新认证状态；不会重试。

### 3.7 凭证派生与轮换

- **主密钥**：安装时创建的 32 字节随机值，以文件密钥形式挂载。派生严格采用 `04` §3.3 的公式：`base64url_nopad(HKDF-SHA256(IKM=master.key, salt=SHA-256(UTF8("OwnMesh hkdf v1")), info="egress-credential-v1" || 0x00 || UTF8(device_id) || 0x00 || u32be(epoch), L=32))`（43 个字符）。其他派生值使用不同的版本化 info 标签及各自的主题字段（CSRF 密钥使用相同 salt、info `"csrf-v1"`、L=32）；订阅令牌和密钥对是独立随机值。
- **出口凭证**：HY2 密码为 `device_id + ":" + credential`；SOCKS5 使用用户名 `device_id` 和密码 `credential`。数据库仅存储 `credential_epoch`、`rotated_at` 和算法元数据；验证时重新计算该 epoch 的凭证。
- **Epoch 生命周期**：从 1 开始。轮换会递增 epoch、改变订阅 ETag、立即更新认证，并排队对该设备的活动出口会话执行带有限重试的异步拆除。上一 epoch 对新认证立即失效，现有会话被关闭（无轮换宽限期）；旧凭证值绝不重新派生。**没有旧验证器的宽限期**：迁移会在新 HKDF 方案下为每个活动出口凭证重新签发 epoch 1 的凭证，并移除旧的明文密码（02 §9、10 §7）。撤销在同一工作流中涵盖 Headscale 节点移除、授权、主机密钥、出口终止、令牌撤销，以及通过策略 revision/租约的宿主侧关闭。禁用保留 Headscale 节点、令牌和密钥，撤销会话，对 `/sub` 和 `/usage` 返回统一 404，拒绝出口/主机访问（可达时下发已签名的空授权策略，否则单调租约截止时间到期），并在重新启用后要求 `reauth` 引导包。`enable` 遵循 G2-10 的分支：`proxy_only` 无需任何 Headscale 节点即可从 `disabled` 启用为 `active`（客户端仍需要 `reauth` 引导包）；具有有效节点/地址的 Overlay 设备启用为 `active` 并需要 `reauth` 引导包；节点被移除/无效的 Overlay 设备返回 `409 device_state_invalid`，附带 `recovery:"reset-enrollment"`，随后全新的 `reset-enrollment`（不允许从 `revoked` 执行）会撤销凭证/密钥/证书/授权/会话，将节点删除/踢出/主机撤销入队，清除固定的地址，并将设备恢复为 `pending`，以便 `enroll` 签发新引导包。
- **控制面认证查询**是幂等的，并按来源限速；它仅记录设备 ID、epoch、结果码和请求 ID（绝不记录凭证）。出口认证失败会为健康/告警计数，但不存储尝试过的密钥。

### 3.8 DNS 引导与 TLS 信任

- 引导包携带 `04` §4.1 与 `contracts/bootstrap` 定义的运行时值：必需的 `v`、`purpose`（`enroll`|`reauth`）、`instance_id`、`origin`（`https://admin.<domain>`）、`subscription_url`（位于 `portal_origin = https://mesh.<domain>`）、`token`、`device{id,name,kind}`、`authority_keys`（每个授权密钥对象携带已签名的 `status` ∈ {active, next, retiring, verify_only, retired}；引导包签名必须在所包含的 `active` 或 `retiring` 密钥下验证通过，初始信任只能播种 `active`/`retiring`/`next`）、`bootstrap_id`（恰好 32 个小写十六进制字符）、`issued_at`、`expires`、`signature`；条件性的 `headscale_url`（`https://hs.<domain>`，Overlay 节点存在，`proxy_only` 省略）、`membership_key`（仅用于 `purpose=enroll` 的 Overlay 节点）、`dns_rules`（Overlay 地址已知后，例如 reauth）、可选的 `control_ca`（base64url DER，仅当部署使用内部 CA 时存在），以及当设备是受管主机时的 `host_policy_keys`/`password_ticket_keys`（`device.kind == "target"` 或存在活动 `targets` 行；受管计算机的引导包使用 `kind:"target"`，并且仍可作源）。主机策略、密码票据与备份密钥对象保持 `{kid, purpose, public_key, not_before, not_after}`，不含签名者状态字段（G2-01/G2-03）。`internal_origin = https://internal.<domain>` 是随注册材料下发给主机的仅 Overlay 主机策略/出口认证源；它绝不会被接受为 Tailscale 控制 URL。没有控制面证书 SPKI pin 集合，也没有旧的能力或版本字段；设备类型由 `device.kind` 表达，受管主机能力来自活动的 `targets` 行，而不仅来自 `kind`；深链/粘贴/生命周期限制由 `04` §4.1–4.2 负责。所有值都是运行时值；客户端中不编译任何部署常量。
- 加入 Overlay 不得依赖环境 DNS 解析控制主机名：配置为 `headscale_url`（`hs.<domain>`）声明解析器路径（`domain_resolver` 或生成的 `hosts` 条目），该名称公开且在 Overlay 建立之前即可解析。join 配置不要求仅 Overlay 的名称（`admin.<domain>`、`internal.<domain>`）；final 配置包含生成的 `hosts`/解析器条目以及针对已签名 `dns_rules` 的路由覆盖，将这些名称映射到控制节点由 Headscale 采纳的 Overlay 地址。客户端在使用前必须验证这些条目等于所配置的名称和采纳地址；公网名称、通配符、外部解析器、预分配/固定的基础设施地址以及所配置 Overlay 前缀之外的地址都会被拒绝。
- 当部署使用公网 ACME 证书时，`headscale_url`、`origin`、`portal_origin` 和 `internal_origin` 的控制面源 HTTPS 依据系统/webpki 根证书验证；当 `tls.provider=internal-ca` 时，引导包中的 `control_ca` 是固定的实例 CA，证书链必须针对它验证通过。默认情况下，部署使用通过 ACME DNS-01 签发的通配符 `*.<domain>` 证书，使 CT 日志不暴露 `admin.`/`internal.` 名称，并且仅 Overlay 的名称没有公网 A/AAAA 记录；不支持为仅 Overlay 名称使用按名称 DNS-01。没有控制面 SPKI pin 集合。
- HY2 使用专用密钥对（自签名叶证书或 ACME 签发），存放于 `egress-ctl` 所有的可写 `egress-tls` 目录（`hy2/` 证书/密钥对 `egress-proxy` UID 10002 组可读；`metrics/` 仅 ctl；父目录 `0750` `10003:ownmesh-egress`）。规范 pin 是 SPKI SHA-256，通过受 TLS 保护的订阅下发，并与服务器生成的值做相等校验；客户端绝不能仅接受“非空”。Clash 指纹由同一代证书生成。密钥轮换期间，`egress-ctl` 生成新密钥/证书，并通过 `POST /internal/v1/egress/tls`（暂存/退役）向控制面暂存新 pin；控制面将其加入订阅 pin 集合（sing-box 以数组形式接受两个 pin），递增 `subscription_rev`，并在出口监听器切换之前渲染配置。后继 pin 至少在切换前 7 天发布；旧 pin 排空窗口（≥ 一个刷新间隔或运维确认）之后，`egress-ctl` 原子安装新密钥对，通过 UDS 通知代理重载，退役旧 pin，并清理旧密钥/证书文件；暂存或重载失败/待处理时，旧密钥对保持生效。证书生命周期与续期窗口是 `04`/`10` 负责的配置。禁止手工编辑指纹文件；pin 集合由部署密钥生成，并记录在缓存键与 ETag 中。
- 客户端必须拒绝 `insecure`、过期证书、重定向以及证书/主机名不匹配。超出允许窗口的时间偏差必须产生清晰的 TLS/时间错误，而不是回退到不安全模式。

## 4. 移动 VPN 内核

### 4.1 通用状态机

VPN 扩展（HarmonyOS）或 `VpnService` 宿主（Android）拥有隧道状态机、配置生命周期、状态文件和租约锁。UI 进程绝不写入隧道状态；它们通过平台 API 请求启动/停止并读取快照。每台设备一个实例：平台只允许一个活动 VPN，且引擎额外持有私有租约文件（非阻塞文件锁，带有限重试 ≤ 3 秒，内容包含 pid、boot id、启动时间、配置 ID）。OS 在进程死亡时释放锁，是扩展已被回收的权威信号。

```mermaid
stateDiagram-v2
    [*] --> idle
    idle --> preparing: start（用户意图）
    preparing --> connecting: 已获得租约，配置 + 网络就绪
    preparing --> failed: 配置无效、无网络、租约被占用
    connecting --> connected: 核心已启动，TUN 路由和 DNS 就绪
    connecting --> reconnecting: 物理网络瞬时中断
    connecting --> failed: 回退后核心启动失败
    connected --> reconnecting: 物理网络丢失/变化或应用配置
    reconnecting --> connected: 核心已重新绑定到网络
    reconnecting --> failed: 重试预算耗尽
    idle --> stopped: 用户停止
    preparing --> stopped: 用户停止
    connecting --> stopped: 用户停止
    connected --> stopped: 用户停止
    reconnecting --> stopped: 用户停止
    failed --> preparing: 用户重试
    stopped --> preparing: 用户启动
```

`stopped` 与 `failed` 是终态，直到用户或平台同意的重启。每次转换都会写入原子、版本化的状态文档（`state`、`generation`、`profile_id`、`since`、`error_code`，可选真实计数器），其中不含凭证；`failed` 携带稳定的机器码，绝非自由文本。状态必须在 10 秒内保持新鲜；UI 将缺失的租约视为已死亡，将过期状态视为已断开并附带解释性错误码。

### 4.2 配置、TUN、路由与 DNS

| 关注点 | 事实来源 | 客户端规则 |
|---|---|---|
| TUN IPv4/IPv6 地址、DNS4/DNS6、MTU | 移动信封：`phase=join` 在无路由 TUN 入站中携带 `169.254.0.0/16` 的链路本地引导地址；`phase=final` 携带所配置受支持前缀内由 Headscale 采纳的 Overlay 地址（IPv4 位于 `100.64.0.0/10`；IPv6 位于 `fd7a:115c:a1e0::/48` 内的 `/48`–`/64`） | 构建器仅使用信封中的值；join 地址/路由不得与 Overlay/受管/出口/局域网网段重叠（显式链路本地地址除外），且不携带默认路由；final 地址必须位于 Overlay 前缀内并与清单/状态报告的采纳地址一致，绝不会因“与 Overlay 重叠”而被拒绝；拒绝缺失值、不受支持的前缀（例如 `fd00:64::/48`）、预分配/固定的基础设施地址，或与 sing-box `tun` 入站不一致的情况 |
| 路由 | 默认仅组网，用户可主动开启出口 | 仅组网只安装已验证的组网网段，保留物理网络的默认路由。仅在用户开启出口且本次 final 配置含有效出口时才安装 `0.0.0.0/0` 与已启用的 `::/0`。管理流量仍走组网。 |
| DNS | 管理域名始终用 `overlay-hosts` | 仅组网时，普通域名由物理网络或已校验的引导解析器解析。开启出口时，普通域名使用配置中的隧道解析器，不回落到物理网络 DNS。两种模式都不改写用户的系统 DNS 设置。 |
| MTU | 信封，默认 1280，钳制在 1280–1500 | 可针对特定传输选择更小 MTU；更大 MTU 需要经验证的路径 MTU |

引导分为两个阶段。`phase=join` 配置是最小化 sing-box 配置，包含 `tailscale` 端点（`control_url = bundle.headscale_url`、一次性 `auth_key`、持久 `state_directory`）和带 `169.254.0.0/16` 链路本地地址的无路由引导 TUN 入站；它向 Headscale 注册节点并拉起 Overlay 客户端，不携带全隧道路由，也不包含与 Overlay/受管/出口/局域网网段重叠的任何地址/路由。设备变为活动且其 Headscale 分配的地址被采纳后，`phase=final` 配置恰好使用这些采纳地址（位于所配置受支持前缀内；带有 Overlay 网段地址的 final 配置是有效的，不得因与 Overlay 重叠而被拒绝），并包含完整的 Overlay/出口路由、TLS pin 与 `dns_rules`。客户端经受保护的物理网络套接字带退避地轮询订阅端点，直到 `phase=final`（≤60 秒），校验后原子切换，同时保留同一 Tailscale 状态目录与节点身份。出口待注册期间，渲染配置携带 `egress_available:false` 且不含出口出站/SOCKS；出口注册会使渲染失效，后续刷新下发具备出口能力的配置。原生主机设置 `tailscale.system_interface=true`；仅代理设备在单一阶段内获得 final 订阅；已存在的节点在重连时直接获取 final 配置。

移动端先校验完整的 final 配置，再根据本次选择生成临时运行配置。保留原始配置以供校验和切换。`egress_available:true` 表示出口可用。仅组网的运行配置不带默认路由、出口凭据或 `tunnel-dns`。发布新配置、冷启动或切换身份都不能自行开启出口。1.x 不提供按应用分流，也不使用 `allowBypass()`（R2-09）。单条连接仍由核心根据校验后的规则选路。引导和订阅刷新的受保护套接字只用于配置管理。

### 4.3 HarmonyOS 内核

- 复用固定的 `singbox_harmony` 分支与 Go 工具链，sing-box 版本采用 `contracts/version.json` 中的固定版本。原生边界暴露 `check`、`start`、`stop`、`stats`、`control` 和 `trimMemory`；只有 VPN 扩展进程加载核心。上游补丁（内存限制、统计聚合、内存裁剪）必须以固定补丁序列或带可复现构建的分支形式存在；没有编译期验证的文本锚点覆盖层很脆弱，必须替换或由构建测试保护。
- TUN 由 `VpnExtensionAbility` 使用信封值创建，并以文件描述符交给核心。创建连接，等待 VPN 网络接口/路由就绪（有界 ≤ 2 秒），保护扩展进程，然后启动核心。如果 TUN 或核心启动失败，尝试一次上一个已确认配置，然后进入 `failed`。
- Go 内存预算必须保持 80 MiB（`SetMemoryLimit(80 MiB)`、`GOGC=60`），并在启动爬坡、OS 内存压力回调和显式用户/系统裁剪时调用 `FreeOSMemory`；裁剪调用需限频（间隔 ≥ 30 秒）。80 MiB 软限制不包含原生库、缓冲区和运行时 RSS：按 `11`，扩展进程峰值 RSS 上限为 210 MiB，目标为 190 MiB（在参考设备上按 ABI 测量）。
- 后台连续性使用 `dataTransfer` 连续任务，只在扩展报告 `connected` 后由 UIAbility 请求，并每 ≥ 30 秒更新实时视图通知，通知中只包含真实计数器。系统取消连续任务时，必须转换为 `stopped`/`failed(reason=background_task_cancelled)`，且绝不能反复自动请求。扩展绝不能请求定位、唤醒锁，或持有超出采样节奏的后台定时器。

### 4.4 Android 内核

- 在 CI/发布中以固定的 Go/NDK/gomobile 工具链从固定的 sing-box 源码 tag（来自 `contracts/version.json`）构建 `libbox`，并生成校验和、SBOM 与声明；不要假设存在官方预构建的 `libbox` AAR。只有在存在且与固定版本匹配时，才可使用经过验证的上游 AAR。将构建出的库与 `VpnService` 集成。服务构建器应用信封中的地址、路由、DNS、MTU 以及 `setBlocking(false)`；核心套接字保护使用平台 VPN 保护路径；服务在默认网络变化时调用 `setUnderlyingNetworks`。引导和订阅/配置获取必须使用在物理网络上经 `VpnService.protect` 保护的套接字，绝不能穿越候选或当前隧道（B-11）；管理/API 流量在连接后使用 Overlay。
- 前台服务：在获得 VPN 同意后启动，持续通知包含断开连接操作且不含敏感细节；声明允许用于 VPN 的前台服务类型（以及必需的清单属性），仅请求所需权限（Internet、网络状态，通知可选）。没有独立的后台传输前台服务，也没有专用数据同步权限；应用进入后台后文件传输在当前分块后暂停，回到前台时恢复（§7.4）。服务必须在同意后及时进入前台，幂等地处理重复启动 Intent，并在不再有用户意图时自行停止。
- 网络回调：`ConnectivityManager` 默认网络与能力回调是主要来源；有界的回退轮询（≥ 5 秒）覆盖遗漏事件。如果 TUN 仍然有效时网络句柄发生变化，将核心重新绑定到新接口并更新 `underlyingNetworks`；只有当核心无法在 `11` 负责的重连预算内完成重绑定时才重启（≤ 5 秒达到 `connected`；Overlay 热重绑定 ≤ 2 秒）。VPN 服务在物理网络丢失时必须转换为 `reconnecting`，而不是拆除租约。
- 始终开启 VPN：如果用户启用了系统始终开启，系统发起的启动必须仅恢复上一个已确认配置，遵守持久化的 `desired_connected` 意图，使用指数退避在 5 分钟内最多尝试 3 次，然后以 `failed(recovery_exhausted)` 停止。不得通过精确闹钟或隐藏任务调度工作。

### 4.5 订阅刷新与恢复

- 刷新在 UI/应用进程或允许联网的 worker 中经物理网络执行，禁用代理、使用条件 ETag 并有界超时；绝不经过它所管理的隧道。获取、schema、语义和核心检查都在安装前完成。配置以新文件写入，权限 0600、fsync、原子重命名；保留活动 ID 与一个 `previous` 候选，只有核心成功启动后才确认 previous。引导与订阅套接字使用受保护的物理网络路径：Android 对每个套接字使用 `VpnService.protect`；HarmonyOS 在建立 VPN/刷新之前在物理网络上向门户获取（B-11）。引导遵循 §3.1 的非循环顺序：待激活设备携带引导头从公开门户获取 join 配置，启动 VPN，仅凭持久令牌轮询订阅端点直到 `phase=final`（≤60 秒），校验后原子切换并保留持久 Tailscale 状态目录；只有之后才登录仅 Overlay 的管理源。统一 404 会停止轮询、关闭活动远程会话并要求新引导包（重新启用后为 `reauth` 引导包）。
- 如果 TUN 参数和路由信封未变，经校验的新配置可以在 `reconnecting` 中通过替换核心并保留 TUN 来应用；如果信封发生变化，应用必须请求用户可见的重连。如果应用新配置失败，回退到 previous 一次，将新配置标记为失败，并且不早于下一个刷新间隔重试（最小 15 分钟，默认 1 小时）。无效的服务端配置绝不能替换活动配置。网络错误保留活动配置并设置 `refresh_failure` 诊断，不中断连通性。
- 系统回收后，扩展读取租约、状态与 `desired_connected`。在 Android 上，如果 OS 重启了服务且启用 `auto_reconnect`，服务可以恢复一次；在 HarmonyOS 上系统不保证扩展重新拉起，因此当应用回到前台或网络回调触发时尝试恢复。5 分钟内最多进行 3 次带抖动的恢复尝试，然后进入 `failed(system_reclaimed)` 并显示可见的“重连”操作。禁止伪造流量、合成保活包、重复唤醒或隐藏重启循环。

## 5. 流量采样与统计

### 5.1 采样与归因

- 出口采样器每 2 秒运行一次，对齐到墙上时钟的整秒（`at = floor(now/2)*2`，休眠调整到下一个边界）。它记录发送方的单调 `clock`，每次响应最多包含最近 8 个数据包。收集器每 2 秒轮询一次，超时 ≤ 3.5 秒并使用单调截止时间以避免漂移；错过的轮询从 `earlier` 恢复。
- **出口可用性（G2-07）：** 当 `egress.phase=pending`（尚未注册）或出口被禁用时，收集器不轮询出口端点，指标缺失而非编造，流量查询报告不可用/`null`（绝不返回合成零）。经认证的注册会设置 `active` 并开始采集；`degraded` 保留已注册端点，但通过常规的缺失采样/`null` 规则暴露健康错误与缺口。`pending` 中不存在占位 `metrics_url` 或地址。
- 归因：HY2 计数器以已认证设备 ID 为键。GOST 计数器以 Overlay 客户端地址为键，通过按清单刷新间隔（默认 15 秒，见 `02`）刷新的清单快照解析，并以设备 ID 和地址集 revision 为键。归因变化（地址迁移或设备移除）会使受影响设备/来源的基线失效并产生缺口，而不是在设备之间转移字节。未知地址仅计入全局总量，并报告为 `unattributed_bytes`；绝不能静默丢弃或分配给默认设备。
- 仅持久化基础来源（`hy2`、`socks`）；`all` 在查询时计算。未绑定到某个来源的设备在该来源下没有序列（查询返回 `null`，而不是 `0`）。

### 5.2 去重、代数、时钟与计数器

- **重放保护**：仅当 `last_at < at ≤ now + 2` 且 `at ≥ now - 20` 时才考虑数据包；`earlier` 按相同规则升序处理。`last_at` 随最新快照持久化，因此收集器重启和 HTTP 重试绝不会重复计费。重复的 `(source, at)` 键被忽略。
- **代数**：来源重启会改变计数器基线。代数是已验证进程身份（pid 集合/启动时间、boot id）的摘要；在采样前后读取身份，不一致则丢弃该采样。代数变化、计数器下降（重置）或回绕都是缺口，绝不是模运算减法。所有计数器都按无符号 64 位处理并作比较，不进行回绕。
- **时钟**：经过时间仅使用发送方单调时钟在连续已接受数据包之间的差值。有效范围为 0.25 秒 < elapsed ≤ 5 秒；否则该对构成缺口。墙上时钟用于划分数据的时间桶；向后跳变（`at ≤ last_at`）或超出容差的前向跳变会被拒绝，并记录为缺口原因。速率是字节数除以经过秒数，四舍五入为整数 bytes/s。
- **空值语义**：只要区间无效（缺少边界采样、代数/计数器重置、时钟异常、数据源过期、归因变化），速率即为 `null`。仅当两个边界计数器都有效且相等时才为 `0`。成员不完整的聚合必须返回 `null` 速率；字节总量仍为总量，绝不能转换为编造的速率。缺口绝不用零填充。缺口原因码（`egress_restart`、`clock_jump`、`counter_reset`、归因变化）记录用于诊断；API 仅将缺口表示为缺失的桶或 `null` 速率，采样缺失仍是首要事实。
- **桶覆盖率**：`traffic_samples` 增加 `covered_ms INTEGER NOT NULL`；每个有效增量将其 `elapsed_ms` 加入对应宽度的桶。桶的预期时长为 `width * 1000` 毫秒。仅当 `covered_ms >= min_bucket_coverage * expected_ms` 时才返回桶数据点（配置项 `traffic.min_bucket_coverage`，默认 0.90，范围 0.50–1.00）；否则该点为 `null`（缺口）。桶速率 = `sum(bytes) / (covered_ms / 1000)`；总量仍为精确观测到的字节和。因此，包含缺失区间、某个来源失败、重启或原始数据保留期裁剪后查询的桶，绝不会渲染为连续且看似有效的速率。

### 5.3 降采样与保留

| 层级 | 桶起点 | 保留时长（默认） | 写入方 | 查询用途 |
|---|---|---|---|---|
| `2 s` 原始增量 | `at`（偶数秒） | 15 分钟 | 收集器，单事务 | 实时速率、5 分钟序列 |
| `60 s` 汇总 | `floor(at/60)*60` | 25 小时 | 收集器，同一事务 | 24 小时序列与总量 |
| `3600 s` 汇总 | `floor(at/3600)*3600` | 31 天 | 收集器，同一事务 | 7 天 / 30 天序列与总量 |

- 每个已接受增量直接贡献到全部三层：`(width, bucket, device, source, up_bytes, down_bytes, elapsed, covered_ms, samples)`。同一桶内的多个采样通过累加 bytes/elapsed/covered_ms/samples 进行 upsert。桶速率是 `bytes / (covered_ms / 1000)`——分母是有效的累计覆盖时长，而非桶宽度——覆盖率在内部跟踪用于速率/有效性判断，不作为单独的 API 字段暴露。仅当 `covered_ms >= min_bucket_coverage * width * 1000` 时才发出（非空）数据点；否则该点为 `null`。序列为每个预期桶都包含一个条目，以便图表显式显示缺口。保留时长与清理间隔（默认 5 分钟，批量删除）可配置。
- Schema 使用 `WITHOUT ROWID` 主键 `(width, at, device, source)`，该主键同时按 `(width, at)` 前缀服务于范围查询和保留期删除。默认存储（16 台设备 × 2 个来源）限制在约 14 万行且 < 30 MiB；它必须随设备数和配置的保留时长线性增长，而不是随请求数增长。
- 旧版迁移保留保留期内的所有原始（2 秒）、1 分钟和 1 小时流量采样，并保持缺口：缺失的旧桶保持缺失（`null` 速率），绝不用零填充，也不合成。每设备出口凭证在新的 HKDF epoch 下重新签发，客户端刷新订阅以获取它们（C-07）。

### 5.4 配额周期（vnStat）

- 配置键归部署配置（`10`）所有：`traffic.quota_bytes`（`0` 禁用配额）、`traffic.quota_cycle_day`（1–28）、`traffic.quota_interface`；配额周期仅使用 `instance.timezone`（没有单独的配额周期时区键）。方向选择（both/tx/rx）也应可配置。源码或测试中不得硬编码账单日、接口、时区或配额值。
- 指标适配器按其 60 秒节奏运行 `vnstat -i <interface> --json d`（日记录至少覆盖当前和上一个周期窗口），并按所配置的周期窗口计算用量，而不是假设日历月；当周期从月中开始时，起始日之前的日期被排除，跨越月边界的窗口包含上个月的尾部。`used = tx + rx`（或配置的方向），返回 `used`、`remaining`、`percent`、`window{start,end}`、`interface`、`updated_at`、`source = "vnstat"` 和 `scope = "public-interface"`。vnStat 不可用导致 `quota = null` 并带 `reason`；不代入估计值或零。UI 必须显示范围和窗口，并在超过刷新间隔 2× 后标记快照过期。

### 5.5 查询语义与 SSE

- 端点：`GET /api/v1/traffic?range=live|5m|24h|7d|30d&source=all|hy2|socks&device=<id|name>` 与 `GET /api/v1/traffic/stream`（在仅 Overlay 的 `admin.<domain>` 虚拟主机上使用 Session 认证）。这三个查询参数名是 v1 中仅有的名称；不接受 `window`。范围按配置映射到层级/跨度。
- 历史响应（`5m`、`24h`、`7d`、`30d`）恰好包含 `range`、`source`、`device`、`generated_at`、`stale`、`interval`、`total`、`devices` 和 `points[]`（`at` 为 ISO-8601 UTC，`upload_bps`/`download_bps`）；`null` 速率标记缺口，不存在单独的 `coverage`、`gaps`、`cycle` 或 `window` 字段。只要桶的 `covered_ms < traffic.min_bucket_coverage * width * 1000`（宽表预期时长 = `width*1000`），速率即为 `null`；非空速率使用 `covered_ms` 作为分母，而 `total` 和总量仍为精确观测字节和。原始数据保留期裁剪后依然如此，因为每个层级都持久化了覆盖率。`range=live` 返回 `{range:"live", generated_at, stale, current}`；`current` 是最近的实时快照，当数据源在 `traffic.collector_stale_after` 下过期时，`stale` 为 `true` 且速率为 `null`，绝不为 `0`。查询结果只读、钳制到保留范围，且绝不混合不同 `generated_at` 的快照。
- SSE `/api/v1/traffic/stream` 按 2 秒采样节奏发出 `traffic` 事件（`id` = 采样 epoch 秒；data = 带 `stale` 的实时快照）、在清单/授权/配置变化时发出 `invalidate` 事件，以及在客户端 `Last-Event-ID` 早于恢复缓冲区时发出 `reset` 事件；`reset` 表示客户端必须重新获取历史。心跳是每 15 秒一条注释，流以 `retry: 3000` 开始。每个会话一条流；全局上限 `traffic.max_streams=12`；每条流队列深度为 4。队列溢出的慢消费者必须被断开（绝不静默丢弃事件，绝不无界缓冲），并发送最终的 `event: error`；客户端带退避和 `Last-Event-ID` 重连。每个连接在每个 tick 重新校验会话，并在退出登录、过期或撤销时关闭。
- 收集器是唯一写入者：每个接受的轮询是一个 SQLite 事务，包含原始/桶 upsert 与最新快照；如果事务失败则跳过，并从持久化基线重试，绝不部分应用。应用 WAL、`synchronous=FULL`（control.db 持久性）、busy timeout 和批量语句。查询连接以只读方式打开；SSE 集线器从内存/数据库快照读取，而不是为每个客户端做全量扫描。

**目标。** 采样、提交延迟、SSE 新鲜度、查询延迟、收集器 CPU/RSS 以及出口指标负载大小的数值性能与容量预算由 `11` §4.2 负责，并依据其中的参考工作负载测量；本节仅固定协议常量（2 秒节奏、15 秒心跳、`retry: 3000`、队列深度 4、`traffic.max_streams=12`）。正确性不变量：在重试/重启后零重复字节，由夹具测试验证；基准方法、主机和数据集记录在发布产物中。

## 6. 远程桌面传输

### 6.1 路径与 RFB 协商

远程桌面是承载在已认证 SSH `ownmesh-rfb` 子系统内的 RFB 3.8。客户端绝不会收到调用方提供的 VNC 目标。主机代理终结 `ownmesh-rfb`，依据当前已验证的已签名策略租约（下文的主机侧 RFB 策略守卫）解析 RFB 3.8 认证后的客户端消息，并以主机代理服务身份通过回环/Unix 套接字将流转发到本地 VNC 服务器。VncAuth 端到端转发到本地 VNC 服务器：主机代理永远看不到 VNC 密码，客户端可信核心终结 VncAuth（§6.7）。原始 VNC 仅限回环，且只能由主机代理身份访问（§2.3）；任何客户端都无法访问。所有字节都使用目标的固定主机密钥经 SSH 传输。

| 阶段 | 契约 | 校验 / 限制 |
|---|---|---|
| 版本 | 服务器发送 `RFB 003.008\n`；客户端只回显该版本 | 任何其他版本或短读都是 `protocol_error`；1.x 不降级到 3.3/3.7 |
| 安全 | 客户端选择 VncAuth（类型 2）；服务器类型列表必须包含它；类型 1（None）被拒绝 | 缺少类型、安全结果失败（`1`）、`TooMany`（`2`）或未知结果映射为稳定错误码；认证失败不会自动重试，且仅当保存的桌面凭证仍为当前值时清除它 |
| ClientInit | `shared = 0`（优先独占桌面） | 允许服务器忽略 `shared`，但客户端应用强制单一桌面所有者，且平台策略禁止同时存在多个控制者 |
| ServerInit | 校验宽度/高度（各 1–8192）、像素 ≤ 9,000,000、标题 ≤ 4096 字节 | 拒绝零/超大尺寸和无效像素格式；对超出限制的标题按声明长度丢弃而不分配 |
| 像素格式 | 客户端发送 SetPixelFormat（类型 0，线上长度 20，3 个零填充字节），精确请求 32 bpp、depth 24、小端（big-endian-flag 0）、true-colour 1、R/G/B 最大值 255、移位 16/8/0、alpha 忽略/为零（G2-12、G3-05）。打包的 noVNC 经补丁修改为精确发出这些规范字节并采用匹配的颜色解码 | 任何其他像素格式、长度或非零填充都被拒绝并关闭中继（`unsupported_pixel_format`/`protocol_error`）；选择真彩色后拒绝颜色映射更新；服务器发起的格式变更会重新触发校验 |
| 提供的编码 | 恰好提供 Raw (0)、CopyRect (1)、Hextile (5)、Tight (7)（仅过滤器类型 0–4）、DesktopSize (-223)、ExtendedDesktopSize (-308)、Fence (-312)，以及仅在授予剪贴板时的文本扩展（G3-05）。1.x 绝不能提供或协商 Continuous Updates (-313)；打包的补丁 noVNC 绝不提供它，解析器可为安全而识别它，但客户端绝不启用它 | 不提供 JPEG/PNG Tight 子编码、QualityLevel、CompressLevel、TRLE/ZRLE、Continuous Updates (-313) 及未知编码；未知或不允许的服务器编码以 `unsupported_encoding` 关闭；客户端绝不发送 `EnableContinuousUpdates`，主机守卫遇到不支持的消息类型会关闭中继 |
| 更新循环 | 增量 `FramebufferUpdateRequest` 循环，采用 §6.7 质量预设的请求节奏和可选 Fence 探测；首帧完整帧之后继续以请求驱动模式运行 | 每个矩形都对照帧缓冲做边界检查；强制执行矩形数量、zlib 流（≤ 4）、Tight 过滤器类型 0–4、CopyRect 源边界以及单次更新大小（≤ 64 MiB）；解码失败关闭会话 |

**打包的 noVNC（G3-05）。** 唯一随桌面端发布的 noVNC 是固定上游版本加上 `apps/desktop/third_party/novnc/` 下由第一方维护的窄范围补丁（在 `contracts/version.json` 中固定确切版本；MPL-2.0 声明、补丁文件、构建脚本和已打补丁的源码在仓库/发布源码包中提供；上游 noVNC 从不未修改发布，也不存在对无关行为的 fork）。补丁仅限于：(1) `SetPixelFormat` 精确发出规范守卫格式（32 bpp、depth 24、小端、true-colour 1、最大值 255、红/绿/蓝移位 16/8/0、零填充），并相应调整颜色解码；(2) `SetEncodings` 仅提供 Raw (0)、CopyRect (1)、Hextile (5)、Tight (7)（仅过滤器类型 0–4）、DesktopSize (-223)、ExtendedDesktopSize (-308)、Fence (-312) 以及仅在授予剪贴板时的文本扩展——绝不提供 Continuous Updates (-313)、Tight JPEG/PNG、QualityLevel/CompressLevel、ZRLE/TRLE 或未知编码；(3) 即使服务器声明支持，它也绝不发送或启用 `EnableContinuousUpdates`，并保持基于请求的 `FramebufferUpdateRequest` 节奏：Smooth/Balanced/Low 分别为 60/30/15 次请求更新/秒（报告的达成 FPS 并非保证值）。VncAuth 处理留在 noVNC 之外（Rust 在将已认证流转交给桥/noVNC 之前终结 VncAuth；任何凭证都不跨越 IPC）。守卫对每个客户端（桌面补丁 noVNC 与移动原生解码器）保持严格：不支持的消息/编码/像素格式会关闭中继并审计。测试获取固定上游 tag，确定性地应用/比较补丁，然后让实际打包的补丁 noVNC 通过 Rust 回环 WebSocket 桥和真实主机代理守卫对接真实 TightVNC/TigerVNC 服务器，断言精确的 `SetPixelFormat` 字节（移位 16/8/0）、精确的 `SetEncodings` 列表、不存在 Continuous Updates/`EnableContinuousUpdates`、首帧彩色像素的红/绿/蓝正确、各质量预设下的请求节奏以及剪贴板门控；移动解码器编译相同的允许编码/格式，并运行跨语言测试。

Fence 请求使用服务器回复进行往返/延迟测量和流控，绝不是基础渲染所必需的。1.x 对所有受支持的 VNC 服务器禁用 Continuous Updates；服务器消息路径可为安全而解析它，但客户端仅使用增量请求节奏。ExtendedDesktopSize 布局数据经过边界检查；调整大小过渡会暂停输入，直到完整帧可用。

**主机侧 RFB 策略守卫（G1-02）。** 主机代理在进程内终结 `ownmesh-rfb`，并在将 RFB 3.8 认证后的客户端消息转发到本地 VNC 服务器之前对其进行解析。守卫绑定到已认证的 SSH 主体、通道所有权、目标策略与已验证的策略租约；它绝不是可选的，也绝不信任客户端侧检查。

| RFB 3.8 认证后客户端消息 | `remote=view` | `remote=control` | 失败行为 |
|---|---|---|---|
| `KeyEvent` (4)、`PointerEvent` (5) | 拒绝并关闭 | 允许 | 在仅查看授权下出现任何输入都会关闭中继并发出策略违规审计 |
| `ClientCutText` (6) 及扩展剪贴板客户端消息 | 拒绝并关闭 | 仅当 `clipboard=true` 时允许；`clipboard=false` 时拒绝并关闭 | 被拒绝的剪贴板会关闭中继并被审计 |
| `ServerCutText` (3) 及扩展服务器剪贴板消息 | 绝不转发；剥离或关闭 | 仅在 `remote=control && clipboard=true` 时转发；否则抑制/关闭 | 剪贴板仅在 control + `clipboard=true` 时启用 |
| `SetPixelFormat` (0) | 仅允许规范的 20 字节消息：3 个零填充字节及固定的 32-bpp、depth-24、小端真彩色格式（最大值 255，移位 16/8/0，alpha 忽略/为零） | 仅允许同样的规范消息 | 任何其他像素格式、长度或非零填充都会以 `unsupported_pixel_format` 关闭中继并审计 |
| `SetEncodings` (2)、`FramebufferUpdateRequest` (3)、`ClientFence` (248)、允许形式的 `KeyEvent`/`PointerEvent` | 仅白名单形式 | 仅白名单形式 | 未知编码/消息以 `unsupported_message`/`policy_violation` 关闭并审计 |
| `EnableContinuousUpdates` (150) 以及任何不支持或格式错误的消息 | 关闭并审计 | 关闭并审计 | 1.x 不协商 Continuous Updates；无效长度会关闭中继 |
| VncAuth 握手与 `SecurityResult` | 端到端透传 | 端到端透传 | 守卫不终结 VncAuth，也不向客户端暴露直接套接字 |

守卫对每类消息以及 `policy_revision` 变化重新检查当前策略；降级为仅查看、撤销剪贴板或租约到期会立即关闭或约束中继（受单调租约截止时间 `fetch_start + (expires_at - issued_at)` 约束，§6.5），清除输入/剪贴板状态，并连同主体、目标、会话和原因一起审计。原始 VNC 仅接受来自主机代理身份的连接。

### 6.2 桌面密码派生

VncAuth 使用 8 字节 DES 密钥；VNC 服务器历史上会将用户密码截断为 8 个字符。客户端保留旧版兼容性，同时不静默截断现代密码短语：

- 输入必须是有效 UTF-8，≤ 1024 字节，不含 NUL，且去除空白后非空。
- 如果输入恰好为 8 字节且每个字节都是可打印 ASCII（`0x20`–`0x7E`），凭证就是该字符串原样。
- 否则：`credential = base64url_nopad(PBKDF2-HMAC-SHA256(password, salt = "ownmesh/desktop/v1/" || peer_id, iterations = 600000, dkLen = 6))`，正好产生 8 个可打印 ASCII 字符。`peer_id` 是规范目标设备 ID；salt 是字面 ASCII 前缀后跟该 ID。仅派生的 8 字节凭证存储在 OS 凭证保管库 / 主机 VNC 密码文件中；密码短语绝不持久化，也绝不记录日志。
- 派生是有版本的（`desktop/v1`），在 Rust、Go、TypeScript/Python/PowerShell 主机工具中实现一致，并由黄金向量覆盖。未来的 v2 必须更改域字符串，并在迁移期间支持双重验证。任何客户端都不会向渲染器代码返回密码短语或派生凭证；在显式“记住”时返回凭证的旧行为仅属历史迁移背景，将在 1.0 Rust VncAuth 终结时移除（§6.7、`04` §4.7、ADR-0009）。

### 6.3 剪贴板文本扩展

- 仅当 `clipboard=true` 且 `remote=control` 时启用剪贴板。文本共享由用户发起：复制需要显式操作，粘贴需要显式粘贴手势；客户端绝不能在连接时读取远程或本地剪贴板，也不能轮询其变化。
- 文本必须是有效 UTF-8、非空、不含 NUL，且 ≤ 65,536 字节（`64 KiB`）；线上解压有界（inflate ≤ 64 KiB，压缩输入 ≤ 2×64 KiB + 帧开销），并在分配前检查。更大或无效的文本以稳定错误拒绝，不静默截断。
- 本地复制使用由引擎校验的一次性票据（id、会话、到期 ≤ 4 秒）；在覆盖本地剪贴板之前，客户端记录选择代数/序号，若期间发生变化则丢弃该更新。远程文本仅作为 RFB `ClientCutText` / 扩展文本消息发送；不支持该扩展的 Linux 主机使用固定路径的 `--clipboard-stdio` 辅助程序，经由主机代理上的固定剪贴板 exec 请求执行，不带任何调用方提供的命令或参数。主机侧 RFB 策略守卫独立地仅在 `remote=control && clipboard=true` 时允许 `ClientCutText`/`ServerCutText`，否则关闭中继。
- 扩展文本协议：能力交换，request/notify/provide 操作，带可选 zlib 的 UTF-8 文本，以及协商限制。能力仅在 RFB 认证后的配对会话中接受，并在断开连接、权限变化或剪贴板授权撤销时清除。文本绝不进入日志、分析或流量数据库。

### 6.4 输入所有权与安全

- 仅当 `remote=control`、会话处于活动焦点且没有待处理的安全转换时才接受输入（指针、键盘、文本）。仅查看会话在主机 RFB 策略守卫处必须拒绝并关闭任何 `KeyEvent`/`PointerEvent`/`ClientCutText`；客户端侧忽略与主机侧关闭都是强制要求。焦点丢失、断开连接、权限降级或会话替换时，所有者释放所有已按下的键/按钮并取消排队的文本。
- 每个客户端应用最多一个输入所有者；所有权是显式的、限定在前台，且不能静默转移。Windows 仅拦截在捕获保持期间本会逃逸捕获的系统快捷键（例如 Alt+Tab）；Linux 在可用时使用 X11 seat grab，并记录 Wayland 的限制。坐标、按钮掩码和 keysym 校验在引擎中进行；指针移动按帧合并，而按键事件绝不合并或丢弃。输入队列有界（≤ 256 个待处理事件）；溢出时停止接受输入，并发出需要重新同步的降级状态。
- 文本输入通过 IME 路径支持 ≤ 4096 字节的片段，并仅对受支持的功能/导航键使用按键事件；修饰键按顺序的按下/抬起对序列化。剪贴板与输入授权每次调用都重新检查，而不仅在连接时。

### 6.5 生命周期、重连与撤销

- 引擎会话在连接时快照有效授权与目标身份。如果清单、访问 revision、目标证书、SSH 主机密钥或账户绑定发生变化，会话必须立即关闭并清除输入/剪贴板状态；不会在旧会话上继续重新协商。当授权被移除或降级时，客户端在下一个刷新的已签名清单到达时关闭会话。
- **策略租约执行（G2-04）。** 每个主机代理仅通过已验证的已签名主机策略租约授权新的 SSH 认证及所有活动通道/中继。代理每 15 秒（最长 30 秒）轮询 `GET https://internal.<domain>/internal/v1/host-policy?nonce=<32 lowercase hex>`。每次获取使用新的 nonce，并基于包含挂起时间的单调时钟（Linux `CLOCK_BOOTTIME`；Windows `GetTickCount64`，包含睡眠/休眠）记录 `fetch_start = monotonic_elapsed_clock()`。响应信封为 `{payload:<object>, signatures:[{kid,signature},...]}`，每个签名覆盖 `OwnMesh host policy v1\n` + RFC 8785(payload object)；负载没有 `kid` 字段。仅当 nonce 匹配、且至少一个有效签名能在主机代理已持久化、预先存在的固定主机策略密钥集合中的某个密钥下验证通过时，响应才可用（固定的密钥绑定，当前/未退役；未知/未固定的见证签名被忽略，既不接受也不视为格式错误）；签名编码格式错误、重复 `kid`、未知信封/负载字段、未知 `kid` 但携带已知却无法验证的签名、无效密钥对象或负载/pin 不匹配均故障关闭；并且签名时长满足 `0 < expires_at - issued_at <= host_policy_ttl_s <= 300 s`（默认 120 秒）。服务器签发保证活动主机策略密钥签署每个响应，并且在重叠期间活动密钥与每个退役密钥都签署（双/多重签名）；主机不会在本地区分活动与上一任密钥，因为主机策略密钥对象不携带状态字段。租约截止时间恰好为 `fetch_start + (expires_at - issued_at)`（签名时长）；它绝不是 `now_at_receipt + TTL`，绝不从墙上时钟 `expires_at` 推导，也绝不会因响应延迟、墙上时钟偏差、墙上时钟跳变或刷新失败而延长。只有携带新 nonce 的成功请求才会开启新的截止时间。墙上时钟跳变不影响租约生命周期。检测到时钟跳变、从挂起恢复或刷新失败时，代理立即评估单调截止时间；若已过期，则在任何后续 I/O 之前关闭所有 OwnMesh SSH 通道和中继。没有包含挂起时间的单调时钟的平台在恢复时关闭所有通道，并要求刷新成功后才能接受 I/O。截止时间既是新认证的授权租约，也是每个活动通道/中继的授权租约；到期时所有 OwnMesh SSH 认证、通道和中继关闭（故障关闭），新认证被拒绝。携带新 nonce 且验证通过的响应会开启新的单调截止时间，不重写任何文件，也不假装授权已变化（续期不会递增 `policy_revision`）。`policy_revision` 变化会立即触发通道授权检查并关闭受影响的通道/中继；降级为仅查看或失去剪贴板/输入授权会立即关闭或约束这些中继。被禁用/撤销的目标会收到已签名的空授权策略，同时目标认证在有界排空窗口内仍可进行（§2.2 T8）；否则其租约到达截止时间，一切关闭。主机代理仅在代理内存中保存已验证的租约/授权/对端，绝不能写入 `authorized_keys`、`expiry-time` 行或任何按用户的 SSH 授权文件；不存在 10 分钟的本地授权残留。经认证的主机策略/密码票据密钥绑定及状态/退役/墓碑记录会在应用新授权之前，以原子方式（temp+fsync+rename+目录 fsync，不含私钥材料）持久化到节点本地主机状态：Linux `/var/lib/ownmesh/host-agent/policy-keys.json`（`0600`，目录 `0700`），Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json`（ACL 限制为仅主机代理服务身份/SYSTEM 与管理员）。安装配置仅在不存在持久化状态的真实首次启动时提供初始 pin；初始化后状态缺失或损坏会故障关闭并要求重新注册（绝不回退到陈旧的安装 pin）。任何重启后，代理使用持久化 pin 获取携带新 nonce 的新鲜策略，并在验证到新鲜租约之前拒绝所有 SSH（不复用陈旧授权）；持久化 pin 在升级后保留，且属于节点本地配置，不需要包含在服务器备份中。测试覆盖主机时钟 ±300 秒、墙上时钟回跳、延迟响应、120 秒与 300 秒分区、存在打开通道时挂起超过到期时间、仅持有旧密钥的主机在重叠期恢复并学习新密钥、带持久化 pin 和新鲜租约的完整进程/OS 重启（无需新引导包）、忽略未知见证签名、拒绝格式错误签名/重复 kid、缺失/损坏状态故障关闭，以及仅由退役密钥签名的负载被拒绝。
- 自动重连在意外传输丢失后最多允许一次，且仅当之前已渲染过完整帧、凭证已保存、重新获取的授权/目标快照一致时。重连后输入保持禁用，直到用户显式恢复控制。认证拒绝、主机离线或身份变化绝不自动重连。重连对瞬时传输错误使用指数退避并有有限尝试次数。
- 撤销剪贴板、将控制降级为仅查看或移除设备会断开或缩减会话；仅查看会话在授权允许时只能以仅查看方式重连。桌面侧原始 VNC 仍是仅由主机代理身份可达的回环服务，VNC 密码轮换使用 `02` 定义的已签名短期票据通道，通过主机代理的固定密码轮换路径执行。

### 6.6 客户端边界：Tauri noVNC 与移动原生解码

| 方面 | 桌面端（Tauri） | 移动端（Go 引擎） |
|---|---|---|
| 传输与策略 | Rust `russh` 进程内 SSH，使用 OS-vault/CNG `Signer`（不使用系统 OpenSSH，也不用临时密钥文件），校验 RFB 帧，执行编码/长度白名单和 Fence 探测，并将有界帧转发给 WebView；主机代理的 RFB 策略守卫独立执行授权类别 | Go 直接在应用会话内拥有进程内 SSH 与 RFB；像素路径中没有 WebView；主机代理的 RFB 策略守卫独立执行授权类别 |
| 解码/渲染 | 唯一打包的 noVNC（固定上游 + `apps/desktop/third_party/novnc/` 下的窄范围第一方补丁，G3-05）在 WebView 中以规范的 32-bpp/移位 16/8/0 格式和白名单编码解码渲染；Rust 必须是协议感知的状态机，而不是“一条 IPC 帧 = 一条客户端消息” | 原生 Go 解码器（Tight/Hextile/CopyRect/Raw）使用相同的规范格式/允许编码解码到 RGBA 缓冲区；向原生表面发布快照，需要时回退到 PixelMap |
| 信任边界 | WebView 在路径、权限、帧大小和凭证方面不受信任；Rust 拥有原生提示、派生、保管库、VncAuth 握手，以及绑定令牌的临时回环单次 RFB 桥（ADR-0009、`04` §4.7）。WebView 永远不会收到密码、8 字节凭证或任何可恢复值，IPC schema 也没有凭证回读 | UI 仅传递目标、授权和文件描述符；所有限制与授权都在 Go 中重新检查 |
| 共享契约 | 相同的 `contracts/protocol` RFB 策略常量、编码器/解码器边界和黄金向量 | 相同 |

两个客户端必须执行相同的限制（尺寸、像素、更新大小、编码、文本大小）和错误码，使兼容性缺陷在黄金测试中暴露，而不是只在现场出现。客户端检查只是上界，绝不能替代主机侧 RFB 策略守卫。原生渲染必须原子地发布完整帧；部分/脏发布仅在具有一致快照时才允许。

### 6.7 1.0 必交付项与可选演进

**1.0 必须交付（M3 门禁；ADR-0009、`04` §4.7）。** Rust 必须终结 VncAuth 并拥有 SSH 传输（`russh`，进程内，使用由 OS-vault/CNG 不可导出 P-256 密钥支撑的 `Signer`；不依赖系统 OpenSSH，不使用临时密钥文件）。原生密码提示、派生、凭证保管库、经主机代理 `ownmesh-rfb` 中继与真实服务器的 VncAuth 握手，以及策略执行都在 Rust 中。在 `SecurityResult == 0` 之后，Rust 只为打包的补丁 noVNC 暴露一个临时、仅回环的 WebSocket RFB 桥，位于 `127.0.0.1:<ephemeral>`，安全类型 `None`，一次性 256 位令牌（30 秒兑换；noVNC 通过 URL 查询接受；日志中脱敏），针对 Tauri 应用源严格校验 `Host` 与 `Origin`，且仅允许单个客户端。WebView 绝不能收到桌面密码、8 字节凭证或任何可恢复值；IPC schema 没有凭证回读；密码短语和派生凭证使用后清零；桥在断开连接或策略变化时立即关闭。这是 1.0/M3 的硬性交付项，绝不是可选的或可推迟的。在显式“记住”时返回凭证的旧行为仅属历史迁移背景（`04` §10.1 D-08），将在 1.0 中移除。

必须的门禁测试：E2E 证明没有凭证进入 WebView 存储、IPC、日志或崩溃报告；桥绑定为回环 WebSocket，要求每会话一次性令牌，拒绝错误的 `Host`/`Origin`，拒绝复用或第二个客户端，并在撤销/降级时关闭；密码短语与派生字节的清零测试；RFB 黄金向量通过 Rust 桥；测试在 Windows 和 Linux 的发布版 Tauri WebView 中运行生产 CSP；主机代理 RFB 守卫测试使用独立编写的原始 RFB 客户端（view→control 注入、被拒绝的剪贴板、现有连接期间的降级、不支持的消息）。G3-05 门禁测试让实际打包的补丁 noVNC（固定上游 + `apps/desktop/third_party/novnc/` 补丁）通过 Rust 回环 WebSocket 桥和真实主机代理守卫，对接真实 TightVNC/TigerVNC 服务器，断言精确的 `SetPixelFormat` 字节（32bpp/depth24/LE/true-colour/max 255/shifts 16/8/0）、精确的 `SetEncodings` 列表（Raw/CopyRect/Hextile/Tight filters 0–4/DesktopSize/ExtendedDesktopSize/Fence + 仅已授权文本）、不存在 Continuous Updates 与 `EnableContinuousUpdates`、首帧红/绿/蓝像素正确、请求节奏 60/30/15 次请求更新/秒，以及剪贴板门控；针对固定上游 tag 的补丁应用是确定性的并在 CI 中检查，移动解码器编译相同的格式/编码并运行跨语言测试。

| 优先级 | 变更 | 收益 | 主要风险 / 门禁 |
|---|---|---|---|
| P1 | 脏矩形发布与部分表面 blit；在移动端避免整帧重拷贝和固定 15 ms 轮询 | 在 1440p 下降低 CPU/拷贝（整帧 RGBA ≈ 14.7 MiB） | 若快照未双缓冲会出现撕裂；必须保持原子帧序列，并用黄金/视觉测试证明 |
| P1 | 输入批处理：每帧合并指针移动，按顺序将按键批量打包进一个二进制帧 | 在高 RTT/抖动下降低延迟并减小队列压力 | 顺序/丢弃缺陷；需要跨语言向量和能力标志；按键绝不丢弃 |
| P3 | 硬件解码 / 有损编解码器（Tight JPEG、PNG、H.264 扩展） | 弱网和弱设备上的带宽/延迟 | 需要用户显式同意、能力协商并接受非无损语义；默认保持无损；并非所有 VNC 服务器都支持 |

**1.x 质量预设（G1-23）。** 1.x 绝不能协商或启用 RFB Continuous Updates；服务器消息路径可为安全而解析它，但所有更新节奏都是增量 `FramebufferUpdateRequest` 节奏。由于 1.x 仅协商无损编码（没有 Tight QualityLevel/CompressLevel 或 JPEG/PNG 子编码），HUD 的 Auto/Smooth/Balanced/Low 带宽预设控制的是**请求更新节奏**：引擎控制连续增量 `FramebufferUpdateRequest` 的节奏，并分别以 60/30/15 次请求更新/秒合并指针移动；Auto 基于延迟和队列滞回切换层级。达成 FPS 可能低于请求节奏（受服务器、网络、解码和队列状况影响）；UI 与契约将这些预设标注为请求节奏，而非保证帧率。1.x 中预设绝不改变分辨率、色深或编码保真度。有损/硬件编解码器仍属 1.0 之后（P3）；1.0 之后的连续模式流控是明确的后续事项。

残余风险：RFB 解析器攻击与 zlib 炸弹（通过模糊器、严格边界、隔离解码与主机侧策略守卫缓解）、格式错误的 Tight/Hextile 流、忽略 `shared=0` 的多客户端 VNC 服务器（服务器策略）、VncAuth 固有的 8 字节截断（隔离在 SSH 内；迁移到基于 TLS 的 VNC 认证超出 1.x 范围）、剪贴板隐私（仅显式手势加主机守卫），以及权限撤销竞态（revision 变化与租约到期时会话关闭）。

## 7. 文件传输

### 7.1 SFTP 路径策略

所有文件操作都使用路径受限的 `sftp` 子系统以及主机代理（`services/host-agent`，Windows 与 Linux 共享 Go）的主机自有 `ownmesh-transfer` 子系统，根目录为受管账户的规范主目录（或 Windows 主机适配器上的 `/Shared`）。主机根必须解析为常规绝对目录，并在连接建立时验证。路径为相对路径；每个组成部分都做 `Lstat` 检查（不允许符号链接/重解析点），只有目录和常规文件可遍历。主机代理与客户端都进行校验；主机代理是权威。客户端绝不通过原始 SFTP 或固定 `file-op` 创建、命名、重新打开或重命名 `.ownmesh-part-*` 或 `.ownmesh-trash*` 路径（G2-11）。

目录浏览复用同一授权目标下的 SFTP 通道。按 [SFTP v3 扩展协商](https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-02#section-8)支持 [`listdir@ownmesh.test` 版本 1](../../../packages/remote-go/README.md) 时，客户端直接提交目录路径。单页目录只需一次往返，超出单页才按游标继续。主机逐次校验授权，读完即释放目录。只对能节省字节的名称与元数据批次独立压缩。解压后仍校验包长、条目上限和路径。任一端不支持时走标准 OPENDIR、READDIR 和 CLOSE。禁止复用断开前的游标或用历史目录替代读取。

| 规则 | 被拒绝的示例 | 说明 |
|---|---|---|
| 相对、规范化路径 | `/etc/passwd`、`../x`、`a//b`、`a/./b`、反斜杠、盘符冒号 | 路径最大 2048 字节，每段 ≤ 240 字节，不含 NUL/CR/LF/控制字符 |
| 隐藏/临时名称 | `.ssh`、`.ownmesh-part-x`、`.ownmesh-trash`、用户提供的任何 `.ownmesh-part-*` 或 `.ownmesh-trash*` | `.ownmesh-part-<uuid>` 临时名称与 `.ownmesh-trash/` 仅限主机代理内部：由主机分配/选择（经 `ownmesh-transfer`/固定 `file-op`），绝不由客户端提供；原始 SFTP 与固定 `file-op` 拒绝这些内部名称，且不能读取、重命名、删除或访问另一传输的临时或回收站元数据 |
| Windows 无效名称（所有平台为保证可移植性） | `CON`、`PRN`、`AUX`、`NUL`、`COM1`、`LPT9`、包含 `< > \| ? * "` 的名称、结尾点/空格、ADS `file:stream` | 大小写不敏感比较；同时适用于 Windows 主机代理以及承载跨平台文件的 Linux 主机 |
| 符号链接与特殊文件 | 符号链接、junction、FIFO、设备、套接字 | 以 `invalid_path` 拒绝；绝不跟随链接测试存在性 |
| 不覆盖目标 | 提交时已存在的文件、已存在的非空 SAF 文档 | 拒绝并提供新名称；绝不隐式覆盖 |
| 根逃逸检查 | join 后解析路径位于根之外、非 UTF-8 名称 | 每次 join 后验证；列表将无法表示的名称报告为跳过条目，而不是崩溃 |

**受管文件变更（R2-29、G2-11）。** 新建文件夹、重命名/移动、复制、移入回收站与还原，都是作为主机代理 `file-op` exec 请求发出的固定主机操作（绝不是 shell，也绝不是调用方提供的命令），要求活动的已验证策略租约、活动的 `files=write` 授权以及相同的路径策略；每次变更都由主机代理审计并返回稳定结果码。**新建文件夹**以独占创建语义创建一个目录。**重命名/移动**在同一根内使用原子不替换重命名（源与目标均已校验，已存在的目标被拒绝）。**复制**在 1.x 中仅支持常规文件（目录以 `directory_copy_unsupported` 拒绝）；它使用主机自有的传输机制：主机在目标目录分配 `.ownmesh-part-<uuid>` 临时文件，流式读取来源并哈希写入临时文件，验证后以原子不替换提交，受活动负载速率限制约束；客户端绝不提供或命名该临时文件。**移入回收站**将文件或目录条目原子移动到 `<same-directory>/.ownmesh-trash/<timestamp>-<id>/`，并附带原始名称的主机内部元数据记录（隐藏的主机文件夹，绝不接受来自客户端的内容）；客户端只寻址可见路径或主机返回的不透明回收站 ID，绝不使用 `.ownmesh-trash*` 路径，常规列表省略 `.ownmesh-trash`。**还原**按不透明 ID 选择主机自有的回收站条目，并以原子不替换移回原目录（名称被占用时干净失败）。回收站内容绝不由客户端自动删除；主机文档化/配置显式的清理策略（手动删除或运维配置的保留期），UI 显示回收站位置。所有操作都拒绝符号链接/重解析点，绝不跟随链接；跨设备或跨根移动会被拒绝，而不是降级为复制+删除。

### 7.2 上传与下载协议

- **主机自有传输协议（`ownmesh-transfer` 子系统，G2-11）。** 上传及所有主机侧临时/提交工作都使用白名单 `ownmesh-transfer` SSH 子系统上的分帧二进制 RPC；客户端绝不发送 `.ownmesh-part-*` 或 `.ownmesh-trash*` 路径，也不接受来自客户端的任何主机临时路径。操作：
  - `begin(principal, dest_rel_dir, dest_name, size, source_mtime_ns, chunk_size)` 将传输绑定到已认证的 SSH 主体/设备、当前 `files` 授权、目标根、目标位置（存在性检查/不覆盖）以及来源元数据；主机分配一个不透明的 128 位随机 `transfer_id`，并在目标目录创建一个随机临时 `.ownmesh-part-<uuid>` 基名（`0600`，独占创建），返回 `transfer_id` 及服务器限制。主机在主机代理受保护状态中持久化最小传输记录（`transfer_id`、主体/设备 ID、账户、目标根哈希、按需加密或哈希的目标相对路径、临时基名、来源大小/mtime、到期、状态）；记录按主机策略过期并清理。
  - `resume(transfer_id, source metadata)` 仅从相同的已认证主体/设备绑定及相同的目标/根接受；它返回服务器观测到的已提交字节数以及前缀摘要能力。其他主体、设备、根或临时/传输 ID 均故障关闭且不提供预言机。因此跨会话续传仅允许同一主体/设备绑定。
  - `write(transfer_id, offset, bytes)` 流式写入有界分块；`status(transfer_id)` 返回进度和前缀摘要。客户端侧负载速率限制仍是客户端策略。
  - `commit(transfer_id)` 要求匹配绑定；主机关闭临时文件，回读并在主机侧验证 SHA-256，验证来源大小/mtime，在支持处 flush/fsync，然后以不覆盖语义原子重命名到目标位置。若目标已存在或验证失败，提交失败且不修改目标位置，并报告稳定错误；主机记录验证回读带宽。`abort(transfer_id)` 删除临时文件和记录。断开连接后，服务器观测到的已提交长度是唯一可信长度。
- **下载**：仅通过 SFTP/固定 file-op 以常规文件打开远程文件（绝不通过客户端提供的临时路径），记录大小/mtime，流式写入用户所选目标根中的客户端本地临时文件（当目标是 SAF/MediaStore URI 时写入应用私有缓存）并同时哈希，fsync，重新读取本地临时文件以计算 SHA-256 并与流式摘要比较，传输后验证远程 stat。桌面本地发布使用原子不覆盖重命名；并发出现的目标会导致干净失败。移动端随后将已验证的缓存文件复制到用户选择的文档，并验证大小（以及 provider 允许回读时的哈希），拒绝覆盖非空的现有文档。下载临时文件完全位于客户端本地，绝不由主机命名。
- **原子不覆盖重命名**是主机代理能力：共享 Go 主机代理必须在 Windows 和 Linux 上都实现它，并为 `ownmesh-transfer` 子系统声明 `rename_noreplace=true` 和 `transfer_v1=true`。旧式原版 `sftp-server` 部署是降级的只读兼容模式（没有 `ownmesh-transfer`，因此没有主机自有的上传/提交/变更；创建竞态下不保证原子不覆盖）；端点声明 `rename_noreplace=false` 和 `transfer_v1=false`，UI 呈现该限制。1.x 中所有端点都强制要求提交时主机侧 SHA-256 回读（下载时客户端侧回读）；主机代理以后可以声明摘要流水线，但仅当具有相同验证结果和契约测试时。
- 来源变化（size/mtime）会使传输失效；禁止来源变化后自动重启。磁盘满、权限、配额和无效路径错误会导致失败但不丢弃日志，除非用户取消；失败/被放弃传输的主机临时文件由主机过期/清理策略移除。

### 7.3 续传日志与清理

- **单一日志 schema（R2-11、G1-17、G2-11）：** `contracts/protocol/transfer-journal.schema.json` 是桌面 Rust、移动 Go 和测试共享的唯一（且仅有的）定义。日志位于应用私有存储的 `transfers-v1/<journal_id>.json` 下，其中 `journal_id = binding_hash = SHA-256(RFC 8785 canonical binding)`。逻辑绑定为 `{peer_id, account, host_key_fingerprint, direction:"upload"|"download", local_root_id, local_rel_path, remote_root_id, remote_rel_path}`；静态存储时路径组成部分绝不以明文保存。记录为 `{v:1, journal_id, binding_hash, peer_id, account, host_key_fingerprint, direction, local_root_id, local_rel_path_enc, remote_root_id, remote_rel_path_enc, transfer_id?, local_temp_name?, chunk_size:65536, total_size, source_mtime_ns, source_size, bytes_committed, chunk_ranges:[[start,end],...], prefix_sha256, state:"active"|"verifying"|"needs_reselect", updated_at}`：`local_root_id`/`remote_root_id` 是不透明的根标识符，`local_rel_path_enc`/`remote_rel_path_enc` 是应用本地 AEAD 密文（密钥仅保存在 OS 保管库/Keystore 中；AAD 绑定 journal id、根 ID 和字段），`chunk_ranges` 是连续的已提交/已验证字节范围，`prefix_sha256` 是 `bytes_committed` 处已验证前缀的 SHA-256，`transfer_id` 是 `begin` 返回的主机签发不透明上传标识符（绝不是主机临时路径；下载时可为空），`local_temp_name` 仅是客户端本地的下载临时基名。主机临时基名属于主机内部，绝不出现在客户端日志或客户端请求中。其中不存在文件名、路径字符串、地址、凭证或显示名称。根注册表（桌面应用受保护的文件夹路径；Android 可持久化 SAF 树 URI；HarmonyOS picker 授权）将不透明根 ID 映射到平台能力；它绝不存储在日志内。JSON 使用严格解析（拒绝未知字段），每推进 4 MiB 就执行一次原子写入+fsync；schema/黄金续传向量和跨平台测试位于 `contracts/protocol`。
- **续传校验与重新选择：** 重启时，引擎通过根注册表解析每个 `*_root_id`，解密相对路径，并验证 `binding_hash`、`source_size`、`source_mtime_ns` 和 `prefix_sha256`。如果根文件夹、SAF 树 URI 或 picker 授权缺失或已过期，日志状态变为 `needs_reselect`，UI 请用户重新选择文件夹/文件。仅在重新选择后重新计算的绑定哈希和前缀摘要匹配时，续传才继续；否则传输从零重新开始（名称相似但错误的文件无法通过绑定/前缀校验，绝不会被追加）。上传续传从相同的已认证主体/设备绑定调用 `ownmesh-transfer.resume(transfer_id, source metadata)`，并且只信任主机返回的已提交字节数和前缀摘要能力（0 ≤ offset ≤ size），同时重新哈希本地前缀；主机验证绑定/根/目标，并对任何其他主体或临时 ID 故障关闭且不提供预言机。下载续传在从已验证偏移继续之前，验证本地临时前缀哈希以及远程 size/mtime 仍匹配。最终上传校验是提交时主机侧回读；续传上传的提交始终重新计算整个临时文件的 SHA-256。
- **清理：** 显式取消会对上传调用 `ownmesh-transfer.abort(transfer_id)`，并删除客户端日志和客户端本地下载临时文件（尽力重试，并跟踪孤儿）。断开连接、超时和应用终止会保留日志以供用户发起的续传；客户端日志记录默认 7 天后过期并被垃圾回收，而主机传输记录和 `.ownmesh-part-*` 临时文件按主机策略过期并清理（主机自有，带主机侧孤儿跟踪）。主机只清理其自身传输记录引用的临时文件，绝不任意递归扫描，绝不跟随符号链接；客户端只清理其自身日志引用的客户端本地下载临时文件。未知/无法解析的记录被隔离。如果定位符不可用（根授权缺失/过期或路径无法解密），日志/孤儿会被标记为稍后清理并展示给用户，而不是扫描文件系统。旧版缺少 TTL/清理的问题已被修复；测试覆盖临时文件写入、日志写入、验证与提交之间的崩溃点、进程死亡、权限丢失、目录改名、日志过期、重新选择、错误文件重新选择、主机传输过期，以及跨主体续传拒绝。

### 7.4 速率、并发与队列

- 每个传输的速率限制是显式预设：不限速、256 KiB/s、1 MiB/s、4 MiB/s、10 MiB/s（可配置白名单）。令牌桶仅对**负载流式传输**限速（64 KiB 分块，突发 ≤ 256 KiB）；验证回读与 SHA-256 哈希以原生速度运行，不受用户限制节流（R2-10）。`commit` 回读由主机针对其自身临时文件执行，并记录为验证回读带宽用于诊断，不计入客户端负载速率限制。暂停在分块之间停止并保留连接；取消通过 `abort` 及时中止并关闭临时文件句柄。
- 队列模型：每设备/工作区，最多一个活动上传和一个活动下载可并发运行（活动总数 ≤ 2）；后续文件在有界 FIFO 队列中等待（默认深度 32）。每个连接一个 SFTP 会话和一个 `ownmesh-transfer` 通道，在服务器允许时流水线窗口为 4–8 个请求，每次操作有有界截止时间（40 秒）以及 SSH keepalive。队列满、重复路径或目标已存在的请求会以稳定错误码提前失败；不存在无界排队。暂停/取消/继续按文件生效；断开连接将活动项标记为可续传，自动重试仅限于幂等元数据操作。
- 移动后台：传输仅在应用持有平台文件描述符/权限且隧道已连接时运行；进入后台后在当前分块后暂停并呈现继续操作，而不是依赖未公开的后台执行。Android 不使用独立的后台传输前台服务，也不请求专用数据同步权限；VPN 服务保持其单一前台通知，应用回到前台时传输恢复（B-12）。

### 7.5 传输状态机

```mermaid
stateDiagram-v2
    [*] --> queued
    queued --> running: 获得调度槽位
    running --> paused: 暂停
    paused --> running: 继续
    running --> verifying: 负载已复制
    verifying --> committing: 主机提交回读 SHA-256 匹配
    verifying --> failed: 大小/哈希不匹配
    running --> cancelling: 取消
    paused --> cancelling: 取消
    verifying --> cancelling: 取消（不得提交）
    running --> resumable: 断开连接或超时
    resumable --> running: 经校验的日志续传
    resumable --> needs_reselect: 根/URI 授权缺失或过期
    needs_reselect --> running: 已重新选择，绑定哈希 + 前缀匹配
    needs_reselect --> cancelled: 取消或 TTL 清理
    resumable --> cancelled: 取消或 TTL 清理
    committing --> completed: 主机原子不替换重命名
    committing --> failed: 目标已存在或文件系统错误
    failed --> queued: 显式重试（重新开始）
    completed --> [*]
    cancelled --> [*]
```

在 `verifying` 期间或重命名完成之前的取消必须阻止提交（`abort` 胜过竞态的 `commit`，且主机不得重命名）；提交失败会移除临时文件并保持目标位置不变。主机传输记录在同一主体/根绑定下以原子方式经历 `open` → `committed` | `aborted` | `expired`；`commit` 和 `abort` 均为一次性，并拒绝重放或外来的 `transfer_id`。客户端状态仅为可续传/失败/needs_reselect 项持久化，绝不包含明文路径内容：仅保存不透明根 ID、AEAD 加密的相对路径、不透明主机 `transfer_id`（上传）、客户端本地下载临时名称，以及绑定哈希。

### 7.6 跨平台差异

| 平台 | 本地侧 | 远程侧 | 细节 / 约束 |
|---|---|---|---|
| Windows 桌面 | 用户所选根下的规范目录（根注册表）；隐藏/临时检查；客户端本地下载临时文件 + 不覆盖重命名；OS 文件锁 | 经 SSH `:22380` 的 Windows 主机代理（`ownmesh-transfer` + SFTP + 固定 `file-op`） | 主机代理强制 `/Shared`（或配置的根），在受保护的传输记录下使用主机分配的 `.ownmesh-part-*` 临时文件，拒绝重解析点/ADS/保留名称，使用 NT 不覆盖重命名，限制句柄与连接数；原始 SFTP/file-op 拒绝内部临时/回收站名称；无 shell，无通用 direct-tcpip |
| Linux 桌面 | 规范根（根注册表）；客户端本地下载临时文件 + fsync + `renameat2(RENAME_NOREPLACE)` 或等价机制；仅 X11 桌面 | 经 SSH `:22380` 的 Linux 主机代理（`ownmesh-transfer` + SFTP + 固定 `file-op`） | 共享 Go 主机代理在两个 OS 上都实现不替换语义与主机自有传输状态；旧式原版 `sftp-server` 如 §7.2 所述为降级只读 |
| HarmonyOS | 来自 picker 的 CoreFileKit 文件描述符；根注册表以不透明根 ID 为键保存 picker 授权；应用私有缓存临时文件；最终复制到目标 URI，验证大小/哈希，不覆盖非空目标 | 共享 Go 引擎 `ownmesh-transfer` + SFTP | 文件描述符由引擎借用（§8.2：引擎内部复制；调用方在所有路径关闭原始 fd）；缓存临时文件在取消时清理并具有 TTL；渲染器不提供路径字符串；绝不由客户端提供主机临时名称 |
| Android | SAF `ParcelFileDescriptor`/`ContentResolver`；根注册表中保存可持久化 SAF 树 URI；应用缓存暂存；`createDocument` 可能自动重命名 | 共享 Go 引擎 `ownmesh-transfer` + SFTP | JNI shim 摘离 fd，传给引擎（引擎内部复制），并在 `finally` 块中关闭摘离后的原始 fd；provider 可能不支持 seek/rename；经缓存的上传/下载会重新开始 provider 复制，而不是远程传输；在 provider 复制前后验证哈希；要求不覆盖非空文档；绝不由客户端提供主机临时名称 |

文件引擎必须将平台选择的根视为能力令牌（fd/树 URI），其作用域限定于会话与能力授权，且绝不能从用户提供的路径派生。

## 8. 共享 Go 远程引擎

### 8.1 模块布局

```text
packages/remote-go/
  go.mod                          # 模块 ownmesh/remote-go；无私有模块路径
  internal/protocol/              # 请求/响应类型、限制、稳定错误码、校验
  internal/identity/              # 目标证明解析/验证、主机密钥固定、签名器接口
  internal/transport/ssh/         # 拨号策略、算法白名单、会话注册表、票据认证、授权
  internal/rfb/                   # 握手、VncAuth、Tight/Hextile/CopyRect/Raw、Fence、文本扩展、主机策略守卫解析器（1.x 无 Continuous Updates）
  internal/files/                 # 路径策略、list/stat/mkdir/rename、传输、续传日志、速率限制
  internal/transfer/              # ownmesh-transfer 分帧 RPC：begin/resume/write/commit/abort/status，主机自有临时/记录生命周期
  internal/clipboard/             # 文本扩展 + 固定剪贴板辅助协议
  internal/rotation/              # 桌面密码轮换票据通道
  internal/target/                # 目标证书与证明验证辅助
  internal/publish/               # 帧表面、PixelMap、快照/脏矩形发布
  cmd/                            # 测试夹具与主机代理共享库使用者
  mobile/                         # HarmonyOS NAPI 与 Android JNI/gomobile 包装器的 cgo 导出
  golden/                         # 引用 contracts/protocol/golden 的生成运行器（无手工副本）
```

分层规则：`mobile`/`cmd` 是 `internal/*` 之上的适配器；业务包绝不导入平台 UI、Tauri、ArkTS 或 Android 类型。时间、随机性、网络拨号、文件描述符和签名器均为注入的接口，以便回环测试、竞态测试和模糊器运行相同的代码。旧式的单一 `main` 包（带全局会话注册表和基于字符串的动作分发）被类型化请求与有界会话管理器取代。移除仅用于 VNC Auth 握手的 fork 依赖，改用经过审查的 DES 实现或引擎已拥有的握手。

受管主机端点是独立的共享 Go 服务 **`services/host-agent`**（同一套代码配 Windows 与 Linux 平台适配器）。它内嵌 `x/crypto/ssh` 服务器，监听主机由 Headscale 分配的 Overlay 地址 `:22380`，仅提供路径受限的 `sftp` 子系统、主机自有的 `ownmesh-transfer` 子系统（二进制/分帧 RPC；客户端绝不发送临时路径）、带 RFB 策略守卫的 `ownmesh-rfb` 中继，以及固定的 `file-op`/剪贴板/密码轮换 exec 请求，并执行已签名策略租约。它复用本模块的 `internal/protocol`、`internal/identity`、`internal/rfb`（守卫/解析）、`internal/files`（路径策略、日志、权限）和 `internal/transfer`，且绝不依赖客户端 UI 或系统 OpenSSH。平台适配器覆盖 Windows 服务/SCM、命名管道审批、NT 不替换重命名和重解析点检查，以及 Linux systemd/用户辅助程序、X11 桌面辅助程序、`renameat2(RENAME_NOREPLACE)`，以及限制为代理身份可访问的回环/Unix VNC。

### 8.2 C ABI 与 JNI 边界

| 边界 | 接口 | 规则 |
|---|---|---|
| C ABI（HarmonyOS NAPI、可选主机工具） | `mesh_version`、`mesh_open(request_json, fd?) -> id`、`mesh_call(id, request_json) -> result_json`、帧轮询/复制（`sequence`、buffer、可选脏矩形）、`mesh_close`、用于帧/状态的 `mesh_set_callback` | 版本化请求/结果信封；句柄是 Go 侧表中的不透明整数；外部内存中不存储 Go 指针；所有结果携带 `ok`、稳定 `code` 和可选字段；JSON 请求最大 64 KiB；每个句柄单线程所有权，内部加锁 |
| 文件描述符 | 上传/下载 API 接受平台提供的整数 fd | 引擎在调用期间**借用**每个提供的 fd，并在内部复制（`dup`/`F_DUPFD_CLOEXEC`）；绝不打开调用方提供的本地路径；校验 `fstat` 为常规文件并执行边界。调用方始终拥有并在成功和失败时关闭其 fd；引擎侧失败/取消绝不关闭调用方 fd |
| JNI（Android） | 指向同一 C ABI/JSON 信封的薄 JNI 或 gomobile 绑定；用于帧/状态的 Java/Kotlin 回调监听器 | JNI shim 摘离 `ParcelFileDescriptor` fd，传给引擎（引擎内部复制），并在 `finally` 块中关闭摘离后的原始 fd；没有附加/摘离线程时，Go goroutine 绝不回调 JVM；JNI 线程上不做长任务；JSON 大小限制同上；异常从稳定错误码映射 |
| 安全 | 密码短语和派生凭证绝不跨 IPC 返回，绝不出现在错误结果、日志、回调负载或崩溃报告中；旧式“记住”凭证回读已移除 | 错误码由 UI 从目录本地化；Go/ArkTS 代码绝不能包含硬编码的面向用户中英文文案（旧文案迁移为错误码） |
| 资源限制 | 会话：每应用最多 4 个活动会话；主机代理 SSH 监听器位于主机 Overlay 地址 `:22380`，最多 8 个连接、握手 ≤ 10 秒、空闲 ≤ 3 分钟、生命周期 ≤ 8 小时；RFB 限制来自 §6；剪贴板 64 KiB；文本片段 4096 字节；输入队列 256 | 限制是 `internal/protocol` 中的常量，由 `contracts/protocol` 生成/对照检查；测试断言边界 ±1 处被拒绝；fd 所有权测试覆盖 JNI 边界上的错误、取消、fd 复用和重复操作 |

VPN 核心（`sing-box` / `libbox` / `singbox_harmony`）保持为独立依赖，并在平台要求处保持独立进程边界：HarmonyOS 仅在 VPN 扩展中加载它，Android 在 `VpnService` 进程内使用 `libbox`。远程引擎从不链接 VPN 核心；两者消费相同的订阅契约，但构建 pin 相互独立。

### 8.3 黄金向量与跨语言一致性

`contracts/protocol/` 拥有版本化 JSON 向量，由每个实现在 CI 中执行（Go、Rust、TypeScript/ArkTS 纯逻辑、Python 主机工具，以及执行派生的 PowerShell）：

| 向量集 | 内容 | 使用方 |
|---|---|---|
| `desktop-credential-v1` | 8 字符 ASCII 透传、非 ASCII/长密码短语、空白/NUL/超过 1024 拒绝、无效 UTF-8 | Go、Rust、TypeScript、Python、PowerShell |
| `target-proof-v1` | 规范负载字节、标记为 TEST KEY 的夹具签名密钥、有效签名、被篡改的字段/地址/密钥；证书 `revision` 排序（包括 `certificate_id` 排序更低的续期）、`certificate_id` 32 位小写十六进制向量，以及拒绝大于 2^53 的整数 | Go、Rust、Python/TS 验证器 |
| `signed-documents-v1` | 统一信封的精确 JSON 与签名字节：清单 `{payload:<object>, signatures:[{kid,signature}]}`，带已签名的 `authority_keys[].status`（初始签发、仅过期刷新保留 `content_digest`、旧→双 active+retiring 且每个 active 和 retiring 密钥必须签署、`next` 仅在预先存在的 active/retiring 签名者下提升、退役→verify_only、退役密钥追加的无效与有效签名被忽略、剥离合法签名、`verify_only → active` 因等价歧义被拒绝、拒绝密钥变更/反向转换、拒绝复用墓碑化 kid/变更密钥材料、**G3-02 追赶**：仅知道 K0（从未见过 K1 公告）的客户端在 K0 退役且 K1 为 active 期间返回，使用预先存在的 K0 验证双签名负载，接受并学习 K1 为 active，并接受 K1 重新签发的证书；之后 K0 转为 verify_only/retired 后的仅 K0 清单被拒绝；先前见过的 verify_only/retired kid 不能复活；由未签名见证引入或由缺乏预先存在合格签名者的负载引入的 K1 被拒绝）、引导包初始化（`authority_keys` 状态、32-hex `bootstrap_id`）、主机策略 `{payload:<object>,...}` 使用 `OwnMesh host policy v1\n` 前缀且负载中无 `kid` 的双签名，以及密码票据 `{ticket:{payload:{v:1,source_id,target_id,challenge,expires,issued_at},signatures:[...]},expires_at}` 在 `OwnMesh desktop password v1\n` 下；RFC 8785 规范化、重复 kid/未知字段拒绝、无填充 base64url | Python、Rust、Go、Kotlin、ArkTS/TS |
| `host-policy-lease-v1` | 对象信封 `{payload:<object>, signatures:[{kid,signature}]}` 覆盖 `OwnMesh host policy v1\n` + RFC 8785(payload object)，活动主机策略密钥必须签署每个响应，重叠响应由 active 加每个 retiring 密钥双/多重签名（主机不区分活动与上一任；密钥无状态字段），主机依据其持久化、预先存在的固定集合验证至少一个有效签名，未知/未固定见证签名被忽略，格式错误的签名/重复 kid/未知字段/未知 kid 携带无法验证的签名/无效密钥对象/负载-pin 不匹配故障关闭，从已验证负载学习密钥公告并在 `/var/lib/ownmesh/host-agent/policy-keys.json`（Linux）或 `%ProgramData%\OwnMesh\host-agent\policy-keys.json`（Windows）中以原子方式（temp+fsync+rename+目录 fsync）持久化后再应用新授权，安装 pin 仅在真实首次启动使用且绝不作为缺失/损坏持久化状态的备选，带持久化 pin 重启后获取携带新 nonce 的新鲜租约并在验证前拒绝 SSH（无陈旧授权），租约续期时 `policy_revision` 不变，空授权排空响应；密码票据采用相同验证规则（在持久化固定票据密钥下至少一个有效签名，见证签名忽略，重叠期间 active+每个 retiring 签名者），单调租约向量：`0 < expires_at - issued_at <= host_policy_ttl_s <= 300 s`、主机时钟 ±300 秒、时钟回跳、延迟响应、120/300 秒分区、存在打开通道时挂起超过到期时间、无包含挂起时间单调时钟的平台恢复时要求刷新、租约到期关闭与获取/验证失败故障关闭用例 | Go（主机代理）、Python/TS 验证器 |
| `rfb-policy-v1` | 握手/安全字节流，实际打包的补丁 noVNC（固定上游 + 窄范围补丁）通过 Rust 回环 WebSocket 桥和真实主机守卫对接真实 TightVNC/TigerVNC：精确的 handshake→SetPixelFormat(0)→SetEncodings→first-frame 轨迹，精确 SetPixelFormat 字节（32bpp/depth24/LE/true-colour/max 255/shifts 16/8/0/zero padding），精确 SetEncodings 列表（Raw/CopyRect/Hextile/Tight filters 0–4/DesktopSize/ExtendedDesktopSize/Fence + 仅已授权文本），不提供也不发送 Continuous Updates 或 EnableContinuousUpdates，首帧红/绿/蓝解码正确，请求节奏 60/30/15 requested，剪贴板门控；移动解码器编译相同的格式/编码并带跨语言黄金帧、SetPixelFormat 接受（长度 20、零填充、固定 32-bpp/depth-24/LE/true-colour/255/16-8-0/alpha 忽略）与拒绝用例（其他格式、错误长度、非零填充）、SetEncodings 接受/拒绝用例、Tight/Hextile/CopyRect/Raw 解码及预期像素哈希、Fence 交换、格式错误长度、超大矩形；主机守卫按消息类别执行（view 下拒绝 KeyEvent/PointerEvent/ClientCutText、control 输入、仅 control+clipboard 时允许剪贴板、连接中途降级、不支持/EnableContinuousUpdates 关闭并审计）、VncAuth 端到端透传、不协商 Continuous Updates | Go、Rust、TypeScript、Kotlin 校验层 |
| `rfb-text-v1` | 能力/request/notify/provide、zlib 负载、64 KiB 边界 ±1、无效 UTF-8/NUL、解压边界 | Go、Rust、TypeScript |
| `file-policy-v1` | 相对/父目录/隐藏/符号链接/保留/ADS/结尾点/穿越/长分段用例及预期动作；原始 SFTP 与固定 `file-op` 拒绝 `.ownmesh-part-*`/`.ownmesh-trash*` 内部名称；日志记录带不透明根 ID、AEAD 定位符、绑定哈希、主机 `transfer_id`、`needs_reselect` 与错误文件重新选择；续传/边界用例 | Go、Rust |
| `transfer-v1` | `ownmesh-transfer` 分帧 RPC begin/resume/write/commit/abort/status 向量：主机分配的不透明 `transfer_id`/临时基名、主体/设备/目标/根/来源元数据绑定、服务器限制、前缀摘要能力、主机提交关闭/回读 SHA-256/原子不替换、abort/过期清理、跨主体与外来传输寻址被拒绝且不提供预言机、原始 SFTP 内部临时名称拒绝 | Go（主机代理）、Rust、Kotlin/ArkTS、TS 客户端 |
| `traffic-v1` | 环形重放、代数变化、计数器重置/回绕、时钟跳变、去重、汇总、`covered_ms` 累积、`min_bucket_coverage` 默认 0.90（范围 0.50–1.00）的空桶、速率分母覆盖时长、观测总量、裁剪后查询、配额窗口 | Python（控制面）、TypeScript/JS 使用方 |

向量随契约变更而生成或评审，携带 `schema_version`，任何行为变化都要求在同一次变更中更新向量及所有使用方。如果使用方的常量偏离契约，CI 必须失败。测试密钥是一次性夹具，绝不是部署密钥，且任何向量都不得包含真实域名、设备名、地址或凭证。模糊测试语料以这些向量作为种子。

## 9. 预算、故障、测试与安全

### 9.1 性能与可靠性预算

| 领域 | 要求 / 权威引用 | 验证 |
|---|---|---|
| 订阅 | 延迟预算（缓存配置、冷渲染）由 `11` 负责；条件 304；校验在带外执行或记忆化，硬超时 5 秒；引擎检查沙箱 5 秒 | 使用夹具清单的契约/基准测试 |
| Overlay/配置应用 | 权威预算由 `11` 负责：Overlay 热重绑定 ≤ 2 秒；网络切换后 VPN 重连 ≤ 5 秒达到 `connected`；移动端缓存状态/UI 新鲜度 ≤ 10 秒（§4.1） | 设备基准 + 模拟回调 |
| VPN 内存 | Go 堆软限制 80 MiB，GOGC 60；按 `11`：HarmonyOS VPN 进程峰值 RSS 上限 210 MiB / 目标 190 MiB；Android VPN 进程峰值 PSS 上限 210 MiB / 目标 190 MiB；2 小时内无无界增长 | 参考设备上的性能分析器/内存采样 |
| 远程桌面 | 传输可用时远程会话内恢复 ≤ 2 秒（由 `11` 负责）；1 个解码缓冲区 + 1 个快照 + 1 个已发布表面；拒绝超出契约限制的帧；首帧、输入与解码预算由 `11` 负责 | 回环 RFB 夹具 + 设备基准 |
| 主机授权 | 策略轮询 15 秒（最长 30 秒）；签名时长 `0 < expires_at - issued_at <= host_policy_ttl_s <= 300 s`（默认 120 秒）；单调租约截止时间 `fetch_start + signed duration` 锚定到包含挂起时间的时钟（`CLOCK_BOOTTIME`；Windows `GetTickCount64`，包含睡眠/休眠），绝不因接收时间、墙上时钟偏差/跳变或延迟响应而重置；通道/中继在 `policy_revision` 变化或单调截止时间时关闭；获取/验证失败故障关闭；无包含挂起时间时钟的平台在恢复时关闭并要求刷新；仅协议常量，性能预算由 `11` 负责 | 故障注入测试（±300 秒时钟偏差、回跳、延迟响应、120/300 秒分区、挂起超过到期时间、revision 降级）+ 回环主机代理测试 |
| 文件传输 | 64 KiB 分块；主机自有 `ownmesh-transfer` begin/resume/write/commit/abort/status；提交时主机侧 SHA-256 回读；续传产生逐字节相同的 SHA-256；吞吐与进度节奏预算由 `11` 负责 | 回环主机代理传输/SFTP 基准 + 跨主体恶意对端测试 |
| 流量 | 协议常量在 §5.5 固定；提交/SSE/查询/CPU/RSS/负载预算由 `11` §4.2 负责；重启后零重复字节 | 收集器/API 基准 + 重放测试 |
| 出口认证 | 在 `02` 负责的有界超时内故障关闭（出口 1 秒、控制面 2 秒预算）；不缓存失败认证的正向结果；延迟预算由 `11` 负责 | 故障注入测试 |

依赖物理设备或第三方服务器的预算由夜间/手动基准任务测量，并按 `11` 定义记录方法、硬件和数据集；发布门禁策略由 `12` 负责。

### 9.2 故障矩阵

| 故障 | 检测 | 必须的行为 |
|---|---|---|
| 出口节点或认证适配器宕机 | 指标获取超时/连接错误；回环认证失败 | 拒绝新认证（故障关闭）；现有会话可继续直到被关闭；最新流量在配置阈值后过期，图表显示缺口，健康检查标记为降级；订阅由已批准缓存提供服务 |
| 出口未注册（`egress_registration.phase=pending`） | 无经认证的注册；控制面健康检查显示出口待注册 | 运行时无需指标 URL/pin/SOCKS 即可干净启动；配置省略出口出站/SOCKS 端点并携带 `egress_available:false`，ETag 稳定；无收集器轮询；仅 Overlay 运行；成功的 `POST /internal/v1/egress/register` 原子存储端点/pin，设置 `active`，递增 `subscription_rev`，使渲染失效并开始采集；失败安全重试，不编造占位地址/URL |
| 控制面宕机 | 出口认证/指标调用失败；客户端收到 5xx；主机策略轮询失败 | 无新代理认证；无新订阅；最后验证的配置保留在设备上；主机代理仅在单调截止时间（`fetch_start + (expires_at - issued_at)`）之前保留最后有效的已签名租约，之后关闭所有 OwnMesh SSH 认证/通道/中继（故障关闭）；控制面重启后从持久化 `last_at` 恢复收集器，不产生重复 |
| Headscale/DERP 宕机 | 节点/API 错误；Overlay 连通性丢失 | 直连的现有 Overlay 路径可以继续；控制面管理端仍可从数据库使用并带过期标记；新节点不采纳地址；注册/操作返回稳定的 problem 码 |
| 订阅 schema 无效/检查失败 | 客户端校验器/核心检查失败 | 保留活动配置；记录 `profile_invalid`；不热循环；服务端失败保留最后批准的缓存或故障关闭 |
| 令牌/设备被撤销 | `/sub` 与 `/usage` 上统一 404；Overlay 节点移除；认证 epoch 不匹配 | 客户端停止轮询、清除授权和会话、关闭活动远程会话；控制面移除 Headscale 节点（删除，失败时以过期作为回退）、授权与证书；出口认证立即失败，排队的踢出关闭会话；主机代理在策略 revision 或单调租约截止时间关闭受影响的 SSH 通道/中继 |
| 引导包重放、过期或首个配置获取无效 | 待激活设备携带/不携带引导头的 `/sub`；已消费/未使用/已过期引导包 | 待激活设备缺少引导头即失败；首次原子使用消费引导包并返回 join 配置；第二次使用返回 `409 bootstrap_consumed`；过期/未使用引导包失败；消费后，阶段刷新仅凭持久令牌工作；`enable` 需要 `reauth` 引导包（`proxy_only` 无需 Headscale 节点即可启用；Overlay 启用需要有效节点，否则返回 `409 device_state_invalid` 并带 `recovery:"reset-enrollment"`，随后 reset→pending→enroll）；`rotate-credential` 仅返回元数据 |
| 目标被禁用/刚刚被撤销 | 运维操作；下一次主机策略轮询 | 目标认证仅在有界排空窗口内仍被允许；已签名策略返回空授权；主机代理关闭所有通道/中继；如果目标不可达，租约到达单调截止时间，一切故障关闭；Overlay `enable` 仅在具有有效 Headscale 节点时恢复，否则返回 `409 device_state_invalid` 并带 `reset-enrollment` 恢复；`proxy_only` 启用不需要 Headscale 节点 |
| 主机策略获取或验证失败 | 轮询超时、nonce 不匹配、无效签名、在持久化固定密钥下无有效签名、未知 kid 携带无法验证的签名、重复 kid、未知信封/负载字段、无效密钥对象、负载/pin 不匹配、过期负载、格式错误信封，或签名时长不在 `0 < expires_at - issued_at <= host_policy_ttl_s <= 300 s` 内 | 仅在单调截止时间之前保留最后有效的已签名租约；绝不因接收时间、墙上时钟偏差/跳变而延长，也不物化本地密钥文件；到达截止时间时关闭所有 OwnMesh SSH 认证/通道/中继并拒绝新认证；审计；仅在获得携带新 nonce 且验证通过的响应后恢复；未知/未固定的见证签名被忽略，而格式错误/重复 kid/未知字段输入故障关闭；持久化 pin 文件缺失或损坏会故障关闭并要求重新注册（绝不回退到陈旧安装 pin） |
| 墙上时钟跳变或从挂起恢复 | 时钟跳变检测；平台恢复回调 | 墙上时钟跳变不影响租约生命周期；立即评估单调截止时间，若已过期则在任何后续 I/O 之前关闭所有 OwnMesh SSH 通道/中继；无包含挂起时间单调时钟的平台在恢复时关闭所有通道，并要求刷新成功后才能接受 I/O |
| 策略 revision 变化或降级 | 已签名策略 `policy_revision` 变化 | 立即按通道检查授权；受影响的通道/中继关闭；RFB 守卫拒绝仅查看输入和被拒绝的剪贴板；清除输入/剪贴板状态；审计 |
| 出口采样器重启 / 时钟跳变 / 计数器重置 | 代数变化；`at`/elapsed 非单调；计数器下降 | 记录缺口原因（`egress_restart`、`clock_jump`、`counter_reset`）；不做计数器模运算；首个有效对重新建立基线；绝不用零填充或重复计费 |
| 收集器重启、重复投递或写入失败 | 持久化的 `last_at` 与 `(source, at)` 键；SQLite 错误/锁超时 | 跳过 `at ≤ last_at`；幂等；单写入者；失败批次干净回滚，基线保留，暴露健康错误；查询继续以只读方式运行 |
| 移动扩展被回收 | 租约锁被释放；状态过期；平台回调 | UI 显示已断开/`failed(system_reclaimed)`；按 §4.5 有界恢复（5 分钟内 ≤ 3 次）；无伪造流量 |
| 隧道断开/重建期间的订阅刷新 | 刷新路径不使用所管理的隧道 | Android 对每个引导/订阅套接字使用 `VpnService.protect`；HarmonyOS 在建立 VPN/刷新之前在物理网络上获取；刷新在候选/当前隧道不可用时仍成功，失败时保留活动配置 |
| 网络切换（Wi-Fi ↔ 蜂窝） | 平台网络回调 / 回退轮询 | `reconnecting`，在 `11` 预算内重新绑定（Overlay 热重绑定 ≤ 2 秒；VPN 重连 ≤ 5 秒），保留租约/TUN；仅在重新绑定失败时才回退重启 |
| 慢 SSE 消费者 / 队列溢出 | 超出每流队列深度 4 | 以最终 `event: error` 断开（绝不静默丢弃事件）；客户端带退避和 `Last-Event-ID` 重连，在 `reset` 时重新获取历史 |
| 错误的 `egress.service_token` 或 `egress.metrics_token` | 常量时间 Bearer 检查失败 | 401；认证/指标调用故障关闭；令牌相互独立，绝不替代 |
| 主机离线 / 目标证书或主机密钥变化 | 连接失败 / 验证失败 | 在密码提示之前失败；硬性不匹配错误；终止活动会话；拒绝更低的证书 `revision` 或不匹配的 `certificate_id`；身份变化不自动重试 |
| 会话中途权限被撤销/降级 | 已签名清单 revision/sequence 变化或主机策略 `policy_revision` 变化 | 客户端在下一个已签名清单到达时关闭 RFB/SSH 以及剪贴板/输入，并清除待处理复制票据；主机代理在 `policy_revision` 变化时重新检查并立即关闭受影响的通道/中继，最迟不超过单调租约截止时间；下一次连接需要当前授权 |
| 上传中途 SFTP/传输断开 | SSH/传输错误、定时器 | 主机保留传输记录 + 主机临时文件以及服务器观测到的已提交长度；客户端保留带不透明 `transfer_id` 的日志；只有相同主体/设备/根可续传；主机重新验证绑定/来源元数据、重新哈希前缀，并在提交时执行完整回读；主机过期清理被放弃的临时文件/记录 |
| SAF provider 写入失败 | 复制/回读错误 | 按策略删除/保留缓存临时文件，报告稳定错误，绝不标记为已完成 |

### 9.3 测试策略

- **回环夹具**：真实的 `services/host-agent` 在回环上以 `x/crypto/ssh` 进程内运行，提供白名单 `sftp`/`ownmesh-transfer`/`ownmesh-rfb`/固定 exec，以及带注入单调时钟的策略租约看门狗；另有 Go 与 Rust/Python 的 SFTP/传输/RFB 夹具；使用临时回环端口。独立编写的原始 RFB 客户端驱动守卫测试：view→control 注入、被拒绝的剪贴板、现有连接期间的降级、不支持的消息、单调截止时间到期、VncAuth 端到端透传，以及证明客户端/Overlay 身份无法直接访问原始 VNC。完整 RFB 轨迹（handshake→SetPixelFormat(0)→SetEncodings→首帧）针对真实 noVNC 和移动解码器运行，恶意像素格式消息必须被拒绝/关闭。传输夹具覆盖真实上传/回读/续传/提交/中止、主机分配的不透明 ID/临时文件、原始 SFTP/file-op 拒绝 `.ownmesh-part-*`/`.ownmesh-trash*`，以及恶意对端无法寻址另一主体的 `transfer_id`/临时文件。夹具还覆盖 Tight、Hextile、CopyRect、Raw、Fence、文本扩展、格式错误帧、认证/限速区分、SFTP 路径策略用例、主机代理不替换重命名语义，以及客户端绝不提供 Continuous Updates。测试绝不能依赖个人设备、真实域名或外部网络访问。
- **单元/属性测试**：路径策略、日志解析/原子性、AEAD 定位符加密与 `needs_reselect`/错误文件重新选择、传输绑定/续传边界与主机传输记录过期、速率限制、去重/重放、代数/时钟规则、`covered_ms` 与 `min_bucket_coverage` 空值/分母/总量语义、使用合成 vnStat JSON 的配额窗口计算、凭证派生、RFB 像素解码与 SetPixelFormat 校验、输入队列顺序、主机策略对象信封验证与单调截止时间逻辑（包括延迟响应、±300 秒偏差、回跳以及包含挂起时间的时钟）、清单授权密钥 `status` 信任状态机与内容摘要校验、按主体清单 sequence/revision/digest 校验、目标证书 revision 排序、双角色资格，以及 fd 借用/复制/所有权。为每种持久化格式包含损坏/截断用例。
- **模糊器**：用于 RFB 握手/SetPixelFormat/矩形解析、主机 RFB 策略守卫状态机、Tight/Hextile、文本 zlib、SFTP 路径名、`ownmesh-transfer` 分帧 RPC 与传输记录、请求/信封 JSON、主机策略租约信封、授权密钥状态/信任文档、引导包/配置校验以及指标负载解析的 Go 原生模糊目标；用于 `rfb`、`rfb_text`、传输日志/定位符和路径策略的 Rust `cargo-fuzz`；针对渲染器的 schema/策略模糊测试。种子语料来自黄金向量；CI 运行限时模糊冒烟和更长的夜间运行，并在可用时运行 sanitizer 构建。
- **并发与竞态**：引擎的 `go test -race ./...`、并发会话启动/停止/租约/断开测试、带模拟回调的 VPN 状态机转换测试、收集器单写入者事务测试，以及 SSE 扇出/背压测试。在可行处使用确定性时钟和注入网络替代 sleep。
- **契约/黄金测试**：§8.3 中的每个向量集都由所有语言任务运行；`sing-box check` 使用固定引擎版本对生成的配置运行；策略夹具验证 Headscale ACL 与流量矩阵（禁止路径必须失败）。边界测试断言：公开门户服务集合恰好为 `/sub/*`、`/usage/*`、`GET /api/v1/well-known/mesh` 和 `GET /api/v1/bootstrap/{32 lowercase hex}`；公开 `/` 及其他所有 `/api/*` 路径返回 404（管理/内部/运维不可达），且引导查询仅针对已签发/未过期/设备为 pending 或 active 的引导包返回存储的精确密封字节 ≤8 KiB，对已擦除/已消费/已过期/被取代/已禁用/未知引导包统一返回 404，且绝不消费；`hs.<domain>` 仅提供固定版本 Tailscale 的 node-control/Noise/DERP 路由，并对 `/headscale.v1.HeadscaleService/*`、`/api/v1`、`/metrics`、`/debug`、`/swagger` 和未知路径返回 404，并使用真实固定版本 Tailscale/sing-box 客户端通过它加入并使用 DERP（G2-05）；Caddy 具有 `admin off` 且无管理 API（G2-02）、显式 `protocols h1 h2`（无 HTTP/3/QUIC，无 UDP 443），且真实的 Caddy+HY2 共存测试断言 UDP 443 仅由 `egress-proxy` 所有（G3-06）；`/internal/*` 仅在内部监听器/Overlay 虚拟主机可达（单机回环 8002/8003 与控制面应用套接字，绝不公开），且 `admin`/`internal` 虚拟主机拒绝公开来源（A-01）；`headscale_url` 是公网且与 `origin`/`portal_origin`/`internal_origin` 不同，且 `control_url` 等于 `headscale_url`（G1-05）；未知、已撤销、已禁用和已过期的订阅令牌在 `/sub` 和 `/usage` 上都返回相同的 404，轮换绝不接受旧令牌，待激活设备需要 32-hex 引导头，引导包重放返回 409，禁用/启用分支在节点无效时需要 `reauth` 引导包以及 `reset-enrollment` 恢复（A-04、G1-13、G2-10）；按阶段的配置校验接受 join 链路本地 `169.254.0.0/16` 无路由 TUN，以及位于受支持前缀内的 final 采纳地址（`100.64.0.0/10`；`fd7a:115c:a1e0::/48` 的 `/48`–`/64`），拒绝如 `fd00:64::/48` 之类的任意 ULA，并保持出口待注册配置为仅 Overlay、带 `egress_available:false` 和稳定 ETag（G2-06、G2-07）；流量查询仅接受 `range`/`source`/`device` 并返回规范字段，覆盖率低于 `min_bucket_coverage × width × 1000` 的桶为 `null`，非空速率使用 `covered_ms` 作为分母并配合观测总量，SSE 强制执行 `traffic`/`invalidate`/`reset` 事件、15 秒心跳、`retry: 3000`、`max_streams=12`、队列深度 4，以及溢出时断开并发送最终 `error` 事件（A-05、G1-19）；主机策略使用目标认证且无主机凭证，对象信封 `{payload:<object>, signatures:[...]}` 覆盖 `OwnMesh host policy v1\n` + RFC 8785(payload object)，负载中无 `kid`，15 秒/30 秒轮询，签名时长单调租约 `fetch_start + (expires_at - issued_at)`（默认 120 秒，最大 300 秒）绝不因接收/延迟/墙上时钟跳变而重置，空授权排空响应，单调截止时间到期故障关闭，无挂起时钟平台的恢复关闭，且不物化 `authorized_keys` 材料（A-11、G1-04、G2-04）；已签名清单与目标证书拒绝错误密钥、主体、过期、回滚、按目标更低的 `revision`、格式错误 `certificate_id` 和未知字段；清单验证使用预先存在的信任与已签名 `authority_keys[].status`，黄金向量覆盖初始签发、仅过期刷新（相同内容摘要 `SHA-256(RFC8785(payload minus {sequence,issued_at,expires}))`）、旧→双 active+retiring、`next` 提升、退役→verify_only、追加的退役签名（无论有效或无效）被忽略、剥离签名被拒绝，以及 `verify_only→active` 等价歧义被拒绝（A-07、G1-01、G1-10、G1-11、G2-01、G2-03）；文件操作在原始 SFTP 和固定 `file-op` 中拒绝 `.ownmesh-part-*`/`.ownmesh-trash*`，传输向量证明跨主体临时/传输隔离（G2-11）；具有 `kind ∈ {client,target}` 且存在活动 `targets` 行的双角色设备既是源也是目标，而 `infrastructure`/`proxy_only` 两者皆非（G1-12）。
- **集成与回环验收**：单机主机网络 Compose 配置包含控制面应用 Unix 套接字、回环 8002/8003、合成清单、临时测试信任锚、在生产 UID/防火墙规则下运行的 egress-proxy/egress-ctl 拆分进程（10002/10003，带对端 UID 检查的 UDS auth.sock/gost-auth.sock、以 proxy-owned secret 提供的仅回环统计 API 127.0.0.1:21090/21091、可选 proxy-stats.sock 仅辅助/诊断）加指标桩，以及经回环 SSH `:22380` 的真实主机代理夹具，覆盖非循环的全新主机引导（带链路本地 TUN 的 join 配置 → 节点注册 → 地址采纳/冲突隔离 → 带受支持 IPv4/IPv6 前缀内采纳地址的 final 配置）→ 注册 → 订阅 → 代理认证 → 远程桌面（实际打包的补丁 noVNC 通过 Rust 回环桥和真实主机代理守卫对接真实 TightVNC/TigerVNC，断言精确的 SetPixelFormat/SetEncodings 字节、无 Continuous Updates、RGB 正确、60/30/15 节奏和剪贴板门控；另有带完整 SetPixelFormat 轨迹的原始 RFB 守卫）→ 主机自有的上传/续传/提交/中止以及带 `needs_reselect` 的下载/续传加恶意对端临时隔离 → 流量查询/SSE/覆盖桶缺口 → 轮换/双签名重叠（清单授权状态转换，包括仅 K0 的离线客户端在重叠期间追赶 K1，并在退役后拒绝仅 K0 的清单，强制 active+每个 retiring 的双签名，主机策略/票据重叠且持久化的主机 pin 在无需新引导包的情况下跨重启存活并获得新鲜租约，出口 TLS pin 暂存/退役及旧密钥对回退）→ 撤销/禁用/启用/重置注册分支；CI 中包含固定的 `sing-box check` 和真实二进制。干净拆分启动通过控制面以 `egress_registration.phase=pending` 启动来验证（配置仅 Overlay、`egress_available:false`、无收集器轮询），出口加入并以一次性加入令牌调用 `POST /internal/v1/egress/register` 变为 `active`，配置通过 `subscription_rev` 刷新，重启保留状态，注册失败重试且无任何占位端点。单机对服务器主机使用一个 Overlay 身份，出口同机部署在同一采纳地址上；拆分使用不同的控制与出口身份。单机 `egress-ctl` 调用 `http://127.0.0.1:8002/internal/v1/egress/auth`；拆分配置场景通过 `internal.<domain>` 使用采纳的 Overlay 地址，并验证不匹配的模板组合被拒绝。在真实 UID 防火墙下，两种配置中注册/TLS 暂存以及经 UDS→`egress-ctl`→控制面的公网 HY2 认证都能成功，同时 `egress-proxy`（10002）无法访问回环、控制面 8002/8003、Overlay `internal`/`admin`、主机 LAN/私有、链路本地、元数据、组播或任何非公网目标，`egress-ctl`（10003）仅能访问允许的 8002、回环统计 21090/21091（携带 secret），或 Overlay 443/DNS，且来自非 10002 UID 的代理统计/认证连接被拒绝。Caddy 与 HY2 同时启动，断言 TCP 与 UDP 443 的所有权以及真实外部 HY2 可达性，同时内部服务保持仅 Overlay。双桌面（Windows/Linux）双向场景演练双角色源+目标、在 `client` 上执行 `enroll-target`、目标能力来自 `targets` 行、带时钟偏差/跳变/挂起/分区用例的单调策略租约刷新、带空授权排空的目标禁用、代理重启，以及活动会话过期。使用 `example.test` 和合成设备在单台测试主机上运行的有文档脚本场景验证完整生命周期、故障注入（杀死出口/收集器/控制面、策略获取失败、时钟跳变、重复投递、网络丢失）、内存/吞吐预算以及零个人数据。真实硬件上的移动验收覆盖 VPN 同意、熄屏/后台连续性、Wi-Fi↔蜂窝切换、系统杀死/恢复、IPv4 与 IPv6 前缀的 join→final 阶段切换、内存采样、隧道断开/重建时经受保护物理套接字刷新，以及无独立后台传输前台服务的后台文件传输暂停/恢复；结果存储在产品源码之外。

### 9.4 安全边界

- **信任边界**：公网边缘（Caddy `mesh`/`hs`/`egress`、DERP、HY2）在授权方面不受信任；`hs` 仅暴露固定版本 Tailscale node-control/Noise/DERP 白名单，绝不暴露 Headscale 管理 gRPC/API/指标/调试，且 Caddy 以 `admin off` 运行；`admin`/`internal` 虚拟主机仅 Overlay 且无公网 DNS 记录；控制面在策略方面受信任，但绝看不到数据负载；出口节点在策略决策方面不受信任，必须调用控制面；受管主机通过共享 Go 主机代理（进程内 SSH 位于主机 Overlay 地址 `:22380`，提供白名单 `sftp`/`ownmesh-transfer`/`ownmesh-rfb`/固定 exec；原始 VNC 与 Windows 审批服务仅回环，且 VNC 仅主机代理身份可达；主机自有传输临时文件/记录；通道由故障关闭的单调已签名策略租约授权）执行自身的路径/通道/RFB 策略；移动/桌面应用将 WebView/UI 与远程服务器视为在路径、大小、权限和帧方面不受信任。
- **密钥**：令牌仅按原始 32 字节 SHA-256 摘要存储；代理凭证可重新计算且绝不持久化；私钥位于 OS 密钥库或每服务密钥文件，无笼统的共享所有权（G2-09）：控制面密钥（`master.key`、`signing/*`、位于 `/var/lib/ownmesh/secrets/` 的可写验证器/TOTP、只读不可变 `secrets.dir/ops.token`）归 `10001:10001` 所有（目录 `0700`，文件 `0400`；`ops.token` 绝不在可写验证器存储中）；Caddy 自有 DNS 密钥 `secrets/caddy/acme-dns.env` 归 `20001:20001` 所有（`0400`，控制面不可读）；Headscale 数据/配置归 `20002:20002` 所有；`egress-ctl`（UID/GID `10003:10003`）拥有 `egress.service_token`/`egress.metrics_token`、其运行时/状态以及可写 `egress-tls` 目录（`0750` `10003:ownmesh-egress`：`hy2/` 证书 `0444`/密钥 `0440` 对 `egress-proxy` UID 10002 组可读，`metrics/` `0700` 仅 ctl、密钥 `0400`/证书 `0644`）；`egress-proxy`（UID/GID `10002:10002`）不持有令牌或控制面凭证，仅读取其配置与 `egress-tls/hy2/`；Overlay 客户端状态归 `20003:20003` 所有；备份签名密钥位于主机侧 `/etc/ownmesh/backup-signing-<kid>.key`（`0400`，root 或专用备份 UID），绝不在控制面 API 中；审计归档签名使用只读控制面 `signing/audit-archive-<kid>.key`（`10001:10001`）。配置文件权限 0600；引导预认证密钥一次性并清除；日志、SSE、指标或错误负载中不含凭证、剪贴板文本或文件名。在运行时允许处对密钥清零。
- **网络暴露面**：仅回环的主机服务（原始 VNC 仅主机代理身份可达、密码主机管道、审批）；仅 Overlay 的 SOCKS、主机代理 SSH `:22380`、主机策略、出口流量/指标和管理端点；公开监听器仅限于 Caddy 80/443 tcp（显式 `protocols h1 h2`，无 HTTP/3/QUIC，无 UDP 443）、HY2 公网/通配 443/udp（归 `egress-proxy` 所有）以及配置的 DERP/STUN；控制面仅通过应用 Unix 套接字由 Caddy 访问，回环监听器 8002（出口认证）与 8003（运维及维护/加入令牌端点，Bearer `ops.token`）绝不公开路由；Headscale 8080 经固定 `hs` 白名单回环访问，50443 仅运维私有或禁用；公开 `/` 及门户服务集合（`/sub/*`、`/usage/*`、`GET /api/v1/well-known/mesh`、`GET /api/v1/bootstrap/{32 lowercase hex}`）之外的每条 `/api/*` 路径返回 404；出口分为 `egress-proxy`（10002：仅 HY2/GOST，无令牌，以 proxy-owned secret 提供仅回环统计 API `127.0.0.1:21090`/`:21091`（入站监听，无客户端出站回环例外），按 UID 防火墙仅允许公网 Internet，拒绝回环/RFC1918/链路本地/CGNAT-Overlay/元数据/组播/25 端口）与 `egress-ctl`（10003：认证适配器、流量/指标/健康 Overlay `:9100/tcp` 提供 `/traffic` JSON、`/metrics` Prometheus、`/healthz`、TLS 管理器、注册/pin 暂存；出站仅回环 8002、用于本地统计 API 的回环 `21090`/`21091`，或 Overlay `internal.<domain>` 443 + 配置的 DNS 解析器；入站仅采纳的 Overlay `:9100/tcp` + 本地 UDS `0750`/`0660`（`auth.sock`、`gost-auth.sock`、可选 `proxy-stats.sock`）带对端 UID 检查；无公网入站）；内部端点上的来源白名单；独立的服务/指标令牌以及节点间 mTLS；常量时间令牌比较。
- **协议加固**：各处严格长度/边界检查，不根据对端声明的大小做无界分配，状态机解析不依赖 IPC 边界假设，每个网络操作都有超时/截止时间，认证故障关闭，不使用不安全 TLS 选项（唯一非公共根路径是内部 CA 部署下引导包固定的 `control_ca`），订阅获取不跟随重定向、不使用环境代理，SSH 仅公钥，白名单主机代理通道并使用主机自有传输临时文件/ID（无 shell/任意 exec/通用转发/客户端提供的临时路径），主机侧 RFB 策略守卫绑定已验证的单调租约，单一输入所有者语义，以及 Rust 终结的 VncAuth 无凭证回读（ADR-0009）。移动端不允许伪造流量/保活、定位权限、隐藏后台重启，也不允许独立的后台传输前台服务。

## 10. 已解决决策与实现后续事项

1. **主机代理传输（已解决，G1-02/03/04、G2-04/11）：** 共享 Go `services/host-agent` 在 Windows 与 Linux 上取代系统 OpenSSH、强制命令门控与 `authorized_keys`；在主机 Overlay `:22380` 上使用进程内 SSH；仅白名单 `sftp`、`ownmesh-transfer`、`ownmesh-rfb` 以及固定 `file-op`/剪贴板/密码轮换 exec；每个通道都绑定主体并被跟踪；原始 VNC 仅回环且只能由主机代理身份访问；单调已签名主机策略租约（轮询 15 秒/最长 30 秒；签名时长 `0 < expires_at - issued_at <= host_policy_ttl_s <= 300 s`，默认 120 秒；在包含挂起时间的时钟上，截止时间为 `fetch_start + duration`）授权新认证与所有活动通道，在截止时间或时钟跳变/挂起/获取失败时以故障关闭方式关闭一切。
2. **RFB 策略守卫、打包的 noVNC 补丁与 1.x 节奏（已解决，G1-02/23、G2-12、G3-05）：** 主机代理终结 `ownmesh-rfb`，并按已认证主体与当前已签名策略执行 view/control/clipboard；仅查看在输入或剪贴板时拒绝/关闭，剪贴板要求 `remote=control && clipboard=true`，无效/不支持的消息关闭并审计，VncAuth 端到端转发，原始 VNC 仅接受主机代理。`SetPixelFormat` (0) 对 view 与 control 仅允许精确的 20 字节规范 32-bpp/depth-24/LE 真彩色格式且零填充（移位 16/8/0，最大值 255）；任何其他像素格式都会关闭。唯一的桌面 noVNC 是固定上游发布版加上 `apps/desktop/third_party/novnc/` 下第一方窄范围补丁（MPL-2.0 声明/补丁/构建脚本），它发出规范格式与颜色解码，仅提供 Raw/CopyRect/Hextile/Tight（过滤器 0–4）/DesktopSize(-223)/ExtendedDesktopSize(-308)/Fence(-312) + 已授权文本扩展（绝不提供 Continuous Updates -313/Tight JPEG/PNG/Quality/Compress/ZRLE/TRLE/未知编码），且绝不发送/启用 `EnableContinuousUpdates`；1.x 禁用 Continuous Updates，质量预设是 60/30/15 次请求更新/秒的增量请求节奏，达成 FPS 可能更低并标注为请求节奏。测试让实际打包的补丁 noVNC 通过 Rust 桥和真实主机守卫对接真实 TightVNC/TigerVNC。
3. **信任文档、单调租约、来源与生命周期（已解决，G1-04/05/06/11/13、G2-01/03/04/06/07/10）：** 清单、主机策略与票据信封均为 `{payload:<object>, signatures:[{kid,signature}]}`，签名覆盖已注册 ASCII 前缀 + RFC 8785(payload object)；清单 `authority_keys` 携带已签名的 `status`（`active`/`next`/`retiring`/`verify_only`/`retired`），验证使用预先存在的客户端信任：由预先存在的合格签名者（`active`/`retiring`）认证的负载可直接将此前未见过的 kid 引入为 `active`/`retiring`/`verify_only`/`next`（或记录未见过的 `retired` 墓碑），已见过的 kid 只能向前迁移，且 verify_only/retired 墓碑（包括密钥材料）永久保留；重叠响应由每个 active 与 retiring 密钥签署（强制双/多重签名）；签名列表仅是见证，绝不能扩展信任，已退役/仅验证/未授权的签名（无论有效或无效）均被忽略。`content_digest = SHA-256(RFC8785(payload minus {sequence, issued_at, expires}))`（在 02 §4.6 / 04 §3.3 中唯一定义）。主机策略使用对象负载（`OwnMesh host policy v1\n` + RFC 8785，负载中无 `kid`）以及锚定在 `fetch_start` 的单调签名时长租约；主机验证持久化预先存在固定密钥下至少一个有效签名（未知/未固定见证被忽略；格式错误/重复 kid/未知字段/负载不匹配故障关闭），并以原子方式将密钥绑定/状态/墓碑持久化到节点本地 `policy-keys.json`（授权/对端/租约仅保存在内存；重启需要新鲜租约）；服务器响应由 active 密钥签名，重叠期间由每个 retiring 密钥签名；密码票据使用 `{ticket:{payload:{v:1,source_id,target_id,challenge,expires,issued_at},signatures:[...]},expires_at}`，采用相同的固定密钥验证和强制 active+每个 retiring 的重叠签名。单调时钟使用 Linux `CLOCK_BOOTTIME` 与 Windows `GetTickCount64`（包含睡眠/休眠），缺少包含挂起时间单调时钟的平台在恢复时关闭通道并在 I/O 前要求刷新。`bootstrap_id` 为 32 位小写十六进制。按阶段的配置校验使用仅链路的 `169.254.0.0/16` join TUN，以及位于 `100.64.0.0/10`（IPv4 `/16`–`/24`）与 `fd7a:115c:a1e0::/48`（IPv6 `/48`–`/64`）内的 final 采纳地址；出口在 `egress_registration` 中以 `pending` 启动，在经认证的 `POST /internal/v1/egress/register` 激活之前，配置省略出口出站并携带 `egress_available:false`，TLS pin 通过 `POST /internal/v1/egress/tls` 轮换；单机使用一个 Overlay 身份并同机部署出口（该身份上 proxy+ctl 拆分），拆分使用不同身份；HY2 作为 `egress-proxy` 绑定独立于 Overlay 身份的公网/通配 UDP `0.0.0.0:443/udp`，SOCKS/中继/流量/指标绑定采纳的 Overlay 地址，Caddy 使用显式 `protocols h1 h2`（无 HTTP/3/QUIC，无 UDP 443）。各 origin 已冻结且彼此不同；地址由 Headscale 权威分配，不做预分配；禁用/启用遵循 proxy-only、有效节点以及 `409 device_state_invalid` 的 `reset-enrollment` 分支。超出重叠期的离线主机/客户端需要新的引导包/重新注册（常规轮换不需要引导包）。
4. **流量桶覆盖率（已解决，G1-19）：** `covered_ms` 按采样/桶持久化，`traffic.min_bucket_coverage` 默认 0.90（范围 0.50–1.00），低于 `min_bucket_coverage × width × 1000` 的桶为 `null`，速率分母使用 `covered_ms`，总量仍为观测字节和。
5. **文件日志、主机自有传输、fd ABI 与双角色（已解决，G1-12/17/18、G2-11）：** 上传及主机侧临时/提交工作使用主机自有的 `ownmesh-transfer` 子系统，其不透明 `transfer_id` 绑定到已认证主体/设备/根/目标位置/来源元数据；客户端绝不提供临时路径，原始 SFTP/file-op 拒绝 `.ownmesh-part-*`/`.ownmesh-trash*`，主机记录/临时文件按主机策略过期。日志携带不透明根 ID、AEAD 加密的定位符路径（密钥在 OS 保管库/Keystore 中）、`binding_hash`、`source_size`、`source_mtime_ns`、`chunk_ranges`、`prefix_sha256`，上传时还有主机不透明 `transfer_id`（或客户端本地下载临时名称），并具有显式的 `needs_reselect` 与有界清理；引擎借用并复制 fd，调用方在所有路径关闭原始 fd，Android 的 JNI shim 在 `finally` 中关闭摘离后的原始 fd。源资格为任何 `kind ∈ {client,target}` 的活动设备；目标资格还要求存在活动 `targets` 行；`infrastructure`/`proxy_only` 既不是源也不是目标。
6. **原版 `sftp-server` 兼容性（已解决）：** 共享 Go 主机代理在两个 OS 上都实现原子不替换重命名与 `ownmesh-transfer`，并声明 `rename_noreplace=true`、`transfer_v1=true`；旧式原版 `sftp-server` 仍为有文档的降级只读兼容模式（没有主机自有的上传/提交；声明 `rename_noreplace=false`、`transfer_v1=false` 并带 UI 警告）。
7. **HY2 证书轮换、出口进程拆分与出口 TLS 状态（已解决，G2-09、G3-04）：** 默认是专用 P-256 自签名证书（365 天，使用同一密钥续期，SPKI pin 稳定），订阅送达的 pin 集合位于 `egress-ctl` 拥有的可写 `egress-tls` 目录（`hy2/` 证书/密钥对 `egress-proxy` UID 10002 组可读，`metrics/` 仅 ctl）；`egress.<domain>` 的 ACME 按 `10` 中配置为可选。`egress-proxy`（10002）仅运行 HY2/GOST，不持有令牌或控制面凭证，仅读取其配置与 `hy2/`，使用 UDS `/run/ownmesh/egress/auth.sock`（`/auth/hy2`）和 `/run/ownmesh/egress/gost-auth.sock`（GOST gRPC 插件；可选 `proxy-stats.sock` 仅辅助/诊断，非唯一统计来源；`0750` `10003:ownmesh-egress`，套接字 `0660`，对端 UID 检查），以 proxy-owned secret 绑定仅回环统计 API `127.0.0.1:21090`/`:21091`，并且防火墙仅允许公网 Internet（无客户端出站回环例外）；`egress-ctl`（10003）拥有认证适配器/流量/指标/健康 `:9100/tcp`（`/traffic`、`/metrics`、`/healthz`）/TLS 管理/注册/pin 暂存/续期，出站仅限回环 8002、用于本地统计 API 的回环 `21090`/`21091`，或 Overlay `internal.<domain>` 443 加所配置的 DNS 解析器。密钥轮换通过 `POST /internal/v1/egress/tls` 暂存新 pin，控制面在监听器切换前将其发布到订阅中（递增 `subscription_rev`），`egress-ctl` 在排空窗口后原子替换密钥对并经 UDS 通知代理重载，控制面随后退役/移除旧 pin；暂存失败使旧密钥对保持活动，旧文件/pin 被清理。Clash 兼容配置携带活动 pin，并在订阅刷新时获取轮换后的 pin；仅持有旧 pin 的客户端故障关闭。这遵循 `04` §3.2/§7.6 与 `10` §4.3。
8. **Android VPN 前台服务（已解决）：** VPN 服务声明适合 VPN 的前台服务类型（按 `09` §5 的单一 `specialUse` VPN 服务并带必需的清单属性；不使用 dataSync 服务或权限）。确切类型与 OEM 后台差异在 CI/模拟器上针对 API 26/34/36 验证，并作为平台限制记录在文档中，而不是开放设计选项。
9. **实现后续事项（并非开放设计问题）：** 每连接指针合并阈值与 RFB 节奏预设依据 `11`（唯一性能账本）中的预算调优；设备相关的硬件解码评估仍属 1.0 之后；1.0 之后的连续模式流控是明确的后续事项。
10. **不可变密封已签发引导包存储与门户允许列表（已解决，G3-01）：** `bootstrap_bundles` 将精确的规范已签名引导包字节以 AES-256-GCM 一次性存储（`bundle_ciphertext`，96 位 nonce，`bundle_aead='aes-256-gcm'`，`bundle_key_epoch`，`bundle_sha256`，`bundle_bytes ≤ 8192`，`erased_at`），使用 `OwnMesh bootstrap-store v1` HKDF 密钥/AAD；检索在不消费的情况下返回存储的精确字节/指纹，仅针对已签发/未过期/设备为 pending 或 active 的引导包，对已禁用/已擦除/已消费/已过期/已被取代统一返回 404；擦除在消费/取代/过期/撤销/重置注册/恢复对账时为终态；master key 轮换会擦除旧 epoch 的引导包；公共门户允许列表恰好为 `/sub/*`、`/usage/*`、`GET /api/v1/well-known/mesh`、`GET /api/v1/bootstrap/{32 lowercase hex}`。
11. **noVNC 第三方补丁与向量使用方（已解决，G3-05）：** `apps/desktop/third_party/novnc/` 保存固定上游发布版的 MPL-2.0 补丁/构建脚本/源码；桌面端仅发布已打补丁的构建；移动解码器与所有客户端保持相同的规范像素格式/编码；`rfb-policy-v1` 包含实际打包的补丁 noVNC 通过 Rust 桥和真实主机守卫对接真实 TightVNC/TigerVNC 的轨迹。
12. **Caddy/HY2 套接字所有权与主机 pin 状态（已解决，G3-03、G3-06）：** Caddy `protocols h1 h2`，无 UDP 443；HY2 拥有公网/通配 `0.0.0.0:443/udp`；主机代理固定密钥状态位于节点本地 `policy-keys.json`（Linux `/var/lib/ownmesh/host-agent/policy-keys.json`，`0700` 目录中 `0600`；Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json`，ACL 限制为服务身份/SYSTEM/管理员），以 temp+fsync+rename+目录 fsync 写入，初始安装 pin 仅在首次启动时使用，初始化后损坏/缺失故障关闭。
