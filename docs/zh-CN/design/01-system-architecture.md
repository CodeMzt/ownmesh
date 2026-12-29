# 01 · 系统架构

状态：评审草案 · 负责人：架构 · 依赖：`00-product-scope.md`

## 1. 架构驱动因素

| 驱动因素 | 结果 |
|---|---|
| 单人自托管 | 单个可部署的控制面镜像，内置 SQLite；无需外部队列、缓存或身份提供方 |
| 可运行在一台 VPS 或多台机器上 | 同一套镜像支持单机与拆分部署配置；所有跨服务调用均使用显式、经认证的协议；服务器容器使用主机网络以及 Unix 套接字/回环边界 |
| 敏感的远程/文件访问 | 控制面从不代理像素或文件字节；数据路径是通过 Overlay 直达共享受管主机代理的 SSH 通道（仅限白名单通道）；原始 VNC 仅监听回环，且只能由该代理访问 |
| 异构客户端 | 稳定的 HTTP/OpenAPI 契约 + HarmonyOS/Android 共享的 Go 远程引擎 + 桌面端 Rust 核心（进程内 `russh`）+ Web/桌面端共用的 React UI |
| 开源供应链 | 成熟的上游项目（Headscale、sing-box、Hysteria 2、GOST、Caddy、VNC、Go `x/crypto/ssh`）保持外置并固定版本；我们的代码保持精简 |
| 可审计的安全 | 显式信任锚、已签名描述符、携带状态的签名密钥、统一的 JSON 对象信任信封、哈希存储的 Bearer 密钥、每个数据库单写入者、持久化安全提交、仅追加审计日志 |

## 2. 系统上下文

```mermaid
flowchart LR
    subgraph User["所有者与设备"]
        WEB["Web 控制台<br/>（浏览器）"]
        DESK["桌面应用<br/>Windows / Linux<br/>Tauri + React + russh"]
        HARM["HarmonyOS 应用<br/>ArkTS + Go"]
        ANDR["Android 应用<br/>Compose + Go/libbox"]
        HOST["受管主机<br/>services/host-agent<br/>Windows / Linux"]
    end

    subgraph Edge["公网边缘（主机网络）"]
        PROXY["Caddy<br/>:80/:443 TLS，虚拟主机路由"]
    end

    subgraph Server["OwnMesh 服务器"]
        CP["控制面<br/>FastAPI + SQLite<br/>app.sock + 回环 8002/8003"]
        HS["Headscale<br/>权威 IPAM + DERP"]
        EGP["egress-proxy（UID 10002）<br/>Hysteria 2 + GOST SOCKS5<br/>HY2 0.0.0.0:443/udp；SOCKS Overlay"]
        EGC["egress-ctl（UID 10003）<br/>认证适配器 + 流量/指标/TLS<br/>Overlay :9100（/traffic、/metrics、/healthz）；注册"]
    end

    WEB --> PROXY
    DESK --> PROXY
    HARM --> PROXY
    ANDR --> PROXY
    PROXY -->|"mesh 虚拟主机（公开：/sub/*、/usage/*、well-known、GET /api/v1/bootstrap/{32hex}）"| CP
    PROXY -->|"admin/internal 虚拟主机（仅 Overlay）"| CP
    PROXY -->|"hs 虚拟主机：固定版本的节点控制/Noise/DERP 白名单"| HS
    HS <-->|"Overlay WireGuard / DERP"| DESK
    HS <-->|"Overlay"| HARM
    HS <-->|"Overlay"| ANDR
    HS <-->|"Overlay"| HOST
    HS <-->|"Overlay（出口节点）"| EGC
    DESK <-->|"Overlay SOCKS :21080；公网 HY2 443/udp"| EGP
    HARM <-->|"Overlay SOCKS :21080；公网 HY2 443/udp"| EGP
    ANDR <-->|"Overlay SOCKS :21080；公网 HY2 443/udp"| EGP
    DESK <-->|"SSH :22380 白名单通道"| HOST
    HARM <-->|"SSH :22380 白名单通道"| HOST
    ANDR <-->|"SSH :22380 白名单通道"| HOST
    EGP <-->|"auth.sock（/auth/hy2）/ gost-auth.sock（GOST gRPC）/ 可选 proxy-stats.sock（UDS，对端 UID）"| EGC
    EGC -->|"以 proxy-owned secret 轮询回环代理统计 127.0.0.1:21090/21091"| EGP
    EGC -->|"出口认证（回环 8002 / Overlay internal 443）"| CP
    EGC -->|"经认证的注册：采纳的地址、pin、指标端口"| CP
    CP -->|"Overlay 上的 HTTPS GET /traffic :9100（仅出口 active 时）"| EGC
    CP -->|"节点与密钥 API、地址采纳"| HS
```

控制面只位于管理路径上。桌面像素、键盘输入、剪贴板文本和文件字节通过 Overlay 在客户端与受管主机的共享 `host-agent` 之间直接传输（`:22380`）；代理的 RFB 守卫按 SSH 主体强制执行查看、控制和剪贴板权限，原始 VNC 绝不离开回环。出口节点是可选的；即使没有它，OwnMesh 仍是完整的 Overlay、访问控制、远程桌面和文件传输产品。Caddy 以 `admin off` 和显式的 `protocols h1 h2` 运行（不启用 HTTP/3/QUIC，也不使用 UDP 443）：不存在配置 API，应用的 Unix 套接字仍是 Caddy→控制面的唯一路径。公开门户允许的路径集合严格限定为 `/sub/*`、`/usage/*`、`GET /api/v1/well-known/mesh` 和 `GET /api/v1/bootstrap/{32 lowercase hex}`；其他所有公开 API 路径均返回 404。公开的 `hs` 虚拟主机仅暴露固定 Headscale 版本的节点控制/Noise/DERP HTTP 路由；Headscale 管理 gRPC 保持仅运维私有（回环，或禁用），绝不公开。在单机模式下，服务器主机只有一个 Overlay 身份（`control` 基础设施设备）；两个出口服务同机部署，不再加入第二个身份；拆分部署则让控制节点和出口节点分别拥有独立的基础设施设备和地址。一个 Overlay 身份并不等于一个监听地址：Hysteria 2 绑定公网/通配 UDP 监听器（默认 `0.0.0.0:443/udp`，归 `egress-proxy` 所有），而 SOCKS/中继/流量/指标仅绑定被采纳的 Overlay 地址。全新启动时出口可能处于 `pending`：渲染出的配置会省略出口端点并携带 `egress_available:false`，直到 `egress-ctl` 完成经认证的注册使其变为 `active`。

## 3. 运行时容器与职责

| 容器 | 技术 | 负责 | 绝不允许 |
|---|---|---|---|
| **控制面**（`control-plane`，UID/GID `10001:10001`） | Python 3.12、FastAPI、Uvicorn、Pydantic v2、SQLAlchemy 2、Alembic | 控制数据库（`WAL`、`synchronous=FULL`）、身份认证、Fresh/step-up 门控、授权、按主体签名的清单（`revision` + `sequence`、带状态的授权密钥、JSON 对象信封）、双角色资格、目标证书、密码票据、订阅渲染（加入配置与最终配置、`egress_available`）、引导包生命周期（`enroll`/`reauth`）及 `bootstrap_bundles` 中的密封不可变已签发包存储（使用只读 `master.key` 经 HKDF 派生的密钥执行 AES-256-GCM 加密，在返回定位符/包之前完成存储）、非消费式公开引导查询（仅在公开门户虚拟主机上的 `GET /api/v1/bootstrap/{32 lowercase hex}`；解密并原样返回已存储的签名字节）、出口生命周期（`pending`/`active`/`degraded`）、`POST /internal/v1/egress/register` 与 `POST /internal/v1/egress/tls` 的 pin 暂存、流量聚合、SSE、管理端静态资源、回环运维监听器（`127.0.0.1:8003`，Bearer 只读令牌 `secrets.dir/ops.token` 位于不可变密钥根目录，绝不位于可写的验证器存储中），提供 `POST /ops/v1/maintenance/freeze`、`POST /ops/v1/maintenance/thaw` 与 `/ops/v1/egress/join-tokens`；仅监听供 Caddy 使用的 `/run/ownmesh/control/app.sock`、供出口认证使用的 `127.0.0.1:8002` 以及供运维使用的 `127.0.0.1:8003` | 读取像素/文件、绑定主机 VNC、暴露 Headscale 数据库、打开面向 Caddy 的 TCP 监听器、运行备份生产程序或持有 Headscale 数据库、持有出口 TLS 私钥或备份签名密钥，或在安全变更持久提交之前确认该变更 |
| **Headscale**（`headscale`，UID/GID `20002:20002`） | 固定版本的 Headscale 发行版 | 权威 Overlay IPAM（IPv4 前缀位于 `100.64.0.0/10` 内，默认 `100.64.0.0/16`，允许 /16–/24；IPv6 前缀为 `fd7a:115c:a1e0::/48` 内的 /48–/64；顺序分配）、节点注册表、预认证密钥、ACL 策略、DERP 协调；回环 HTTP API `127.0.0.1:8080`（控制面适配器）与仅运维可用的私有 gRPC `127.0.0.1:50443`（绝不公开；可禁用）以及 STUN `3478/udp`；可读写 `headscale-data` | 通过未认证的公网管理路径或公开管理 gRPC 暴露；公开暴露 `/api/v1`、指标、调试或 swagger；由 OwnMesh 预分配或修改其分配表 |
| **出口代理**（`egress-proxy`，UID/GID `10002:10002`） | 仅 Hysteria 2 + GOST SOCKS5 | 公网/通配 Hysteria 2 UDP 监听器，默认 `0.0.0.0:443/udp`（面向公网客户端，独立于采纳的 Overlay 身份）；GOST SOCKS5 `:21080/tcp` 与 UDP 中继 `:21100-21199/udp` 仅绑定该节点实际由 Headscale 采纳的 Overlay 地址（单机：控制节点采纳的地址，绝不使用第二个 Overlay 身份；拆分：其自身基础设施设备的地址）；仅从 `egress-tls/hy2/` 读取自身配置与 HY2 证书/密钥（组 `ownmesh-egress`，只读）；通过命令 helper 在 `/run/ownmesh/egress/auth.sock`（`/auth/hy2`）认证 HY2 客户端，通过 gRPC 插件在 `/run/ownmesh/egress/gost-auth.sock` 认证 GOST 客户端（`egress-ctl` 提供，均位于 `0750` `10003:ownmesh-egress` 运行时目录、`0660` 套接字、对端 UID `10002`，GOST 套接字按组仅限代理访问；可选 `proxy-stats.sock` 仅辅助/诊断，非唯一统计来源）；以 proxy-owned `0400` 配置中的独立随机 secret 绑定仅回环统计 API `127.0.0.1:21090/tcp`（HY2 trafficStats）与 `127.0.0.1:21091/tcp`（GOST API/metrics）；出站防火墙仅允许公网 Internet，拒绝所有回环、RFC1918 私有地址、链路本地、CGNAT/Overlay、组播、元数据（`169.254.169.254/16`）及主机本地目标（UDS 属于本地，不是 IP；绑定自身回环统计属于入站监听，不构成客户端流量的出站例外） | 持有控制面服务令牌、API/指标令牌或控制凭证；写入运行时/TLS 状态或接受客户端提供的认证/统计套接字路径；接受非公网代理目标；向客户端暴露 `auth.sock`/`gost-auth.sock`/`proxy-stats.sock` 或回环统计 API；在公开地址上绑定 SOCKS/中继 |
| **出口控制**（`egress-ctl`，UID/GID `10003:10003`，组 `ownmesh-egress`） | 小型 Go 认证适配器、流量/指标/健康/TLS 管理器、注册/pin 暂存、TLS 续期 | 出口生命周期（`egress.phase ∈ {pending, active, degraded}`，持久化在控制数据库中）；拥有可写运行时/状态与 `egress-tls`（`0750` `10003:ownmesh-egress`；`hy2/` 证书+密钥对代理组可读，密钥为 `0440` `root/10003`，`metrics/` 仅 ctl 可读，密钥为 `0400`）；在 `/run/ownmesh/egress` 提供认证/流量 UDS（`0750` `10003:ownmesh-egress`，套接字 `0660`，仅接受对端 UID `10002`）：`auth.sock`（HY2 `/auth/hy2`）、`gost-auth.sock`（GOST gRPC 插件，按组仅限代理访问）、可选 `proxy-stats.sock`（仅辅助/诊断，非唯一统计来源），并连接 `/run/ownmesh/egress/proxy/control.sock`；在被采纳的 Overlay 地址上提供 HTTPS 流量/指标/健康检查 `:9100/tcp`（P-256 pin 随控制面暂存；每个请求都要求 Bearer `egress.metrics_token` 常量时间校验、`no-store`：供控制采集器的 `GET /traffic` JSON `{at, generation, counters, clock, cycle, earlier[]}`、供运维的 `GET /metrics` Prometheus 文本、`GET /healthz` 存活检查）；仅允许狭窄的出站白名单：单机下的回环 `127.0.0.1:8002`（或 `[::1]:8002`）、用于携带各自 secret 轮询本地 HY2/GOST 统计 API 的回环 `127.0.0.1:21090` 与 `127.0.0.1:21091`、拆分下的 Overlay `internal.<domain>` TCP 443（出口认证/注册/TLS 端点），以及配置的 DNS 解析器（UDP/TCP 53）；切换前通过 `POST /internal/v1/egress/tls` 生成并续期 P-256 证书/密钥；加入后通过 `POST /internal/v1/egress/register` 完成经认证的注册（一次性加入令牌加服务身份），上报采纳的地址、SPKI pin/证书、指标端口和节点 ID；按设备计数、vnStat/接口配额采样；无公网入站 | 在注册前要求 `egress.metrics_url`、pin 或 SOCKS 端点；编造占位地址/URL；在单机模式下加入第二个 Overlay 身份；存储所有者凭证、自行做出授权决策、假设桥接网络命名空间或固定 Overlay 地址，或开放除 Overlay `:9100` 与本地 UDS 之外的任何入站 |
| **Overlay 客户端**（`overlay-client`，UID/GID `20003:20003`） | 主机模式下固定版本的 Headscale/Tailscale 客户端（`tailscale.system_interface=true`） | 以主机唯一的 `infrastructure` 设备身份加入 Overlay（所有部署配置中均为控制节点；拆分中为出口节点）；可读写 `overlay-state`；一次性加入配置/成员密钥；暴露被采纳的地址，供控制面渲染和出口绑定 | 在单机服务器上加入第二个身份、接收预分配地址，或暴露管理端点 |
| **边缘代理**（`caddy`，UID/GID `20001:20001`，附加组 `ownmesh-http`） | Caddy 2 | 在 TCP `:80/:443` 上提供通配 TLS 终止（ACME DNS-01，或以内部 CA 替代），仅显式启用 `protocols h1 h2`（TLS 上的 HTTP/1.1 + HTTP/2；无 HTTP/3/QUIC）；公开的 `mesh` 虚拟主机精确开放公开门户路径集合 `/sub/*`、`/usage/*`、`GET /api/v1/well-known/mesh` 以及精确的 `GET /api/v1/bootstrap/<32 lowercase hex>` 公开查询（其他所有公开 API 路径返回 404）；公开的 `hs` 虚拟主机仅开放固定 Headscale 版本的节点控制/Noise/DERP HTTP 白名单（无管理 gRPC，`/api/v1`、`/metrics`、`/debug`、`/swagger` 均拒绝；其他所有路径返回 404）；仅 Overlay 可访问的 `admin`/`internal` 虚拟主机代理到 Unix 套接字 `/run/ownmesh/control/app.sock`；压缩、安全响应头、请求大小限制；**管理 API 已禁用（`admin off`，无 `127.0.0.1:2019` 监听器或配置 API）**——配置变更只能由 `meshctl`/运维人员执行：校验（`caddy validate`）、原子替换文件、重启；健康检查通过公网/Overlay HTTPS 虚拟主机和 `meshctl status` 进行 | 执行应用层授权、在公开虚拟主机上路由管理路径、开放 UDP 443 或启用 HTTP/3/QUIC、暴露 Headscale 管理/指标/调试端点或 gRPC，或启用 Caddy 管理监听器/API |
| **受管主机代理**（`services/host-agent`，Windows 与 Linux 构建） | 共享 Go 代码加平台适配器；进程内 SSH 服务器（`x/crypto/ssh`）、RFB 策略守卫、主机自有的 `ownmesh-transfer` 子系统、SFTP/文件操作、剪贴板和密码轮换处理器；原始 VNC（UltraVNC 或 X0tigervnc）仅监听回环 | 在主机由 Headscale 分配的 Overlay 地址 `:22380` 上提供仅公钥认证的 SSH；仅支持白名单通道（`sftp`、`ownmesh-rfb`、`ownmesh-transfer`，以及固定的 `file-op`/剪贴板/密码轮换 exec）；RFB 认证后守卫绑定 SSH 主体和已验证的策略租约，仅允许经过校验的 `SetPixelFormat`（仅规范 32-bpp 真彩色格式，移位 16/8/0）、`SetEncodings`（白名单 Raw/CopyRect/Hextile/Tight 过滤器 0–4/DesktopSize/ExtendedDesktopSize/Fence，以及已授权时的文本扩展）、`FramebufferUpdateRequest`、`Fence` 和受门控的输入/剪贴板；每 15 秒轮询主机策略（最长 30 秒）；主机依据其持久化、预先存在的固定主机策略密钥集合验证至少一个有效签名（未知/未固定的见证签名被忽略；签名编码格式错误、重复 kid、未知的信封/负载字段、无效密钥对象或负载与 pin 不匹配均按 fail closed 处理）；持久化受保护的节点本地密钥固定状态（`/var/lib/ownmesh/host-agent/policy-keys.json`，`root`/服务 UID，`0600`，目录 `0700`；Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json`，受限 ACL）在启动时加载，仅当不存在持久化状态时才使用安装时 pin，并在应用新授权前原子写入密钥/状态；授权、对端列表和租约截止时间仅存于内存（重启后需要携带新 nonce 的租约；不复用陈旧授权）；租约截止时间 = `fetch_start` + 已签名的 `(expires_at − issued_at)`（默认 120 秒，最长 300 秒），基于包含挂起时间的单调时钟（`CLOCK_BOOTTIME`；Windows `GetTickCount64`，绝不使用墙上时钟过期时间），约束新的认证及所有活动通道/中继；传输临时名称和边界由主机侧分配 | 监听公网接口、将 VNC 绑定到回环之外、允许任何客户端访问原始 VNC、实现 `shell`/任意 exec/`direct-tcpip`/代理或 X11 或远程或 Unix 转发、维护 SSH 密钥文件、接受客户端提供的临时路径或对 `.ownmesh-part-*`/`.ownmesh-trash*` 的原始 SFTP 访问、接受非规范像素格式或非白名单编码、接受没有任何有效签名（基于已持久固定密钥）的信封、复活已退役/已墓碑化的固定密钥、重启后复用授权，或超出单调租约截止时间继续授权 |
| **桌面应用** | Tauri 2、Rust、内嵌 Web UI；进程内 `russh` 配合由操作系统 vault/CNG 不可导出 P-256 密钥支撑的 `Signer`；为 `apps/desktop/third_party/novnc/` 下第一方修补的固定版本 noVNC 提供回环 WebSocket RFB 桥（窄范围补丁；MPL-2.0 声明、补丁和构建脚本；ADR-0009） | 本地 UI、操作系统 vault、到 host-agent `:22380` 的 SSH/RFB/传输通道、本地文件访问、托盘 | 在二进制中内嵌部署专用的域名、对端或信任锚；依赖外部 SSH 二进制、临时密钥文件，或接受调用方提供的 host/port；发布未经修改的上游 noVNC |
| **HarmonyOS 应用** | ArkTS/ArkUI、C++ NAPI 桥、Go `remote-go`、sing-box 核心 | UI、HUKS 密钥、Asset Store、VPN 扩展（加入/最终配置生命周期）、RFB/传输引擎 | 依赖固定域名或内置的个人对端列表，或假设预分配的 Overlay 地址 |
| **Android 应用** | Kotlin、Jetpack Compose、sing-box `libbox`、经 JNI 使用 Go `remote-go` | UI、Android Keystore、VpnService、前台服务、RFB/传输引擎、SAF 集成（日志的可持久化树授权） | 要求 Google 服务或 Play Store 账号，或假设预分配的 Overlay 地址 |
| **Web 控制台** | React 19、Vite、TypeScript，由控制面/Caddy 提供 | 仅管理端界面 | 在 Web 入口 chunk 中打入桌面/Tauri 代码 |

### 3.0 服务身份、挂载与备份访问

按服务的权威矩阵由 `10-deployment-and-operations.md` §1/§3 维护；摘要如下：

| 服务 | UID:GID | 可写 | 只读 / 备注 |
|---|---|---|---|
| `control-plane` | `10001:10001` | `control-data`、`auth-secrets`（仅验证器/TOTP）、套接字目录 | 其使用的不可变根（主密钥、目标授权/主机策略/密码票据签名密钥、用途为 `audit_archive` 的只读 `signing/audit-archive-<kid>.key`、位于 `0400` `10001:10001` 的只读 `secrets.dir/ops.token`——绝不在可写的 `auth-secrets`/验证器存储中）；无权访问 Caddy/Headscale/出口 TLS 私钥；不持有 Headscale 数据库；备份签名密钥仅位于主机侧 |
| `caddy` | `20001:20001` + 附加组 `ownmesh-http` | `caddy-data`、`caddy-config` | 配置；自有 `secrets/caddy/acme-dns.env`（`20001:20001`、`0400`，控制面绝不可读）；`admin off` |
| `headscale` | `20002:20002` | `headscale-data` | 配置/密钥；管理 gRPC 仅运维私有或禁用 |
| `egress-proxy` | `10002:10002` | 无（只读配置） | 经由组 `ownmesh-egress` 从 `egress-tls/hy2/` 只读访问 HY2 证书/私钥（密钥 `0440` `root/10003`）；`/run/ownmesh/egress/auth.sock`（HY2 `/auth/hy2`）、`/run/ownmesh/egress/gost-auth.sock`（GOST gRPC 插件，按组仅限代理访问）与可选 `proxy-stats.sock`（`0660`，由 ctl 创建，校验对端 UID 10002，共享运行时目录；`proxy-stats.sock` 仅辅助/诊断，非唯一统计来源）；以 proxy-owned `0400` 配置中的独立随机 secret 提供仅回环统计 API `127.0.0.1:21090/tcp` 与 `127.0.0.1:21091/tcp`；以及提供方拥有的 `/run/ownmesh/egress/proxy` 子目录（`0750` `10002:ownmesh-egress`）中的 `control.sock`（`0660`，校验对端 UID 10003）；**无** API/指标令牌或控制凭证；出站仅公网 Internet（拒绝所有回环客户端流量、RFC1918、链路本地、CGNAT/Overlay、组播、元数据、主机本地） |
| `egress-ctl` | `10003:10003`（+ 组 `ownmesh-egress`） | `egress-state`；`egress-tls`（`0750` `10003:ownmesh-egress`；`hy2/` 代理组可读，`metrics/` 仅 ctl 可读，密钥 `0400`；续期采用临时文件+fsync+原子重命名）；共享 `/run/ownmesh/egress`（`0750` `10003:ownmesh-egress`；拥有 `auth.sock`/`gost-auth.sock` 及可选 `proxy-stats.sock`，仅辅助/诊断，非唯一统计来源；穿越 `proxy/` 连接 `control.sock`） | `egress.service_token`、`egress.metrics_token`、运维注册、认证适配器/流量/指标/健康检查（`/traffic`、`/metrics`、`/healthz`）、注册/pin 暂存和 TLS 续期；仅狭窄的出站白名单（单机回环 `127.0.0.1:8002`/`[::1]:8002`，携带 secret 轮询本地代理统计 API 的回环 `127.0.0.1:21090`/`127.0.0.1:21091`，拆分 Overlay `internal.<domain>` TCP 443，配置的 DNS UDP/TCP 53）；无公网入站；无控制面密钥或所有者凭证 |
| `overlay-client` | `20003:20003` | `overlay-state` | 一次性加入配置 |
| 备份辅助程序（`meshctl backup`） | 主机 root/运维（或具有文档化 ACL 的专用备份 UID） | 明确的本地控制/出口卷和备份产物 | 在主机路径 `/etc/ownmesh/backup-signing-<kid>.key`（`0400`）持有备份签名密钥，绝不在 API 进程中 |

`app.sock` 目录为 `0750`，属主 `10001:ownmesh-http`；套接字为 `0660`。
`/run/ownmesh/egress` 为 `0750`，属主 `10003:ownmesh-egress`（组内包含代理 UID
`10002`），包含由 ctl 创建的 `auth.sock`、`gost-auth.sock` 和可选 `proxy-stats.sock`
（`0660`；`proxy-stats.sock` 仅辅助/诊断，非唯一统计来源；GOST 插件访问按组仅限代理；
无 IP 回环）；`egress-ctl` 仅接受对端 UID `10002`。由于组成员无法在该父目录创建路径名套接字，`egress-proxy`
拥有由提供方创建的可写子目录 `/run/ownmesh/egress/proxy`（`0750` `10002:ownmesh-egress`），
在其中创建/重绑 `control.sock`（`0660`），并仅接受对端 UID `10003`；`egress-ctl`
通过组可访问的子目录穿越连接。代理绝不向客户端暴露这些套接字。`egress-tls` 归 `egress-ctl`
所有（`0750` `10003:ownmesh-egress`）：`hy2/` 证书和密钥对代理组可读，`metrics/`
仅 ctl 可读。每个服务仅拥有自己的密钥；"所有密钥目录都归 10001"这类笼统说法不适用。

### 3.1 控制面内部模块

```text
services/control-plane/
  app/
    main.py                 # ASGI 应用工厂、lifespan、路由、静态资源挂载
    config.py               # 由 TOML + 环境变量加载的 Pydantic Settings；不含个人数据的默认值
    db/
      engine.py             # SQLite 引擎、WAL、synchronous=FULL、busy_timeout、事务辅助
      models.py             # SQLAlchemy 声明式模型
      migrations/           # Alembic 迁移（单一 head）
    domain/
      devices.py            # 设备生命周期、展示、双角色资格、地址采纳/隔离
      access.py             # 有向授权、可信密钥、配对挑战、Fresh 门控
      identity.py           # 目标证书（revision + certificate_id）、单调主机策略租约、密码票据信封
      inventory.py          # 按主体签名清单：revision、sequence、内容摘要、Etag、带状态的密钥、JSON 对象信封
      bootstrap.py          # 引导包签发/兑换（purpose enroll|reauth）、密封不可变已签发包存储（签发 → 签名 → 密封 → 行+blob → 定位符返回前提交）、擦除/轮换规则、禁用/启用/重置注册状态转换、rotate-token/rotate-credential 规则
      sessions.py           # 管理员会话、CSRF、限流、Fresh/step-up（403 step_up_failed / 本地 429；仅 401 session_invalid）
      egress.py             # 派生凭证、订阅令牌、出口 pending/active/degraded 生命周期、注册/pin 暂存、egress-proxy/egress-ctl 归属、加入/最终配置渲染、缓存
      traffic.py            # 采样器、覆盖率感知汇总、保留策略、查询快照
    adapters/
      headscale.py          # Headscale API 客户端（+ 固定版本 CLI 回退）、节点观测和地址采纳
      egress_metrics.py     # 到 egress-ctl 的 HTTPS 客户端（固定 SPKI、egress.metrics_token）
      system.py             # 时钟、DNS/TLS 探测、可选服务健康检查、维护冻结状态
      signing.py            # Ed25519 密钥、规范化 JSON、统一 JSON 对象信封、带状态的授权密钥元数据
    api/
      auth.py               # /api/v1/session、/session/step-up、/pairing、/trusted-devices
      overview.py           # /api/v1/overview、/devices、操作
      traffic.py            # /api/v1/traffic、/traffic/stream（SSE）
      access.py             # /api/v1/access、/sessions、/capabilities
      internal.py           # /internal/v1/egress/auth、出口注册/pin 暂存、主机策略票据交换
      ops.py                # 仅回环的 /healthz、/readyz、/metrics、/ops/v1/maintenance/freeze|thaw、/ops/v1/egress/join-tokens（Bearer secrets.dir/ops.token）
      wellknown.py          # /api/v1/well-known/mesh（引导元数据）
      portal.py             # /sub/{token}（加入/最终，引导头）、/usage/{token}、公开 GET /api/v1/bootstrap/{bootstrap_id}（非消费式）
      assets.py             # 不可变哈希资源、SPA 回退、gzip/brotli
    services/
      polling.py            # 缓存刷新器和流量采集器，作为 asyncio 任务运行
      delivery.py           # SSE 中心、订阅缓存、条件响应
    i18n/
      en.json, zh-CN.json   # 不可避免时的服务端消息（错误均为代码）
```

依赖规则：`api → domain → adapters/db`；适配器绝不导入 `api`。领域函数为纯函数或接收
仓储/会话对象，因此无需 HTTP 或系统服务即可进行单元测试。

### 3.2 请求路径不变量

1. 服务器容器在 Linux 上以 `network_mode: host` 运行；不存在桥接网络下的跨服务假设。
   Caddy 拥有公网 TCP `:80/:443`，仅显式启用 `protocols h1 h2` 进行虚拟主机路由
   （TLS 上的 HTTP/1.1 和 HTTP/2；HTTP/3/QUIC 已禁用，Caddy 绝不可打开或绑定 UDP 443），
   并在所有部署配置中禁用管理 API（`admin off`）：不存在回环配置监听器，也不存在配置
   API。配置变更只能由 `meshctl`/运维人员执行：渲染 → `caddy validate` → 原子替换文件 →
   重启 Caddy 服务/容器；健康检查使用公网/Overlay HTTPS 虚拟主机和 `meshctl status`，
   绝不使用管理 API。从实际 Headscale 和出口容器（主机网络）执行的验收测试确认不可能
   读取/写入/加载/停止其配置。控制面没有面向 Caddy 的 TCP 监听器：Caddy 将 `mesh`
   （公开门户）以及 `admin`/`internal`（仅 Overlay 来源）代理到
   `/run/ownmesh/control/app.sock`。公开 `mesh` 开放路径集合严格为
   `/sub/*`、`/usage/*`、`GET /api/v1/well-known/mesh` 和
   `GET /api/v1/bootstrap/<32 lowercase hex>`；其他所有公开 API 路径、`/internal/*`、
   `/healthz`、`/readyz` 和 `/metrics` 均返回 404。公开 `hs` 虚拟主机仅将固定 Headscale
   版本的节点控制/Noise/DERP HTTP 白名单代理到 `127.0.0.1:8080`；
   `/headscale.v1.HeadscaleService/*`、`/api/v1`、`/metrics`、`/debug`、`/swagger` 以及
   未知路径/方法返回 404。Headscale 管理 gRPC（`127.0.0.1:50443`）仅运维私有（控制面
   适配器使用回环 HTTP `127.0.0.1:8080`），可禁用。Host 头和 `X-Forwarded-For/Proto`
   仅信任来自应用套接字上的 Caddy。出口认证为 `127.0.0.1:8002`（仅 Bearer 服务令牌，
   忽略转发头，仅由 UID 10003 的 `egress-ctl` 调用；UID 10002 的 `egress-proxy` 不持有
   令牌）；运维 `/healthz`、`/readyz`、`/metrics` 位于 `127.0.0.1:8003`，绝不经 Caddy
   路由；仅回环的 `POST /ops/v1/maintenance/freeze` 与
   `POST /ops/v1/maintenance/thaw`（以及 `/ops/v1/egress/join-tokens`）要求主机侧运维
   Bearer 令牌（只读不可变 `secrets.dir/ops.token`，`0400` `10001:10001`，绝不在可写
   `auth-secrets`/验证器存储中）。Headscale 管理/指标/调试/gRPC 端点绝不公开暴露。
2. `source` 由连接派生（或由受信任 Unix 套接字上的 Caddy 派生），并且必须属于所有者的
   对端清单或已注册的管理网络。未知来源一律拒绝。出口认证仅通过规范的 `device_id` 解析
   设备，并依据当前 epoch 校验派生凭证。
3. 状态变更请求要求 `Origin` 匹配、会话 Cookie 和 CSRF 头。
4. 领域操作依据 SQLite 约束和不变量进行校验；绝不使用请求内容拼接 shell 字符串。
5. 长时间运行的外部调用（Headscale、出口探测）在后台刷新器或有界的
   `asyncio.to_thread` 调用中执行；HTTP 处理器绝不在无超时的情况下等待它们。
6. 密钥从文件（`/run/secrets` 或挂载配置）解析，绝不记录日志，并在异常报告中脱敏。
7. 安全变更（授权、撤销、密钥集合、目标证书、清单 `revision`/`sequence`、引导包消费、
   恢复状态）必须在任何响应、SSE 事件、签名发布或发件箱副作用之前持久提交。已签名文档
   绝不在其持久化计数器更新之前发布。
8. 敏感操作要求 Fresh 会话，引导包消费是原子的；见 §4.2 和 §4.3。

## 4. 数据与控制流

### 4.1 设备注册与订阅

```mermaid
sequenceDiagram
    participant Owner as 所有者
    participant CP as 控制面
    participant HS as Headscale
    participant EGP as egress-proxy
    participant EGC as egress-ctl
    participant Dev as 新设备

    Note over CP,HS: 全新主机顺序：本地密钥/模式/种子数据 → Caddy（admin off，protocols h1 h2）+ Headscale → 控制节点加入 Overlay 并采纳其地址 → 控制面启动并用实际地址渲染，出口为 pending → 首个引导包（密封 + 已提交） → egress-proxy/egress-ctl 启动且 ctl 完成注册
    Owner->>CP: 创建设备（名称、kind client/target、可选 targets 行）
    CP->>CP: 签发引导包（purpose=enroll、一次性 membership_key、headscale_url、authority_keys）
    CP->>CP: 签名 → 密封精确签名字节（HKDF master.key、AES-256-GCM、AAD） → 插入引导包行 + 密封记录 → 持久提交 → 之后才返回定位符/引导包
    Owner->>Dev: 展示注册二维码/深链定位符（ownmesh://join/v1?s=...&b=...&f=...）或投递完整引导包 JSON（≤8 KiB，文件/粘贴）
    Dev->>Dev: 解析定位符（仅允许主机 + 路径 /v1，有序 s、b、f，规范百分号编码，≤512 字节）；显示门户主机 + 指纹摘要；要求显式“获取引导包”确认（手动 JSON 跳过获取）
    Dev->>CP: 通过受保护的物理网络套接字发起 GET /api/v1/bootstrap/{bootstrap_id}（无 Cookie/令牌/请求体；禁用重定向/代理；≤8 KiB）
    CP-->>Dev: 解密并验证已存储的密封字节，原样返回：完整已签名引导包 JSON（仅 status=issued、erased_at IS NULL、未过期、设备状态在 {pending, active}；非消费式；其他情况统一 404；no-store/no ETag）
    Dev->>Dev: 验证模式/签名（使用包含的 active/retiring 密钥）、portal_origin==s、bootstrap_id==b、完整指纹==f；显示完整确认；显式确认（重新引导具有破坏性）后存储状态
    Dev->>CP: 通过受保护的物理网络套接字发起 GET /sub/{token} + X-OwnMesh-Bootstrap
    CP->>CP: 原子消费引导包；渲染 phase=join
    CP-->>Dev: 加入配置（tailscale control_url=headscale_url、auth_key、state_directory、无路由 TUN）
    Dev->>HS: 启动 VPN；使用一次性认证密钥注册节点
    HS-->>CP: 返回已注册节点及分配的 Overlay IPv4/IPv6
    CP->>CP: 采纳地址；验证前缀与唯一性；隔离冲突；渲染 phase=final
    loop 轮询（≤60 秒，带退避）
        Dev->>CP: GET /sub/{token}（If-None-Match）
        CP-->>Dev: phase=join（重试）或 phase=final
    end
    Dev->>Dev: 校验最终配置（control_url == headscale_url、已采纳地址），原子切换
    Dev->>CP: 在仅 Overlay 来源（admin.<domain>）登录；注册密钥
    Note over CP,EGP: 出口在注册前为 pending：最终配置携带 egress_available:false 并省略出口出站/SOCKS 端点
    EGC->>CP: egress-ctl 经认证注册（采纳的地址、SPKI pin/证书、指标端口、节点 ID）
    CP->>CP: 验证地址属于出口 Headscale 节点；原子存储端点/pin，设置 egress.phase=active，递增 subscription_rev，失效配置缓存，启动采集器
    Dev->>EGP: 使用派生凭证通过 Hysteria 2（公网 0.0.0.0:443/udp）/ SOCKS5（Overlay :21080）认证
    EGP->>EGC: HY2 通过 /run/ownmesh/egress/auth.sock（/auth/hy2）、GOST 通过 gost-auth.sock gRPC 发起认证请求（对端 UID 10002）
    EGC->>CP: 凭证校验（单机回环 8002 / 拆分 internal.<domain>）
    CP-->>EGC: 允许/拒绝 + 设备身份
    EGC-->>EGP: 允许/拒绝（绝不缓存肯定结果）
```

不变量：

- **彼此独立且冻结的源。** `headscale_url = https://hs.<domain>`（公开；仅 Tailscale
  节点控制、Noise、DERP；无管理 gRPC），`origin = https://admin.<domain>`
  （仅 Overlay 的管理 API/SSE），
  `portal_origin = https://mesh.<domain>`（公开开放路径集合严格为 `/sub/*`、`/usage/*`、
  `GET /api/v1/well-known/mesh` 和 `GET /api/v1/bootstrap/{32 lowercase hex}`），以及
  `internal_origin = https://internal.<domain>`（仅 Overlay 的主机策略、拆分出口认证）。
  引导包包含条件性的 `headscale_url`（Overlay 设备必需；`proxy_only` 省略）。加入/最终
  配置中的 Tailscale `control_url` 依据 `headscale_url` 校验，绝不依据 `origin` 或门户。
  DNS 规则和管理源仅能通过 Overlay 隧道访问。
- **无循环的全新主机引导。**（1）本地准备生成密钥/证书、应用数据库模式并写入必要的
  种子行；（2）Caddy（`admin off`，仅 `protocols h1 h2`）和 Headscale 启动，公开的
  `hs.<domain>` 端点可达；（3）控制节点通过其主机 Overlay 客户端以 `infrastructure`
  设备身份加入 Overlay，Headscale 分配其地址，控制面采纳该地址；（4）控制面启动并使用
  已采纳地址、DNS 规则和模板进行渲染；当 `features.egress=true` 时，出口阶段从
  `pending` 开始，启动时不要求 `egress.metrics_url`、pin 和 SOCKS 端点——配置省略出口
  出站/SOCKS 端点，携带 `egress_available:false`，且不含出口更新策略（仅 Overlay、
  ETag 稳定），控制面健康状态显示出口为 pending，且不运行任何采集器轮询；（5）签发首个
  引导包（创建 → 签名 → 密封 → 行 + 密封记录 → 持久提交，之后才返回定位符/引导包）；
  （6）出口节点的 `overlay-client` 加入并获得其由 Headscale 采纳的地址；`egress-proxy`
  与 `egress-ctl` 在同一个 Compose 项目中启动（两个服务、主机网络、不同 UID、共享
  `/run/ownmesh/egress`），`egress-ctl` 生成 TLS 密钥/证书并调用
  `POST /internal/v1/egress/register`（一次性加入令牌加来自 `meshctl egress join` 的
  服务身份），上报其采纳的地址、TLS SPKI pin/证书、指标端口和节点 ID。控制面验证该地址
  属于出口 Headscale 节点并匹配预期传输方式，原子存储端点/pin，设置
  `egress.phase=active`，递增 `subscription_rev`，失效已渲染配置，并启动采集。注册失败
  时阶段保持 `pending` 并安全重试；绝不编造占位 URL 或地址。任何步骤都不依赖稍后才
  获知的 Overlay 地址。
- **单机与拆分身份。** 单机模式下服务器主机恰好只有一个 Overlay 身份：`control`
  基础设施设备。两个出口服务同机部署，且不加入第二个 Overlay 身份：SOCKS/中继
  （`egress-proxy`）和指标（`egress-ctl`）绑定同一个已采纳的 Overlay 地址，而 Hysteria 2
   （`egress-proxy`）绑定独立的公网/通配 UDP 监听器，默认 `0.0.0.0:443/udp`（一个
  Overlay 身份不等于一个监听地址）。拆分部署为控制节点和出口节点分配各自独立的
  `infrastructure` 设备及不同采纳地址。拆分部署的全新启动在控制节点上遵循相同顺序，
  出口保持 pending，随后出口节点加入并注册；状态（包括 `egress.phase=active` 和
  端点/pin）在重启后保留。
- **Headscale 权威寻址。** OwnMesh 绝不预分配 Overlay 地址，也不存在
  `overlay.control_address`、`overlay.egress_address` 或设备 `address_index`。
  Headscale 从配置的前缀中分配节点 IPv4/IPv6；每次注册后，控制面采纳精确地址，验证其
  位于已配置前缀内且唯一，隔离冲突（发生冲突的节点会被标记，且在解决前不具备授权或
  配置渲染资格），存储结果，并据此渲染 DNS 规则、端点和模板。支持的前缀：IPv4
  `overlay.ipv4_cidr` 必须包含于 `100.64.0.0/10`（默认 `100.64.0.0/16`，允许
  /16–/24）；IPv6 `overlay.ipv6_cidr` 必须是 `fd7a:115c:a1e0::/48` 内的 /48–/64
  （诸如 `fd00:64::/48` 的任意 ULA 前缀在配置校验时即被拒绝）。`/devices` 仅显示已
  采纳的地址。
- **两阶段订阅。** 加入配置（`phase=join`）是最小的 sing-box 配置，包含一个
  `tailscale` 端点（`control_url = headscale_url`、一次性 `auth_key`、持久化
  `state_directory`）以及一个无路由的引导 TUN 入站，使用仅链路本地地址（IPv4 链路
  本地 `169.254.0.0/16`，无全局/Overlay 路由）。校验按阶段区分：加入配置的仅链路地址
  不得与 Overlay/受管/出口/局域网网段重叠，且不携带默认路由；最终配置
  （`phase=final`）必须在 TUN/接口配置中使用 Headscale 采纳的 IPv4/IPv6 地址（要求
  位于已配置的受支持 Overlay 前缀内，并与清单/状态中的采纳地址一致），并包含完整的
  Overlay/出口路由和 TLS pin；它保持相同的 `state_directory` 和节点身份，且不使用新的
  成员密钥。出口处于 pending 时，最终配置省略出口出站/SOCKS 端点，携带
  `egress_available:false` 及任何出口更新策略（ETag 稳定）；出口变为 active 后，
  `subscription_rev` 的递增使缓存失效，配置获得出口出站，客户端刷新/重连。原生主机使用
  `tailscale.system_interface=true`。`proxy_only` 设备一次性收到最终订阅；已有节点直接
  获取最终配置。
- **紧凑引导定位符与公开查询。** 二维码/深链仅携带
  `ownmesh://join/v1?s=<percent-encoded canonical portal_origin>&b=<bootstrap_id>&f=<full 64-lowercase-hex fingerprint>`
  （查询参数严格按顺序为 `s,b,f`，路径严格为 `/v1`，ASCII 不超过 512 字节，规范百分号
  编码，`b` 为 32 位小写十六进制，`f` 为覆盖含 `signature` 的完整已签名引导包的完整
  `OwnMesh bootstrap v1` 指纹，见 04 §3.3）。单个 Q/H 级二维码必须容纳该定位符；它绝不
  包含引导包、订阅令牌、成员密钥或其他凭证，且仅为 `enroll` 生成二维码。完整引导包
  JSON 是手动回退方案（粘贴或文件导入 ≤8 KiB），所有路径下的完整已签名引导包 JSON 均
  ≤8 KiB。客户端校验定位符，显示目标门户主机和指纹摘要，并在发起任何网络请求前要求
  显式执行"获取引导包"操作；随后仅在受保护的物理网络套接字上获取
  `GET <s>/api/v1/bootstrap/<b>`，不带请求体/Cookie/令牌，禁用重定向/代理，验证模式、
  使用包含的 `active`/`retiring` 密钥验证签名、`bundle.portal_origin == s`、
  `bootstrap_id == b`、重算的完整指纹 == `f`、有效期及 ≤8 KiB，只有全部通过后才显示
  完整确认界面（04 §4.3）；信任仅在显式确认后存储。已注册设备重新引导具有破坏性，且在
  完整存储新状态前保留旧信任。公开查询仅存在于 `mesh.<domain>`（Caddy 白名单精确匹配
  `GET /api/v1/bootstrap/<32 lowercase hex>`，绝不开放 admin/internal/hs/ops/egress），
  不接受认证/Cookie/CORS，返回 `Cache-Control: no-store` 且无 ETag，并且仅在
  `status='issued'` ∧ `erased_at IS NULL` ∧ `expires_at > now` ∧ 设备状态在
  `{pending, active}` 时返回完整已签名引导包 JSON（禁用中的设备统一返回 404；密封 blob
  可保留至过期，而重置注册/撤销/恢复核对会擦除它），返回前解密已存储的密封记录并验证
  `bundle_sha256` 和字节长度，然后原样返回已存储字节，绝不消费，对其他所有状态统一返回
  404；按来源 IP 限流，其路径/ID 在日志和 `problem.instance` 中脱敏。手动粘贴/导入
  JSON 绝不发起网络获取，且拒绝旧式内嵌于引导包的深链。
- **已签发引导包的密封存储。** `bootstrap_bundles` 在创建引导包行的同一个
  `BEGIN IMMEDIATE` 事务中，在引导包展示或其定位符返回之前，将完整已签发引导包密封为
  不可变存储：`bundle_ciphertext BLOB`（精确规范化已签名字节的 AES-256-GCM 密文）、
  `bundle_nonce BLOB(12)`、`bundle_aead='aes-256-gcm'`、`bundle_key_epoch`（实例主密钥
  epoch）、`bundle_sha256 BLOB(32)`（明文规范化已签名字节的 SHA-256）、
  `bundle_bytes INTEGER NOT NULL`（≤8192）以及 `erased_at TEXT NULL`。已签名的规范化
  字节只存储一次，绝不重新生成。密钥/AAD：存储密钥 =
  HKDF-SHA256(ikm = 来自只读 `master.key` 的实例主密钥，salt = UTF8
  `"OwnMesh bootstrap-store v1"`，info = `UTF8(instance_id || "\n" || bootstrap_id)`，
  长度 32)，96 位 CSPRNG nonce，AAD = UTF8(`"OwnMesh bootstrap-store v1\n" ||
  instance_id || "\n" || bootstrap_id || "\n" || device_id || "\n" || purpose || "\n" ||
  expires_at || "\n" || bundle_sha256_hex`)；不需要额外的密钥文件。签发顺序：创建
  引导包 → 签名 → 密封 → 插入行 + 密封记录 → 持久提交 → 之后才返回引导包/定位符；
  状态为 `issued` 的行必须始终有有效的密封 blob（`erased_at IS NULL`）。读取时使用当前
  主密钥 epoch 解密，验证 `bundle_sha256` 和字节长度，并原样返回已存储字节（相同的签名/
  指纹）；普通 `/sub` 查找仍只使用摘要。擦除在首次 `/sub` 消费、替代（新引导包/令牌
  重置/注册重置）、过期清理任务、撤销/重置注册以及恢复隔离核对时，原子地将
  `erased_at = now`、将密文置 NULL，仅保留审计元数据；禁用不会擦除（禁用期间读取返回
  统一 404，blob 可保留至过期）。擦除后读取一律返回统一 404。轮换实例主密钥会改变
  `bundle_key_epoch`，并在同一轮换事务中取代/擦除旧 epoch 的所有未结已签发 blob
  （已签发引导包存活 ≤15 分钟；设备会收到新引导包）；引导包已签发期间轮换授权密钥
  不会改变已存储字节或指纹。备份包含密封 blob 和主密钥；恢复进入隔离，
  `meshctl restore --quarantine` 在新的主密钥 epoch 下擦除所有恢复出的已签发引导包
  blob，强制重新签发注册引导包。测试覆盖：签发 → 关闭控制台 → 查询 → 重启服务 →
  以相同字节/指纹查询，`reauth`/`proxy_only` 引导包，签发期间轮换授权，主密钥轮换
  擦除，消费/过期/替代/撤销/重置/恢复擦除均返回统一 404，密文/AAD 篡改按 fail closed
  处理，真实 Caddy 路由，以及 8 KiB 边界。
- **引导包生命周期。** `bootstrap_bundles` 记录 `bootstrap_id`（恰好 32 位小写十六进制
  字符）、`device_id`、`purpose`（`enroll` 为 Overlay 节点携带一次性 `membership_key`，
  或用于 `proxy_only`；`reauth` 不含 `membership_key`，为已注册设备替换令牌）、签发/
  过期时间、消费情况和状态。针对待注册设备的首次 `GET /sub/{token}` 要求
  `X-OwnMesh-Bootstrap: <bootstrap_id>`，并原子地将引导包从 issued 转为 consumed，
  擦除密封 blob（`erased_at`、密文 NULL、仅保留审计元数据），并返回加入配置；公开查询
  不会消费或激活引导包，消费后再次使用该引导包 ID 返回 `409 bootstrap_consumed`。
  消费后，阶段刷新仅凭持久化令牌授权。已过期或未使用的引导包校验失败（公开查询统一
  404）。`rotate-token` 撤销旧令牌并返回 `reauth` 引导包；`rotate-credential` 仅返回
  元数据（`{credential_epoch, subscription_rev}`），绝不返回引导包或令牌；`disable`
  保留 Headscale 节点、令牌和密钥，禁用期间 `/sub` 返回 404，撤销会话，并拒绝出口/
  主机访问；已签发的密封引导包 blob 可保留至过期，同时公开查询返回统一 404，而
  reset-enrollment 会擦除它们。`enable` 明确分支：`proxy_only` 可在没有 Headscale
  节点的情况下从 `disabled` 启用，并恢复 active 令牌/凭证/密钥；具有有效现有 Headscale
  节点和地址的 Overlay 设备允许启用；两者都会恢复 `active`，且客户端需要新的 `reauth`
  引导包，因为它们在收到 404 后已停止轮询。Headscale 节点/地址无效或已被移除的 Overlay
  设备会得到 `409 device_state_invalid` 及 `recovery:"reset-enrollment"`；UI 绝不提供
  不可能执行的 `enroll`。Fresh 操作 `reset-enrollment`（仅可从 `disabled` 执行，绝不
  可从 `revoked` 执行）在一个事务中撤销令牌/凭证/密钥/证书/授权/会话，并排队节点删除/
  出口踢出/主机撤销，清除已固定的地址，设置 `status='pending'`（相同设备 ID/名称，审计
  记录 `reset-enrollment`），并仅返回元数据；随后运维人员/UI 从 `pending` 调用 `enroll`
  获取新的一次性引导包。
- **双角色设备。** 来源资格适用于任何处于活动状态且 `kind ∈ {client, target}` 的设备；
  目标资格要求存在活动 `targets` 行且 `kind ∈ {client, target}`。`infrastructure` 和
  `proxy_only` 永远不能作为来源或目标。`enroll-target` 和 `rotate-host-key` 对处于活动
  状态的 `client` 或 `target` 设备允许使用。受管桌面端使用 `kind:"target"`（引导包包含
  主机密钥对象），并在激活后保持来源资格；迁移保留来源能力。
- **订阅令牌与缓存。** 令牌为 256 位随机值，仅以原始 32 字节 SHA-256 摘要存储，并绑定
  到单个设备。未知、已撤销、已禁用或已过期的令牌均返回相同的统一 `404`；令牌轮换返回
  `reauth` 引导包并立即撤销旧令牌（除 reauth 流程外没有重叠窗口）。渲染配置按
  `(device_id, profile_kind, phase, platform, template_version, policy_version,
  egress_pref, credential_epoch, pin_set, subscription_rev, adopted_address_rev)` 缓存，
  并带有强 `ETag`。
- **按主体签名清单。** 签名文档携带 `revision`（内容修订号）和 `sequence`（按主体的
  签发计数器，每次签发或过期刷新时更新）；`ETag` 为 `"rev-<revision>-seq-<sequence>"`。
  传输格式为 JSON 对象信封 `{payload: <JSON object>, signatures: [{kid, signature}, ...]}`
  ——`payload` 绝不是 base64 字符串；每个签名均为 Ed25519，签名对象为
  `ASCII("OwnMesh inventory v1\n") || RFC8785(payload_object)`，无尾随换行，kid 为小写
  `[a-z0-9_-]{1,32}`，签名/密钥使用无填充 base64url，拒绝未知字段和重复 kid。负载中的
  `authority_keys` 携带经签名的权威密钥元数据
  `{kid, purpose:"target-authority", public_key, not_before, not_after, status}`，其中
  `status ∈ {active, next, retiring, verify_only, retired}`；主机策略/密码票据密钥对象
  保持 `{kid, purpose, public_key, not_before, not_after}`，不含签名者状态字段。客户端
  依据其**预先存在的信任状态**进行验证（至少一个有效签名来自在此文档之前已处于
  `active`/`retiring`——或由 `next` 提升——的密钥）；信封中的 `signatures` 仅是见证
  载体，绝不推导或扩展信任，因此来自已退役/仅验证/未授权密钥的额外签名无论有效与否均
  被忽略。只有验证通过后才应用已签名的密钥状态转换：由预先存在的合格签名者（持久化
  客户端状态中的 `active` 或 `retiring`）认证的负载，可以直接引入此前未见过的 `kid`
  为 `active`、`retiring`、`verify_only` 或 `next`（或记录一个未见过的 `retired` 墓碑）；
  这是针对错过了 `next` 公告/提升的离线客户端的经认证追赶，信任仅来自预先存在的合格
  签名者，绝不来自信封见证或不受信任的负载。对于任何已见过的 `kid`，仅允许向前转换
  （`next→active`、`active→retiring`、`active|retiring→verify_only`、任意→`retired`）；
  初始引导包播种 `active`/`retiring`/可选的 `next`。`verify_only|retired→active|next|retiring`
  一律拒绝，`verify_only` 和 `retired` 永久保留为墓碑（包括其公钥绑定），新 `kid` 不得
  复用已墓碑化的 `kid` 或更改既有密钥材料/用途；已有 kid 的密钥变更、状态非单调，或在
  没有已签名转换的情况下移除仍有效的 active 签名者，均被判定为自相矛盾（equivocation）
  并按 fail closed 处理。仅由见证或没有任何预先存在合格签名者验证的负载中，将未知 kid
  列为 `active`/`retiring` 不被接受；`next` 在激活前不能签署清单，`verify_only` 仅验证
  未过期证书。内容摘要为
  `SHA-256(RFC8785(payload_object minus {sequence, issued_at, expires}))`（包含 `v`、
  `revision`、`subject_device_id`、`targets`、`revoked_targets`、`authority_keys`、
  `host_policy_keys`、`password_ticket_keys`），在 02 §4.6 / 04 §3.3 中统一定义，因此
  同一 revision 下仅过期的刷新会保留摘要；相同 revision 但摘要不同则拒绝。已知轮换向量
  冻结在 `contracts/protocol/vectors/` 中。服务端仅在剩余有效期超过 60 秒且
  `revision == inventory_rev` 时复用缓存。最后 60 秒内首次请求会触发新序号签发，
  内容未变时摘要保持不变。对主体 A 的签发或续签绝不会使主体 B 失效或
  重新签名，也不会发出全局 `invalidate`。`inventory_rev` 仅在内容变化（目标、授权、
  证书、撤销、可用性、密钥集合）时递增，并触发 SSE `invalidate`。客户端持久化按主体
  已接受的最高 `sequence`、`revision` 和内容摘要，且仅在相关授权、目标或密钥内容变化时
  更新会话。在目标授权重叠期（≥30 天）内，**每一个** `active` 和**每一个** `retiring`
  授权密钥都必须签署清单信封（强制双签/多签；重叠期内签发始终双签），从而使仅固定了旧
  `retiring` 密钥的客户端也能验证并从已签名负载中获知 active 后继密钥。引导包的
  `authority_keys` 播种 `active`/`retiring`（可选 `next`），其签名必须能在已包含的
  `active`/`retiring` 密钥下验证，而转换为 `verify_only` 的密钥仅可用于验证其签署的
  未过期证书（证书有效期 ≤180 天）；`retired` 密钥是终态，永不再接受，`verify_only`
  和 `retired` 密钥均不得重新提升。详细内容由 `02-control-plane-data-api.md` §4.6、
  `04-security-trust-model.md` §3.3 和 ADR-0011 定义。轮换向量覆盖：初始签发、仅过期
  刷新、重叠、提升、退役、附加的已退役签名被忽略、签名被剥离、禁止的
  `verify_only`→`active`、强制所有 active 加 retiring 签名，以及经认证的追赶（仅知 K0
  的客户端错过 K1 公告，在重叠期内返回，接受 K1 为 active 及其重签发的证书，随后在
  K0 转为 `verify_only`/`retired` 后拒绝仅 K0 签名清单，拒绝由见证或没有预先存在合格
  签名者引入的 K1，且绝不复活 `verify_only`/`retired` kid）。
- **派生凭证。** 代理凭证基于实例主密钥并结合 epoch 元数据派生，使用
  `04-security-trust-model.md` §3.3 中唯一的规范 HKDF 构造（salt `SHA-256("OwnMesh hkdf v1")`，
  L=32）。数据库存储 epoch/算法元数据，绝不存储明文凭证。轮换 epoch 会在下一次出口
  认证请求时使旧凭证失效；出口绝不缓存肯定授权结果。
- **信任文档。** 注册材料、签名负载和信任文档格式由 `contracts/` 维护，并由
  `04-security-trust-model.md` 引用；清单、主机策略和桌面密码票据响应均为统一的 JSON
  对象信封 `{payload: <JSON object>, signatures:[{kid, signature}]}`，签名对象为
  `ASCII(prefix) || RFC8785(payload_object)`，前缀分别为 `OwnMesh inventory v1\n`、
  `OwnMesh host policy v1\n` 和 `OwnMesh desktop password v1\n`。主机策略负载对象不含
  `kid` 字段（kid 位于信封签名中），并使用不含签名者状态的密钥对象；密码票据授权响应为
  `{ticket: {payload: {v:1, source_id, target_id, challenge, expires, issued_at},
  signatures:[{kid, signature}]}, expires_at}`。主机接受规则和持久化主机密钥固定见
  §4.3；主机策略和密码票据信封在重叠期内包含 active 密钥及所有 retiring 密钥，主机
  原子地持久化固定密钥绑定和状态，而授权仅存于内存。客户端和主机在每次远程/文件启动或
  通道建立前验证已签名清单、目标证书和主机策略。恢复的控制数据库进入隔离，并强制重新
  注册/重新授权，而不是静默恢复运行（`04`、`10`）。

### 4.2 管理员认证

- **密码登录：** Argon2id 验证器保存在可写密钥文件中（旧版 scrypt
  `salt_hex:hash_hex` 可被接受，并在登录时原子地重新哈希；写入失败按 fail closed
  返回 `verifier_upgrade_failed`）。只要 TOTP 种子文件存在，就必须使用 TOTP。失败尝试
  使用按来源和账号键控的持久化滑动窗口限流器。
- **Fresh 授权：** `Fresh` 指通过密码+TOTP 建立的会话，且满足 `fresh_until > now`
  （默认 300 秒，可配置 60–900 秒）。仅凭可信设备的会话永远不是 Fresh。敏感操作——
  设备创建/注册/禁用/启用/重置注册/撤销/轮换令牌/轮换凭证/注册目标/轮换主机密钥、
  访问规则写入、可信密钥注册/撤销，以及签名/密钥管理 API——依据
  `02-control-plane-data-api.md` 和 `04-security-trust-model.md` 中权威的操作级授权表
  要求 Fresh，否则返回 `403 fresh_login_required`。普通写入（复查、改名、偏好设置、
  会话撤销）不要求 Fresh。`POST /api/v1/session/step-up`（密码加可选 TOTP，与登录同样
  限流，要求已有会话，保留会话 ID/Cookie）用于延长 `fresh_until`；UI 打开 step-up
  对话框，保留草稿并在成功后重试一次（`07-ux-and-interaction.md`；移动端交互见
  `09-mobile-harmony-android.md` §2.4）。step-up 绝不会因凭证错误或限流返回 `401`：
  在会话有效的情况下，密码/TOTP 错误（包括重放 TOTP）→ `403 step_up_failed`
  （通用错误、不泄露判定信息，计入登录限流预算）；触发限流 → `429 rate_limited`；
  只有确实无效/过期的会话 → `401 session_invalid` 并全局登出。客户端按端点和稳定
  错误码分派：step-up 错误留在对话框内联显示，保留会话、CSRF 依据和草稿；任何端点
  返回的 `401 session_invalid` 都会使会话过期并跳转到登录页。
- **可信设备登录：** 浏览器/桌面端/移动端生成不可导出的 P-256 密钥（WebCrypto 在
  IndexedDB 中的不可提取密钥；HarmonyOS 使用 HUKS；Android 使用 Android Keystore）。
  注册只能在已认证的 Fresh 会话内通过一次全新的 challenge 完成；登录使用 90 秒服务端
  nonce 以及 `04-security-trust-model.md` §3.3 /
  `contracts/protocol/vectors/pairing-message.json` 中精确的域分隔字节：基础串
  `OwnMesh v1\n{origin}\n{purpose}\n{device_id}\n{nonce}`，对 `register`（可选 SSH
  密钥行）和 `desktop-password`（`\n{target_id}\n{challenge}`）追加用途专用后缀，且
  无尾随换行。
- **会话：** 不透明的 256 位会话 Cookie（`HttpOnly`、`Secure`、`SameSite=Strict`），
  服务端以 SHA-256 摘要存储，并包含来源绑定、CSRF 令牌、创建/最近使用/过期时间戳。
  服务端登出和密钥移除会撤销所有相关会话；`verifier_rev` 变化会撤销通过密码建立的
  会话。
- 在没有 TLS 的情况下（仅限开发），Cookie 不标记为 Secure；生产环境启动时拒绝以不安全
  模式运行，除非显式设置了本地开发标志。

### 4.3 访问授权与主机策略

1. 所有者为 `(source, target)` 编辑规则，`remote ∈ {deny, view, control}`，
   `files ∈ {deny, read, write}`，且仅当 `remote=control` 时允许 `clipboard`。
   `source` 必须是活动设备且 `kind ∈ {client, target}`；`target` 要求存在活动
   `targets` 行且 `kind ∈ {client, target}`。基础设施设备和仅代理设备永远不能作为来源
   或目标。
2. 控制面将规则存储在 SQLite 中，并持久记录审计事件。
3. 安全决策使用来自 `GET /api/v1/inventory` 的按主体签名清单（会话认证，仅 Overlay 的
   管理虚拟主机）：目标记录、授权、撤销，以及由目标授权密钥签署且携带签名者
   `status` 的授权密钥集合。`/devices` 仅是展示/读模型。签名信封为
   `{payload: <JSON object>, signatures:[{kid, signature}, ...]}`，精确的签名字节和
   密钥对象规则见 §4.1/`02` §4.6/`04` §3.3；验证使用客户端预先存在的信任状态，并忽略
   额外的见证签名。由预先存在的合格签名者（持久化状态中的 `active`/`retiring`）认证
   的负载，可按 §4.1 的经认证追赶引入未见过的后继 `kid`；对已见过的 kid，仅适用向前
   转换和永久墓碑。负载携带 `revision` 和按主体 `sequence`，`ETag
   "rev-<revision>-seq-<sequence>"`，在重叠期内**每个** active 和**每个** retiring
   目标授权密钥都必须签名。客户端持久化已接受的按主体最高 `sequence`、`revision` 和
   内容摘要（定义中排除 `sequence`/时间戳，以便过期刷新保持摘要不变），拒绝回滚，拒绝
  相同 revision 但摘要不同的文档，仅当摘要匹配时才接受 revision 未变但 sequence 更高的
   文档，仅在未过期且修订仍为当前值时复用已验证的缓存，并在 SSE `invalidate`
   或清单刷新间隔（15 秒）时重新获取。对某一主体的签发绝不会使其他主体失效；权限在下次
   已验证的刷新时生效，活动会话会比较捕获的授权/目标快照，并且仅在相关降级、移除、
   证书或身份变化时断开连接。
4. 主机授权是一份可续期、有界的**策略租约**。主机代理每 15 秒（最长 30 秒）通过仅
   Overlay 的 `internal.<domain>` 虚拟主机轮询
   `GET https://internal.<domain>/internal/v1/host-policy?nonce=<32 hex>`（目标认证：
   来源 Overlay 地址属于活动 `targets` 行；刚刚被禁用/撤销的目标在 `02`/`04` 定义的
   有界排空窗口内保留目标认证；不使用主机令牌）。响应是 `OwnMesh host policy v1`
   JSON 对象信封：负载对象为
   `{v, target_id, target, nonce, issued_at, expires_at, policy_revision, peers, grants,
   host_policy_keys, password_ticket_keys}`，**不含 `kid` 字段**（kid 位于信封签名中），
   签名对象为 `ASCII("OwnMesh host policy v1\n") || RFC8785(payload_object)`；这些数组中
   的密钥对象不含签名者状态字段。响应必须满足
   `0 < expires_at − issued_at <= host_policy_ttl_s <= 300 s`（默认 120 秒）且 nonce
   匹配。**单一主机接受规则：** 信封是 JSON 对象
   `{payload:<object>, signatures:[{kid,signature}]}`；主机依据其持久化、预先存在的固定
   主机策略密钥集合验证至少一个有效签名（密钥绑定已固定，验证时处于当前/未退役状态）。
   来自未知/未固定 `kid` 的见证签名被忽略（既不被接受为认证，也不视为格式错误）；签名
   编码格式错误、重复 `kid`、未知的信封/负载字段、未知 `kid` 但签名可解析却不验证通过、
   无效密钥对象，或负载与 pin 不匹配，均按 fail closed 处理。服务端签发不变量：active
   主机策略密钥必须签署每个响应，在重叠期内 active 密钥和**所有** retiring 密钥都必须
   签名（双签/多签）；主机策略密钥对象不带状态，因此主机不在本地区分 active 与旧密钥。
   密钥重叠期内，主机用任何已持久固定的密钥验证，并从验证通过的负载中学习新公告的密钥。
   **持久化主机密钥固定：** 受保护的持久状态文件保存策略密钥 pin：Linux
   `/var/lib/ownmesh/host-agent/policy-keys.json`（`root`/服务 UID，`0600`，目录
   `0700`）；Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json`（ACL 仅限
   host-agent 服务身份/SYSTEM 和管理员）。内容：模式版本、不可变的已固定主机策略和密码
   票据密钥绑定（`kid`、`purpose`、`public_key`、`not_before`、`not_after`）、状态/
   退役/墓碑记录（已移除/退役的 kid 保留为墓碑），以及最后验证的 `policy_revision`（仅
   展示）。该文件是受操作系统 ACL 保护的本地状态（并非私钥材料），采用临时文件+fsync+
   原子重命名并配合目录 fsync 写入。安装配置仅在不存在持久化状态时提供初始 pin：启动时
   加载持久化密钥状态；状态缺失但存在安装配置时，仅当文件确实不存在（首次启动）才使用
   初始 pin；文件损坏按 fail closed 处理并要求重新注册。从已验证负载学习密钥/更新 pin
   后，须先原子持久化状态，再应用新授权；一旦存在持久化状态，重启绝不回退到陈旧的安装
   pin。授权、对端列表和租约截止时间仅存于内存：任何重启后，代理都会使用持久化 pin 获取
   携带新 nonce 的主机策略响应，并在验证到新租约前拒绝所有 SSH（不复用陈旧授权）。
   持久化 pin 在代理升级后保留；主机密钥指纹/目标固定相互独立且保持不变；备份辅助程序
   将主机 pin 状态视为节点本地配置（服务器备份不需要；若丢失可重新注册）。每次获取都会
   在包含挂起时间的单调时钟上记录 `fetch_start`（`CLOCK_BOOTTIME`；Windows
   `GetTickCount64`，包含睡眠/休眠），租约截止时间为
   `fetch_start + (expires_at − issued_at)`，绝不是 `now_at_receipt + TTL`，也绝不是
   墙上时钟 `expires_at`；本地时钟偏差不会延长租约，墙上时钟跳变被忽略。单调截止时间
   约束新的认证及所有活动通道/中继：代理在每次验证通过的响应上刷新，但不改写授权，也不
   假装授权发生变化；`policy_revision` 变化会立即触发通道授权检查。检测到时钟跳变、
   从挂起恢复或刷新失败时，代理立即评估截止时间；若已过期，所有 OwnMesh SSH 会话/通道/
   中继在任何后续 I/O 之前关闭，并拒绝新的认证。没有包含挂起时间的单调时钟的平台在恢复
   时关闭所有通道，并要求成功刷新后才接受 I/O。被禁用/撤销的目标在可达期间会收到已签名
   的空授权策略，否则租约自然过期。主机代理绝不维护 SSH 密钥文件；原始 VNC 保持仅回环，
   由 RFB 守卫执行策略。测试覆盖：仅持有旧密钥的主机在重叠期内恢复并学习新密钥；旧签名
   密钥停止后，在持久化 pin 下进行完整进程/操作系统重启，获得新租约、无需新引导包且无
   陈旧授权；状态文件缺失但安装 pin 陈旧时按 fail closed 处理；状态损坏按 fail closed
   处理；未知见证签名被忽略；畸形签名/重复 kid 被拒绝；退役后仍固定于旧密钥的负载被
   拒绝；以及 Windows 和 Linux 两条路径/原子写入行为。
5. 桌面密码轮换票据由**独立的**密码票据密钥签名（绝不用主机策略密钥），并绑定不可变的
   `source_id`/`target_id`，默认有效期 45 秒，最长 120 秒。授权响应为
   `{ticket: {payload: {v:1, source_id, target_id, challenge, expires, issued_at},
   signatures:[{kid, signature}]}, expires_at}`，其中每个签名均为 Ed25519，签名对象为
   `ASCII("OwnMesh desktop password v1\n") || RFC8785(ticket.payload)`。密码票据使用相同
   的主机接受规则：至少一个有效签名来自持久化、预先存在的固定密码票据密钥；未知/未固定
   的见证签名被忽略；畸形/重复/未知字段按 fail closed 处理。控制面必须包含 active 密码
   票据密钥及重叠期内**所有** retiring 密码票据密钥；主机用任何已持久固定的密码票据密钥
   验证，并从验证通过的双签/多签主机策略中学习新密钥。重放/单次使用规则保持不变。轮换
   通过主机代理固定的密码轮换 exec 通道执行。
6. 目标证书是对不可变字段 `{v:1, target_id, addresses, transport,
   ssh_host_fingerprint, not_before, not_after, revision, certificate_id}` 的 Ed25519
   签名描述符；显示名称不参与签名。`revision` 是 ≤2^53−1 的正整数，按目标单调递增，
   每次签发/重签发时递增；`certificate_id` 是随机 128 位标识符，编码为 32 位小写十六
   进制字符，从不用于排序。客户端仅当 `revision` 严格高于该目标上次接受的 revision（或
   同一文档被重放）时才接受证书，绝不比较随机 ID，并依据引导包/预先存在的信任状态中的
   可信目标授权密钥验证证书和已签名清单（保留 `active`、`retiring` 和 `verify_only`
   密钥用于证书验证；`next` 密钥尚不是证书签名者）。仅知 K0 的离线客户端会接受由 K0
   （及所有 active/retiring 密钥）签名的重叠负载，该负载引入 active 后继 K1，并验证 K1
   重签发的证书；在 K0 转为 `verify_only`/`retired` 之后，仅 K0 签名的清单被拒绝。
   `transport` 保持为 `exchange` 或 `linux-ssh`；两者都表示"连接到 Overlay `:22380` 上
   的主机代理"。仅当每个签名字段都与其存储的 `targets` 行一致时，控制面才能签发证书。
   退役旧授权密钥前，所有 active 目标证书都要在新授权下重签发；密钥按
   `active → retiring → verify_only` 转换，`verify_only` 仅用于其签署的未过期证书（最长
   180 天），而 `retired` 密钥是终态，永不再接受。`verify_only` 和 `retired` 密钥均不得
   重新提升为签名者，也不得用于新的清单信任。引导包仅在初始注册、重新注册、恢复或超出
   轮换支持窗口后需要。

### 4.4 流量采集

```mermaid
flowchart LR
    subgraph Egress["出口节点（active，每 2 秒）"]
        PROXY["egress-proxy（UID 10002）<br/>HY2 + GOST SOCKS5<br/>无控制令牌"]
        CTL["egress-ctl（UID 10003）<br/>计数 + 流量/指标/健康/TLS"]
        C1["cgroup / 接口计数器"] --> RING["egress-ctl 中的 8 样本内存环形缓冲"]
        PROXY -->|"以 proxy-owned secret 轮询回环统计 API 127.0.0.1:21090/21091（可选 proxy-stats.sock 仅辅助/诊断）"| RING
    end
    RING -->|"Overlay :9100 上的 HTTPS GET /traffic（固定 SPKI + egress.metrics_token）"| COL["流量采集任务（仅当 egress.phase=active）"]
    COL -->|"校验、规范化、按时间戳去重"| BUF["单 SQLite 写入器批次"]
    BUF --> DB[("控制 SQLite：traffic_samples + 最新快照")]
    DB --> Q["查询服务（5m/24h/7d/30d、设备流量）"]
    Q --> SSE["SSE 中心 / 条件 GET"]
    SSE --> CLIENTS["Web、桌面、移动端"]
```

- 当 `egress.phase=active` 时，`egress-ctl` 每 2 秒通过以 proxy-owned secret 轮询仅回环
  统计 API `127.0.0.1:21090`（HY2 trafficStats）和 `127.0.0.1:21091`（GOST API/metrics）
  从 `egress-proxy` 采集计数器（可选 `proxy-stats.sock` 仅辅助/诊断，非唯一统计来源），
  并执行自身的 cgroup/接口探测；Hysteria 2 计数器按已认证设备归属，GOST
  SOCKS5 计数器按经清单解析的 Overlay 客户端地址归属。未知地址仅汇总到总计中。出口处于
  `pending` 时不运行任何采集器轮询；出口降级会将流量标记为过期。
- 采样存储原始增量、经过时间和新增的 `covered_ms`；每个有效增量都会将 `elapsed_ms`
  计入其宽度分桶。代数/时钟变化或计数器回退会产生缺口（`null` 速率），绝不产生零值。
  仅当 `covered_ms >= min_bucket_coverage × width × 1000`（配置默认 0.90，范围
  0.50–1.00）时才返回分桶点；否则该点为 `null`。总计仍为精确观测字节数，缺口在聚合后
  仍表现为缺失分桶。
- 单写入器批次在一个事务中插入原始（2 秒）、1 分钟和 1 小时分桶，并更新最新快照。
  保留策略：2 秒分桶 15 分钟，1 分钟分桶 25 小时，1 小时分桶 31 天；可在渲染的控制面
  配置 `control.toml` 中配置（由运维的 `deployment.toml` 生成，见
  `10-deployment-and-operations.md`）。
- 配额周期使用 vnStat 的公网接口计数器（可配置接口、周期起始日、配额字节数）。UI 明确
  显示数据来源和统计窗口。
- SSE 连接（`/api/v1/traffic/stream`）按采样节奏发出 `traffic` 事件，对清单/访问内容
  变化（`inventory_rev`）发出 `invalidate` 事件，当 `Last-Event-ID` 早于缓冲区时发出
  `reset`；每个连接在每个 tick 重新校验会话，并在登出或过期时关闭。中心限制连接数
  （`traffic.max_streams=12`，每个会话一个），使用深度为 4 的每流队列，每 15 秒发送心跳，
  并断开队列溢出的慢消费者（绝不静默丢弃事件）。客户端带退避重连，携带
  `Last-Event-ID`，并在收到 `reset` 时重新获取历史数据。
- 出口流量快照通过 HTTPS 从出口节点实际 Overlay 地址上的
  `egress.metrics_url = https://<egress-adopted-overlay-address>:9100/traffic` 获取，使用
  经认证的出口注册（`POST /internal/v1/egress/register`）期间学到的固定 SPKI 以及独立的
  `egress.metrics_token`（`/metrics` Prometheus 与 `/healthz` 存活检查复用同一监听器）；令牌/pin 缺失或不匹配按 fail closed 处理，将流量标记为过期，
  并在健康状态中设置 `egress.phase=degraded`，同时最后注册的端点/pin/出站仍保留在配置中
  （已注册但故障；认证按 fail closed 处理）。

### 4.5 远程桌面与文件路径

- 客户端通过 Overlay 连接到受管主机 `services/host-agent`，地址为主机由 Headscale 分配
  的 `:22380`（仅公钥认证）。目标证书和已签名的主机策略是地址、传输方式和主机密钥的唯一
  来源；客户端在打开传输前验证已签名清单、目标证书和 SSH 主机密钥。主机代理仅当客户端的
  P-256 设备密钥出现在当前已验证的策略租约中时才接受它。
- 内嵌 SSH 服务器仅实现白名单请求：SFTP 子系统 `sftp`、RFB 中继子系统
  `ownmesh-rfb`、主机自有的传输子系统 `ownmesh-transfer`，以及固定的 exec 请求
  `file-op`、剪贴板和密码轮换。通用 `direct-tcpip`、`shell`、任意 exec、代理/X11 转发
  以及远程/Unix 转发均不实现。每个通道都归已认证的 SSH 主体所有并由代理跟踪；关闭租约
  会关闭所有通道和中继。
- **RFB 守卫。** `ownmesh-rfb` 在主机代理内部终结。它解析 RFB 3.8 认证后的客户端消息，
  并为该主体执行当前已签名策略。认证后客户端的白名单明确允许 `SetPixelFormat`（类型 0），
  仅在查看和控制权限下，且要求精确长度 20、零填充以及固定的 32-bpp 真彩色客户端格式
  （32 bits-per-pixel、depth 24、big-endian-flag 0、true-colour 1、red/green/blue-max
  255、移位 16/8/0、alpha 忽略/为零）；任何其他像素格式都会被拒绝并关闭连接。
  `SetEncodings` 仅允许守卫白名单：Raw（0）、CopyRect（1）、Hextile（5）、Tight（7）
  且仅过滤器类型 0–4、DesktopSize（−223）、ExtendedDesktopSize（−308）、Fence
  （−312），以及仅在授予剪贴板时的文本扩展；它绝不可提供或接受 Continuous Updates
  （−313）、Tight JPEG/PNG 子编码、QualityLevel/CompressLevel、ZRLE/TRLE 或未知编码。
  它还允许 `FramebufferUpdateRequest`、`Fence`，以及受门控的
  `KeyEvent`/`PointerEvent`/`ClientCutText`；`EnableContinuousUpdates` 和不支持的
  消息仍被拒绝。仅查看授权会在任何 `KeyEvent`、`PointerEvent` 或 `ClientCutText` 出现
  时拒绝/关闭；控制授权允许输入；`ClientCutText`/`ServerCutText` 仅在
  `remote=control && clipboard=true` 时启用；不支持或无效的消息会关闭中继并记录策略
  违规审计。VncAuth 端到端转发到本地 VNC 服务器；桌面端 Rust 核心在认证后流到达回环
  桥/修补版 noVNC 之前终结 VncAuth，因此 VNC 凭证绝不跨越 WebView IPC 边界。原始 VNC
  （`127.0.0.1:5900`）仅监听回环，且只能由 host-agent 服务身份访问（Unix 套接字或仅限
  代理 UID/组的回环；主机防火墙阻止来自 Overlay/局域网的 5900）；任何客户端都无法访问
  原始 VNC。客户端使用相同的守卫契约：1.x 不协商也不启用 RFB Continuous Updates；
  Smooth、Balanced 和 Low 质量预设分别以 60、30 和 15 次请求更新/秒的节奏发送增量
  `FramebufferUpdateRequest`；Auto 带滞回地切换档位；实际达到的节奏可能更低，并且只标注
  为请求节奏，而非保证帧率。桌面应用仅发布位于 `apps/desktop/third_party/novnc/` 下
  针对固定版本 noVNC 的第一方窄范围补丁（MPL-2.0 声明、补丁文件、构建/校验脚本、仓库和
  发行源码包中的修补源码；版本固定在 `contracts/version.json`）：补丁仅限以下四个区域
  （规范 `SetPixelFormat` 与颜色解码、`SetEncodings` 白名单、禁用 Continuous Updates
  以及请求节奏控制），不包含无关的分叉行为；它发送精确规范的 `SetPixelFormat`
  （32 bpp、depth 24、little-endian、true-colour 1、最大值 255、红/绿/蓝移位 16/8/0、
  零填充、颜色解码相应调整），仅提供上述白名单编码/伪编码，即使服务端声明也绝不发送或
  启用 `EnableContinuousUpdates`，并保持基于请求的节奏；不发布未经修改的上游 noVNC。
  移动端原生解码器编译相同的规范格式和允许的编码。测试通过 Rust 回环 WebSocket 桥和真实
  的 host-agent 守卫，针对真实的 TightVNC/TigerVNC 服务器运行**实际打包的修补版
  noVNC**：精确的 `SetPixelFormat` 字节（移位 16/8/0）、精确的 `SetEncodings` 列表、
  不存在 Continuous Updates/`EnableContinuousUpdates`、首帧红/绿/蓝正确、各预设的请求
  节奏、剪贴板门控、确定性的上游标签检出 + 补丁应用/比对，以及打包桌面版 release-WebView
  集成；移动端原生解码器运行相同的守卫互操作、白名单和颜色测试。
- **文件。** SFTP 以用户主目录为根（Windows 适配器为 `/Shared`），托管变更（mkdir、
  rename/move、copy、trash、restore）使用固定的 `file-op` exec。路径检查在适用处拒绝
  路径穿越、符号链接、隐藏/ADS/保留名称。上传使用主机自有的 `ownmesh-transfer` 子系统
  （`begin`、`resume`、`write`、`commit`、`abort`、`status`）：`begin` 绑定已认证的
  SSH 主体、当前文件写入授权、目标根、目的地和源元数据；主机分配不透明的 128 位
  `transfer_id`，并在目标目录中创建随机的 `.ownmesh-part-<uuid>` 临时文件（`0600`/
  独占），持久化最小传输记录，并返回 `transfer_id` 及服务端限制。`resume` 仅接受来自
  同一已认证主体/设备绑定及相同目的地/根的请求；其他主体或临时 ID 按 fail closed 拒绝
  且不产生提示信息。`write` 流式写入有界分块；`commit` 让主机关闭文件、回读/校验
  SHA-256，并以原子无替换重命名到用户可见目的地；`abort` 删除临时文件；`status`
  返回进度/前缀摘要。客户端绝不发送 `.ownmesh-part-*` 或 `.ownmesh-trash*` 路径：原始
  SFTP 和固定 `file-op` 拒绝隐藏/临时/内部名称，且无法读取、重命名或删除另一传输的
  临时/回收站元数据。下载在用户选择的根中使用客户端本地临时文件（加密定位符注册表）；
  远程读取仅通过 SFTP/file-op 读取常规文件。日志仅存储加密的定位符字段和不透明的根 ID
  （`local_root_id`、`local_rel_path_enc`、`remote_root_id`、`remote_rel_path_enc`、
  可续传上传的 `transfer_id`，另加 `binding_hash`、`source_mtime_ns`、`source_size`、
  `chunk_ranges`、`prefix_sha256`）；不存储任何主机临时名称。AEAD 密钥位于操作系统
  vault/Keystore，根注册表将桌面文件夹路径、Android 可持久化 SAF 树 URI 或 HarmonyOS
  选择器授权映射到根 ID。日志中不存储明文路径或文件名。根/URI 授权缺失或过期会产生
  `needs_reselect`，用户需重新选择目标；仅当重新计算的绑定哈希和前缀摘要匹配时才继续
  续传。孤儿清理仅限于日志所引用根中由引擎生成的客户端本地临时文件以及主机传输记录
  过期；不进行任意递归扫描。共享引擎借用每个传入的 fd 并在内部复制；调用方在成功、失败
  和取消时负责关闭自己的 fd。
- 移动端引擎和桌面端核心暴露 `contracts/protocol/` 中相同的逻辑状态机和限制；黄金向量
  测试密码派生、目标证明字段、目标证书规范化、JSON 对象信任信封、清单验证（带状态的
  密钥、预先存在的信任、来自预先存在合格签名者且针对未见过后继的经认证追赶、强制的
  active 加全部 retiring 双签、仅向前转换/永久墓碑、内容摘要）、主机策略和票据信封
  （持久化 pin 接受、未知见证忽略、畸形/重复/未知字段 fail closed）、RFB 消息守卫/
  SetPixelFormat/SetEncodings 白名单、颜色解码和请求节奏、`ownmesh-transfer` 帧格式和
  日志哈希，以及跨语言的文本共享帧格式。

### 4.6 备份、维护冻结与清单

- **编排。** 备份由主机侧以 root/运维身份运行的 `meshctl backup` 辅助程序执行（或由
  具有文档化访问权限的专用备份服务账号执行），而不是由控制面 API 进程执行。API 进程
  不接收 Headscale 数据库、出口 TLS 私钥、范围外的卷或备份签名密钥。该辅助程序对控制
  节点和出口节点上的本地卷具有显式访问权限；拆分部署配置会生成一个共享 `backup_id` 的
  复合备份。审计归档签名密钥（`purpose audit_archive`）是单独的只读控制面密钥，位于
  `signing/audit-archive-<kid>.key`。备份包含 `control.db`（内含密封的已签发引导包
  blob 和实例主密钥）；恢复隔离会在新的主密钥 epoch 下擦除所有恢复出的已签发引导包
  blob，强制重新签发注册引导包。
- **冻结协议。** 辅助程序向回环运维监听器（`127.0.0.1:8003`，Bearer 只读不可变
  `secrets.dir/ops.token`，`0400` `10001:10001`，绝不在可写 `auth-secrets`/验证器存储
  中）认证，并调用 `POST /ops/v1/maintenance/freeze`，设置
  `settings.maintenance_freeze` 及其 `freeze_id` 和 `expires_at`（默认 10 分钟，可续期）。
  冻结期间：API 变更返回 `503 maintenance_in_progress`（唯一的维护错误码；
  `settings.maintenance_freeze` 数据库设置保留其名称），SSE 暂停，后台写入器和采集器
  暂停，写入器排空当前事务；响应报告 `inventory_rev`、按主体高水位快照和冻结到期时间。
  随后辅助程序对 `control.db` 执行检查点/SQLite 备份（冻结后的一致快照），**静默
  Headscale**（短暂停止 Headscale 容器并使用 SQLite 备份 API/复制，或文档化的上游静默
  机制；切换期间不得有并发注册），快照 `auth-secrets` 和不可变根（包括实例主密钥，密封
  引导包 blob 已在 `control.db` 内备份），并在出口节点上快照 TLS 状态/卷。之后调用
  `POST /ops/v1/maintenance/thaw` 并重启 Headscale。崩溃安全：冻结在 `expires_at` 或
  控制面重启时自动过期；辅助程序幂等地重试/中止，陈旧冻结在审计记录下清除。
- **清单。** 产物先加密，再对密文计算哈希。分离式清单包含 `backup_id`、`created_at`、
  `format_version`、`schema_version`、`inventory_rev`、按主体高水位映射、Headscale 快照
  元数据、按需的逻辑输入哈希，以及每个加密产物的名称、字节大小和密文 SHA-256。清单使用
  专用备份签名密钥签名，该密钥位于主机侧（`/etc/ownmesh/backup-signing-<kid>.key`，
  `0400`），绝不在 API 进程中。主机验证签名和密文哈希/大小，无需解密。恢复进入隔离，
  并遵循 `10` 中的隔离流程；辅助程序在同一 `backup_id` 下恢复两种部署配置的产物。

## 5. 部署拓扑

### 5.1 单机部署配置（个人用户默认）

```text
Internet ──443/tcp──▶ Caddy（network_mode: host；admin off；仅 protocols h1 h2 — 无 HTTP/3/QUIC，无 UDP 443；通过 DNS-01 的通配 TLS；:80→:443）
                    ├─ mesh.<domain>（公开）：/sub/*、/usage/*、/api/v1/well-known/mesh、GET /api/v1/bootstrap/{32hex}
                    │                         → Unix 套接字 /run/ownmesh/control/app.sock
                    ├─ hs.<domain>（公开）：仅固定 Headscale 节点控制/Noise/DERP HTTP 白名单
                    │                         → 127.0.0.1:8080
                    └─ admin.<domain>、internal.<domain>（仅 Overlay 来源）
                                              → /run/ownmesh/control/app.sock
UDP 443 ───────────▶ egress-proxy（Hysteria 2，UID 10002）公网通配 0.0.0.0:443/udp
出口节点（主机网络，所有部署配置均含两个服务）：
  egress-proxy UID 10002：HY2 0.0.0.0:443/udp；GOST SOCKS5 21080/tcp + 中继 21100-21199/udp 仅绑定
    采纳的 Overlay 地址；UDS auth.sock/gost-auth.sock（+ 可选 proxy-stats.sock 仅辅助/诊断）；
    以 proxy-owned secret 提供仅回环统计 API 127.0.0.1:21090/21091；无 API/指标令牌；
    出站仅公网 Internet（无客户端回环例外）
  egress-ctl UID 10003（+组 ownmesh-egress）：认证适配器、流量/指标/健康 9100/tcp（/traffic、
    /metrics、/healthz）仅绑定采纳的 Overlay 地址、TLS/注册/续期；仅狭窄出站（回环 8002、
    回环 21090/21091（本地统计 API）或 Overlay internal 443 + DNS）
Headscale：127.0.0.1:8080；127.0.0.1:50443 仅运维私有（可禁用）；STUN 3478/udp。
Caddy 管理 API：off（无 127.0.0.1:2019 监听器）；配置变更：校验 → 原子替换 → 重启。
控制面：app.sock（仅 Caddy）、127.0.0.1:8002（出口认证，仅 Bearer 令牌，忽略转发头）、
  127.0.0.1:8003（运维 /healthz /readyz /metrics、/ops/v1/maintenance/freeze|thaw、
  /ops/v1/egress/join-tokens，Bearer ops.token；绝不路由）。
所有服务器容器使用 network_mode: host；不再保留任何桥接网络假设。
按服务 UID/GID 与挂载属主遵循 §3.0（不采用笼统的单一属主）。
```

控制节点自身在控制面渲染任何配置或 DNS 规则之前，通过其主机 Overlay 客户端以主机唯一的
`infrastructure` 设备身份加入 Overlay（采纳 Headscale 分配的地址）。单机模式下两个出口
服务（`egress-proxy` 和 `egress-ctl`）同机部署，不加入第二个 Overlay 身份：SOCKS/中继
和指标绑定同一个已采纳地址，而 Hysteria 2 绑定独立的公网通配 `0.0.0.0:443/udp`（一个
Overlay 身份不等于一个监听地址）。admin 和 internal 虚拟主机仅能从 Overlay 来源访问。
公开 `mesh.<domain>` 的开放路径集合严格为 `/sub/*`、`/usage/*`、`GET /api/v1/well-known/mesh`
和 `GET /api/v1/bootstrap/<32 lowercase hex>`；其他所有公开路径/API 路径、`/internal/*`、
`/healthz`、`/readyz` 和 `/metrics` 均返回 404；引导查询不存在于 admin/internal 虚拟主机
上，也绝不通过回环监听器访问。`hs.<domain>` 虚拟主机仅路由固定 Headscale 的节点控制/
Noise/DERP HTTP 白名单；gRPC 管理（`/headscale.v1.HeadscaleService/*`）、`/api/v1`、
`/metrics`、`/debug`、`/swagger` 及未知路径返回 404。面向公网的只有 Caddy 的公网 TLS
监听器、该 `hs.<domain>` 白名单、STUN 和 Hysteria 2 的 UDP 监听器；Caddy 绝不开放
UDP 443/QUIC。不存在固定的控制或出口 Overlay 地址：单机下出口共享控制基础设施设备的
采纳地址，拆分部署中的出口节点是拥有各自采纳地址的独立基础设施设备。

**引导顺序（无循环）。** 本地密钥/证书生成、模式迁移和种子数据 → 启动 Caddy（`admin off`，
协议 `h1 h2`）和 Headscale，使 `hs.<domain>` 可公开访问 → 控制节点加入 Overlay 并采纳
其地址 → 启动控制面并渲染地址/DNS/模板（出口 `pending`；不要求
`egress.metrics_url`/pin/SOCKS；配置携带 `egress_available:false` 并省略出口出站）→
签发首个引导包（在返回定位符/引导包前完成密封并持久提交）→ 出口节点加入并获得其采纳
地址，`egress-proxy` 和 `egress-ctl` 启动（两个 Compose 服务、主机网络、不同 UID、共享
`/run/ownmesh/egress`），`egress-ctl` 创建 TLS 密钥/证书并调用
`POST /internal/v1/egress/register`，提交一次性加入令牌、服务身份、采纳地址、SPKI
pin/证书、指标端口和节点 ID；控制面验证该地址属于出口 Headscale 节点，原子存储端点/pin，
设置 `egress.phase=active`，递增 `subscription_rev`，失效配置并启动采集。注册失败时出口
保持 `pending`，并在不编造地址的前提下安全重试；`egress join` 启动两个服务并等待 ctl
注册。出口 TLS 续期由 `egress-ctl` 管理：在可写 `egress-tls` 目录中生成新的 HY2/指标
密钥对 → 向控制面暂存新的 SPKI pin（`POST /internal/v1/egress/tls`）→ 等待 pin 集合/
订阅传播（≥ 刷新间隔或运维确认）→ 原子替换证书/密钥并通过 UDS 通知 `egress-proxy`
重载 → 退役旧 pin；任何失败都保留旧密钥对继续有效（ctl 使用其狭窄的出站白名单）。从
备份恢复的控制数据库进入隔离，在向客户端提供服务前遵循 `04`/`10` 中的核对流程；见 §8。

### 5.2 拆分部署配置

同一套容器镜像以两个或更多节点部署：

- **控制节点：** Caddy（`admin off`，协议 `h1 h2`）、控制面、Headscale（主机网络），
  以及控制节点自身的 `overlay-client`（`infrastructure`）。可选地由 Caddy 同时承载门户；
  无出口监听器。启用 `features.egress=true` 时，它以 `egress.phase=pending` 启动：
  不要求 `egress.metrics_url`、pin 或 SOCKS 端点，配置省略出口并携带
  `egress_available:false`，控制面健康状态显示出口 pending，注册前不运行采集器轮询。
- **出口节点：** `egress-proxy`（UID 10002）和 `egress-ctl`（UID 10003）作为两个主机
  网络服务运行，使用不同用户并共享 `/run/ownmesh/egress`，同时其自身的 `overlay-client`
  作为独立的 `infrastructure` 设备（不同于控制节点的身份和地址）；在控制节点就绪后
  加入 Overlay，获得其采纳的 Overlay 地址并在可写 `egress-tls` 目录中生成 TLS 密钥/
  证书，随后 `egress-ctl` 通过 Overlay 调用控制节点的
  `POST /internal/v1/egress/register`（一次性加入令牌加服务身份），提交采纳地址、指标
  TLS SPKI pin/证书、指标端口和节点 ID；出口加入/注册辅助程序启动两个服务并等待 ctl
  注册。控制面验证该地址属于出口 Headscale 节点，原子存储端点/pin，设置
  `egress.phase=active`，递增 `subscription_rev`，失效已渲染配置，并启动采集；失败时
  阶段保持 pending 并安全重试。状态在重启后保留。客户端可通过 Overlay 访问出口的
  SOCKS5（采纳 Overlay 地址上的 `:21080/tcp` 和中继 `:21100-21199/udp`），并通过公网
  通配 `0.0.0.0:443/udp` 使用 Hysteria 2；流量/指标/健康 `:9100/tcp` 仅绑定采纳的 Overlay
  地址（公网 HY2 可达性与采纳的 Overlay 身份无关；供控制采集器的 `/traffic` JSON、供运维
  的 `/metrics` Prometheus 文本、`/healthz` 存活检查；每个请求 Bearer `egress.metrics_token`
  常量时间校验，`no-store`）。`egress-ctl` 使用其
  `egress.service_token` 及其狭窄的出站白名单，通过 Overlay 调用控制节点的
  `https://internal.<domain>/internal/v1/egress/auth` 端点；`egress-proxy` 仅通过
  `/run/ownmesh/egress/auth.sock`（`/auth/hy2`）认证 HY2 客户端，并通过
  `/run/ownmesh/egress/gost-auth.sock`（gRPC 插件）认证 GOST 客户端，以 proxy-owned
  secret 提供仅回环统计 API `127.0.0.1:21090`/`:21091` 且无客户端出站回环例外；控制面使用
  独立的 `egress.metrics_token` 和固定 SPKI，通过 Overlay 从 `egress-ctl` 的
  `egress.metrics_url = https://<egress-adopted-overlay-ip>:9100/traffic` 拉取流量（仅在 active 时）。令牌/
  pin 错误或缺失返回 401，认证按 fail closed 且不缓存肯定结果，健康/流量将出口标记为
  degraded。
- 主机和客户端保持不变。端口、令牌、端点和地址来自生成的配置与运行时采纳，而非源代码
  或预分配。控制面存储一条出口注册（节点地址）及 pin；出口加入/注册辅助程序启动两个
  服务并等待 ctl 注册。

### 5.3 开发部署配置

`docker compose -f deploy/compose/compose.dev.yml up` 运行带有伪 Headscale 适配器、
内存/合成出口夹具、预置演示数据的控制面以及 Vite 开发服务器，使用相同的 Unix 套接字/
回环监听契约。它不得包含任何真实域名、令牌或用户。所有 UI E2E 测试都针对此部署配置或
静态夹具运行。

## 6. 仓库布局

```text
ownmesh/
├─ LICENSE                         # GPL-3.0-or-later
├─ README.md / README.zh-CN.md
├─ CHANGELOG.md CONTRIBUTING.md SECURITY.md CODE_OF_CONDUCT.md
├─ SUPPORT.md TRADEMARK.md REUSE.toml
├─ THIRD_PARTY_NOTICES.md
├─ VERSION                         # 单一事实来源（SemVer）
├─ security/                       # release-key.pub、release-keys.json、披露元数据
├─ design/
│  └─ brand/                       # OwnMesh 标记、字标、应用图标、社交卡片、品牌表
├─ docs/
│  ├─ design/                      # 本设计文档集（英文）
│  ├─ zh-CN/design/                # 翻译后的设计文档集
│  ├─ adr/                         # 架构决策记录（双语）
│  ├─ reviews/                     # 自审和外部评审记录
│  └─ user-guide/, self-hosting/, development/, troubleshooting/  （双语用户文档）
├─ contracts/
│  ├─ api/openapi.json             # 在 CI 中从 FastAPI 导出
│  ├─ bootstrap/                   # 已签名引导包模式 + 示例
│  ├─ config/                      # deployment.schema.json、control.schema.json
│  ├─ protocol/                    # 常量、状态机、传输帧格式；vectors/ 为冻结的 JSON+签名套件
│  ├─ design/tokens.json           # 设计令牌来源
│  ├─ i18n/glossary.json           # 共享术语
│  └─ version.json                 # 模式版本 + 兼容范围
├─ apps/
│  ├─ web/                         # React 管理控制台 + 共享 UI；桌面专用路由按构建门控
│  ├─ desktop/                     # Tauri 应用，Rust crate（russh + Signer），Windows/Linux 打包
│  │  └─ third_party/novnc/        # 固定版本上游 noVNC + 第一方窄补丁、MPL-2.0 声明、补丁/构建脚本、修补源码
│  ├─ harmony/                     # HarmonyOS 应用 + 原生桥 + HAP 构建脚本（发布 tag 强制构建）
│  └─ android/                     # Kotlin/Compose 应用 + JNI 桥 + Gradle
├─ packages/
│  ├─ remote-go/                   # 共享 Go SSH/SFTP/RFB/传输引擎（C ABI + JNI）
│  ├─ guards/                      # 可选 WFP/nftables 安全护栏
│  └─ policy/                      # 订阅模板和路由策略编译器
├─ services/
│  ├─ control-plane/               # FastAPI 控制面（Python 包）
│  ├─ egress-proxy/                # 仅 Hysteria 2 + GOST SOCKS5（UID 10002）；无 API/指标令牌
│  ├─ egress-ctl/                  # 认证适配器、流量/指标/健康/TLS 管理器、注册/续期（UID 10003）
│  └─ host-agent/                  # 共享 Go 受管主机代理（Windows/Linux 适配器）：
│                                  #   SSH :22380、RFB 守卫（SetPixelFormat/SetEncodings 白名单）、SFTP/文件、
│                                  #   ownmesh-transfer 子系统、剪贴板、单调策略租约、
│                                  #   持久化主机策略/密码票据密钥 pin（policy-keys.json）
├─ deploy/
│  ├─ compose/                     # 主机网络单机 + 拆分 compose（egress-proxy + egress-ctl，不同用户）
│  ├─ images/                      # Dockerfile（control-plane、egress-proxy、egress-ctl）
│  ├─ deployment.example.toml      # 文档化的配置模式
│  └─ scripts/                     # 引导、密钥生成、迁移辅助脚本
├─ tools/                          # meshctl CLI：引导、出口加入/注册、Caddy 配置
│                                  #   校验/替换/重启、主机侧备份/恢复辅助程序、
│                                  #   发布签名、令牌同步、许可证/密钥扫描
├─ tests/                          # 跨组件夹具、黄金向量、e2e 测试框架
└─ .github/                        # 工作流、issue/PR 模板、CODEOWNERS
```

### 6.1 资产归属规则

- 产品源码、部署模板、合成夹具和治理文件位于本仓库中。真实运维配置、密钥、订阅、设备
  清单、来自个人环境的验收记录、代理专用工具，以及主机侧备份/审计归档签名密钥都位于
  仓库之外。
- 生成文件（API 客户端、令牌输出、SBOM、发布清单）由脚本产生并在 CI 中校验；锁文件
  纳入版本控制。
- 大型原生二进制是构建产物，绝不提交。HarmonyOS 和 Android 构建通过校验和验证的脚本
  获取固定版本的上游源码或产物，或使用由文档化 CI 任务生成的预构建原生库（附带 SBOM
  和签名）。
- 历史的三方向评审演示产物不属于产品仓库（已移出仓库）；`design/brand/` 仍是唯一的
  设计资产目录树。
- `apps/desktop/third_party/novnc/` 是第一方维护的源码：记录在 `contracts/version.json`
  中的固定上游 noVNC 标签、窄范围补丁文件及确定性的构建/补丁校验脚本、MPL-2.0 声明，
  以及随仓库和发布源码包一起提供的修改后源码；打包的桌面应用只使用这份修补版 noVNC。
- 每个发布标签都必须在自托管 Windows 运行器/构建机器上执行 HarmonyOS 标签构建（未签名
  HAP，附 SBOM/来源证明/源码包；证据缺失即为 BLOCKED）。PR 检查为静态检查；可选的夜间
  冒烟构建是独立、非门禁的通道。签名仍留在离线发布签名环境中（ADR-0010）。
- CI 任务和质量门禁定义在 `12-quality-testing-release.md` §5（`host-agent` 任务覆盖
  Ubuntu 和 Windows 构建；§3.4 覆盖 host-agent 测试覆盖率）；治理与发布托管遵循
  `13-open-source-governance.md` §3/§6 和 ADR-0010；工作流归属与里程碑遵循
  `14-delivery-roadmap.md` §1–§2。

## 7. 架构决策索引

| ADR | 决策 |
|---|---|
| ADR-0001 | 全新的干净仓库；整个仓库采用 GPL-3.0-or-later；个人运维保持私有 |
| ADR-0002 | 控制面：Python 3.12 + FastAPI + SQLAlchemy/SQLite + Alembic；单个可部署单元，带后台任务 |
| ADR-0003 | 运行时引导与已签名清单；不将部署专用值编译进客户端 |
| ADR-0004 | 默认单机 Compose（主机网络 + Unix 套接字矩阵、Caddy `admin off` 并显式 `protocols h1 h2`、无 HTTP/3/QUIC/UDP 443、按服务身份、出口拆分为 UID 10002 的 `egress-proxy` 与 UID 10003 的 `egress-ctl` 并共享 `/run/ownmesh/egress`、`egress-tls` 归属、按 UID 的目标白名单、HY2 公网通配 `0.0.0.0:443/udp` 对比仅 Overlay 的 SOCKS/中继/指标、单机服务器仅一个 Overlay 身份且出口同机部署、出口从 pending→active）+ 同一镜像的拆分节点部署配置，控制/出口身份独立；无桥接网络假设 |
| ADR-0005 | 前端：React 19 + Vite + TanStack Router/Query + CSS Modules + 生成令牌 + i18next |
| ADR-0006 | 移动端：原生 UI、共享 Go 远程引擎、sing-box libbox/core；桌面端保留 Rust 核心 |
| ADR-0007 | 性能预算属于完成定义的一部分；先测基线，再优化；`11-performance-engineering.md` 是唯一的预算账本（每项指标区分 Track 与 Gate） |
| ADR-0008 | 视觉与交互方向：以 warm-orbit 为基础，配原生移动端布局、分组列表以及键盘/密度提示（`05-brand-identity-and-voice.md`、`06-design-system.md`、`07-ux-and-interaction.md`） |
| ADR-0009 | Rust 终结 RFB 认证；WebView 绝不接收桌面凭证；到 `apps/desktop/third_party/novnc/` 下第一方修补的固定版本 noVNC 的回环令牌绑定单次使用 WebSocket RFB 桥（规范 `SetPixelFormat` 移位 16/8/0、仅守卫白名单编码、无 Continuous Updates、请求节奏、MPL-2.0 声明/源码），配合严格 CSP |
| ADR-0010 | 构建 CI 不签名；发布清单和平台包在离线/HSM 环境中签名；发布任务只校验并发布 |
| ADR-0011 | 已签名清单（按主体 `revision` + `sequence`、带签名状态的授权密钥 `status`、预先存在的信任验证并允许来自预先存在合格签名者的未见过后继 kid 经认证追赶、已见密钥仅向前转换及永久 `verify_only`/`retired` 墓碑、重叠期内每个 active 和 retiring 密钥强制签名、排除 sequence/时间戳的内容摘要）、目标证书（`revision` + `certificate_id`）、引导包（`purpose`、条件性 `headscale_url`、32 位十六进制 `bootstrap_id`、完整已签名 JSON ≤8 KiB、包含 `signature` 的完整已签名包指纹）及 512 字节紧凑定位符、基于只读 `master.key` 经 HKDF 派生密钥的密封不可变 AES-256-GCM 已签发引导包存储（含擦除/密钥 epoch/恢复规则）以及非消费式公开查询，还有主机策略（无 `kid` 的对象负载、active 加全部 retiring 签名、持久化主机 pin 接受规则、持久化主机密钥 pin、有界单调租约）均为规范的 Ed25519 JSON 对象文档，并绑定到固定的授权密钥；已退役密钥仅继续用于验证未过期证书，且永不再提升 |

## 8. 故障模式与降级

### 从用户操作判断哪里需要恢复

用户点一台电脑，只需要一次有效授权和一条能到达它的连接。区分冷启动、已入网后打开电脑、操作中断流三种场景。分别记录入口握手、私网可达、授权就绪、首帧和首次输入回显。只记录阶段和耗时。分段实测见[桌面联调记录](../../reviews/release-readiness-v1.0.md#cross-platform-desktop-trials--2026-12-27-utc)。

- **组网与代理**。已配对设备复用当前节点，让内核维持连接。一次读取超时不应重新注册设备。只有用户选了出口才接管默认流量，出口恢复失败要及时回退。组网入口的握手失败发生在设备间中继之前，增加中继无法解决这个阶段的等待。
- **内核与应用**。本地进程、TUN 或路由就绪都不能代替服务可达性检查。仅组网时，用户可以中止等待并保留配对。明确拒绝、凭据过期或实例切换立即终止相应操作。恢复画面从仅查看开始，不能重放键鼠输入。
- **前端与控制面**。界面只显示已确认的状态。刷新期间有更新，合并成一次新的读取。每次都验签和复核现有授权，信任状态改变才持久化。登录和文件提交等写请求不能按读请求的规则重试。
- **远控与文件**。保留现有 SSH 内的画面和文件通道。若已入网、授权就绪后仍有明显画面延迟，再用同一目标比较编码、传输、渲染和输入回显。视频方案的选择不改变文件完整性与授权要求。

### 已配对后的连接寿命

已连接的设备再次打开应用时，先查看本机已有的网络服务和当前身份。页面无需拥有整条隧道。下层连通不代表上层授权，恢复从失效的那一层开始。

| 日常动作 | 保留什么 | 重新确认什么 |
|---|---|---|
| 切页面、最小化、回到前台 | 仍有效的同一组网实例 | 服务是否存活、当前配置与连接模式是否匹配、授权是否过期。移动端切后台释放输入并按平台规则关闭敏感会话 |
| 管理服务暂时不可达 | 仍有效的组网节点、配对和未过期的授权 | 只重新探测服务。会话失效时重新登录，不能在后台重交密码 |
| 多次点连接或从休眠恢复 | 已经在线或正在启动的同一实例 | 校验本机身份、当前配置和实际隧道，合并等价请求。主动切换出口要执行用户选择 |
| 远控画面没变化 | 已认证并有回应的远控连接 | 有内容正在传输时按进度判断。静止时用已有 SSH 会话确认存活，首次出图仍有总时限 |
| 打开和返回目录 | 同一文件会话、同一授权目标下的空闲通道 | 每次读取真实目录。旧通道完全没有回应时可重建一次，禁止自动重放上传提交 |
| 主动断网、退出、换账号、撤权或证书过期 | 只保留用户允许且仍有效的本地配对信息 | 终止相应范围的连接和操作，清除不再有权查看的画面。客户端退出后不私自拉起常驻服务 |

在能复用的场景，观察服务实例或隧道代次是否保持、用户操作能否继续。仅凭状态栏显示在线，无法证明复用或可用。

### 故障处理

| 故障 | 预期行为 |
|---|---|
| Headscale 不可达 | 管理员登录和现有授权仍可基于数据库工作；清单新鲜度标记为过期；注册/操作返回 problem-details 错误；客户端保留最后一份已签名清单直至过期 |
| Headscale 分配了冲突或超出前缀的地址 | 控制面隔离该节点，将其标记为无授权/配置渲染资格，在 UI 中显示冲突，且绝不静默改写 Headscale 的分配；运维人员在 Headscale 中解决后由控制面重新采纳。配置的前缀超出 `100.64.0.0/10`，或 IPv6 超出 `fd7a:115c:a1e0::/48`（或非 /48–/64），会在启动前的配置校验中被拒绝 |
| 探测公开 `hs` 管理路由或未知路径 | Caddy 对 `/headscale.v1.HeadscaleService/*`、`/api/v1`、`/metrics`、`/debug`、`/swagger` 以及固定节点控制/Noise/DERP HTTP 白名单之外的任何路径/方法返回 404；Headscale 管理 gRPC 仅监听运维私有的回环（或禁用），绝不通过 Caddy 可达。固定版本的真实 Tailscale 客户端仍可加入并使用 DERP |
| Caddy 配置变更失败 | `meshctl`/运维人员使用 `caddy validate` 校验渲染后的配置；失败时保留原配置继续运行并报告错误。成功时原子替换文件并重启 Caddy 服务/容器；重启失败由公网/Overlay HTTPS 虚拟主机检查和 `meshctl status` 检测，并恢复上一个已校验配置。不存在可绕过此路径的管理 API（`admin off`） |
| Caddy 尝试 HTTP/3/QUIC 或 UDP 443 | Caddy 在所有部署配置中显式配置 `protocols h1 h2`（仅 TLS 上的 HTTP/1.1 + HTTP/2；无 HTTP/3、无 QUIC、无 UDP 443）。UDP 443 仅属于公网/通配监听器上的 `egress-proxy` Hysteria 2（`0.0.0.0:443/udp`）；测试同时启动 Caddy 和 HY2，通过 `ss`/进程断言 UDP 套接字归属、确认 Caddy 无 UDP 443、Caddy 使用 HTTPS h1/h2，并通过 UDS/ctl/控制面完成一次真实的外部 HY2 认证，同时 SOCKS/指标保持仅 Overlay |
| 相邻的主机网络进程尝试调用 Caddy 管理接口 | 任何部署配置中都不存在 Caddy 管理监听器/端口/套接字（`admin off`）；来自 Headscale/出口/其他容器的配置读/写/加载/停止尝试均失败。`app.sock` 仍是 Caddy→控制面的唯一路径 |
| 控制面在持久化安全提交之前重启 | `synchronous=FULL` 防止确认可能回滚的安全变更；启动时将数据库与发件箱/Headscale 核对，并以幂等方式恢复待处理工作 |
| 备份与恢复 | 备份由主机侧 `meshctl backup` 辅助程序（root/运维）编排，绝不由 API 进程执行：通过回环 `POST /ops/v1/maintenance/freeze`（使用不可变密钥根中的只读 `secrets.dir/ops.token`）冻结，对 `control.db`（含密封的已签发引导包 blob）执行检查点/SQLite 备份，短暂静默 Headscale 以获得一致切面，快照密钥/不可变根（含实例主密钥）和出口 TLS 状态，加密产物，对密文计算哈希，用主机侧备份密钥签署分离式清单，然后解冻/重启 Headscale。拆分部署配置在共享 `backup_id` 下生成一个复合备份。恢复的实例进入隔离（拒绝出口认证、主机策略租约为空、管理员看到恢复通知）；`meshctl restore --quarantine` 轮换目标授权、主机策略和密码票据密钥，撤销会话/待处理挑战，强制签发新引导包/重新注册，在新的主密钥 epoch 下擦除所有恢复出的已签发引导包 blob，核对 Headscale 节点（移除未确认节点），轮换实例主密钥（新出口 epoch），之后才解除隔离。绝不静默恢复运行，也不在未重新授权的情况下保留客户端/主机高水位标记 |
| 备份冻结超时、重启或辅助程序崩溃 | `settings.maintenance_freeze` 在 `expires_at`（默认 10 分钟，可续期）或控制面重启时自动过期；辅助程序幂等地重试/中止，陈旧冻结在审计记录下清除。Headscale 会被重启；若密文哈希/大小或签名不匹配，清单验证失败 |
| 出口 pending（全新启动或加入后尚未注册） | `egress.phase=pending`：控制面启动时不要求 `egress.metrics_url`/pin/SOCKS 端点；渲染配置省略出口出站/SOCKS 端点并携带 `egress_available:false`（仅 Overlay、ETag 稳定）；控制面健康状态显示出口 pending；不轮询采集器。`egress-proxy` 与 `egress-ctl` 一起启动；注册失败（`egress-ctl` → `POST /internal/v1/egress/register`）使阶段保持 pending 并安全重试；不编造占位 URL/地址。注册成功后，控制面验证地址属于出口 Headscale 节点，原子存储端点/pin，设置 `active`，递增 `subscription_rev`，失效配置（配置由此获得出口）并启动采集 |
| 出口 TLS 续期或 pin 暂存失败 | `egress-ctl` 仅通过临时文件+fsync+原子重命名在可写 `egress-tls` 目录中生成新的 HY2/指标密钥+证书，通过经认证的 `POST /internal/v1/egress/tls` 暂存新的 SPKI pin，等待 pin 集合/订阅传播（≥ 刷新间隔或运维确认），原子替换证书/密钥，通过 UDS 通知 `egress-proxy` 重载，然后退役旧 pin。任何暂存/续期失败都保留旧密钥对继续有效；旧 pin 仅在排空窗口结束后移除 |
| 出口指标不可达 | `egress.phase=degraded`（已注册但健康/认证/采集故障）：最后注册的端点/pin/出站仍保留在配置中，认证按 fail closed 处理，流量实时状态变为过期（`stale=true`），图表显示缺口；订阅继续从最后缓存的渲染结果提供；管理端健康状态显示 degraded。`egress-ctl` 在采纳的 Overlay 地址 `:9100` 上提供 `/traffic` JSON（采集器来源 `egress.metrics_url = https://<adopted-egress-overlay-address>:9100/traffic`）、`/metrics` Prometheus 文本和 `/healthz`（每个请求 Bearer `egress.metrics_token` 常量时间校验，`no-store`）；`egress-proxy` 统计由 ctl 以 proxy-owned secret 轮询仅回环 `127.0.0.1:21090`/`:21091`，可选 `proxy-stats.sock` 仅辅助/诊断，非唯一统计来源 |
| 出口认证不可达 | `egress-ctl` 认证适配器/UDS 不可达或控制面拒绝：`egress-proxy` 拒绝所有新的代理认证（fail closed）；现有连接可继续直至关闭；健康状态显示 error/degraded |
| 出口拆分/防火墙违规尝试 | `egress-proxy`（UID 10002）不持有任何 API/指标令牌或控制凭证；其出站防火墙拒绝所有回环、RFC1918 私有地址、链路本地、CGNAT/Overlay、组播、元数据（`169.254.169.254/16`）及主机本地目标，仅允许公网 Internet（以 proxy-owned secret 提供的仅回环统计 API `127.0.0.1:21090`/`:21091` 是入站监听，不是出站例外）；客户端通过代理访问回环/控制面 8002/8003/Overlay internal/admin/局域网/私有网络/元数据/链路本地/组播的请求都会失败。`egress-ctl`（UID 10003）仅能访问回环 `127.0.0.1:8002` 或 `[::1]:8002`（单机）、用于携带 secret 轮询本地代理统计 API 的回环 `127.0.0.1:21090`/`127.0.0.1:21091`、Overlay `internal.<domain>` TCP 443（拆分）以及 DNS UDP/TCP 53；除 Overlay `:9100`（`/traffic`、`/metrics`、`/healthz`；Bearer `egress.metrics_token` 常量时间校验，`no-store`）和本地 UDS（`auth.sock`、`gost-auth.sock`、可选 `proxy-stats.sock`、连接 `proxy/control.sock`）外无公网入站。`/run/ownmesh/egress` 为 `0750` `10003:ownmesh-egress`，套接字 `0660`，ctl 仅接受对端 UID `10002`；`/run/ownmesh/egress` 为本地路径（不存在 IP 回环例外）。`egress-tls/hy2/` 对代理组可读；`metrics/` 仅 ctl 可读 |
| 主机策略获取或验证失败 | 主机依据持久化、预先存在的固定主机策略密钥验证至少一个有效签名；未知/未固定的见证签名被忽略；签名编码畸形、重复 kid、未知的信封/负载字段、无效密钥对象或负载/pin 不匹配均按 fail closed 处理。状态缺失但安装 pin 陈旧，或持久化 pin 损坏时按 fail closed 处理并要求重新注册。最后一份有效已签名租约仅在单调截止时间 `fetch_start + (expires_at − issued_at)` 之前保持权威（已签名时长 ≤300 秒，默认 120 秒；忽略墙上时钟偏差/跳变）。截止时间过期、检测到时钟跳变，或在没有包含挂起时间的单调时钟的平台恢复时，所有 OwnMesh SSH 会话/通道/中继在任何后续 I/O 之前关闭，新的认证被拒绝；授权仅存于内存，重启需要携带新 nonce 的租约 |
| 目标被禁用或撤销 | 可达期间在有界排空窗口内下发已签名的空授权策略，否则租约过期会关闭所有通道/中继；原始 VNC 保持仅回环；客户端停止轮询，重新启用时需要 `reauth` 引导包 |
| 禁用设备启用或重置注册 | `proxy_only`：无需 Headscale 节点即可启用并恢复 `active`；具有有效 Overlay 节点/地址：允许启用；两者都需要新 `reauth` 引导包，因为客户端在收到 404 后已停止轮询。Overlay 节点缺失/无效：启用返回 `409 device_state_invalid` 及 `recovery:"reset-enrollment"`；UI 绝不提供不可能执行的 `enroll`。Fresh `reset-enrollment`（仅可从 `disabled` 执行，绝不从 `revoked` 执行）撤销令牌/凭证/密钥/证书/授权/会话，排队节点删除/出口踢出/主机撤销，清除已固定地址，设置 `pending`（相同 ID/名称），并仅返回元数据；随后运维人员/UI 调用 `enroll` 获取新的一次性引导包 |
| 引导包重放或过期 | 首次待注册配置获取会原子消费引导包（此前的公开查询绝不消费），擦除密封 blob（`erased_at=now`、密文 NULL、仅保留审计元数据），重放返回 `409 bootstrap_consumed`；过期/未使用的引导包校验失败；消费/替代/过期/撤销/重置/恢复擦除使公开查询统一返回 404；运维人员签发 `enroll`（仅待注册设备）或 `rotate-token`（`reauth`） |
| 引导定位符或公开查询失败 | 畸形/旧式定位符、`s`/`b`/`f` 不匹配、指纹不匹配、签名/引导包校验失败，或输入 >8 KiB，显示稳定错误（`bootstrap_invalid`/`bootstrap_fetch_failed`）且不存储任何信任；查询仅对 `status='issued'`、`erased_at IS NULL`、未过期且设备状态在 `{pending, active}` 的情况返回 no-store 的已签名引导包 JSON；未知/过期/已消费/已替代/已撤销/已禁用/已擦除/未签发等查询状态，在公开 `mesh` 虚拟主机上一律返回 404，带 `no-store`、无 ETag、无 Cookie/CORS，且路径/ID 已脱敏，而网络/TLS 失败表现为 `bootstrap_fetch_failed`；admin/internal/ops/egress 绝不暴露该查询 |
| 引导密封存储完整性故障 | issued 行缺少密封 blob、密文/nonce/AAD 被篡改，或 `bundle_sha256`/字节长度不匹配均按 fail closed 处理：绝不重新生成或返回未验证字节；公开读取返回统一 404，并审计该不一致（写路径/一致性故障返回内部 500）。已存储的签名字节不可变；签发期间轮换授权密钥不会改变它们；主密钥轮换在轮换事务中擦除旧 epoch 的已签发 blob；恢复隔离在新的主密钥 epoch 下擦除所有恢复出的已签发 blob |
| 向清单附加已退役/仅验证授权签名 | 信封签名仅是见证载体：来自已退役、仅验证或未授权密钥的额外签名，无论有效或无效都被忽略，绝不增加资格。已签名的 `verify_only`/`retired` → `active`/`next`/`retiring` 转换、更改已有 `kid` 的密钥、新 `kid` 复用已墓碑化的 `kid`，或非单调状态，均被判定为自相矛盾（equivocation）并导致客户端 fail closed |
| 离线客户端错过后继公告 | 由预先存在的合格签名者（持久化客户端状态中的 `active` 或 `retiring`）认证的负载，可以直接将未见过的后继引入为 `active`、`retiring`、`verify_only` 或 `next`（或记录未见过的 `retired` 墓碑）；重叠期内每个 active 和每个 retiring 授权密钥都必须签名，因此仅知 K0 的客户端在 K1 为 active、K0 为 retiring 时返回，接受 K1 及其重签发证书，随后在 K0 转为 `verify_only`/`retired` 后拒绝仅 K0 签名清单。仅由见证或无任何预先存在合格签名者验证的负载中列为 `active`/`retiring` 的新 kid 被拒绝；`verify_only`/`retired` 墓碑及其公钥绑定永久有效，绝不复活；`next` 在激活前不能签名；`verify_only` 仅验证未过期证书 |
| 为另一主体签发清单 | 不重新签名、不失效、不发送 SSE `invalidate`，也不断开无关主体的连接；只有相关授权/目标/密钥变化才影响会话 |
| Fresh step-up 失败 | 敏感端点返回 `403 fresh_login_required`；UI 打开 step-up 对话框并保留草稿，成功后重试一次；仅可信密钥会话永远不是 Fresh。在已有有效会话的情况下，密码/TOTP 错误或 TOTP 重放返回 `403 step_up_failed`（通用错误、计入限流预算），触发限流返回 `429 rate_limited`；两者都保留在对话框内联显示，并保持会话/CSRF/草稿。只有 `401 session_invalid`（会话确实无效/过期）才触发全局登录 |
| 主机离线 | 设备状态为离线；远程/文件尝试在密码提示前失败并显示明确的离线状态；现有会话因传输丢失而断开 |
| 目标证书被撤销或更改 | 客户端拒绝连接，使缓存的目标条目失效，并要求刷新后的已签名清单；主机代理在线时在租约/30 秒内关闭受影响的活动通道/中继；新证书必须递增 `revision` |
| 授权被撤销或降级 | 已签名清单的 `inventory_rev`/按主体签发更新，客户端在下次相关刷新时关闭会话；主机代理在下次已验证策略/租约时关闭受影响的通道/中继（在线时 30 秒内），且绝不维护 SSH 密钥文件 |
| 原始 VNC 或 SSH 绕过尝试 | 主机防火墙阻止来自 Overlay/局域网的 VNC；代理除白名单外不实现 shell/exec/转发；RFB 守卫关闭无效或违反策略的中继并记录审计 |
| 无效 RFB 客户端消息或像素格式 | 守卫仅允许精确长度 20、零填充及固定 32-bpp 真彩色格式（移位 16/8/0）的 `SetPixelFormat`；`SetEncodings` 仅允许白名单 Raw（0）、CopyRect（1）、Hextile（5）、Tight（7）且仅过滤器类型 0–4、DesktopSize（−223）、ExtendedDesktopSize（−308）、Fence（−312），以及仅在授予剪贴板时的文本扩展；任何其他像素格式/编码、`EnableContinuousUpdates`/Continuous Updates（−313）、Tight JPEG/PNG 子编码、QualityLevel/CompressLevel、ZRLE/TRLE 或不支持的消息都会关闭中继并记录审计。允许 `FramebufferUpdateRequest`、`Fence` 及受门控的输入/剪贴板 |
| 桌面修补版 noVNC 协商 | 仅发布 `apps/desktop/third_party/novnc/` 下固定的上游版本加第一方窄补丁（MPL-2.0 声明、补丁/构建脚本、仓库/发布源码包中的修补源码）；补丁发送精确规范的 `SetPixelFormat` 移位 16/8/0，并匹配颜色解码，仅提供守卫白名单编码，即使服务端声明也绝不发送/启用 Continuous Updates，并保持请求节奏。测试通过 Rust 回环 WebSocket 桥和真实的 host-agent 守卫，针对真实的 TightVNC/TigerVNC 服务器运行实际打包的 noVNC：精确的 `SetPixelFormat` 字节、精确的 `SetEncodings` 列表、无 Continuous Updates/`EnableContinuousUpdates`、首帧红/绿/蓝正确、各质量预设的节奏、剪贴板门控、确定性的补丁应用/比对，以及桌面发行版 WebView 集成 |
| 客户端提供临时路径或跨传输访问 | 客户端绝不发送 `.ownmesh-part-*`/`.ownmesh-trash*`；原始 SFTP 和固定 `file-op` 拒绝隐藏/临时/内部名称。`ownmesh-transfer` 将 `transfer_id` 和临时文件绑定到已认证 SSH 主体、设备、文件写入授权、根和目的地；其他主体的 `transfer_id`/临时文件按 fail closed 拒绝且不产生提示信息。主机验证 SHA-256 回读并以原子无替换方式提交；过期/清理策略移除陈旧传输 |
| SSH 主机密钥不匹配 | 硬失败并解释指纹不匹配；不提供"仍然信任"快捷方式 |
| 60 秒内未观察到配置最终阶段 | 客户端继续以有界抖动退避轮询并显示"等待激活"；绝不注册第二个节点或切换到未校验配置；运维人员可在管理 UI 中检查待处理的 headscale 节点 |
| 客户端进入后台 | 轮询/SSE 暂停（Web）；移动端 VPN 在系统规则下继续运行，并显示 dataTransfer/前台通知；恢复时重新同步 UI 状态 |
| 磁盘已满 / SQLite 忙碌 | 控制面返回 503 并带 retry-after 和日志；采集器跳过该批次而非破坏数据；现有样本保持可读；安全写入按 fail closed 处理，绝不部分提交 |
| 升级失败 | Compose 保留上一个镜像标签；数据库迁移仅向前，迁移前通过主机侧辅助程序进行备份；回滚流程有文档并经过测试 |

## 9. 相对旧仓库的变化

| 旧状态 | 目标状态 |
|---|---|
| 55 个受版本控制文件，主线代码未跟踪 | 一个干净的基线提交，包含所有产品源码和锁文件 |
| `mesh/` 混合脚本工具箱，硬编码路径/域名 | `services/control-plane` 包 + 适配器 + 生成配置；无个人默认值 |
| 五个 SQLite 文件，使用临时 `CREATE TABLE IF NOT EXISTS` | 单个控制数据库，带 Alembic 迁移和显式备份/恢复 |
| `admin_web` + `admin_control` + `portal` + 采集器作为按请求进程 | 单个 FastAPI 控制进程，带后台任务和进程内缓存/SSE 中心 |
| 设备、地址、信任锚编译进桌面端/HarmonyOS | 引导包 + 运行时已签名清单，依据固定的授权密钥验证 |
| 独立的 Windows 和 Linux 主机脚本，带系统 SSH 门控和密钥文件 | 两个平台共用单个 `services/host-agent`（Go）：进程内 SSH `:22380`、白名单通道、RFB 守卫、策略租约；无 shell/转发/direct-tcpip |
| 共享主机网络上可达的 Caddy 管理 API（`:2019`）、公开的 Headscale 管理 gRPC | Caddy `admin off`（无 `:2019`；仅校验 + 原子替换 + 重启）；公开 `hs` 虚拟主机限于固定的节点控制/Noise/DERP 路由；管理 gRPC 仅回环或禁用 |
| 临时备份脚本和进程内 API 备份假设 | 主机侧 `meshctl backup` 辅助程序（root/运维），带冻结/解冻、Headscale 静默、密文清单和主机侧签名密钥 |
| 仅有旧版 Android 订阅流程 | `apps/android` 中的原生 Android 应用，与 HarmonyOS 共享 `packages/remote-go` |
| 无 CI、无 LICENSE、无双语文档 | GPL-3.0、CI 门禁、治理文件、双语设计文档和用户文档 |
| 主树中的旧 Tailscale/Mihomo 回退 | 移至私有归档；仅保留迁移说明 |
