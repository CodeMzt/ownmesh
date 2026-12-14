# ADR-0004 · 默认单机 Compose，外加拆分节点部署配置

状态：已采纳（2026-12）

## 背景

旧部署需要两台服务器（控制与出口）外加多个手动加固步骤，并缺少若干必需二进制的安装程序。
大多数个人只需要一台可达服务器，而作者的拓扑将控制与出口分离。为使部署契约可执行，需要
主机网络 + Unix 套接字矩阵、单一权威地址分配器、无循环的引导顺序、Caddy 管理 API 关闭
边界以及按服务的身份。

## 决策

- 发布同一套容器镜像（`control-plane`、分别以 **`egress-proxy`** 和 **`egress-ctl`** 运行的
  `egress` 镜像，以及固定版本 Caddy、Headscale 和配置管理的 Overlay 客户端），提供两种受
  支持的 Compose 部署配置：
  - **单机（默认）：** 一台 Linux 主机运行 Caddy、Headscale、control-plane、
    `egress-proxy` 与 `egress-ctl`（可选）以及配置管理的 Overlay 客户端。服务器主机有
    **一个** Overlay 身份：`control` 基础设施设备。`egress-proxy` 在该采纳的 Overlay
    地址上绑定 SOCKS/UDP 中继，并在配置的公网/通配 UDP 地址上绑定 HY2；`egress-ctl` 在
    同一个采纳的 Overlay 地址上绑定指标/健康检查；两者都不加入第二个 Overlay 身份。所有
    服务器容器在 Linux 上使用 `network_mode: host`。仅 Caddy 的公网 `80/tcp`/`443/tcp`
    （每个服务器显式设置 `protocols h1 h2`；HTTP/3/QUIC 已禁用，因此 Caddy 绝不开放 UDP
    443）、`egress-proxy` 上的 Hysteria 2 `443/udp`（默认 `0.0.0.0:443/udp`）以及可选的
    STUN `3478/udp` 面向公网。一个 Overlay 身份不等于一个监听地址：HY2 使用独立的公网
    通配绑定，与采纳的 Overlay 地址无关。
  - **拆分：** 控制和出口运行在各自节点上，拥有各自的基础设施设备和不同的 Headscale 采纳
    地址；每个节点运行其自身的配置管理 Overlay 客户端。在出口节点上，`egress-ctl` 通过
    仅 Overlay 的 `internal.<domain>` 虚拟主机进行认证/注册/TLS 管理（单机使用回环
    `127.0.0.1:8002`），并在固定 P-256 SPKI 下于
    `https://<adopted-egress-overlay-address>:9100/traffic` 为控制采集器提供服务
    （`/metrics` Prometheus 文本和 `/healthz` 存活检查复用同一监听器；每个请求都要求
    Bearer `egress.metrics_token` 常量时间校验，`no-store`）；`egress-proxy` 仅通过命令
    helper 在 `/run/ownmesh/egress/auth.sock`（`/auth/hy2`）认证 HY2 客户端，并通过
    `/run/ownmesh/egress/gost-auth.sock` 上的 gRPC 插件认证 GOST 客户端，以 proxy-owned
    `0400` 配置中的独立随机 secret 绑定仅回环统计 API `127.0.0.1:21090/tcp`（HY2
    trafficStats）和 `127.0.0.1:21091/tcp`（GOST API/metrics），且不给予客户端流量任何
    出站回环例外；可选 `proxy-stats.sock` 仅辅助/诊断，非唯一统计来源。
- **出口生命周期与 pending 启动（`egress.phase ∈ {pending, active, degraded}` 持久化在
  单行 `egress_registration` 控制表中；加入令牌哈希在 `egress_join_tokens` 中）：** 当
  `features.egress=true` 时，全新的控制节点（单机或拆分）以出口 **pending** 启动。
  启动时不要求 `egress.metrics_url`、SPKI pin 和 SOCKS 端点；pending 配置省略出口出站/
  SOCKS 端点并携带 `egress_available:false`（仅 Overlay 运行，ETag 稳定），控制面健康状态
  报告出口 pending，且在 active 之前不进行任何采集器轮询。出口获得其 Headscale 采纳地址
  和 TLS 密钥/证书后，`egress-ctl` 的经认证注册步骤（`POST /internal/v1/egress/register`；
  一次性加入令牌加服务令牌，仅由 `egress-ctl` 通过其狭窄白名单调用）提交采纳的 Overlay
  地址、TLS SPKI pin/证书、指标端口和节点 id；`meshctl egress join` 启动**两个**
  `egress-proxy` 和 `egress-ctl` 服务，并等待该注册事务提交，期间 `egress-proxy` 不持有
  任何令牌。控制面验证该地址属于出口 Headscale 节点并匹配预期传输方式，然后原子存储唯一
  端点/pin 集合，设置 `egress.phase=active`，递增 `subscription_rev`，失效/重新渲染配置，
  并启动采集。失败时阶段保持 pending，并在不编造占位 URL 或地址的情况下安全重试；重启
  保留 active 阶段；运行时故障进入 degraded，保留最后验证的端点直到恢复，或在端点/pin
  失效时进入 pending。
- **主机网络监听器矩阵：** Caddy 拥有公网 TCP `:80/:443` 及虚拟主机 `mesh`、`hs`、
  `admin`、`internal`；每种部署配置中的每个 Caddy 服务器都显式配置 `protocols h1 h2`
  （仅 TLS 上的 HTTP/1.1 和 HTTP/2；无 HTTP/3/QUIC），因此 Caddy 绝不开放 UDP 443。
  UDP 443 仅归 `egress-proxy` HY2 所有（默认 `0.0.0.0:443/udp`）。Caddy 在**所有部署配置
  中均以 `admin off` 运行**；不存在 `127.0.0.1:2019` 监听器，也不存在配置 API。配置变更
  由 `meshctl`/运维人员执行：校验渲染后的配置（`caddy validate`）、原子替换配置文件，然后
  重启 Caddy 服务/容器；健康检查使用公网/Overlay HTTPS 虚拟主机和 `meshctl status`，
  绝不使用管理 API。`admin` 和 `internal` 仅限 Overlay 来源，并代理到控制面 Unix 套接字
  `/run/ownmesh/control/app.sock`（共享目录模式 `0750`，属主 `10001:ownmesh-http`，套接字
  `0660`；Caddy 以 UID/GID `20001:20001` 加附加组 `ownmesh-http` 运行）。控制面**没有面向
  Caddy 的 TCP 端口**；其唯一的 TCP 监听器是回环 `127.0.0.1:8002`（出口认证，仅 Bearer
  服务令牌，忽略转发头）和 `127.0.0.1:8003`（运维：健康/就绪/指标、
  `POST /ops/v1/maintenance/freeze`、`/ops/v1/maintenance/thaw`、
  `/ops/v1/egress/join-tokens`，Bearer `secrets.dir/ops.token`，位于只读不可变密钥根中的
  `0400`/`10001:10001`，可由主机 root/运维辅助程序读取，绝不在 auth-secrets 中；仅回环，
  绝不经 Caddy 路由）。Headscale 绑定回环 `127.0.0.1:8080`（控制适配器使用的 HTTP API/
  DERP）和仅运维私有的 `127.0.0.1:50443` gRPC（或禁用该 gRPC 监听器），外加公网 STUN
  `3478/udp`。Caddy `hs.<domain>` 仅暴露为固定 Headscale 版本生成的白名单，覆盖客户端
  加入和 DERP 所需的 Tailscale 节点控制/Noise/DERP HTTP 路由；它绝不可代理
  `/headscale.v1.HeadscaleService/*` 或任何管理/后台/指标/调试/swagger/API 路径，其他所有
  路径/方法返回 404。控制适配器仅通过回环 `127.0.0.1:8080` HTTP API 与 Headscale 通信。
  出口监听器：`egress-proxy`（UID 10002）拥有公网/通配 HY2（默认 `0.0.0.0:443/udp`）以及
  采纳 Overlay 上的 SOCKS5 `:21080/tcp` 和 UDP 中继 `:21100-21199/udp`；`egress-ctl`
  （UID 10003）仅拥有采纳 Overlay 上的 HTTPS 流量/指标/健康 `:9100/tcp`（供控制采集器的
  `GET /traffic` JSON、供运维的 `GET /metrics` Prometheus 文本、`GET /healthz` 存活检查；
  无公网入站）。两个
  服务共享主机运行时目录 `/run/ownmesh/egress`（`0750` `10003:ownmesh-egress`）：
  `egress-ctl` 拥有父目录并提供 `auth.sock`、`gost-auth.sock` 和可选 `proxy-stats.sock`
  （`0660`），而
  `egress-proxy` 拥有由提供方创建的可写子目录 `/run/ownmesh/egress/proxy`
  （`0750` `10002:ownmesh-egress`）并在其中创建/重绑 `control.sock`（`0660`）；
  `egress-ctl` 穿越组可访问的子目录进行连接。`egress-ctl` 在 `auth.sock`/`gost-auth.sock`
  （以及可选 `proxy-stats.sock`，仅辅助/诊断，非唯一统计来源）上仅接受对端
  UID 10002，而 `egress-proxy` 在 `control.sock` 上仅接受对端 UID 10003 用于 TLS 重载；
  它们均不可由客户端访问。
- **Headscale 权威寻址与受支持前缀：** 固定 Headscale 版本的顺序分配器从配置前缀中分配
  节点 IPv4/IPv6，渲染的 Headscale 配置模板精确使用这些前缀。`overlay.ipv4_cidr` 必须
  包含于 `100.64.0.0/10` 且为 `/16`–`/24`（默认 `100.64.0.0/16`）；`overlay.ipv6_cidr`
  必须是 Tailscale 受支持 ULA 前缀 `fd7a:115c:a1e0::/48` 内的 `/48`–`/64`（默认/必需；
  `fd00:64::/48` 等任意 ULA 前缀会被配置校验拒绝）。OwnMesh 移除
  `overlay.control_address`、`overlay.egress_address` 以及设备 `address_index`/预分配；
  节点注册后，控制面采纳上报的地址，验证其位于已配置前缀内且唯一，隔离冲突并存储。配置
  校验按阶段区分：加入配置（`phase=join`）使用无路由引导 TUN 的仅链路地址；最终配置
  （`phase=final`）要求 Overlay/TUN 接口使用位于 Overlay 前缀内的 Headscale 采纳地址，
  并复用相同的持久化状态目录和节点身份。基础设施地址（控制和出口）用于渲染 DNS 规则、
  端点和模板；当基础设施地址变化时重新渲染模板（少见：引导、出口加入、重新注册）。一个
  Overlay 身份不等于一个监听地址：采纳的 Overlay 地址适用于仅 Overlay 服务（`egress-proxy`
  SOCKS/中继、`egress-ctl` 流量/指标/健康），而 HY2 使用 `egress-proxy` 上独立的公网/通配
  UDP 绑定。
- **无循环的引导顺序：** 本地准备/密钥/模式/种子数据，不依赖运行中的服务 → 启动 Caddy 和
  Headscale（公网 `hs`/Caddy）→ 控制节点 Overlay 客户端加入 Headscale、获得地址，控制面
  采纳该地址 → 在 Unix 套接字/回环监听器上启动控制面，出口为 **pending**，并渲染使用实际
  地址的 DNS 规则、端点和模板，不含出口端点（`egress_available:false`）→ 签发首个引导包
  （在返回定位符之前，于同一已提交事务中将其精确签名字节密封存入 `bootstrap_bundles`）→
  出口加入、接收/采纳其地址，启动 `egress-ctl` 和 `egress-proxy`，`egress-ctl` 使用一次性
  加入令牌和服务令牌向控制面注册其采纳地址、TLS SPKI pin/证书、指标端口和节点 id
  （`meshctl egress join` 等待该提交）→ 控制面原子设置 `egress.phase=active`，递增
  `subscription_rev`，渲染含出口的配置，并启动采集器 → `doctor`/冒烟测试。客户端配置为
  两阶段（`join` 然后 `final`），其中 `headscale_url = https://hs.<domain>` 与仅 Overlay
  的 `origin = https://admin.<domain>` 彼此独立。
- `meshctl bootstrap` 从一份文档化的模式生成配置、密钥和 Compose 覆盖；它是幂等的，绝不
  打印密钥值。服务身份按服务区分且为数值型：`control-plane` `10001:10001`（rw
  `control-data`，rw `auth-secrets` 仅用于验证器/TOTP，rw 套接字目录，ro 其使用的不可变
  根；无 Caddy/Headscale/出口 TLS 私钥材料）；`caddy` `20001:20001` 加附加组
  `ownmesh-http`（rw `caddy-data`/`caddy-config`，ro 配置，ro 其自有 DNS 密钥
  `secrets/caddy/acme-dns.env` `20001:20001` `0400`；无管理 API）；`headscale`
  `20002:20002`（rw `headscale-data`，ro 配置/密钥）；`egress-proxy` `10002:10002` 加
  附加组 `ownmesh-egress`（ro 配置，ro `/var/lib/ownmesh/egress-tls/hy2/` 证书+密钥通过
  组可读，共享 `/run/ownmesh/egress` 运行时目录，并可写其自身由提供方创建的
  `/run/ownmesh/egress/proxy` 子目录（`0750` `10002:ownmesh-egress`），tmpfs `/tmp`；**无**服务/指标令牌、无控制
  凭证、无可写状态卷、无控制面密钥）；`egress-ctl` `10003:10003` 加附加组
  `ownmesh-egress`（rw `egress-state`，rw 专用 `egress-tls` 目录
  `/var/lib/ownmesh/egress-tls`，属主 `10003:ownmesh-egress` `0750`，`hy2/` 证书 `0644`
  + 密钥 `0440` 对 `egress-proxy` 组可读，`metrics/` 目录 `0700` `10003:10003` 且密钥
  `0400`，ro 服务/指标令牌属主 `10003:10003`，ro 配置，rw 共享 `/run/ownmesh/egress` 套接字
  目录（拥有 `auth.sock`/`gost-auth.sock` 及可选 `proxy-stats.sock`，并穿越 `proxy/` 连接 `control.sock`）；无主密钥、签名密钥或认证密钥）；`overlay-client` `20003:20003`（rw
  `overlay-state`，一次性加入配置）。`secrets.dir/ops.token` 为只读不可变密钥根中的
  `0400` `10001:10001`（可由主机 root/运维辅助程序读取，绝不在 auth-secrets 中）。不存在
  笼统的"所有密钥都归 10001 所有"的说法。出口 TLS 续期仅由 `egress-ctl` 管理：在可写
  `egress-tls` 目录内生成新的 HY2/指标密钥对（临时文件 + fsync + 原子重命名），通过
  `POST /internal/v1/egress/tls` 暂存新的 HY2 和指标 SPKI pin（暂存；经认证服务令牌，仅
  ctl），只有在控制面将 pin 加入订阅 pin 集合、递增 `subscription_rev` 并重新渲染配置，
  且旧 pin 排空窗口结束后，`egress-ctl` 才原子替换证书/密钥，通过
  `/run/ownmesh/egress/proxy/control.sock`（对端 UID 10003）通知 `egress-proxy` 重载，重载自身
  流量/指标/健康监听器，并让控制面通过同一端点退役旧 pin；任何失败都保留旧密钥对和 pin 继续有效。
  不可变根（`master.key`、控制面使用的签名密钥，包括只读 `audit-archive` 密钥）保持只读；
  备份签名密钥仅由主机侧备份辅助程序持有，位于 `/etc/ownmesh/backup-signing-<kid>.key`
  （`0400`，root/运维或专用备份 UID），不挂载到控制面 API 进程。
- **出口进程拆分与狭窄目标防火墙（G3-04，两种部署配置）：** `egress-proxy`（`10002:10002`）
  仅运行 HY2 和 GOST SOCKS5；它没有服务令牌、指标令牌、控制凭证或 API 令牌，仅读取其配置
  和 HY2 TLS 证书/密钥（`egress-tls/hy2/`）。它通过命令 helper 在
  `/run/ownmesh/egress/auth.sock`（`/auth/hy2`）认证 HY2 客户端，并通过
  `/run/ownmesh/egress/gost-auth.sock` 上的 gRPC 插件认证 GOST 客户端，两者均由 `egress-ctl`
  在父运行时目录 `0750` `10003:ownmesh-egress` 中提供，套接字 `0660`，校验对端 UID
  10002（GOST 插件访问受组限制仅代理可用；无 IP 回环）；可选 `proxy-stats.sock` 仅承载
  辅助/诊断数据，非唯一统计来源。代理以 proxy-owned `0400` 配置中的独立随机 secret 绑定
  仅回环统计 API（`127.0.0.1:21090/tcp` HY2 trafficStats、`127.0.0.1:21091/tcp` GOST
  API/metrics）；`egress-ctl` 轮询白名单恰好包含这些回环统计端口，而代理对客户端流量不保留
  任何出站回环例外（绑定自身回环统计是入站监听，不构成出站例外）。UDS 是本地
  的（非 IP），位于父运行时目录 `0750` `10003:ownmesh-egress`，套接字 `0660`，校验对端 UID
  10002。代理的 TLS 重载端点位于其自身由提供方拥有的可写子目录
  `/run/ownmesh/egress/proxy`（`0750` `10002:ownmesh-egress`）中，为 `control.sock`
  （`0660`，校验对端 UID 10003）。其出站策略拒绝所有回环、RFC1918 私有、链路本地、CGNAT/Overlay、组播、元数据
  （`169.254.169.254`、`169.254.0.0/16`、`fd00:ec2::254`）及主机本地目标，仅允许公网
  Internet（SMTP 25/465/587 拒绝）；不存在 IP 回环例外，因此已认证客户端无法代理到控制面
  `8002/8003`、Overlay `internal`/`admin`、局域网、元数据或任何私有/链路本地/组播地址。
  `egress-ctl`（`10003:10003`）运行认证适配器、流量/指标/健康/TLS 管理器、注册/pin 暂存和
  续期；它拥有可写运行时/状态和 `egress-tls` 目录（`0750` `10003:ownmesh-egress`；组包含
  代理；`hy2/` 密钥 `0440` 组可读，`metrics/` 密钥 `0400` 仅 ctl 可读）。其出站白名单仅
  为单机认证/注册/TLS 使用的回环 `127.0.0.1:8002`（或 `[::1]:8002`）、用于携带各自
  secret 轮询本地 HY2/GOST 统计 API 的回环 `127.0.0.1:21090` 和 `127.0.0.1:21091`、拆分
  使用的 Overlay `internal.<domain>` TCP 443，以及解析内部源所需的已配置 DNS 解析器 UDP/TCP 53（无其他
  私有/回环/链路本地/CGNAT/元数据目标）；其入站仅为采纳 Overlay 上的 `:9100/tcp` HTTPS
  （`GET /traffic` JSON 供控制采集器、`GET /metrics` Prometheus 文本、`GET /healthz` 存活
  检查；每个请求 Bearer `egress.metrics_token` 常量时间校验，`no-store`）加本地 UDS
  （`auth.sock`、`gost-auth.sock`、可选 `proxy-stats.sock`，以及连接
  `/run/ownmesh/egress/proxy/control.sock`），无公网入站。该矩阵由 `meshctl` 安装的主机防火墙/cgroup-v2/eBPF 规则强制
  （以真实 UID/cgroup 为键），默认拒绝，记录在部署锁中，若缺失或范围过宽则按 fail closed
  处理（启动和 `doctor` 检查）。
- **备份编排（针对 G3-01/G3-08 更新）：** 备份由主机侧以 root/运维身份运行的
  `meshctl backup` 辅助程序生成（或由具有文档化访问权限的专用备份 UID 生成），该程序对
  控制节点以及拆分时的出口节点具有显式的本地卷访问权限（两份产物在共享 `backup_id` 下
  形成一个复合备份）。辅助程序从只读不可变密钥根读取 `secrets.dir/ops.token`
  （`${state_root}/secrets/ops.token`，`0400` `10001:10001`）（绝不在可写 auth-secrets/
  验证器存储中），并通过回环维护端点（`127.0.0.1:8003` 上的
  `POST /ops/v1/maintenance/freeze` 和 `/ops/v1/maintenance/thaw`）冻结控制面；冻结期间，
  变更返回唯一的维护错误码 `503 maintenance_in_progress`（`settings.maintenance_freeze`
  仅是数据库设置名）。辅助程序排空写入器，快照控制数据库和已静默的 Headscale 数据库
  （包括密封的已签发引导包 blob 及解密所需的主密钥）、密钥/auth-secrets 以及出口 TLS 状态
  （包括 `egress-ctl` 拥有的 `egress-tls`），解冻/重启，然后加密产物、对密文计算哈希，并
  使用主机侧备份签名密钥签署分离式清单（包含加密产物名称/大小/SHA-256 以及逻辑元数据/
  高水位）。审计归档在控制面内部使用其只读 `signing/audit-archive-<kid>.key`（用途
  `audit_archive`）签名，之后才清理被覆盖的行；辅助程序将已验证归档复制到主机外。主机验证
  检查签名和密文哈希/大小，无需解密；age 私有身份绝不存在于服务器上；冻结自动过期/重启
  清除并审计、辅助程序幂等重试/中止以及恢复隔离仍按 `10` §5.2 规定。恢复进入隔离，
  `meshctl restore --quarantine` 轮换实例主密钥（新的 `bundle_key_epoch`），并在同一事务中
  取代/擦除所有恢复出的已签发引导包 blob（设置 `erased_at`、密文置 NULL），强制重新签发
  注册引导包。节点本地的 host-agent `policy-keys.json` pin 状态绝不属于服务器备份（丢失
  需要重新注册主机）。
- 服务器角色（Caddy、Headscale、control-plane、`egress-proxy`、`egress-ctl`、Overlay
  客户端）在 1.x 中**仅为容器**；不存在原生服务器部署或运维路径。受管主机代理是原生服务，
  在各部署配置间保持不变：Windows 和 Linux 均运行统一的 Go `services/host-agent`，监听
  主机 Overlay 地址 `:22380`，进程内 SSH 服务器仅暴露白名单通道（`sftp`、
  `ownmesh-transfer`、`ownmesh-rfb`），原始 VNC 仅回环且只能由代理服务身份访问，临时/回收
  站状态归主机所有，不使用系统 OpenSSH/`authorized_keys`。受管主机还在操作系统保护的
  `policy-keys.json` 中持久化主机策略和密码票据密钥 pin——Linux
  `/var/lib/ownmesh/host-agent/policy-keys.json`（`0600`，目录 `0700`，root/服务 UID），
  Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json`（ACL 仅限 host-agent 服务
  身份/SYSTEM 和管理员）——仅保存模式版本、不可变公钥绑定、状态/退役墓碑以及仅展示用的
  `policy_revision`（无私钥材料，无授权）。安装时 pin 仅在文件不存在（首次启动）时初始化
  该文件；启动时加载持久化状态；损坏按 fail closed 处理并要求重新注册；重启绝不回退到
  陈旧的安装 pin。写入采用临时文件 + `fsync` + 原子重命名 + 目录 `fsync`，并在应用新授权
  之前完成；授权、对端列表和租约截止时间仅存于内存，因此任何重启后代理都必须使用持久化
  pin 获取携带新 nonce 的主机策略响应，并在任何 SSH 之前验证新租约（无陈旧授权）。持久化
  pin 在升级后保留，卸载时移除。
- TLS 默认使用 Caddy 通过 DNS-01 为 `*.<domain>` 签发的 ACME **通配**证书（使证书透明度
  日志不披露仅 Overlay 的 `admin`/`internal` 主机名）；没有 DNS-01 自动化的运维人员可
  选择 `tls.provider=internal-ca`（实验/离线；CA 作为 `control_ca` 在已签名引导包中交付）。
  不支持对仅 Overlay 名称使用按名称 DNS-01。每个 Caddy 服务器都显式设置
  `protocols h1 h2`，从而禁用 HTTP/3/QUIC，并将 UDP 443 留给 `egress-proxy` HY2。
- **已签发引导包的密封存储与公开门户白名单（G3-01）：** 精确的规范已签名引导包字节使用
  AES-256-GCM 密封（密钥在内存中由只读主密钥经 HKDF-SHA256 派生，salt
  `"OwnMesh bootstrap-store v1"`，info `instance_id || "\n" || bootstrap_id`；96 位 CSPRNG
  nonce；带版本的 AAD；12 字节 nonce；`bundle_key_epoch`；`bundle_sha256`；
  `bundle_bytes ≤ 8192`；`erased_at`），并在创建引导包行的同一已提交事务中存入
  `bootstrap_bundles`，发生在引导包或定位符返回之前。签名字节只存储一次，绝不重新生成；
  读取时使用当前主密钥 epoch 解密，验证 SHA-256/长度，并仅在
  `status='issued' ∧ erased_at IS NULL ∧ expires_at > now ∧ device status ∈ {pending, active}`
  时原样返回（`200 no-store`）；其他所有状态（包括已禁用）统一返回 404，查询绝不消费。
  消费、替代、过期、撤销、reset-enrollment 和恢复核对会原子设置 `erased_at`、将密文置
  NULL，并仅保留审计元数据；实例主密钥轮换在同一事务中取代/擦除未结的旧 epoch blob；
  已签发期间轮换授权密钥不会改变已存储字节或指纹。公开门户开放路径集合严格为 `/sub/*`、
  `/usage/*`、`GET /api/v1/well-known/mesh` 和
  `GET /api/v1/bootstrap/{32 lowercase hex}`（仅 Caddy `mesh.<domain>`；不存在于其他任何
  虚拟主机/监听器；其他所有公开 API 路径返回 404；引导包 ID 在日志中脱敏）。

## 后果

- 新用户遵循一份快速入门；高级用户修改部署配置文件，而非代码。
- 容器镜像必须支持多架构（amd64、arm64），并带摘要发布。
- Compose 模板渲染 `network_mode: host`，无桥接网络，也无发布端口映射，并渲染
  `server.socket_path=/run/ownmesh/control/app.sock`、
  `server.egress_auth_bind=127.0.0.1:8002` 和 `server.ops_bind=127.0.0.1:8003`。
  `server.bind`、`server.port`、`server.internal_bind`、`server.internal_port`、
  `behind_proxy`、`trusted_proxies`，以及旧的绑定代理配置和容器网络监听器模型均已移除，
  作为未知键被拒绝；主机 `Host`/`X-Forwarded-*` 头仅通过 Caddy 套接字信任。Caddy 没有
  管理监听器（`admin off`），每个服务器显式设置 `protocols h1 h2`（禁用 HTTP/3/QUIC；
  无 Caddy UDP 443），因此每次配置变更都是校验 → 原子替换 → 重启，来自实际 Headscale、
  `egress-proxy` 和 `egress-ctl` 容器的验收测试必须表明 Caddy 配置读/写/加载/停止均不可能、
  不存在 Caddy UDP 443 套接字，并且真实公网 HY2 通过 UDS/`egress-ctl`/控制面完成认证。
- 控制面根文件系统只读，仅 auth-secrets 卷、数据卷和套接字目录可写；每个服务只看到自己的
  密钥；`egress-ctl` 拥有专用的可写 `egress-tls` 目录用于续期（目录 `0750`
  `10003:ownmesh-egress`，`hy2/` 密钥 `0440` 对 `egress-proxy` 组可读，`metrics/` 密钥
  `0400` 仅 ctl 可读），而 `egress-proxy` 仅挂载配置、`hy2/`（只读）、其运行时子目录
  `/run/ownmesh/egress/proxy`（rw，`10002:ownmesh-egress`）以及共享的
  `/run/ownmesh/egress` 运行时目录。`secrets.dir/ops.token` 为只读根中的 `0400`
  `10001:10001`，绝不在 auth-secrets 中；主机 root/运维辅助程序从该路径读取它。
- 拆分需要第二台主机及其自身的 Overlay 加入；两个节点从 Headscale 获得地址，运维配置中
  不出现任何地址。拆分部署的全新启动经过出口 pending → `egress-ctl` 注册 → active，
  `meshctl egress join` 启动两个服务并等待注册，重启保留 active 状态。HY2 的公网通配绑定
  与采纳的 Overlay 地址无关。
- 出口 UID 防火墙/cgroup 目标矩阵在两种部署配置中都是强制性的，且按 fail closed 处理
  （而非可选）：`egress-proxy` 仅能到达公网 Internet 加 UDS（其回环统计 API `21090`/`21091`
  是入站监听器，不是出站例外）；`egress-ctl` 仅能到达回环 `8002`、用于本地代理统计 API 的
  回环 `21090`/`21091`，或 Overlay `internal` 443 加配置的解析器 53，并仅提供 Overlay `9100`
  （`/traffic` 供采集器、`/metrics` Prometheus、`/healthz`，Bearer `egress.metrics_token`）。
  `ps`/`ss` 套接字归属断言和 UDS 对端 UID 检查（`auth.sock`、`gost-auth.sock`、可选
  `proxy-stats.sock`（仅辅助/诊断，非唯一统计来源）、`control.sock`）是部署验收矩阵的一部分（D-35、D-36）。
- 备份由主机侧辅助程序运行，而非 API 进程；API 绝不持有 Headscale 数据库、出口 TLS 私钥
  或备份签名密钥。备份包含密封的已签发引导包 blob 和主密钥；恢复隔离在提供服务之前在新的
  主密钥 epoch 下擦除所有恢复出的已签发引导包 blob。节点本地的 host-agent
  `policy-keys.json` 不包含在服务器备份中；丢失它需要重新注册主机。
- 主机代理仅在 `policy-keys.json`（`0600`，目录 `0700`，Windows ProgramData ACL 受限）中
  持久化公钥 pin/墓碑，并将授权/租约保存在内存中；任何重启后，在任何 SSH 之前都需要新的
  携带 nonce 的策略响应和租约。
- 开发使用带伪适配器和合成夹具的开发 Compose 部署配置。