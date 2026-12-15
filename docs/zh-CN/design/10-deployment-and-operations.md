# 10 · 部署与运维

状态：待评审草案 · 负责人：运维 · 依赖：`00-product-scope.md`、`01-system-architecture.md`、`04-security-trust-model.md`

本文档定义 OwnMesh 的部署、配置、运行、升级与迁移方式。MUST、MUST NOT、SHOULD、SHOULD NOT 与 MAY 遵循 RFC 2119。所有示例均使用 `example.test` 与 `100.64.0.x`；本文没有任何真实部署。运维专属取值只存在于 `deployment.toml` 与密钥目录中，绝不出现在源码、镜像或仓库夹具中。

## 目录

- [1. 部署模型](#1-部署模型) · [2. 新用户上手流程与 meshctl](#2-新用户上手流程与-meshctl) · [3. 配置](#3-配置) · [4. 网络与证书](#4-网络与证书)
- [5. 生命周期运维](#5-生命周期运维) · [6. 资源与加固](#6-资源与加固) · [7. 从旧私有部署迁移](#7-从旧私有部署迁移) · [8. 部署验收矩阵](#8-部署验收矩阵)

## 1. 部署模型

两种生产配置档案运行相同的已发布镜像：**单主机**（个人用户的默认）与**分离**（控制节点 + 出口节点）。使用假适配器的开发配置档案（`01-system-architecture.md` §5.3）绝不用于生产。每个部署必须恰好运行一个控制平面副本（SQLite 加进程内 SSE 在 1.x 中无法横向扩展），必须按签名发布清单中的摘要引用镜像，且不得将运维数据放入镜像层。

在所有配置档案中，Linux 上所有服务器端容器（Caddy、Headscale、control-plane、egress-proxy、egress-ctl 及可选的容器化覆盖网络客户端）均以 `network_mode: host` 运行。不存在 Docker 桥接网络，也不存在 Compose 发布的端口映射；每个监听器都绑定 §4.5 矩阵中显式的公网、回环、Unix 套接字或已采纳覆盖网络地址。Caddy 是唯一的公网 TLS 终止点，在所有配置档案的每个 server 上以 **`admin off`** 和显式 `protocols h1 h2` 运行（仅 TLS 上的 HTTP/2；禁用 HTTP/3/QUIC，因此 Caddy 绝不打开 UDP 443）：不存在 `127.0.0.1:2019` 监听器，也不存在配置 API；配置变更遵循校验 → 原子替换 → 重启（§4.1）。控制平面**没有面向 Caddy 的 TCP 端口**：Caddy 只通过 Unix 套接字 `/run/ownmesh/control/app.sock` 访问它。控制平面仅有的 TCP 监听器是回环 `127.0.0.1:8002`（出口认证，仅 bearer 令牌）和 `127.0.0.1:8003`（运维：健康、就绪、指标、维护冻结/解冻、出口加入令牌；bearer `secrets.dir/ops.token`）。Headscale 绑定回环 `127.0.0.1:8080`（HTTP API/DERP；控制适配器只使用此回环 HTTP API）与运维人员私有的 `127.0.0.1:50443` gRPC（或禁用该监听器），外加 STUN `3478/udp`；Caddy 的 `hs.<domain>` vhost 仅暴露为固定版本 Headscale 生成的允许列表，覆盖客户端加入与 DERP 所需的 Tailscale 节点控制/Noise/DERP HTTP 路由，绝不暴露 `/headscale.v1.HeadscaleService/*` 或任何管理、指标、调试、swagger 或 API 路径。两种配置档案下出口都拆分为两个 Compose 服务/进程：**`egress-proxy`**（`10002:10002`）仅拥有公网/通配符 Hysteria 2 监听器（默认 `0.0.0.0:443/udp`）以及主机**实际 Headscale 分配覆盖网络地址**上的 GOST SOCKS5 监听器（`:21080/tcp`）和 UDP 中继范围（`:21100-21199/udp`），以 proxy-owned `0400` 配置中的独立随机 secret 绑定仅回环统计 API `127.0.0.1:21090/tcp`（HY2 trafficStats）与 `127.0.0.1:21091/tcp`（GOST API/metrics）（入站监听，不给客户端流量任何出站回环例外）；**`egress-ctl`**（`10003:10003`）拥有仅覆盖网络的 HTTPS 流量/指标/健康监听器（`:9100/tcp`；供控制采集器的 `GET /traffic` JSON、供运维的 `GET /metrics` Prometheus 文本、`GET /healthz`；每个请求 Bearer `egress.metrics_token` 常量时间校验，`no-store`）以及本地 UDS 认证/控制套接字（`auth.sock`、`gost-auth.sock`、可选 `proxy-stats.sock` 仅辅助/诊断；连接 `proxy/control.sock`），并运行认证适配器、流量/指标/TLS 管理器、注册、固定值暂存与续期（§1.4、§4.5）。一个覆盖网络身份不等于一个监听地址：HY2 使用独立的公网通配符绑定，与已采纳的覆盖网络身份无关。单主机中服务器主机恰好只有一个覆盖网络身份（`control` 基础设施设备），两个出口服务都为仅覆盖网络监听器使用该同一已采纳地址；分离配置使用具有不同已采纳地址的独立基础设施设备（§1.4）。

Headscale 是唯一的权威地址分配器。固定版本的 Headscale 从所配置前缀（`overlay.ipv4_cidr`、`overlay.ipv6_cidr`）顺序分配；OwnMesh 不预分配覆盖网络地址，没有 `address_index` 表或配置，也没有 `overlay.control_address`/`overlay.egress_address` 运维键。节点注册时，控制平面采纳 Headscale 报告的精确 IPv4/IPv6 地址，校验其位于已配置前缀内且唯一，隔离冲突并存储。基础设施地址（控制节点、出口节点）在每个节点加入后被发现，用于渲染 DNS 规则、端点、模板与出口监听器；基础设施地址变化时重新渲染模板（少见：首次引导、出口注册或重新注册）。客户端订阅分两阶段：最小的**加入档案**（`phase=join`、`control_url = bundle.headscale_url = https://hs.<domain>`、一次性 `auth_key`、持久状态目录）注册节点并获取 Headscale 分配的地址；节点激活后，使用已采纳地址与完整路由/TLS 固定值渲染**最终档案**（`phase=final`）。档案校验按阶段区分：加入档案使用无路由、仅链路本地的引导 TUN 地址，而最终档案要求 Headscale 采纳的地址（位于已配置支持的覆盖网络前缀内）以及同一持久状态目录且不产生新节点身份。`overlay.ipv4_cidr` 必须是 `100.64.0.0/10` 内的 `/16`–`/24`（默认 `100.64.0.0/16`），`overlay.ipv6_cidr` 必须是 `fd7a:115c:a1e0::/48` 内的 `/48`–`/64`（默认且必需；不支持的前缀如 `fd00:64::/48` 会被拒绝）。出口具有持久化生命周期 `egress.phase ∈ {pending, active, degraded}`：干净的控制节点在 `features.egress=true` 时以 **pending** 启动，待定档案省略出口出站/SOCKS 端点并携带 `egress_available:false`，出口仅在加入后通过认证注册才变为活跃（§1.4）。

```mermaid
flowchart TB
    DEV["所有者设备<br/>覆盖网络成员"]
    subgraph CTRL["控制节点（单主机 = 全部服务；主机网络）"]
        CADDY["Caddy :80/:443 TCP 公网<br/>mesh/hs/admin/internal vhost<br/>protocols h1 h2（无 HTTP/3/QUIC，无 UDP 443）<br/>admin off（无 2019/管理 API）"]
        SOCK["/run/ownmesh/control/app.sock<br/>目录 0750 10001:ownmesh-http"]
        CP["control-plane<br/>127.0.0.1:8002 出口认证（仅 bearer）<br/>127.0.0.1:8003 运维（健康/就绪/指标，<br/>冻结/解冻、加入令牌；ops.token）"]
        HS["Headscale 127.0.0.1:8080 HTTP API/DERP<br/>127.0.0.1:50443 gRPC 运维私有/禁用<br/>STUN 3478/udp 公网"]
        OC["配置管理的覆盖网络客户端<br/>Headscale 分配的控制地址"]
        EGP["egress-proxy 10002:10002<br/>HY2 公网通配符默认 0.0.0.0:443/udp<br/>GOST SOCKS5 21080/tcp，21100-21199/udp<br/>绑定到已采纳覆盖网络地址<br/>无令牌"]
        EGC["egress-ctl 10003:10003<br/>流量/指标/健康 9100/tcp HTTPS（/traffic、/metrics、/healthz；P-256 固定值）<br/>认证适配器/注册/TLS 位于已采纳覆盖网络地址<br/>UDS auth.sock/gost-auth.sock（+ 可选 proxy-stats.sock）/run/ownmesh/egress/*.sock"]
        CADDY -->|"mesh vhost：/sub、/usage、well-known、精确 /api/v1/bootstrap/{32hex}"| SOCK
        CADDY -->|"admin vhost（仅覆盖网络）"| SOCK
        CADDY -->|"internal vhost（仅覆盖网络）"| SOCK
        CADDY -->|"hs vhost：仅固定版本的节点控制/Noise/DERP 允许列表（无管理 gRPC）"| HS
        SOCK --> CP
        CP -->|"仅 Headscale HTTP API 127.0.0.1:8080"| HS
        CP -->|"HTTPS :9100 固定值"| EGC
        OC -.-> CADDY
    end
    DEV -->|"443 tcp：公网 vhost，或经覆盖网络访问 admin/internal"| CADDY
    DEV -->|"443 udp Hysteria 2，覆盖网络上的 SOCKS5"| EGP
    EGP -->|"auth.sock（/auth/hy2）/ gost-auth.sock（GOST gRPC）/ 可选 proxy-stats.sock（对端 UID 10002）"| EGC
    EGC -->|"以 proxy-owned secret 轮询回环代理统计 127.0.0.1:21090/21091"| EGP
    EGC -->|"经 control.sock 重载（对端 UID 10003）"| EGP
    EGC -->|"127.0.0.1:8002 单主机，或分离配置的 internal vhost"| CP
```

在分离配置档案中，新增的出口节点将同一出口镜像作为两个服务运行，即 `egress-proxy` 与 `egress-ctl`，外加自己的配置管理覆盖网络客户端；`egress-ctl` 负责认证/注册/TLS/固定值暂存，并通过 Caddy 仅覆盖网络的 `internal.<domain>` vhost 进行认证（上游是同一个控制平面 Unix 套接字），而 `egress-proxy` 仅通过命令 helper 在 `/run/ownmesh/egress/auth.sock`（`/auth/hy2`）认证 HY2 客户端、通过 `/run/ownmesh/egress/gost-auth.sock` 上的 gRPC 插件认证 GOST 客户端，并以 proxy-owned secret 绑定仅回环统计 API `127.0.0.1:21090`/`:21091`（可选 `proxy-stats.sock` 仅辅助/诊断，非唯一统计来源；无客户端出站回环例外）；控制平面通过覆盖网络拉取 `egress.metrics_url = https://<已采纳出口覆盖网络地址>:9100/traffic`。单主机配置档案将两个出口服务共置于控制节点，并把每个出口端点、SOCKS 端口和指标 URL 渲染到控制节点的已采纳覆盖网络地址上；服务器主机是一个覆盖网络身份（`control` 基础设施设备），出口不加入第二个身份。分离配置将控制与出口作为独立的基础设施设备运行。没有任何节点地址被编译进或在 `deployment.toml` 中配置。

### 1.1 单主机配置档案（默认）

`deploy/compose/compose.yaml` 加上 `egress` 与 `overlay` 叠加文件；`egress` 叠加文件用同一个按摘要固定的 `ownmesh/egress` 镜像定义两个服务 `egress-proxy` 与 `egress-ctl`，但 `user:` 不同。每个服务都使用 `network_mode: host`；监听器按表格和 §4.5 显式绑定。

| 服务 | 镜像 | 主机网络监听器 | 卷 | 健康检查 | 启动条件 |
|---|---|---|---|---|---|
| `headscale` | 上游 Headscale，固定摘要 | 回环 `127.0.0.1:8080` HTTP API/DERP；`127.0.0.1:50443` gRPC 仅运维私有（或禁用）；启用内嵌 DERP 时 `3478/udp` STUN | `headscale-data`（rw，`20002:20002`）、配置（ro）、`headscale.api_key`（ro） | `127.0.0.1:8080` 上的 Headscale `/health` | 本地预备（`migrate`）完成 |
| `migrate` | `ownmesh/control-plane`（一次性） | 无 | `control-data`（rw，`10001:10001`）、配置（ro）、其使用的不可变根（ro） | 以 0 退出 | —（任何服务启动前执行本地预备） |
| `control-plane` | `ownmesh/control-plane` | Unix 套接字 `/run/ownmesh/control/app.sock`（仅 Caddy）；`127.0.0.1:8002` 出口认证；`127.0.0.1:8003` 运维；**无面向 Caddy 的 TCP 端口** | `control-data`（rw）、配置（ro）、其使用的不可变根（ro，挂载于 `/run/secrets`）、`auth-secrets`（rw，挂载于 `/var/lib/ownmesh/secrets`）、套接字目录（rw）；rootfs 只读；UID/GID `10001:10001`；无 Caddy/Headscale/出口 TLS/备份签名密钥 | `127.0.0.1:8003` 上的 `GET /healthz` | `migrate` 完成，控制节点已加入覆盖网络并采纳地址，实际地址配置/模板已渲染；以 `egress.phase=pending` 启动 |
| `egress-proxy`（可选） | `ownmesh/egress`（proxy 入口） | 公网通配符 HY2 默认 `0.0.0.0:443/udp`；已采纳覆盖网络地址 `:21080/tcp`、`:21100-21199/udp`；仅回环统计 API `127.0.0.1:21090/tcp`（HY2 trafficStats）与 `127.0.0.1:21091/tcp`（GOST API/metrics）以 proxy-owned secret 保护；UDS 客户端 `auth.sock`/`gost-auth.sock`（+ 可选 `proxy-stats.sock` 仅辅助/诊断，非唯一统计来源）位于 `/run/ownmesh/egress`，服务器套接字 `/run/ownmesh/egress/proxy/control.sock` | 配置（ro，含每个 API 的 `0400` 统计 secret），`/var/lib/ownmesh/egress-tls/hy2/`（ro，证书+密钥可通过附加组 `ownmesh-egress` 读取），`/run/ownmesh/egress` 父目录（仅穿越，`0750` `10003:ownmesh-egress`）及其自有子目录 `/run/ownmesh/egress/proxy`（`0750` `10002:ownmesh-egress`，代理拥有并创建 `control.sock` `0660`）；**无令牌或控制凭据**，无可写状态卷；rootfs 只读；UID/GID `10002:10002` + 组 `ownmesh-egress` | 进程内健康检查/探测，检查绑定的 HY2/SOCKS 套接字、回环统计 API 以及 `control.sock`/`auth.sock`/`gost-auth.sock` 连通性 | control-plane 健康且出口待定；出口已加入覆盖网络并采纳地址；`egress-ctl` 套接字已创建；仅在认证注册后才变为活跃 |
| `egress-ctl`（可选） | `ownmesh/egress`（ctl 入口） | 已采纳覆盖网络地址 `:9100/tcp` HTTPS（`/traffic` JSON 采集器、`/metrics` Prometheus、`/healthz`；每个请求 Bearer `egress.metrics_token` 常量时间校验，`no-store`）；本地 UDS 提供程序 `/run/ownmesh/egress/auth.sock`、`/run/ownmesh/egress/gost-auth.sock` 与可选 `/run/ownmesh/egress/proxy-stats.sock`（仅辅助/诊断，非唯一统计来源）；客户端 `/run/ownmesh/egress/proxy/control.sock` | `egress-state`（rw）、`/var/lib/ownmesh/egress-tls`（rw，`10003:ownmesh-egress`，`0750`；`hy2/` 证书 `0644` + 密钥 `0440`，供代理组读取，`metrics/` 目录 `0700` `10003:10003`，密钥 `0400`）、服务/指标令牌（ro，`10003:10003`）、配置（ro）、`/run/ownmesh/egress` 运行目录（rw；拥有并创建 `auth.sock`/`gost-auth.sock`、可选 `proxy-stats.sock`），经组 `ownmesh-egress` 穿越 `/run/ownmesh/egress/proxy` 连接 `control.sock`；rootfs 只读；UID/GID `10003:10003` + 组 `ownmesh-egress` | 使用指标令牌和已固定 SPKI 访问 `GET https://<已采纳覆盖网络地址>:9100/healthz` | control-plane 健康且出口待定；出口已加入覆盖网络并采纳地址；`meshctl egress join` 启动两个服务并等待 ctl 注册；仅在认证注册后才变为活跃 |
| `overlay-client`（可选容器；或原生主机客户端） | 上游 Tailscale，固定摘要（或原生主机上配置管理的 sing-box 且 `tailscale.system_interface=true`） | 无公网监听器；主机网络加 `/dev/net/tun` 与 `NET_ADMIN`；持久状态 | `overlay-state`（rw，`20003:20003`）、生成的加入配置（ro） | 后端状态 `Running` | Headscale 健康且引导流程已签发一次性预授权密钥 |
| `caddy` | `ownmesh/caddy`（含所选 DNS 模块的仓库派生镜像） | 公网 `:80/tcp`、`:443/tcp`；每个 server 显式 `protocols h1 h2`（无 HTTP/3/QUIC，无 UDP 443——UDP 443 属于 `egress-proxy` HY2）；**`admin off`**（无 `127.0.0.1:2019`）；UID/GID `20001:20001` 加附加组 `ownmesh-http` | `caddy-data`（rw）、`caddy-config`（rw）、配置（ro）、自有 DNS 密钥 `secrets/caddy/acme-dns.env`（ro，`20001:20001`，`0400`）、套接字目录（ro 或 rw） | 公网/覆盖网络 HTTPS vhost 探测（预期 404/200）及 `meshctl status`；**绝不使用管理 API** | 本地预备完成；`hs` vhost 所需 Headscale 健康；control-plane 启动后出现控制套接字 |

- 主机网络与卷：不存在桥接网络。命名卷为 `headscale-data`、`control-data`、`auth-secrets`、`caddy-data`、`caddy-config`、`egress-state`、`egress-tls`、`overlay-state`。绑定挂载为 `${state_root}/config`（ro）、`${state_root}/secrets` 下按服务划分子目录并仅以只读方式挂载给所属服务、`${state_root}/backups`（仅主机侧备份辅助程序使用），以及专用的可写出口 TLS 目录（卷 `egress-tls`）挂载于 `/var/lib/ownmesh/egress-tls`（`0750`，所有者 `10003:ownmesh-egress`，`hy2/` 可被代理的附加组读取，`metrics/` 仅 `egress-ctl` 可读）。共享套接字目录是主机绑定挂载 `/run/ownmesh/control`，模式 `0750`，所有者 `10001:ownmesh-http`；`ownmesh-http` 组 GID 在安装时分配并记录在 `.env` 中。`app.sock` 由控制平面创建并授予组访问权限（`0660`），只有控制平面和 Caddy 容器挂载该目录。没有其他容器挂载它。出口进程间传输使用单独的主机运行时目录 `/run/ownmesh/egress`（两个出口服务共享的 tmpfs 支持 `/run` 绑定挂载），模式 `0750`，所有者 `10003:ownmesh-egress`；`ownmesh-egress` 组 GID 在安装时分配并记录在 `.env` 中。父目录由提供方 `egress-ctl` 拥有，`egress-ctl` 在此创建 `auth.sock`、`gost-auth.sock`（GOST gRPC 插件；组 `ownmesh-egress` 包含代理 10002；无 IP 回环）和可选 `proxy-stats.sock`（仅辅助/诊断，非唯一统计来源）（`0660`，校验对端 UID）。`egress-proxy` 拥有由提供方创建的可写子目录 `/run/ownmesh/egress/proxy`（`0750`，`10002:ownmesh-egress`），并在其中创建/重绑 `control.sock`（`0660`，对端 UID 10003）；`egress-ctl` 通过组 `ownmesh-egress` 穿越该子目录并连接。两个套接字均保持为客户端不可达的本地 UDS（§4.5）。**按服务身份与挂载矩阵（无统一所有权）：** `control-plane` `10001:10001` —— rw `control-data`、rw `auth-secrets`（仅校验器/TOTP）、rw 套接字目录、ro 其使用的不可变根（`master.key`、主机策略/密码票据/目标权威签名密钥）；无法访问 Caddy/Headscale/出口 TLS 私有材料；`caddy` `20001:20001` 加附加组 `ownmesh-http` —— rw `caddy-data`/`caddy-config`、ro 配置、ro 自有 DNS 密钥 `secrets/caddy/acme-dns.env`（`20001:20001`，`0400`），控制平面永不可读；无管理 API；`headscale` `20002:20002` —— rw `headscale-data`、ro 配置/密钥；`egress-proxy` `10002:10002` 加附加组 `ownmesh-egress` —— ro 配置、ro `/var/lib/ownmesh/egress-tls/hy2/`（证书+密钥可经组读取；密钥 `0440` `10003:ownmesh-egress`）、`/run/ownmesh/egress` 仅穿越加上其自身可写的 `/run/ownmesh/egress/proxy` 子目录用于 `control.sock`、tmpfs `/tmp`；**无**服务/指标令牌、无控制凭据、无可写状态卷、无控制平面密钥；`egress-ctl` `10003:10003` 加附加组 `ownmesh-egress` —— rw `egress-state`、rw `/var/lib/ownmesh/egress-tls`（`0750` `10003:ownmesh-egress`；`hy2/` 证书 `0644` + 密钥 `0440`，`metrics/` 目录 `0700` `10003:10003`、密钥 `0400`；仅 `egress-ctl` 写入）、ro 服务/指标令牌（`10003:10003`）与配置、rw `/run/ownmesh/egress`（拥有 `auth.sock`/`gost-auth.sock` 及可选 `proxy-stats.sock`）加上穿越进入 `proxy/` 以连接 `control.sock`、tmpfs `/tmp`；无控制平面密钥、无主密钥或签名密钥；`overlay-client` `20003:20003` —— rw `overlay-state`、ro 一次性加入配置；主机侧备份辅助程序 —— root/操作员（或专用备份 UID），是 `/etc/ownmesh/backup-signing-<kid>.key`（`0400`）的唯一持有者并具有显式本地卷读取权限。`meshctl` 以 root 运行以创建目录、组（`ownmesh-http`、`ownmesh-egress`）和所有权。
- 可变认证密钥：`admin.verifier` 和 `admin.totp` 只存在于可写命名卷 `auth-secrets` 中，挂载于 `/var/lib/ownmesh/secrets/`（目录 `0700`，文件 `0400`，所有者 `10001:10001`），以读写方式挂载到控制平面和短生命周期的 `meshctl admin` 辅助容器，绝不挂载到其他服务。控制平面根文件系统为 `read_only: true`；`auth-secrets` 是其唯一可写的密钥挂载。不可变根（`master.key`、主机策略/密码票据/目标权威/审计归档签名密钥、出口服务/指标令牌、`secrets.dir/ops.token`）以只读方式挂载于 `/run/secrets`，按服务限定范围；`egress-proxy` 完全接收不到令牌，只有 `egress-ctl` 接收出口服务令牌和出口指标令牌；Caddy 的 DNS 密钥从 `secrets/caddy/acme-dns.env` 只读挂载；出口 TLS 密钥/证书只存在于 `egress-ctl` 所有的可写 `egress-tls` 目录中；备份签名密钥仅供主机侧辅助程序使用，绝不挂载到控制平面 API 进程，而审计归档签名密钥对控制平面只读。
- 健康与日志：间隔 10 s，超时 3 s，重试 6 次，启动期 30 s，`restart: unless-stopped`。`/healthz` 是回环 `127.0.0.1:8003` 上的存活探针。`/readyz` 只报告进程可服务性（配置已加载、数据库已打开/可写、schema 位于最新版本、写入进程存活、签名密钥已加载）；Headscale、出口（`pending`/`active`/`degraded`）和流量状态出现在 `dependencies` 与指标中，绝不改变其 200/503 状态。Caddy 健康检查探测其公网/覆盖网络 HTTPS vhost 和 `meshctl status`；它们从不调用管理 API（因为不存在）。Docker `json-file` 日志使用 `max-size: 10m`、`max-file: 5`、结构化 JSON，且不得包含令牌、cookie、密码或完整订阅 URL。
- 启动顺序由 `meshctl` 负责，是 §2.4 与 §1.4 中的无环状态机：本地预备/密钥/schema/种子（无服务依赖）→ 启动 Caddy 与 Headscale → 控制节点加入覆盖网络并采纳地址 → 渲染实际地址 DNS 规则/端点/模板 → 以出口待定状态启动 control-plane → 首个引导包 → 出口加入/地址采纳，启动两个出口服务（`meshctl egress join` 启动 `egress-proxy` 与 `egress-ctl` 并等待 ctl 注册），`egress-ctl` 认证注册（已采纳地址、SPKI 固定值、指标端口、节点 ID），原子激活并重新渲染档案 → `doctor` 与冒烟测试。仅在首次引导完成后才支持直接运行 `docker compose up`。
- 主机覆盖网络与套接字信任：覆盖网络连通性由配置管理且带持久状态目录的 Headscale 客户端提供——即 Compose 的 `overlay-client`（主机网络、`/dev/net/tun`、`NET_ADMIN`），或操作员原生 Tailscale 客户端（或 sing-box `tailscale.system_interface=true`），使用同一生成的加入配置。没有节点名、地址或密钥被编译进镜像。Caddy 通过 `remote_ip` 观察覆盖网络源地址。`Host` 与 `X-Forwarded-For/Proto` 仅在经由 `app.sock` 到达（即来自 Caddy）时才可信；直接调用 `127.0.0.1:8002` 或 `127.0.0.1:8003` 的调用方无法注入转发的身份，且运维端点绝不由 Caddy 路由。由于 Caddy 以 `admin off` 运行，任何主机网络进程（Headscale、`egress-proxy`、`egress-ctl` 或相邻容器）都无法通过本地 API 读取、写入、加载或停止 Caddy 配置。

### 1.2 分离配置档案

控制节点运行 `headscale`、`migrate`、`control-plane`、`overlay-client` 和 `caddy`；出口节点运行 `egress-proxy`、`egress-ctl` 和自己的 `overlay-client`。镜像完全相同，只有 `MESH_PROFILE=control|egress`、渲染配置、挂载的密钥和监听器不同。

| 关注点 | 控制节点 | 出口节点 |
|---|---|---|
| 公网端口 | `80/tcp`、`443/tcp`（Caddy，显式 `protocols h1 h2`，无 HTTP/3/QUIC，无 UDP 443）；内嵌 DERP 在此运行时 `3478/udp` STUN | 仅 `443/udp`（`egress-proxy` 上的 Hysteria 2，默认公网通配符 `0.0.0.0:443/udp`，独立于覆盖网络身份） |
| 覆盖网络端口 | 除 Caddy `443/tcp`（仅覆盖网络 vhost）外无其他端口；Headscale 与控制监听器仅回环/Unix 套接字 | `egress-proxy`：`21080/tcp`、`21100-21199/udp`（加仅回环统计 API `127.0.0.1:21090/tcp`/`127.0.0.1:21091/tcp`）；`egress-ctl`：流量/指标/健康 `9100/tcp` HTTPS（`/traffic`、`/metrics`、`/healthz`）；所有覆盖网络监听器绑定到出口节点的已采纳覆盖网络地址（单主机：控制节点的已采纳覆盖网络地址；共置出口使用同一覆盖网络身份） |
| 密钥 | 实例主密钥与控制签名密钥（ro，`10001:10001`）、`secrets.dir/ops.token`（ro，`0400`，`10001:10001`，主机辅助程序可读）、auth-secrets 卷（rw）、自有 DNS 密钥（caddy ro，`20001:20001`）；不存在出口 TLS 存在副本、无出口 TLS 私钥；API 中无备份签名密钥 | `egress-ctl`：出口服务与指标令牌（ro，`10003:10003`）、可写 `egress-tls` 目录（rw，`10003:ownmesh-egress`，`0750`；`hy2/` 证书 `0644` + 密钥 `0440` 供代理组读取，`metrics/` 目录 `0700` `10003:10003`、密钥 `0400`）、配置；`egress-proxy`：只有配置和 `hy2/` 证书+密钥，**无令牌或控制凭据**；二者都没有主密钥、控制签名密钥、认证密钥或 DNS 凭据 |
| 加入 | `meshctl bootstrap --profile control`；以出口待定状态启动 | 从 `meshctl egress join-token` 获取一次性令牌，然后 `meshctl bootstrap --profile egress --join <token>`，它会启动**两个**服务 `egress-proxy` 与 `egress-ctl` 并等待 ctl 注册；其覆盖网络客户端加入 Headscale，其分配地址被控制平面采纳，`egress-ctl` 使用一次性加入令牌和服务令牌注册已采纳地址、TLS SPKI 固定值/证书、指标端口和节点 ID；控制平面原子激活 |

- 内部认证：`egress-proxy` 从不见到出口服务令牌或任何控制凭据。它通过 `/run/ownmesh/egress/auth.sock`（`/auth/hy2`，命令 helper）认证 HY2 客户端、通过 `/run/ownmesh/egress/gost-auth.sock`（gRPC 插件）认证 GOST 客户端（提供程序检查对端 UID 10002；可选 `proxy-stats.sock` 仅辅助/诊断，非唯一统计来源），并以 proxy-owned `0400` 配置中的独立随机 secret 绑定仅回环统计 API `127.0.0.1:21090`/`:21091` 供 ctl 轮询；绑定这些 API 仅入站，不给予客户端流量任何出站回环例外。`egress-ctl` 的认证适配器将代理凭据转发给控制平面，同时用 `Authorization: Bearer <出口服务令牌>` 认证自身。在单主机中，`egress-ctl` 直接调用控制平面回环监听器 `http://127.0.0.1:8002/internal/v1/egress/auth`（仅回环、仅 bearer 令牌、忽略转发头）。在分离配置中，`egress-ctl` 调用 `https://internal.<domain>/internal/v1/egress/auth`（`control.internal_url`），Caddy 通过仅覆盖网络的 `internal.<domain>` vhost 代理到 `/run/ownmesh/control/app.sock`。控制平面检查服务令牌、出口服务身份、设备状态及派生凭据 `base64url_nopad(HKDF-SHA256(IKM=master.key, salt=SHA-256(UTF8("OwnMesh hkdf v1")), info="egress-credential-v1" || 0x00 || device_id || 0x00 || u32be(epoch), L=32))`（04 §3.3）。该调用超时 1 s 且故障关闭：任何超时、429、5xx、畸形响应、已禁用/已撤销设备或未知设备都必须拒绝。`egress-ctl` 与控制平面不得缓存正向授权结果；撤销和纪元轮换在下一个认证请求时生效。
- 待定出口与激活：干净的控制节点（分离配置）以 `egress.phase=pending` 启动，且不配置 `egress.metrics_url`、SPKI 固定值或 SOCKS 端点。待定档案省略出口出站/SOCKS 端点并携带 `egress_available:false`（仅覆盖网络运行，ETag 稳定），控制健康报告出口待定，采集器不轮询。出口节点获得 Headscale 采纳地址及其 TLS 密钥/证书后，`egress-ctl` 通过 `POST /internal/v1/egress/register` 执行认证注册（一次性加入令牌来自 `egress_join_tokens` 哈希，加服务令牌；单主机可使用回环 `127.0.0.1:8002` 调用同一内部 API），提交已采纳地址、TLS SPKI 固定值/证书、指标端口和节点 ID；`meshctl egress join` 启动 `egress-proxy` 与 `egress-ctl` 并等待该注册事务提交，而 `egress-proxy` 启动不依赖注册且不持有令牌。控制平面校验地址属于该出口 Headscale 节点并匹配预期传输方式，原子地把单一端点/固定值存入 `egress_registration`，设置 `egress.phase=active`，递增 `subscription_rev`，使档案失效并重新渲染，然后开始采集。注册失败使阶段保持待定，并可安全重试，不会产生占位 URL 或地址；重启保留活跃阶段。
- 采集、传输与规模：控制平面每 2 s 通过覆盖网络拉取 `egress.metrics_url = https://<出口已采纳覆盖网络地址>:9100/traffic`（由 `egress-ctl` 提供；JSON `{at, generation, counters, clock, cycle, earlier[]}`；同一监听器提供 `/metrics` Prometheus 文本与 `/healthz`；每个请求 Bearer `egress.metrics_token` 常量时间校验，`no-store`），携带出口指标令牌，校验 schema 与纪元，验证该出口节点注册时记录的已固定 P-256 SPKI，并通过单一 SQLite 写入进程写入；该监听器必须只绑定已采纳的覆盖网络地址。`egress-proxy` 除仅回环的 `127.0.0.1:21090`/`:21091` 外不暴露任何网络统计监听器（由 `egress-ctl` 以 proxy-owned secret 轮询；可选 `proxy-stats.sock` 仅辅助/诊断，非唯一统计来源）；控制平面为每个出口节点存储一条出口注册（节点地址）和固定值集合。覆盖网络 WireGuard 加服务令牌是必需的基线，可增加来自部署内部 CA 的双向 TLS。一个控制平面可驱动多个出口节点，每个节点有自己的 ID、令牌、已采纳地址和端点。每个出口节点通过一次性加入令牌添加，并从 Headscale 顺序分配器获得地址；控制平面采纳并校验该地址。单主机将出口共置于控制节点的单一覆盖网络身份上，并在同一已采纳覆盖网络地址上渲染仅覆盖网络的监听器；分离配置使用独立的基础设施设备。
- 地址变更：如果基础设施节点的已采纳地址发生变化（重新注册/替换），控制平面根据新地址重新渲染 DNS 规则、端点、出口监听器和订阅模板，客户端随之刷新；任何地址都绝不手工配置。

### 1.3 生产与非容器 systemd 支持边界

- **支持：** 在 Linux x86_64 与 arm64 上通过 Docker Compose 运行的容器，包括 Caddy、Headscale、control-plane、`egress-proxy`、`egress-ctl` 及可选的容器化覆盖网络客户端；这是唯一支持的服务器端运维路径（容器加 `meshctl`）。systemd 只监督 Docker、可选的原生覆盖网络客户端和受管主机代理。Windows 与 Linux 上的受管主机都运行统一的 Go 项目 **`services/host-agent`**（同一代码库配平台适配器）：它监听主机 Headscale 分配的覆盖网络地址 `:22380`，内置进程内 SSH 服务器，仅暴露允许列表中的 `sftp`、`ownmesh-transfer` 和 `ownmesh-rfb` 子系统，以及固定的文件操作/剪贴板/密码轮换 exec 通道，强制执行主机侧 RFB 策略守卫，并管理仅回环可达、仅主机代理服务身份可访问的原始 VNC。主机拥有的 `ownmesh-transfer` 子系统（begin/resume/write/commit/abort/status）在主机上分配不透明传输 ID 和随机 `.ownmesh-part-<uuid>` 临时文件；客户端绝不提供内部临时/回收站路径，原始 SFTP/固定文件操作会拒绝隐藏的内部临时/回收站名称，且无法访问另一传输的状态。持久主机代理状态仅限于操作系统保护的策略密钥固定值文件（Linux `/var/lib/ownmesh/host-agent/policy-keys.json`，Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json`）和主机拥有的传输记录/临时文件；授权、对等端列表和租约截止时间仅驻留内存，任何重启后代理必须先获取带新 nonce 的策略响应和租约，才能处理任何 SSH（§5.4）。主机代理不是服务器角色，不带个人默认值。
- **1.x 不支持：** Headscale、control-plane、Caddy、`egress-proxy` 或 `egress-ctl` 的原生 systemd 部署。旧版服务器单元和旧版主机脚本（系统 OpenSSH、`authorized_keys`、强制命令闸门、VNC direct-tcpip）已移除；§7 给出映射。Rootless Podman、Kubernetes 和 Nix 为社区尽力支持，不设发布门禁，且应使用 `platform/community` 标签。
- **开发：** `deploy/compose/compose.dev.yml` 运行假适配器和合成夹具，且在 `MESH_ENV=production` 时必须拒绝启动。

### 1.4 出口生命周期、注册与身份

控制数据库将 `egress.phase ∈ {pending, active, degraded}` 持久化在单行 `egress_registration` 表中，同时保存注册的端点元组（已采纳覆盖网络地址、SOCKS/指标端口、TLS SPKI 固定值/证书、节点 ID 和传输方式）以及 `egress-ctl` 暂存的固定值。加入令牌为一次性，且仅以哈希形式存储在 `egress_join_tokens` 中。以下状态机具有规范效力：

| 状态 | 进入条件 | 渲染与健康 | 退出 |
|---|---|---|---|
| `pending` | 干净控制节点在 `features.egress=true` 时启动；出口节点重新注册，或注册的地址/固定值已知无效（端点已清除） | 档案省略出口出站/SOCKS 端点并携带 `egress_available:false`（ETag 稳定）；不要求 `egress.metrics_url`/固定值；控制健康显示 `egress: pending`；采集器空闲 | 仅在经过验证的注册事务之后进入 `active` |
| `active` | 来自 `egress-ctl` 的认证出口注册：一次性加入令牌加服务令牌、已采纳覆盖网络地址、TLS SPKI 固定值/证书、指标端口、节点 ID；控制平面校验地址属于该出口 Headscale 节点并匹配预期传输方式，然后原子存储端点/固定值，设置阶段为 active，递增 `subscription_rev`，重新渲染档案并开始采集 | 档案携带出口出站/SOCKS 端点、HY2 与指标固定值以及 `egress_available:true`；采集器使用指标令牌轮询 `egress.metrics_url = https://<已采纳地址>:<指标端口>/traffic`（`/metrics` Prometheus 与 `/healthz` 复用同一监听器） | 激活后采集器/监听器/健康故障时进入 `degraded`；节点身份/地址/固定值失效（重新注册、密钥失陷、替换）时进入 `pending` |
| `degraded` | 激活后的运行时故障（指标不可达、固定值/认证失败、监听器停止） | 保留最后一次验证的端点/固定值，档案保持可用（`egress_available:true`），使出口恢复时客户端可重连；控制健康与告警报告 degraded；采集带退避重试 | 健康/指标恢复且校验成功后进入 `active`；端点/固定值失效时进入 `pending` |

- **单主机身份：** 服务器主机恰好只有一个 Headscale 覆盖网络身份，即 `control` 基础设施设备。共置的 `egress-proxy` 在该同一已采纳覆盖网络地址上绑定 SOCKS/UDP 中继（`:21080/tcp`、`:21100-21199/udp`），`egress-ctl` 绑定流量/指标/健康（`:9100/tcp`）；`egress-proxy` 将 HY2 绑定到所配置的公网通配符地址（默认 `0.0.0.0:443/udp`），独立于覆盖网络身份。出口不作为第二个节点加入 Headscale，单主机中不存在单独的出口地址。一个覆盖网络身份不等于一个监听地址：HY2 使用公网通配符绑定；仅覆盖网络的监听器使用已采纳地址。
- **分离身份：** 控制与出口是独立的基础设施设备，具有不同的已采纳地址；各自运行自己的配置管理覆盖网络客户端并分别注册。控制平面在出口节点尚不存在时以待定状态启动；出口节点的覆盖网络客户端加入、被采纳，`egress-ctl` 注册并按上述流程激活。`meshctl egress join` 启动两个服务并等待 ctl 注册。重启保留 `active`；注册超时/失败保持 `pending`，由出口服务/`meshctl egress join` 幂等重试，不会并发重复激活。
- **出口 TLS 所有权与续期：** 密钥/证书对只存在于可写的 `egress-tls` 目录，归 `egress-ctl` 所有（`0750`，`10003:ownmesh-egress`；组包含 `egress-proxy`）。`hy2/` 保存代理组可读的证书与密钥（密钥 `0440` `10003:ownmesh-egress`）；`metrics/` 保存仅 `egress-ctl` 可读的流量/指标/健康对（目录 `0700` `10003:10003`，密钥 `0400`）。只有 `egress-ctl` 写入这些文件。续期由 `egress-ctl` 管理：在 `egress-tls` 内生成新对（临时文件 + fsync + 原子重命名）→ 通过 `POST /internal/v1/egress/tls` 向控制平面暂存新的 HY2 与指标 SPKI 固定值（服务令牌认证；暂存/退役），控制平面将其加入订阅固定值集合、递增 `subscription_rev` 并渲染档案 → 等待固定值集合/订阅传播（`≥ profiles.refresh_interval` 或操作员显式确认）→ 原子替换证书/密钥，并通知 `egress-proxy` 通过 `/run/ownmesh/egress/proxy/control.sock`（检查对端 UID 10003）重载 HY2，同时重载自己的流量/指标/健康监听器 → 通过同一端点退役旧固定值。暂存、传播、替换或重载过程中任何失败都保持旧对与旧固定值生效，重试幂等；客户端绝不会被搁置（§4.3）。

## 2. 新用户上手流程与 meshctl

### 2.1 前置条件

| 项目 | 要求 |
|---|---|
| 主机与容量 | Linux x86_64 或 arm64 VPS，Ubuntu 24.04 LTS 或 Debian 12+，公网 IPv4，无 CGNAT；root 或 sudo；最低 2 vCPU、2 GB RAM、20 GB SSD（§6） |
| 工具 | Python 3.12（运行 `meshctl.pyz` zipapp 或 wheel）、curl、OpenSSL 3.x、Docker Engine 27+ 与 Compose v2.29+；当 OpenSSL 验证校验和签名时 `minisign` 可选 |
| 域名 | 顶点域如 `example.test`；为 `mesh`、`hs`、`egress` 配置公网 `A`/`AAAA`；用于通配符 DNS-01（`*.<domain>`）的 DNS API 或 RFC 2136 |
| 端口 | 入站 `80/tcp`、`443/tcp`（Caddy，仅显式 `protocols h1 h2`；无 HTTP/3/QUIC）、`443/udp`（`egress-proxy` 上的 Hysteria 2，公网通配符默认 `0.0.0.0:443/udp`）；可选 `3478/udp` 用于 STUN；没有管理、控制、指标或镜像仓库端口对公网开放 |
| 网络 | 用于镜像拉取和 ACME 的出站 HTTPS；NTP 可达；CA 端点可达；不需要云服务商 API、Kubernetes、外部数据库、邮件服务器或 GitHub 账号 |

仅存在三个公开名称：`mesh.<domain>`（订阅/用量及非消费型首次引导查询门户）、`hs.<domain>`（Headscale 控制协议与 DERP）和 `egress.<domain>`（Hysteria 2）。`admin.<domain>` 与 `internal.<domain>` 不得有公网 DNS 记录；它们只通过签名的覆盖网络档案解析（§4.4）。

### 2.2 首次引导时生成或接受的密钥与信任锚

| 材料 | 算法/大小 | 生成方 | 存储位置 | 消费方 | 轮换 |
|---|---|---|---|---|---|
| 实例主密钥 | 32 个随机字节；HKDF-SHA256 根（还在内存中派生出口凭据密钥和用于密封已签发引导包的 AES-256-GCM `OwnMesh bootstrap-store v1` 存储密钥） | `meshctl bootstrap` | 不可变根 `secrets/master.key`，`0400`，只读挂载 | control-plane | 纪元轮换：`meshctl keys rotate instance-master`；轮换在同一事务中取代/擦除旧纪元的未完成已签发引导包密文（§2.5） |
| 管理员校验器 | Argon2id PHC（m=64 MiB，t=3，p=1）；导入时接受旧版 scrypt `salt_hex:hash_hex`（N=16384，r=8，p=1，dklen=32），并在首次登录时重新哈希；无法解析的校验器会使启动/迁移失败，且绝不被重置 | `meshctl bootstrap` 通过提示或 stdin 获取；`meshctl admin` | 可写 auth-secrets 卷 `/var/lib/ownmesh/secrets/admin.verifier`（`0700` 目录，`0400` 文件，所有者 `10001:10001`） | control-plane | `meshctl admin set-password` |
| TOTP 种子（可选） | 160 位 base32 密钥 | `meshctl bootstrap` 或 `meshctl admin totp` | 可写 auth-secrets 卷 `/var/lib/ownmesh/secrets/admin.totp`（`0400`） | control-plane | `meshctl admin totp rotate` |
| 主机策略签名密钥 | Ed25519；每把密钥有不同 `kid`；规范密钥对象 `{kid,purpose,public_key,not_before,not_after}` | `meshctl bootstrap` | 不可变根 `secrets/signing/host-policy-<kid>.key`，`0400`；公钥对象在引导包中分发给受管主机，然后持久化到各主机受操作系统保护的 `policy-keys.json`，且仅通过签名主机策略的 `host_policy_keys` 公告数组更新 | control-plane；主机验证并持久化 | 重叠轮换：生效密钥和每把退役密钥在 ≥7 天（≥2 个轮询间隔）内为所有主机策略响应签名，且在激活前于签名主机策略中公告；每台主机原子持久化经认证的绑定/墓碑，重启时加载已持久化固定值，并要求新的 nonce/租约 |
| 密码票据签名密钥 | Ed25519；与主机策略和目标权威不同；规范密钥对象带 `purpose:"password-ticket"` | `meshctl bootstrap` | 不可变根 `secrets/signing/password-ticket-<kid>.key`，`0400`；公钥对象由目标从引导包固定，持久化在同一 `policy-keys.json` 固定值/墓碑状态中，并通过签名主机策略的 `password_ticket_keys` 公告数组更新 | control-plane；目标验证并持久化 | 与主机策略密钥相同的重叠流程；重叠期间主机策略响应携带生效密钥和每把退役密钥的签名；票据至少按一把已持久化的固定票据密钥验证 |
| 目标权威 | Ed25519；每把密钥有不同 `kid` | `meshctl bootstrap` | 不可变根 `secrets/signing/target-authority-<kid>.key`，`0400`；公钥对象位于引导包和签名清单中 | 客户端验证目标证书和签名清单 | 30 天重叠：清单信封由旧+新双签；所有生效目标证书在新权威退役前重新签发；旧密钥保留为仅验证，直到其证书过期（最长 180 天）。引导包仅用于首次注册、重新注册、恢复或支持窗口之后 |
| 备份签名密钥 | Ed25519；每把密钥有不同 `kid`；主机侧按部署生成的密钥，绝不是项目发布密钥 | `meshctl bootstrap` | 主机路径 `/etc/ownmesh/backup-signing-<kid>.key`（`0400`，root/操作员或专用备份 UID）；不挂载到控制平面 API；公钥离线固定在 `backup-recipient`/配置中 | 主机侧 `meshctl backup` 辅助程序签署分离式备份清单；主机侧验证使用离线固定的公钥 | 使用新 `kid` 的重叠轮换；旧公钥保留用于现有归档 |
| 审计归档签名密钥 | Ed25519；每把密钥有不同 `kid`；用途 `audit_archive` | `meshctl bootstrap` | 不可变根 `secrets/signing/audit-archive-<kid>.key`，`0400`，所有者 `10001:10001`，仅只读挂载到控制平面 | 控制平面在修剪已覆盖行之前签署分离式审计归档清单；`meshctl audit verify` 和主机使用固定公钥验证 | 重叠轮换；旧公钥保留用于现有归档 |
| 出口 TLS 密钥与证书 | P-256 对（HY2 和指标/健康）；365 天自签名证书，同密钥续期使用同一密钥 | `meshctl bootstrap --with-egress`（初始 HY2 + 指标对，由 `egress-ctl` 本地预备生成） | 可写、归 `egress-ctl` 所有的目录 `/var/lib/ownmesh/egress-tls`（`0750`，`10003:ownmesh-egress`；`hy2/` 证书 `0644` + 密钥 `0440` 供 `egress-proxy` 组读取，`metrics/` 目录 `0700` `10003:10003` 密钥 `0400`）；绝不在不可变根中 | `egress-ctl` 拥有/写入二者；`egress-proxy` 只读 `hy2/`；HY2 客户端固定 SPKI SHA-256；控制平面验证 `egress-ctl` 注册时交付的指标 SPKI 固定值 | 同密钥续期保持固定值不变；`meshctl keys rotate egress-tls` 在监听器重载前通过控制平面暂存新的 HY2/指标固定值（§4.3） |
| 发布信任锚 | 项目发布密钥的 Ed25519 公钥 | 离线发布签名环境（气隙工作站或硬件令牌）；发布时由单一维护者签名，第二位维护者任命后实行双人保管（`13-open-source-governance.md` §6，ADR-0010） | `security/release-key.pub`；由 `meshctl` 和客户端固定 | `meshctl upgrade` 和客户端验证发布 | 每年或存疑时；绝不在服务器上生成 |

发布签名私钥不得在控制节点或通用 CI 中生成、存储或使用；首次引导只记录固定的公钥锚，CI 发布任务只验证签名并发布。age 私钥身份不得存放在服务器上；主机只持有 age 公钥接收者、离线固定的公钥，以及仅供主机侧备份辅助程序使用的备份签名密钥 `/etc/ownmesh/backup-signing-<kid>.key`。其他所有私钥都必须以独占创建语义生成。不可变根位于 `${state_root}/secrets` 下，由 `meshctl` 以 root 创建并修改所有者，按所属服务只读挂载：控制平面密钥位于 `secrets/signing/`（包括 `audit-archive-<kid>.key`）和 `secrets/master.key`，所有者 `10001:10001`（目录 `0700`，文件 `0400`）；`secrets.dir/ops.token`（`${state_root}/secrets/ops.token`）同样归 `10001:10001`（`0400`，只读不可变根，主机上 root/操作员辅助程序可读，绝不在可写 auth-secrets/校验器存储中）；Caddy 自有 DNS 密钥 `secrets/caddy/acme-dns.env` 归 `20001:20001`，`0700`/`0400`，控制平面永不可读；出口服务/指标令牌归 `10003:10003`（`0400`），仅只读挂载到 `egress-ctl`（`egress-proxy` 不挂载任何令牌）；Headscale 配置/密钥归 `20002:20002`；覆盖网络加入配置为 `20003:20003`。`admin.verifier` 与 `admin.totp` 只存在于可写 auth-secrets 卷 `/var/lib/ownmesh/secrets/`（所有者 `10001:10001`，`0700`/`0400`）。密钥在创建后不得打印，除了一次性 TOTP 注册和引导包令牌；且必须包含在备份中（主机侧备份签名密钥由主机侧辅助程序备份捕获，绝不由 API 快照捕获）。受管主机在注册时接收从引导包或签名清单固定的主机策略与密码票据公钥对象，然后将经认证的绑定和退役墓碑持久化到操作系统保护的 `policy-keys.json`（`0600`，目录 `0700`；Windows ProgramData ACL 限于服务身份/SYSTEM 和管理员）；安装固定值仅在该文件不存在时初始化它，且不存在按目标的 host token。主机代理在 Target 认证下（源覆盖网络地址映射到生效的 target 行）通过仅覆盖网络的 `internal.<domain>` vhost 获取 `GET /internal/v1/host-policy?nonce=<32 hex>`，每 15 s 轮询一次（最大 30 s）。每个验证通过的响应为 `{payload, signatures:[{kid,signature},...]}`，携带 `policy_revision`、`expires_at`（默认 120 s，最大 300 s）和密钥公告数组。该 `expires_at` 是新认证和所有活跃通道/中继的授权租约；代理在每次验证通过的响应上续租，不重写任何内容，也不假装授权发生变化。获取或验证失败时，最后一个有效的签名租约仅在 `expires_at` 之前保持权威；到期时所有 OwnMesh SSH 会话/通道/中继关闭（故障关闭），拒绝新认证。被禁用或撤销的目标在有界排空窗口内（Target 认证对刚被禁用/撤销的目标仍可用）会收到签名的空授权策略；否则租约到期。`policy_revision` 变化会立即触发通道授权检查；续租不会。主机仅在至少一个签名可由其已持久化的既有固定密钥集合验证时才接受响应或密码票据（资格：固定绑定、验证时当前/未退役）；未知或未固定的见证签名被忽略，而畸形签名编码、重复 `kid`、未知信封/载荷字段、未知 `kid` 但签名已知却不验证、无效密钥对象以及载荷/固定值不匹配均故障关闭。服务器的生效密钥为每个响应签名，重叠期间生效密钥和每把退役密钥都签名；主机不在本地区分生效与前一代。缺失的状态文件仅在首次启动时由安装配置初始化，损坏的状态文件故障关闭并要求重新注册；一旦存在持久化状态，重启绝不回退到过时的安装固定值；新固定值在任何新授权生效前原子持久化（临时文件 + `fsync` + 重命名 + 目录 `fsync`）。授权、对等端列表和租约截止时间仅驻留内存：任何重启后，代理使用已持久化固定值获取带新 nonce 的主机策略响应，并在验证新租约前拒绝所有 SSH（不复用过期授权）。代理绝不写入 `authorized_keys`，也不使用系统 SSH 守护进程。

### 2.3 meshctl 命令界面

`meshctl` 是运维人员 CLI，每次发布以 `meshctl.pyz`（Python 3.12 zipapp）加 wheel 形式提供，支持 Linux x86_64 与 arm64（其他主机上有开发入口点）。它要求 Python 3.12，并依据固定锚验证发布清单。它不得接受通过命令行参数传入的密钥（仅 stdin、文件或提示），必须支持 `--json`，且必须使用退出码 `0` 成功、`1` 运行时失败、`2` 无效配置或用法、`3` 前置条件未满足（DNS、端口、时钟）、`4` 已完成但需人工跟进。本表中的命令名称具有规范效力；`meshctl init`、`meshctl backup`、`meshctl restore --file`、`meshctl passwd` 和 `meshctl totp rotate` 是接受的别名，`meshctl db upgrade` 是由首次引导和升级调用的维护命令，过时的空格分隔迁移子命令别名已移除。

| 命令 | 用途与关键参数 |
|---|---|
| `meshctl config init\|validate\|render` | 写入带注释的 `deployment.toml`；校验 schema 与可达性（包括支持的覆盖网络前缀：`100.64.0.0/10` 内的 IPv4 `/16`–`/24`，`fd7a:115c:a1e0::/48` 内的 IPv6 `/48`–`/64`）；渲染 `.env`、Compose 文件及各服务运行时配置（不含密钥） |
| `meshctl caddy apply-config` | 无需管理 API 应用 Caddy 配置变更：对渲染配置运行 `caddy validate`，原子替换配置文件，重启 Caddy 服务/容器；通过公网/覆盖网络 HTTPS vhost 与 `meshctl status` 检查健康 |
| `meshctl bootstrap` | 按照 §2.4 状态机的幂等首次安装：`--config <deployment.toml>`、`--profile single-host\|control\|egress`、`--with-egress`、`--dns-provider`、`--no-start`、`--join <token>`。干净的控制节点以 `egress.phase=pending` 启动；出口加入/注册将其激活。重复运行会验证并修复；它们不得轮换密钥或覆盖数据 |
| `meshctl up\|down\|status` | 带 `--profile`、`--with-egress` 的服务控制；`status --json` 报告健康、版本、摘要、已采纳覆盖网络地址和出口阶段（`pending`/`active`/`degraded`） |
| `meshctl doctor` | DNS、监听器/端口、TLS 到期、覆盖网络成员关系与已采纳地址、Headscale、出口认证/指标和固定值、SQLite 完整性、时钟偏差、磁盘、密钥模式/所有权、套接字目录/组、公网暴露；`--security` 增加暴露探测 |
| `meshctl device add\|list\|show\|disable\|enable\|reset-enrollment\|revoke\|rotate-token\|rotate-credential` | 注册（`--name`、`--platform`、`--kind`、`--bundle-out`、`--qr`）、检查、禁用/启用、重置注册、撤销、轮换订阅令牌（`rotate-token` 撤销旧令牌并返回 `reauth` 引导包），或轮换凭据（`rotate-credential` 仅返回 `{credential_epoch, subscription_rev}` 元数据，绝不返回引导包/令牌）。禁用保留 Headscale 节点、令牌和密钥，对 `/sub` 返回 404，撤销登录会话，并拒绝出口/主机访问。启用：`proxy_only` 设备无需 Headscale 节点，恢复生效令牌/凭据并返回 `reauth` 引导包；具有有效现有 Headscale 节点/地址的覆盖网络设备返回活跃状态并返回 `reauth` 引导包；节点缺失/无效的覆盖网络设备返回 `409 device_state_invalid` 与 `recovery:"reset-enrollment"`。`reset-enrollment` 仅允许从具有无效/已移除成员关系的 `disabled` 覆盖网络设备执行（绝不从 `revoked`）；它撤销令牌/凭据/密钥/证书/授权/登录会话，将 `headscale_delete_node`/`egress_kick`/`host_revoke` 入队，清除固定地址，将同一设备 ID/名称设为 `pending`，且仅返回元数据（审计 `reset-enrollment`）。`--enroll` 是 CLI 便捷参数，立即执行 `enroll` 调用以返回新的一次性引导包；API 语义保持 reset→pending 然后 enroll |
| `meshctl target enroll\|list\|revoke` | 根据已验证的 SSH 主机密钥签发目标证书（`--device`、`--transport linux-ssh\|exchange`、`--ssh-host-key`）；保留 `linux-ssh`/`exchange` 枚举值作为统一主机代理的平台变体。绝不凭空创建授权。相同的固定值/轮换操作可通过控制台的 `enroll-target` / `rotate-host-key` 动作使用（02 §7.2） |
| `meshctl keys status\|rotate\|generate` | 检查纪元；轮换实例主密钥、主机策略、密码票据、目标权威、审计归档签名、备份签名（主机侧辅助程序密钥）、出口 TLS（密钥有重叠期时使用 `--overlap`；双签名/目标重新签发语义见 §5.3）；`generate release --offline` 用于私有构建 |
| `meshctl admin set-password\|totp\|reset` | 通过与控制平面相同的原子路径在可写 auth-secrets 卷（`/var/lib/ownmesh/secrets/`，临时文件 + fsync + 重命名，所有者 `10001:10001`，模式 `0700`/`0400`）更改校验器或 TOTP；`reset` 是仅限主机 shell 的应急操作，打印一次性本地恢复码 |
| `meshctl audit verify\|export` | 验证哈希链审计日志及签名归档的覆盖范围/签名。控制平面用只读的 `signing/audit-archive-<kid>.key`（用途 `audit_archive`）为每个导出的归档签名，验证签名/摘要，插入 `audit_archives` 行，然后才删除已覆盖的审计行；任何导出/签名/验证失败都会阻止修剪并告警。主机侧 `verify` 检查链、归档签名和覆盖范围 |
| `meshctl backup create\|verify\|restore\|abort\|list` | 主机侧辅助程序（root/操作员或专用备份 UID，显式本地卷访问，从只读不可变密钥根读取 bearer `secrets.dir/ops.token`，绝不使用 auth-secrets）执行协调备份：在 `127.0.0.1:8003` 调用 `POST /ops/v1/maintenance/freeze`，排空写入方，检查点并 SQLite 备份 `control.db`，为 Headscale 快照做静默处理，快照各服务密钥/auth-secrets 及（分离配置的）出口 TLS 状态，调用 `POST /ops/v1/maintenance/thaw`，并重启 Headscale（§5.2）。先加密制品，对密文哈希，用主机侧备份签名密钥签署分离式清单（加密制品名称/大小/SHA-256 及逻辑元数据/`inventory_rev`/高水位），并原子写入；分离配置在共享 `backup_id` 下生成一个复合备份。`verify` 不解密而检查清单签名与密文哈希/大小；`restore` 离线使用 age 私钥身份运行并进入隔离状态；`meshctl restore --quarantine` 执行必需的核对流程（别名 `meshctl restore --file` 保留用于恢复步骤）；`abort` 幂等地释放冻结 |
| `meshctl upgrade check\|apply\|status\|rollback` | 验证签名发布清单、预检、备份、迁移、按顺序重建，或恢复先前版本；任何基于恢复的回滚遵循 §5.2 的隔离路径 |
| `meshctl egress join-token\|join\|register\|status\|rotate-token\|rotate-metrics-token` | 出口生命周期：一次性加入令牌（通过 `POST /ops/v1/egress/join-tokens` 使用 `secrets.dir/ops.token` 或 CLI 签发；控制平面仅在 `egress_join_tokens` 中存储令牌哈希），覆盖网络加入与地址采纳，然后 `join` 启动**两个**服务 `egress-proxy` 与 `egress-ctl` 并等待 `egress-ctl` 注册；认证的 `register` 步骤（`POST /internal/v1/egress/register`，仅由 `egress-ctl` 调用；使用一次性加入令牌和服务令牌提交已采纳地址、TLS SPKI 固定值/证书、指标端口、节点 ID）原子激活待定出口；TLS 固定值暂存/退役通过 `POST /internal/v1/egress/tls`（同样仅 `egress-ctl`）；出口服务/指标令牌轮换只写入控制平面验证副本（`10001:10001`）和 `egress-ctl` 存在副本（`10003:10003`）——`egress-proxy` 从不接收令牌；`status` 报告两个服务状态和注册阶段 |
| `meshctl migrate-legacy --from <legacy-dir> --config <control.toml> [--dry-run\|--apply]` | §7 描述的统一旧版导入；唯一受支持的迁移命令 |
| `meshctl support bundle` | 配置、日志、健康 JSON、版本和 Compose 状态的脱敏归档；绝不含密钥、cookie 或引导包令牌 |

### 2.4 从空主机到已登录的管理控制台

命令在控制主机上运行；`<version>` 是正在安装的发布版本，尖括号中的值为运维输入。

```bash
# 0. 从发布页面下载 meshctl.pyz、SHA256SUMS、其分离签名和 release-key.pub。
#    将 release-key.pub 的 SHA-256 指纹与独立渠道（项目站点/发布公告）比对，
#    然后在运行任何内容之前验证校验和签名。
test "$(sha256sum release-key.pub | cut -d' ' -f1)" = "<release-key-sha256-from-independent-channel>"
minisign -Vm SHA256SUMS -p release-key.pub
#    使用 OpenSSL 验证分离签名的替代方式（PEM 格式的 Ed25519 发布密钥）：
# openssl pkeyutl -verify -pubin -inkey release-key.pem -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum -c --ignore-missing SHA256SUMS
sudo install -m 0755 meshctl.pyz /usr/local/bin/meshctl

# 1. 创建状态根，生成并编辑 deployment.toml（domain、hosts、overlay、[tls]、[tls.acme]、[traffic]）。
sudo install -d -m 0750 /srv/ownmesh && sudo -H meshctl config init /srv/ownmesh

# 2. 校验后首次引导：本地预备、Caddy+Headscale、覆盖网络加入/采纳、渲染、control-plane、首个引导包。
sudo -H meshctl config validate --config /srv/ownmesh/deployment.toml --strict
sudo -H meshctl bootstrap --config /srv/ownmesh/deployment.toml \
  --profile single-host --with-egress --dns-provider <provider>
```

`bootstrap` 会两次提示输入管理密码，并可选注册 TOTP，创建状态根、`ownmesh-http` 与 `ownmesh-egress` 组、共享套接字目录 `/run/ownmesh/control`（`0750`，所有者 `10001:ownmesh-http`）、共享出口运行时目录 `/run/ownmesh/egress`（`0750`，所有者 `10003:ownmesh-egress`，以及由提供方创建的可写 `/run/ownmesh/egress/proxy`，`0750`，所有者 `10002:ownmesh-egress`）、各服务密钥目录（control-plane `10001:10001`，只读根中的 `secrets.dir/ops.token` 为 `0400`；Caddy `secrets/caddy/` 归 `20001:20001` 并带组 `ownmesh-http`；Headscale `20002:20002`；出口令牌 `10003:10003` 用于 `egress-ctl` 存在副本；覆盖网络加入配置 `20003:20003`）、写入 `admin.verifier`/`admin.totp` 的可写 auth-secrets 卷，以及位于 `/etc/ownmesh/backup-signing-<kid>.key`（`0400`，root/操作员）的主机侧备份签名密钥，并打印管理 URL `https://admin.example.test/`、主机策略密钥、密码票据密钥、目标权威、备份签名密钥和发布锚的指纹，以及 `/srv/ownmesh/bundles/` 下为 `owner-device` 准备的一次性首次设备引导包（`0600`，15 分钟后过期，绝不记录日志），其精确的签名绑定字节在返回定位符之前已密封在 `bootstrap_bundles` 中。

首次引导按固定、无环的顺序执行：

1. **本地预备（不依赖服务、覆盖网络、DNS 或公网）：** 校验配置（包括支持的 IPv4/IPv6 覆盖网络前缀）；创建目录、组和按服务所有权；创建控制平面密钥（主密钥、主机策略、密码票据、目标权威、审计归档）、位于 `egress-ctl` 所有的可写 `egress-tls` 目录中的初始 HY2 与指标出口 TLS 对（`hy2/` 供 `egress-proxy` 组读取；`metrics/` 仅 ctl），以及主机侧备份签名密钥；安装以 UID `10002`/`10003` 为键的主机防火墙/cgroup 出口规则，若无法应用则故障关闭；向 auth-secrets 卷植入初始数据；设置 Caddy 自有 DNS 密钥所有权；运行 schema 迁移并植入所有者/基础设施清单。
2. **Caddy + Headscale：** 仅启动 Caddy 与 Headscale。Headscale 绑定回环 `127.0.0.1:8080`、运维私有 `127.0.0.1:50443`（或禁用）及 STUN；Caddy 以 `admin off` 运行（无 `127.0.0.1:2019`），通过通配符 TLS（ACME DNS-01 或内部 CA）提供公网 `hs.<domain>`，且仅代理为固定版本 Headscale 生成的允许列表，覆盖客户端加入与 DERP 所需的 Tailscale 节点控制/Noise/DERP HTTP 路由——绝不代理 `/headscale.v1.HeadscaleService/*` 或管理/指标/调试路径。`admin.<domain>`/`internal.<domain>` 此时尚不可用，因为控制平面未运行。
3. **控制节点覆盖网络加入与采纳：** 为控制节点签发一次性预授权密钥；配置管理的覆盖网络客户端以持久状态目录加入 `https://hs.<domain>`；Headscale 顺序分配器分配节点的 IPv4/IPv6；`bootstrap` 从 Headscale 采纳精确地址，校验其位于已配置前缀内且唯一，并记录。不预分配或配置任何地址。
4. **实际地址渲染：** 根据已采纳地址渲染 DNS 规则/应答（`admin`/`internal` 指向已采纳控制覆盖网络地址）、端点、`server.headscale_url`/源以及档案模板。出口待定时，不渲染出口指标 URL/固定值/SOCKS 端点；待定档案省略出口出站/SOCKS 端点并携带 `egress_available:false`。基础设施地址变化时（首次引导、出口注册、重新注册）重新渲染。
5. **control-plane：** 使用渲染配置启动控制平面；它绑定 `/run/ownmesh/control/app.sock`、`127.0.0.1:8002` 和 `127.0.0.1:8003`，Caddy 将 vhost 代理到该套接字。在 `features.egress=true` 时，干净的控制节点（单主机或分离）以 `egress.phase=pending` 启动；启动时不要求 `egress.metrics_url`、固定值和 SOCKS 端点，健康报告出口待定，无采集器轮询。
6. **首个引导包：** 签发首个 `purpose=enroll` 引导包，在返回引导包/定位符之前，于同一已提交事务中将其精确的规范签名绑定字节签名并密封到 `bootstrap_bundles`，并打印管理 URL 和密钥指纹（控制台关闭或重启后的稍后查询返回相同字节/指纹）。
7. **出口加入与注册：** 启用时，在分离配置的出口节点上执行 `meshctl bootstrap --profile egress --join <token>` 进行本地预备，用一次性预授权密钥加入其覆盖网络客户端，等待控制平面采纳其 Headscale 分配地址，在该实际覆盖网络地址上渲染出口监听器（HY2 位于所配置的公网通配符 UDP 地址；SOCKS/中继和流量/指标/健康位于已采纳覆盖网络地址；代理仅回环统计 API `127.0.0.1:21090`/`:21091`），并启动**两个**服务。`egress-ctl` 执行认证注册步骤（一次性加入令牌加服务令牌，走其狭窄允许列表：单主机回环 `127.0.0.1:8002`，或分离配置覆盖网络 `internal.<domain>` TCP 443），并发送已采纳覆盖网络地址、TLS SPKI 固定值/证书、指标端口和节点 ID；控制平面校验地址属于该出口 Headscale 节点并匹配预期传输方式，原子存储端点/固定值，设置 `egress.phase=active`，递增 `subscription_rev`，使档案失效并重新渲染，然后开始采集。`meshctl egress join` 启动两个服务并等待 `egress-ctl` 注册提交后再报告完成。失败使阶段保持待定，并可安全重试，不会产生占位 URL/地址。单主机中，共置出口服务使用控制节点的已采纳地址和单一覆盖网络身份（无第二个 Headscale 节点）。随后 `egress-ctl` 对回环 `127.0.0.1:8002`（单主机）或 `internal.<domain>` vhost（分离）运行认证自检，`egress-proxy` 自检其本地 UDS 认证路径和 HY2/SOCKS 监听器。重启保留活跃阶段。
8. **Doctor 与冒烟测试：** `meshctl doctor --security`、首个客户端上手以及订阅/认证冒烟测试通过。

1. **注册第一台设备。** 通过本地渠道传输引导包：紧凑定位符（`ownmesh://join/v1?s=<percent-encoded canonical portal_origin>&b=<bootstrap_id>&f=<64-lowercase-hex bundle fingerprint>`，≤512 字节，仅用于注册的单个 Q/H 二维码，二维码绝不含引导包/令牌/成员密钥）或完整引导包 JSON（文件/粘贴，≤8 KiB）在客户端导入（§2.5）。定位符在本地校验，显示目标门户主机和指纹摘要，并在任何请求之前要求显式“获取引导包”确认；随后客户端在受保护的物理网络套接字上获取 `GET <s>/api/v1/bootstrap/<b>`（无 cookie/令牌/请求体，禁用重定向/代理，≤8 KiB），校验 schema/签名/`portal_origin==s`/`bootstrap_id==b`/完整指纹==`f`，并在存储任何内容之前显示完整指纹/字段确认屏（手动 JSON 从不发起获取）。确认后，客户端从公网物理网络门户获取加入档案（受保护套接字，使用 `X-OwnMesh-Bootstrap` 原子消费引导包；查询从不消费），使用一次性预授权密钥启动 VPN，带退避轮询订阅直到 `phase=final`（≤60 s），校验并原子切换到最终档案，安装签名 DNS 规则，然后登录到仅覆盖网络的管理源。定位符/引导包是凭据，不得通过聊天或电子邮件发送；定位符/二维码/引导包数据绝不记录日志或自动应用，已注册设备重新引导是破坏性操作，仅在新状态完全存储后才擦除旧信任。
2. **确认覆盖网络。** `meshctl device list` 必须显示设备在线及其 Headscale 分配的覆盖网络地址，`meshctl doctor` 必须通过其覆盖网络和 DNS 检查。
3. **从已注册设备打开管理控制台。** `https://admin.example.test/` 仅通过覆盖网络档案解析。使用密码和 TOTP 登录，然后将设备密钥注册为可信设备。敏感操作要求 **Fresh** 密码+TOTP 登录会话；仅可信设备或过期的登录会话会以 `403 fresh_login_required` 被拒绝，并使用 `POST /api/v1/session/step-up`（密码 + TOTP；保留登录会话 ID/cookie 和 UI 草稿）。
4. **注册其余设备与目标，安装主机代理，然后安排备份。** 使用控制台或 `meshctl device add`；在 `meshctl target enroll` 之前离线核验 SSH 主机密钥；在 Windows/Linux 受管主机上安装签名的 `services/host-agent` 包，并通过相应的 `enroll-target`/`rotate-host-key` 动作注册（代理生成其主机密钥；原始 VNC 保持仅回环、仅代理可访问）；运行一次主机侧 `meshctl backup create` 辅助程序，并配置每日主机侧计划任务（§5.2）。
5. **应急访问。** 如果首个引导包过期，控制主机上的 root shell 可运行 `meshctl device add --name <device> --platform <platform> --bundle-out -`。不存在网络可达的应急路径。

**干净主机验收清单（C-01）。** 仅满足 §2.1 前置条件的新 Linux VM 必须通过以下全部条目，快速开始才视为验证通过：

- `release-key.pub` 的 SHA-256 指纹与通过独立渠道发布的值一致，且 `SHA256SUMS` 签名通过 OpenSSL 或 minisign 验证；`sha256sum -c` 对 `meshctl.pyz` 成功。
- `meshctl.pyz` 在 Python 3.12 下运行，`config init`/`validate --strict` 成功，且 `bootstrap` 在没有任何预装仓库状态的情况下完成。
- 每个服务容器使用 `network_mode: host`；不存在 Docker 桥接网络；控制平面没有面向 Caddy 的 TCP 端口；`127.0.0.1:8002`/`127.0.0.1:8003` 和 Headscale `127.0.0.1:8080` 仅回环；Headscale `127.0.0.1:50443` 为运维私有或禁用；Caddy **没有** `127.0.0.1:2019` 监听器（`admin off`）；每个 Caddy server 都显式设置 `protocols h1 h2`（禁用 HTTP/3/QUIC；无 Caddy UDP 443 套接字，该端口仅属于 `egress-proxy` HY2）；Caddy 仅能访问 `/run/ownmesh/control/app.sock`（目录 `0750` `10001:ownmesh-http`，套接字 `0660`）。
- 首次引导在控制平面启动前即可访问公网 `https://hs.<domain>`；控制节点获得 Headscale 分配地址并被采纳和校验（无预分配地址）；`admin.<domain>`/`internal.<domain>` DNS 规则解析到该已采纳地址；分离配置的出口节点同样获得并采纳自己的 Headscale 分配地址，并通过 `egress-ctl` 注册激活；单主机出口为仅覆盖网络监听器复用控制节点的地址和身份，而 `egress-proxy` 将 HY2 绑定到公网通配符 UDP 地址；干净的控制节点在注册成功前报告出口待定。
- 按服务所有权/模式成立：控制平面/签名根 `10001:10001`（`0700`/`0400`）、Caddy DNS 密钥 `secrets/caddy/acme-dns.env` `20001:20001`（`0400`，容器以 `20001:20001` 运行并属 `ownmesh-http` 组）、Headscale `20002:20002`、出口服务/指标令牌 `10003:10003`（仅挂载到 `egress-ctl`；`egress-proxy` 无令牌或控制凭据）、可写 `egress-tls` 目录 `10003:ownmesh-egress`（`0750`；`hy2/` 证书 `0644` + 密钥 `0440` 供代理组读取，`metrics/` 目录 `0700` `10003:10003` 密钥 `0400`）、共享 `/run/ownmesh/egress` 运行目录 `10003:ownmesh-egress`（`0750`，套接字 `0660`）、覆盖网络状态/加入 `20003:20003`；`secrets.dir/ops.token` 位于只读密钥根中，`0400` `10001:10001`，且不在 auth-secrets 中；备份签名密钥位于主机侧 `/etc/ownmesh/backup-signing-<kid>.key`，且不在控制平面挂载中；`admin.verifier`/`admin.totp` 位于可写 auth-secrets 卷 `/var/lib/ownmesh/secrets/`（`10001:10001`，`0700`/`0400`）；已注册的受管主机在平台路径持有 `policy-keys.json`（`0600`，目录 `0700`），且主机代理状态不在服务器备份中。
- `https://admin.example.test/` 只能从已加入覆盖网络的设备访问；公网 `mesh.example.test` 对 `/`、所有其他 `/api/*`、无效/多余引导路径和 `/healthz` 返回 404，对 `/sub/<token>`、`/usage/<token>`、`/api/v1/well-known/mesh` 以及有效的已签发 `GET /api/v1/bootstrap/<32 个小写十六进制>` 返回 200；引导查询为 `no-store`，无 ETag/cookie/CORS，返回完整签名引导包 JSON（≤8 KiB）且不消费，对未知/过期/已消费/已被取代/已撤销/已禁用/已擦除状态返回统一 404，按源 IP 限流，从访问日志中脱敏其路径/ID，且绝不在 admin/internal/hs/ops/egress 上可达；`hs.example.test` 仅暴露为固定版本 Headscale 生成的允许列表（覆盖节点控制/Noise/DERP HTTP 路由），对 `/headscale.v1.HeadscaleService/*`、`/api/v1`、`/metrics`、`/debug`、`/swagger` 及未知路径返回 404；真实固定版本的 Tailscale/sing-box 客户端可通过 `hs.<domain>` 加入并使用 DERP；直接发往回环监听器的伪造 `Host`/`X-Forwarded-*` 被忽略。
- 第一台设备通过两阶段加入/最终档案注册，获取经签名清单验证的档案订阅，且 `meshctl doctor --security` 通过。
- 主机侧 `meshctl backup create` 通过维护冻结/静默序列成功，主机侧 `meshctl backup verify` 不解密即验证签名清单与加密密文名称/哈希/大小，恢复到干净主机后进入隔离状态直到 `meshctl restore --quarantine` 完成，且回滚流程已记录在案。

### 2.5 客户端上手

| 客户端 | 引导包接收 | 覆盖网络与 DNS | 密钥存储 | 备注 |
|---|---|---|---|---|
| Web 控制台 | 无；从已连接覆盖网络的设备打开 | 主机操作系统覆盖网络加已安装的分域 DNS 规则 | IndexedDB 中的可信设备 P-256 密钥（不可导出） | 非覆盖网络主机上的浏览器无法访问 `admin.<domain>`；桌面端内嵌同一 UI |
| 桌面端（Windows、Linux） | 紧凑定位符深链接或完整引导包 JSON 文件/粘贴（≤8 KiB）；显式审阅/获取后完整确认 | 使用两阶段加入/最终档案和档案 DNS 规则的操作系统级 sing-box 服务或按应用隧道 | 操作系统密钥环/保管库；设备密钥本地生成；进程内 SSH 签名器使用操作系统保管库/CNG 不可导出 P-256 密钥（Linux Secret Service 密钥仅加载到零化内存） | 不依赖系统 OpenSSH，无临时密钥文件；构建时绝不内嵌控制源、锚或对等端列表；手动 JSON 从不发起获取 |
| HarmonyOS | 二维码/深链接定位符（≤512 字节；在公网查询获取之前显式“获取引导包”确认）或引导包 JSON 粘贴/文件 ≤8 KiB；二维码仅用于注册 | 内嵌 sing-box VPN 扩展；HUKS 支持的密钥 | HUKS；订阅令牌存放于 Asset Store | API 24+；需要 VPN 扩展权限；定位符/二维码绝不含引导包/令牌/成员密钥 |
| Android | 二维码/深链接定位符（≤512 字节；在公网查询获取之前显式“获取引导包”确认）或引导包 JSON 粘贴/文件 ≤8 KiB；二维码仅用于注册 | 内嵌 libbox `VpnService`（`libbox` 由固定 sing-box 源码标签构建，C-05）；前台服务 | Android Keystore P-256 | API 26–36；arm64 发布；不需要 Google 服务；定位符/二维码绝不含引导包/令牌/成员密钥 |

引导包是 `04 §4.1` / `contracts/bootstrap` 所拥有的 schema：`v`（=1）、`instance_id`、`origin`（规范 HTTPS 管理源，无路径）、`portal_origin`（规范公网门户源）、`internal_origin`（规范仅覆盖网络内部源）、`subscription_url`（`portal_origin` 上的规范 HTTPS URL，以 `/sub/{43 字符令牌}` 精确结尾）、`token`、`device{id,name,kind}`（`kind` 为 `client`、`target`、`infrastructure` 或 `proxy_only`）、`purpose`（`enroll` 或 `reauth`）、`bootstrap_id`、`issued_at`、`expires`、`signature`、`authority_keys`、条件性的 `membership_key`（一次性覆盖网络注册密钥：覆盖网络节点的 `enroll` 必需，`proxy_only` 及所有 `reauth` 引导包中不存在）、条件性的 `headscale_url`（`https://hs.<domain>`，覆盖网络节点引导包必需；档案 `control_url` 须对其校验，绝不针对 `origin` 校验）、`host_policy_keys` 与 `password_ticket_keys`（设备为受管主机 / `device.kind == "target"` 时必需）、`dns_rules`，以及可选的 `control_ca`（base64url DER，仅当部署使用 `tls.provider = "internal-ca"` 时必需）。四个源（`origin`、`portal_origin`、`internal_origin` 及适用时的 `headscale_url`）必须是互不相同的规范源。所有密钥列表使用规范密钥对象 `{kid, purpose, public_key, not_before, not_after}`；`authority_keys` 非空，且引导包签名由其中一个条目生成。不存在 `role` 或 `version` 字段。完整签名引导包 JSON ≤8 KiB（8192 字节），用于粘贴、文件导入和引导查询响应；二维码/深链接定位符 ≤512 字节，仅按固定顺序携带 `s`、`b`、`f`，主机为 `join`、路径为 `/v1`、规范百分号编码，且绝不内嵌引导包/令牌/成员密钥；`f` 是对包含 `signature` 的完整签名引导包计算的完整 64 位小写十六进制 `OwnMesh bootstrap v1` 指纹（04 §3.3）；有效期为 ≤15 分钟。旧版内嵌引导包的深链接会被拒绝。

引导包生命周期：待定设备的首次 `GET /sub/{token}` 必须携带 `X-OwnMesh-Bootstrap: <bootstrap_id>`，并原子地将 `bootstrap_bundles` 从已签发转为已消费，同时返回加入档案；同一引导包 ID 的第二次使用返回 `409 bootstrap_consumed`；消费后，档案阶段刷新仅由持久令牌授权。过期/未使用的引导包校验失败。`rotate-token` 撤销旧令牌并返回 `reauth` 引导包（无 `membership_key`）；`rotate-credential` 仅返回元数据（`{credential_epoch, subscription_rev}`），设备使用现有令牌刷新；`rotate-credential` 绝不返回引导包或令牌。`disable` 保留 Headscale 节点、令牌和密钥，禁用期间对 `/sub` 返回 404，撤销登录会话，并拒绝出口/主机访问。`enable` 有三条可达分支：（1）`proxy_only` 设备无需任何 Headscale 节点即可启用，恢复生效令牌/凭据并返回 `reauth` 引导包；（2）现有 Headscale 节点/地址有效的覆盖网络设备返回 `active`，并返回新的 `reauth` 引导包（此前客户端因 404 停止轮询）；（3）Headscale 节点缺失/无效的覆盖网络设备返回 `409 device_state_invalid` 与 `recovery:"reset-enrollment"`——UI 绝不提供不可能的 `enroll`，而是提供**重置注册**（Fresh `reset-enrollment` 动作），将同一禁用设备移至 `pending`，之后 `enroll` 返回新的一次性引导包。`reset-enrollment` 不允许从 `revoked`（终态）执行。客户端必须拒绝源证书、锚指纹或实例 CA（`control_ca`）不匹配的引导包。重新注册设备名称时，必须先撤销先前令牌和可信密钥。

公网引导查询：`GET /api/v1/bootstrap/{bootstrap_id}` 仅由 Caddy 在公网 `mesh.<domain>` vhost 上以精确的允许列表路由 `GET /api/v1/bootstrap/<32 个小写十六进制>` 暴露，且在 `admin.<domain>`、`internal.<domain>`、`hs.<domain>`、回环 `8002/8003` 和出口监听器上不存在。它无需认证（128 位 `bootstrap_id` 能力），无 cookie/登录会话/CORS，仅在引导包为 `status='issued'`、`erased_at IS NULL`、未过期且设备状态为 `pending` 或 `active` 时返回完整签名引导包 JSON 对象（≤8 KiB，无包装）（禁用设备在禁用期间得到统一 404，即使其密封 blob 可能在过期前仍保留；`/sub` 在禁用期间同样返回统一 404），从不消费（消费仍由首个携带 `X-OwnMesh-Bootstrap` 的 `/sub` 完成），使用 `Cache-Control: no-store` 且无 ETag/Last-Modified，对一切未知/过期/已消费/已被取代/已撤销/已禁用/未签发/已擦除状态返回统一 `404 not_found`。它按源 IP 限流，且其路径/ID 像 `/sub/{token}` 一样从 Caddy/访问日志和 `problem.instance` 中脱敏。客户端校验定位符，并在获取之前要求显式“获取引导包”确认，仅通过受保护的物理网络套接字获取 `<s>/api/v1/bootstrap/<b>`，不带 cookie/令牌/请求体/重定向/代理/环境代理，然后在完整确认屏之前校验 schema/签名/`portal_origin==s`/`bootstrap_id==b`/完整指纹==`f`/8 KiB；手动粘贴/文件引导包 JSON ≤8 KiB 从不发起获取。定位符绝不自动替换状态；已注册设备的重新引导需要破坏性确认，且仅在新状态完全存储后才擦除旧信任。详情：04 §4.2–§4.3、02 §4.3、09 §2.3。

**密封的不可变已签发引导包存储（G3-01）。** `bootstrap_bundles` 在创建引导包行的同一 `BEGIN IMMEDIATE` 事务中、在引导包被显示或其定位符被返回之前，存储精确的规范签名引导包字节：`bundle_ciphertext BLOB`（规范签名字节的 AES-256-GCM 密文）、`bundle_nonce BLOB(12)`、`bundle_aead TEXT NOT NULL CHECK(bundle_aead = 'aes-256-gcm')`、`bundle_key_epoch INTEGER NOT NULL`（实例主密钥纪元）、`bundle_sha256 BLOB(32) NOT NULL`（明文规范签名字节的 SHA-256）、`bundle_bytes INTEGER NOT NULL`（≤8192）以及 `erased_at TEXT NULL`。存储密钥在内存中从只读 `master.key` 派生（无额外密钥文件）：HKDF-SHA256(ikm = 实例主密钥, salt = UTF8 `"OwnMesh bootstrap-store v1"`, info = UTF8(`instance_id || "\n" || bootstrap_id`), 长度 32)；96 位 CSPRNG nonce；AAD = UTF8(`"OwnMesh bootstrap-store v1\n" || instance_id || "\n" || bootstrap_id || "\n" || device_id || "\n" || purpose || "\n" || expires_at || "\n" || bundle_sha256_hex`)。签名规范字节只存储一次且绝不重新生成（Ed25519 签名是确定性的），因此定位符指纹在查询、服务重启和权威密钥轮换之间保持稳定。签发顺序为创建引导包 → 签名 → 密封 → 插入行 + 密封记录 → 持久提交 → 返回引导包/定位符；引导包行不得在无有效密封 blob（`erased_at IS NULL`）的情况下作为 `issued` 存在。公网门户路由上的检索使用当前主密钥纪元解密，校验 `bundle_sha256` 和字节长度，并原样返回存储字节（`200`、`Cache-Control: no-store`、相同签名/指纹）；普通 `/sub` 令牌查询仍仅读取摘要，绝不密封引导包 blob。终局擦除在以下时机原子地设置 `erased_at = now`、将密文置 NULL，并仅保留审计元数据：首次 `/sub` 消费、取代（新引导包/令牌重置/注册重置）、过期清理器、设备撤销、reset-enrollment 以及恢复隔离核对；`disable` 保留密封 blob（若未过期），但设备禁用期间检索返回统一 404。轮换实例主密钥会改变 `bundle_key_epoch`，并在同一轮换事务中取代/擦除旧纪元所有未完成的已签发 blob（已签发引导包存活 ≤15 分钟；设备接收新引导包）；引导包已签发期间轮换权威密钥不改变存储字节或指纹。备份包含密封 blob（在 `control-data` 中）和主密钥；恢复进入隔离，`meshctl restore --quarantine` 在新主密钥纪元下擦除所有恢复的已签发引导包 blob，强制使用新的注册引导包。`02`/`04` 中的公网门户服务集恰为 `/sub/*`、`/usage/*`、`GET /api/v1/well-known/mesh` 和 `GET /api/v1/bootstrap/{32 个小写十六进制}`；其他所有公网 API 路径返回 404，且该允许列表与 §4.1 中 Caddy 的路由表一致。

平台专属的上手、安全存储、VPN 生命周期和 `libbox` 构建细节由 `09-mobile-harmony-android.md` 负责；本节只定义面向部署的引导包与源行为。

## 3. 配置

### 3.1 `deployment.toml` 字段

该文件由 `meshctl config init` 生成，由 `contracts/` 中的 schema 版本化，并以拒绝未知键的方式校验。不存在覆盖网络地址键，也不存在 `server.bind` 风格键：所有服务使用主机网络，控制平面按 §4.5 的固定 Unix 套接字与回环矩阵监听，Headscale 仅回环，Caddy 以 `admin off` 运行——无管理 API 或 `127.0.0.1:2019` 监听器，配置变更遵循校验 → 原子替换 → 重启（§4.1）。公网门户和管理源由 `instance.portal_host` 与 `instance.admin_host` 派生；`headscale_url` 由 `instance.headscale_host` 派生。

| 键 | 类型 | 默认值 | 约束与含义 |
|---|---|---|---|
| `instance.domain` | string | — | 必需的顶点域；每个主机名必须是其严格子域 |
| `instance.portal_host` | hostname | `mesh.<domain>` | 公网；仅订阅/用量路由、well-known 和精确的非消费型引导查询（`GET /api/v1/bootstrap/{32hex}`）；其他所有路径 404 |
| `instance.headscale_host` | hostname | `hs.<domain>` | 公网；仅固定版本 Headscale 的 Tailscale 节点控制/Noise/DERP HTTP 路由的渲染允许列表（绝无管理 gRPC 或管理/指标/调试/swagger/API 路径）；渲染出的 `headscale_url = https://<headscale_host>` |
| `instance.admin_host` | hostname | `admin.<domain>` | 仅覆盖网络；不得有公网 DNS 记录 |
| `instance.internal_host` | hostname | `internal.<domain>` | 仅覆盖网络；用于 `/internal/v1/egress/auth` 与 `/internal/v1/host-policy` 的内部 vhost（Caddy → `app.sock`）；运维健康/指标仍为回环 `127.0.0.1:8003` |
| `instance.egress_host` | hostname | `egress.<domain>` | Hysteria 2 服务器名与证书 SAN；公网 `A`/`AAAA` |
| `instance.timezone` | IANA 名称 | `UTC` | 配额周期与 UI 显示；审计时间戳为 UTC |
| `instance.acme_email` | email | — | 必需；ACME 账户联系人 |
| `overlay.ipv4_cidr` | CIDR | `100.64.0.0/16` | 位于 `100.64.0.0/10` 内的 `/16`–`/24`；不得与 LAN、VPN 或 Docker 网段重叠；作为顺序分配前缀渲染进 Headscale 配置模板；OwnMesh 采纳分配的地址；校验拒绝 `100.64.0.0/10` 之外或 `/16`–`/24` 之外的前缀 |
| `overlay.ipv6_cidr` | CIDR | `fd7a:115c:a1e0::/48` | 位于 Tailscale 支持的 ULA 前缀 `fd7a:115c:a1e0::/48` 内的 `/48`–`/64`；默认且必需；任意 ULA 前缀（例如已移除的 `fd00:64::/48`）被拒绝；作为 IPv6 分配前缀渲染进 Headscale 配置模板 |
| `overlay.magic_dns_suffix` | domain | `mesh.internal` | Headscale MagicDNS 基础域；仅 `.internal`，绝不在 `instance.domain` 下 |
| `overlay.derp_region_code` | string | `home` | 3–12 个小写字符；每个实例唯一 |
| `ports.http` | integer | `80` | 公网 HTTP 用于 HTTPS 重定向和 ACME 端点；通配符 DNS-01 为默认 |
| `ports.https` | integer | `443` | 所有 vhost 的公网 TLS；仅覆盖网络 vhost 有源限制；每个 Caddy server 显式设置 `protocols h1 h2`（TLS 上的 HTTP/1.1 与 HTTP/2，无 HTTP/3/QUIC），且 Caddy 不得打开 UDP 443 |
| `ports.hy2_udp` | integer | `443` | `features.egress` 为 true 时 Hysteria 2 的公网/通配符 UDP，默认由 `egress-proxy` 绑定 `0.0.0.0:<ports.hy2_udp>`（公网客户端）；独立于已采纳覆盖网络身份；绝不由 Caddy 拥有 |
| `ports.stun_udp` | integer | `3478` | 内嵌 DERP 的公网 STUN；可禁用 |
| `ports.socks_tcp`, `ports.socks_udp_range` | integer, range | `21080`, `21100-21199` | 由 `egress-proxy` 仅在已采纳实际覆盖网络地址上绑定的 SOCKS5 与 UDP 中继（Headscale 分配；单主机使用控制节点的已采纳地址）；绝不公网 |
| `ports.egress_metrics` | integer | `9100` | 由 `egress-ctl` 仅在已采纳覆盖网络地址上提供的 HTTPS 流量/指标/健康（供控制采集器的 `GET /traffic` JSON `{at, generation, counters, clock, cycle, earlier[]}`、`GET /metrics` Prometheus 文本、`GET /healthz` 存活检查；每个请求 Bearer `egress.metrics_token` 常量时间校验，`no-store`）；出口活跃后需要出口指标令牌和已固定 P-256 SPKI；`egress-proxy` 除仅回环的 `127.0.0.1:21090`/`:21091`（proxy-owned secret）外不暴露网络统计监听器（可选 `proxy-stats.sock` 仅辅助/诊断，非唯一统计来源）；干净控制节点以出口待定启动，且不要求指标 URL/固定值 |
| `control.internal_url` | URL | `https://<internal_host>` | 分离配置出口认证和主机策略调用的仅覆盖网络基础 URL |
| `control.egress_auth_url` | URL | 由配置档案派生 | 单主机 `http://127.0.0.1:8002/internal/v1/egress/auth`（回环，仅 bearer）；分离配置经 Caddy 的 `${internal_url}/internal/v1/egress/auth`；绝不公网 |
| `control.audit_retention_days` | integer | `180` | 早于此值的审计行仅在签名导出归档验证通过后才被修剪；归档失败会阻止修剪 |
| `egress.tls_mode` | enum | `pinned-self-signed` | `pinned-self-signed`（续期使用同一密钥）或 `acme`（固定值随证书轮换） |
| `egress.allow_private_targets` | boolean | `false` | 必须保持 `false`；针对 `egress-proxy` UID `10002` 的强制主机防火墙/cgroup 矩阵始终拒绝回环、私有、链路本地、CGNAT/覆盖网络、组播和元数据目的地，因此该键无法扩大出口可达范围，`true` 会被校验拒绝 |
| `egress.blocked_ports` | list | `[25, 465, 587]` | 拒绝的出站代理目的地（由 `egress-proxy` 代理策略与 UID `10002` 的主机防火墙执行）；移除 25 需要显式意图 |
| `traffic.sample_seconds` | integer | `2` | 原始采样节奏；大于 5 的值会降低 UI 保真度 |
| `traffic.retention` | table | `raw 15m`, `minute 25h`, `hour 31d` | 2 s、1 min 和 1 h 桶保留时长；小时桶增长最多 |
| `traffic.quota_bytes` | integer | `0` | `0` 禁用配额；否则为周期额度 |
| `traffic.quota_cycle_day` | integer | `4` | 1–28；`instance.timezone` 下每月该日 00:00 |
| `traffic.quota_interface` | string | `auto` | 由 `egress-ctl` 采样的公网接口计数器；`auto` 选择默认路由接口 |
| `traffic.collector_stale_after` | duration | `8s` | 将实时数据标记为过期；必须 ≥ 3 × `sample_seconds`；绝不用零填补空缺 |
| `profiles.template_dir` | path | `/etc/ownmesh/profiles` | 由 `packages/policy` 生成；自定义模板必须通过档案 schema；基础设施地址变化时重新渲染 |
| `profiles.refresh_interval` | duration | `1h` | 客户端与受管节点订阅刷新；范围 15m–24h |
| `paths.state_root` | path | `/srv/ownmesh` | 绝对路径、无符号链接、本地文件系统；不支持 NFS/SMB |
| `paths.backup_dir` | path | `${state_root}/backups` | 不得位于 `secrets_dir` 内；需要异地副本 |
| `paths.secrets_dir` | path | `${state_root}/secrets` | 仅按服务划分的不可变根，每个子目录 `0700`/`0400`、归其消费方所有：控制平面密钥 `secrets/signing/`（包括 `audit-archive-<kid>.key`）、`master.key` 和 `ops.token`（`secrets.dir/ops.token`，`0400`，`10001:10001`，主机 root/操作员辅助程序可读；绝不在 auth-secrets 中）；Caddy DNS 密钥 `secrets/caddy/acme-dns.env` `20001:20001`；Headscale 配置/密钥 `20002:20002`；出口服务/指标令牌 `10003:10003`（仅挂载到 `egress-ctl`）；覆盖网络加入配置 `20003:20003`。出口 TLS 密钥/证书只存在于专用的、归 `egress-ctl` 所有的可写目录 `/var/lib/ownmesh/egress-tls`（卷 `egress-tls`，主机 `${state_root}/egress-tls`，`10003:ownmesh-egress`，`0750`；`hy2/` 证书 `0644` + 密钥 `0440` 供 `egress-proxy` 组读取，`metrics/` 目录 `0700` `10003:10003` 密钥 `0400`）；备份签名密钥位于主机侧 `/etc/ownmesh/backup-signing-<kid>.key`（不在此处）。`admin.verifier`/`admin.totp` 位于可写 auth-secrets 卷 `/var/lib/ownmesh/secrets/` 中 |
| `tls.provider` | enum | `acme` | `acme`（默认）：通过 DNS-01 获取通配符 `*.<domain>`；`internal-ca`：仅实验室/离线，CA 作为 `control_ca` 在引导包中交付给客户端和主机 |
| `tls.acme.mode` | enum | `wildcard-dns-01` | 允许值 `wildcard-dns-01`：通过 ACME DNS-01 获取一张通配符 `*.<domain>` 证书；不支持为仅覆盖网络名称做按名称 DNS-01 |
| `tls.acme.dns_provider` | string | `rfc2136` | 必须是首次引导时所选 Caddy 镜像中编译的模块 |
| `features.egress` | boolean | `false` | 启用出口服务、端口与订阅；干净控制节点以 `egress.phase=pending` 启动（档案携带 `egress_available:false`），直到出口加入并注册，然后转为 `active`（运行时故障时为 `degraded`） |
| `features.embedded_derp` | boolean | `true` | 内嵌 DERP 中继与 STUN |
| `features.clash_subscription` | boolean | `true` | 带 SPKI 固定值的兼容订阅；无旧版 Mihomo/Tailscale 生成器 |

只要 auth-secrets 卷中存在 `admin.totp`，就始终要求 TOTP；没有部署开关。删除种子文件是禁用 TOTP 的唯一方式，文件存在期间无 TOTP 的管理登录会被拒绝。

### 3.2 密钥与 `.env` 分离

`deployment.toml` 不得包含密钥值。`.env` 是位于 `${state_root}/config/.env`（root:docker `0640`）的**生成的、非密钥**文件，只保存 Compose 插值值：配置档案、状态根、带摘要的镜像引用、主机名/端口、`ownmesh-http` 与 `ownmesh-egress` 组 GID，以及部署锁哈希。`meshctl config render` 会覆盖它；手工编辑会被丢弃并由 `meshctl config validate` 标记。不支持 `.env` 中的长期凭据。

运行时密钥分为按服务的不可变根、可变认证密钥、可写出口 TLS 目录和主机侧备份辅助程序密钥。每个不可变根子目录位于 `paths.secrets_dir` 下（`0700`/`0400`），归其消费服务所有：控制平面密钥 `secrets/master.key`、`secrets/signing/*` 和 `secrets.dir/ops.token`（`${state_root}/secrets/ops.token`，`0400`，`10001:10001`；主机 root/操作员辅助程序可读，绝不在可写 auth-secrets/校验器存储中）；Caddy 自有 DNS 密钥 `secrets/caddy/acme-dns.env` `20001:20001`（Caddy 以 `20001:20001` 运行并带附加组 `ownmesh-http`）；Headscale 配置/密钥 `20002:20002`；出口服务/指标令牌 `10003:10003`（仅挂载到 `egress-ctl`；`egress-proxy` 不接收令牌）；覆盖网络加入配置 `20003:20003`。每个服务只能看到自己的子目录，以只读方式挂载于 `/run/secrets`；不存在一刀切的“所有密钥目录都归 10001:10001”。`admin.verifier` 与 `admin.totp` 只存在于可写命名卷 `auth-secrets`，挂载于 `/var/lib/ownmesh/secrets/`（`0700`/`0400`，所有者 `10001:10001`），提供给控制平面和 `meshctl admin` 辅助程序；控制平面根文件系统为 `read_only: true`，使其成为唯一可写的密钥挂载。出口的 P-256 密钥/证书只存在于归 `egress-ctl` 所有的可写目录 `/var/lib/ownmesh/egress-tls`（卷 `egress-tls`，`10003:ownmesh-egress`，`0750`；`hy2/` 证书 `0644` + 密钥 `0440` 供 `egress-proxy` 组读取，`metrics/` 目录 `0700` `10003:10003` 密钥 `0400`；仅 `egress-ctl` 写入），绝不在不可变根中。主机侧备份辅助程序（root/操作员或专用备份 UID）是 `/etc/ownmesh/backup-signing-<kid>.key`（`0400`）的唯一持有者，并读取离线固定的 `backup-recipient.pub`；二者都不挂载到控制平面 API 进程。审计归档签名密钥 `secrets/signing/audit-archive-<kid>.key`（用途 `audit_archive`）对控制平面只读，主机侧辅助程序不使用。`meshctl` 以 root 运行以创建主机目录树/组和所有权，主机 root/操作员辅助程序可读取 `secrets.dir/ops.token`（`${state_root}/secrets/ops.token`）和本地卷；文件通过 `/run/secrets`、`/var/lib/ownmesh/secrets` 或 `/var/lib/ownmesh/egress-tls` 交付，而非环境变量，除非第三方进程（Caddy DNS 模块）需要环境输入；此时 entrypoint 仅在容器内导出它。

| 密钥文件 | 格式 | 模式 | 挂载到 | 备份 | 轮换入口 |
|---|---|---|---|---|---|
| `secrets/master.key`（不可变） | 32 字节，base64url | `0400` ro，`10001:10001` | control-plane | 必需 | `meshctl keys rotate instance-master` |
| `auth-secrets: /var/lib/ownmesh/secrets/admin.verifier`（可写） | Argon2id PHC 字符串；导入的旧版 scrypt `salt_hex:hash_hex` 在首次登录时重新哈希 | `0400` rw | 仅 control-plane、`meshctl admin` 辅助程序 | 必需 | `meshctl admin set-password` |
| `auth-secrets: /var/lib/ownmesh/secrets/admin.totp`（可写） | base32 密钥 | `0400` rw | 仅 control-plane、`meshctl admin` 辅助程序 | 必需 | `meshctl admin totp rotate` |
| `secrets/signing/host-policy-<kid>.key` | Ed25519 私钥 | `0400` ro，`10001:10001` | control-plane | 必需 | `meshctl keys rotate host-policy --overlap 7d` |
| `secrets/signing/password-ticket-<kid>.key` | Ed25519 私钥 | `0400` ro，`10001:10001` | control-plane | 必需 | `meshctl keys rotate password-ticket --overlap 7d` |
| `secrets/signing/target-authority-<kid>.key` | Ed25519 私钥 | `0400` ro，`10001:10001` | control-plane | 必需 | `meshctl keys rotate target-authority` |
| `/etc/ownmesh/backup-signing-<kid>.key`（主机侧，位于 `paths.secrets_dir` 之外） | Ed25519 私钥 | `0400`，root/操作员或备份 UID | 仅主机侧 `meshctl backup` 辅助程序；**绝不**进入控制平面 API | 在主机侧辅助程序备份中必需；不在 API 快照中 | `meshctl keys rotate backup-signing --overlap 7d` |
| `secrets/signing/audit-archive-<kid>.key`（不可变） | Ed25519 私钥，用途 `audit_archive` | `0400` ro，`10001:10001` | 仅 control-plane（只读） | 必需 | `meshctl keys rotate audit-archive --overlap 7d` |
| `secrets.dir/ops.token`（`${state_root}/secrets/ops.token`，不可变根） | ≥32 字节随机 bearer 令牌 | `0400` ro，`10001:10001` | 控制平面回环运维端点（`127.0.0.1:8003`）；主机上 root/操作员 `meshctl` 辅助程序可读（`meshctl backup` 冻结/解冻、`meshctl egress join-token`）；**绝不**在可写 auth-secrets/校验器存储中；绝不公网或经 Caddy | 可重签 | 令牌与文件一起轮换 |
| `egress-tls`: `/var/lib/ownmesh/egress-tls/hy2/egress-tls.{key,crt}`、`/var/lib/ownmesh/egress-tls/metrics/egress-tls.{key,crt}` | P-256 密钥与 X.509 证书（HY2 和指标/健康） | 目录 `0750` `10003:ownmesh-egress`；`hy2/` 证书 `0644` + 密钥 `0440`（`10003:ownmesh-egress`，供 `egress-proxy` 组读取），`metrics/` 目录 `0700` `10003:10003`，证书 `0644` + 密钥 `0400`；仅 `egress-ctl` 可 rw | `egress-ctl`（写入两者，读取两者）；`egress-proxy`（仅读 `hy2/`） | 密钥必需 | `meshctl keys rotate egress-tls`（暂存式固定值流程 §4.3） |
| `secrets/egress.service_token` | 一行或多行 ≥32 字节 base64url 令牌（第一行为当前，额外行为重叠） | `0400` ro | 控制平面验证副本（`10001:10001`）与 `egress-ctl` 存在副本（`10003:10003`）；绝不挂载到 `egress-proxy` | 可重签 | `meshctl egress rotate-token` |
| `secrets/egress.metrics_token` | 一行或多行 ≥32 字节 base64url 令牌（第一行为当前，额外行为重叠） | `0400` ro | 控制平面存在副本（`10001:10001`）与 `egress-ctl` 验证副本（`10003:10003`）；绝不挂载到 `egress-proxy` | 可重签 | `meshctl egress rotate-metrics-token` |
| `secrets/caddy/acme-dns.env` | 提供程序令牌变量 | `0400` ro，`20001:20001` | 仅 caddy（绝不到控制平面） | 运维方保管库 | `meshctl secret set acme-dns --stdin` |
| `secrets/backup-recipient.pub`（主机侧辅助程序） | age 接收者；备份签名公钥固定值位于 `backup-recipient`/配置中并离线固定 | `0400` | 仅主机侧备份辅助程序 | 必需 | 新备份使用新接收者；离线更新固定值 |
| `secrets/headscale.api_key` | Headscale API bearer 密钥 | `0400` ro，`10001:10001` | 仅 control-plane | 可重签 | 密钥与文件一起轮换 |

**可变校验器写入路径。** 首次使用旧版 scrypt 校验器成功登录时，控制平面在同一目录写入临时文件、`fsync` 并原子重命名覆盖 `admin.verifier`，将其重新哈希为 auth-secrets 卷中的 Argon2id，同时保留所有者 `10001:10001` 和模式 `0400`；它记录新的校验器摘要。如果写入或重命名失败，登录故障关闭并返回 `503 verifier_upgrade_failed`，不创建登录会话。启动时将存储的校验器摘要与文件核对；摘要变化会递增 `verifier_rev` 并撤销由密码签发的登录会话。`meshctl admin set-password` 与 `meshctl admin totp rotate` 使用同一卷、所有权/模式和原子写入路径。崩溃/中断的替换会留下完整旧文件或完整新文件，绝不会是部分文件。

age 私钥身份和发布签名密钥不得存放在服务器上。主机只保留 age 公钥接收者、离线固定的公钥，以及主机侧备份签名密钥 `/etc/ownmesh/backup-signing-<kid>.key`（仅主机侧辅助程序使用，绝不由 API 使用）；其匹配公钥离线固定在 `backup-recipient`/配置中。除一次性引导包令牌和 TOTP 注册 URI 外，首次引导不得打印密钥材料。

### 3.3 示例文件

`deploy/deployment.example.toml`（非规范性；所有键均已在上面说明）：

```toml
schema = 1
[instance]
domain = "example.test"
admin_host = "admin.example.test"
acme_email = "ops@example.test"
[overlay]
ipv4_cidr = "100.64.0.0/16"
ipv6_cidr = "fd7a:115c:a1e0::/48"
magic_dns_suffix = "mesh.internal"
[tls]
provider = "acme"
[tls.acme]
mode = "wildcard-dns-01"
dns_provider = "rfc2136"
[traffic]
quota_bytes = 1099511627776
quota_cycle_day = 4
```

`deploy/env.example` 说明生成的、无密钥的 `.env` 形态：

```dotenv
MESH_PROFILE=single-host
MESH_STATE_ROOT=/srv/ownmesh
MESH_HTTP_GROUP_GID=<gid>
MESH_DEPLOY_LOCK=sha256:<lock-digest>
MESH_IMAGE_CONTROL=ownmesh/control-plane@sha256:<digest>
MESH_IMAGE_EGRESS=ownmesh/egress@sha256:<digest>
```

### 3.4 将 `deployment.toml` 渲染为运行时配置

`meshctl config render` 从 `deployment.toml` 派生各服务运行时配置；它绝不生成或嵌入密钥。控制平面读取 `control.toml`（schema 见 `02-control-plane-data-api.md` §3.1），其部署专属字段按如下方式来自运维文件。未列出的字段（缓存大小、速率限制、日志、开发标志）保留其文档化默认值，或只能在直接/开发用 `control.toml` 中覆盖。

| `deployment.toml` | 渲染后的运行时值 |
|---|---|
| `instance.admin_host`、`instance.portal_host`、`instance.internal_host`、`instance.headscale_host`、`instance.domain`、`ports.https` | `control.server.public_origin = "https://<admin_host>"`；`control.server.portal_origin = "https://<portal_host>"`；`control.server.internal_origin = "https://<internal_host>"`；`control.server.headscale_url = "https://<headscale_host>"`；Caddy 管理/门户 vhost；`headscale_url` 也嵌入覆盖网络节点引导包和加入档案 |
| 固定容器监听器矩阵 | `control.server.socket_path = "/run/ownmesh/control/app.sock"`、`control.server.egress_auth_bind = "127.0.0.1:8002"`、`control.server.ops_bind = "127.0.0.1:8003"`。控制平面没有面向 Caddy 的 TCP 监听器；Caddy 将 vhost 代理到 Unix 套接字。回环运维提供 `/healthz`、`/readyz`、`/metrics`、`POST /ops/v1/maintenance/freeze`、`POST /ops/v1/maintenance/thaw` 和 `POST /ops/v1/egress/join-tokens`（bearer `secrets.dir/ops.token`，`0400`，所有者 `10001:10001`，位于只读不可变密钥根中，主机 root/操作员辅助程序可读，绝不在 auth-secrets 中）；运维绝不由 Caddy 路由。`server.bind`、`server.port`、`server.internal_bind`、`server.internal_port`、`server.behind_proxy` 和 `server.trusted_proxies` 已移除，并作为未知键拒绝。`Host`/`X-Forwarded-*` 仅从 Caddy 套接字来源受信；回环出口认证与运维监听器忽略转发头。 |
| 密钥挂载与套接字目录 | 按服务的不可变根以只读方式挂载于 `/run/secrets`（所有权矩阵见 §1.1/§3.2）；`auth-secrets` 命名卷以读写方式挂载于 `/var/lib/ownmesh/secrets`；`egress-tls` 卷挂载于 `/var/lib/ownmesh/egress-tls`（`0750`，`10003:ownmesh-egress`；`hy2/` 供 `egress-proxy` 组读取，`metrics/` 仅 ctl），共享 `/run/ownmesh/egress` 主机绑定挂载（`0750`，`10003:ownmesh-egress`，套接字 `0660`）挂载到 `egress-ctl`（rw）和 `egress-proxy`；`egress-proxy` 不挂载令牌/状态；主机 `/run/ownmesh/control` 绑定挂载到控制平面（rw）和 Caddy（ro/rw），模式 `0750`、所有者 `10001:ownmesh-http`；控制平面 rootfs 只读；备份签名密钥仅在主机侧 `/etc/ownmesh/backup-signing-<kid>.key` |
| `overlay.ipv4_cidr`、`overlay.ipv6_cidr`、`overlay.magic_dns_suffix` | `control.mesh.cidrs`（IPv4 在前，IPv6 可选）；Headscale 配置模板渲染完全相同的 IPv4/IPv6 前缀（IPv4 作为 `/16`–`/24` 包含于 `100.64.0.0/10`；IPv6 作为 `/48`–`/64` 包含于 `fd7a:115c:a1e0::/48`）和 MagicDNS 基础后缀（`mesh.internal`）；档案 DNS 后缀。不从配置渲染任何地址索引或预分配的控制/出口地址。基础设施地址在每个节点加入后从 Headscale 采纳并存储在控制数据库中；DNS 规则、端点、出口监听器和模板根据这些已采纳地址渲染，并在基础设施地址变化时（首次引导、出口注册、重新注册）重新渲染。档案校验按阶段区分：加入档案使用仅链路本地引导地址；最终档案要求前缀内的已采纳地址。 |
| `features.egress` | `control.egress.enabled`；启用出口服务与端口。干净启动设置 `egress_registration.phase=pending`；待定档案携带 `egress_available:false`；激活需要出口注册 |
| `ports.egress_metrics` | `control.egress.metrics_url = https://<已采纳出口覆盖网络地址>:<ports.egress_metrics>/traffic` 仅在 `egress_registration.phase=active` 时渲染，使用从出口注册原子记录的端点/固定值（单主机使用控制节点的已采纳覆盖网络地址）；待定期间不要求也不虚构任何 URL/固定值 |
| `traffic.sample_seconds` | `control.traffic.collector_interval_s`；也是出口采样节奏（必须匹配；默认 2 s） |
| `traffic.collector_stale_after` | `control.egress.stale_after_s`（默认 8 s） |
| `traffic.retention.raw`、`.minute`、`.hour` | `control.traffic.retention_raw_s`、`retention_minute_s`、`retention_hour_s`（900、90000、2678400） |
| `traffic.quota_bytes`、`traffic.quota_cycle_day`、`traffic.quota_interface`、`instance.timezone` | 出口代理配置和渲染档案的配额元数据；控制平面只存储/显示返回的周期快照 |
| `control.audit_retention_days` | `control.retention.audit_days` |
| `profiles.template_dir`、`profiles.refresh_interval` | `control.subscription.templates_dir`、`control.subscription.refresh_interval_s`；刷新间隔嵌入渲染的客户端档案 |
| `features.clash_subscription` | 订阅模板选择；TOTP 强制取决于 auth-secrets 卷中是否存在 `admin.totp`，没有配置键 |
| `instance.portal_host`、`instance.headscale_host`、`instance.internal_host`、`tls.*`、`ports.*` | Caddy、Headscale、`egress-proxy` 和 `egress-ctl` 的渲染文件；Caddy 以 `admin off` 运行，每个 server 显式 `protocols h1 h2`（无 HTTP/3/QUIC，无 UDP 443）；`egress-proxy` 获得 HY2 公网通配符 UDP + 覆盖网络 SOCKS/中继；`egress-ctl` 获得覆盖网络流量/指标/健康（`/traffic`、`/metrics`、`/healthz`）+ UDS/TLS 管理；`internal.<domain>` vhost 仅将 `/internal/v1/egress/auth`、`/internal/v1/egress/register`、`/internal/v1/egress/tls` 和 `/internal/v1/host-policy` 从覆盖网络来源反向代理到 `/run/ownmesh/control/app.sock`；Headscale 绑定回环，仅通过生成的 `hs.<domain>` 允许列表公网暴露（无管理 gRPC） |

`deployment.toml` 的 `schema = 1` 依据 `contracts/config/deployment.schema.json` 校验；生成的 `control.toml` 在容器启动前依据 `contracts/config/control.schema.json` 校验。

### 3.5 校验与错误报告

`meshctl config validate --strict` 必须拒绝未知键、类型不匹配、越界值、`instance.domain` 之外的主机名、已移除的键（`overlay.control_address`、`overlay.egress_address`、`server.bind`、`server.internal_bind`、`server.behind_proxy`、`server.trusted_proxies` 及任何地址预分配键）、不支持的 ACME 模式、所选 Caddy 镜像中不存在的 DNS 提供程序、未固定摘要的镜像引用、非本地或带符号链接的路径、缺失/全局可读/所有权错误的密钥（按服务矩阵：控制平面不可变根 `10001:10001` `0700`/`0400`；Caddy DNS 密钥 `20001:20001` `0400`；Headscale 配置/密钥 `20002:20002`；出口令牌 `10003:10003`；覆盖网络加入配置 `20003:20003`；auth-secrets 卷 `10001:10001`，`0700`/`0400`；egress-tls 目录 `10003:ownmesh-egress` `0750`，`hy2/` 证书 `0644`/密钥 `0440`，`metrics/` 目录 `0700` `10003:10003`/密钥 `0400`；渲染出的 Caddy server 缺少显式 `protocols h1 h2` 或启用 HTTP/3/QUIC，或存在任何 Caddy UDP 443 绑定；UID `10002`/`10003` 的出口主机防火墙/cgroup 规则缺失或过宽）、超出 1–28 的配额周期日、非顺序分配或前缀与 `overlay.ipv4_cidr`/`overlay.ipv6_cidr` 不一致的 Headscale 分配设置，以及**不支持的覆盖网络前缀**：`overlay.ipv4_cidr` 不是包含于 `100.64.0.0/10` 的 `/16`–`/24`，或 `overlay.ipv6_cidr` 不是包含于 `fd7a:115c:a1e0::/48` 的 `/48`–`/64`（任意 ULA 前缀如 `fd00:64::/48` 被拒绝；同一支持前缀会渲染进 Headscale 配置模板）。基础设施地址绝不从配置校验：`doctor` 验证已采纳地址位于前缀内且唯一。它应对渲染后的项目运行 `docker compose config --quiet`，且必须从诊断信息中脱敏密钥。

错误使用稳定错误码、字段路径和修复提示，例如 `error[CFG014] overlay.ipv4_cidr: 100.64.0.0/30 is smaller than /24; hint: choose a /16–/24 prefix inside 100.64.0.0/10`、`error[CFG015] overlay.ipv6_cidr: fd00:64::/48 is outside fd7a:115c:a1e0::/48; hint: choose a /48–/64 prefix inside fd7a:115c:a1e0::/48`、`error[CFG031] instance.admin_host: public A record exists; hint: remove it and enroll the device first`、`error[CFG040] overlay.control_address: removed key; hint: delete it; Headscale assigns and OwnMesh adopts infrastructure addresses`，或 `error[SEC003] secrets/master.key: mode 0644; hint: chown 10001:10001 && chmod 0400`。`doctor` 使用相同格式及 `RUN`、`NET`、`TLS` 码，`--json` 返回 `{code, path, message, hint}`。

## 4. 网络与证书

### 4.1 Caddy 路由

Caddy 是唯一的公网 TLS 终止点和唯一的路由权威。每个配置档案中的每个 Caddy server 都显式配置 `protocols h1 h2`（仅 TLS 上的 HTTP/1.1 与 HTTP/2；禁用 HTTP/3/QUIC，且 Caddy 不得打开 UDP 443，该端口在启用出口时属于 `egress-proxy` HY2）。这取代了 `01-system-architecture.md` §5.1 的草图：公网 mesh vhost 仅服务 `/sub/*`、`/usage/*`、`GET /api/v1/well-known/mesh`、精确的 `GET /api/v1/bootstrap/<32 个小写十六进制>` 公网查询及 ACME，对其他所有内容返回 404，包括 `/`、其他 `/api/*`、无效/其他引导路径和 `/healthz`。管理控制台和管理 `/api/v1/*` 仅由仅覆盖网络的 admin vhost 服务；引导查询在 admin/internal vhost 和回环监听器上不存在。所有上游都是控制平面 Unix 套接字或回环 Headscale HTTP（`127.0.0.1:8080`）；Caddy 没有到控制平面运维端点的路由，且绝不代理 Headscale 管理 gRPC。

| 主机名 | 监听器 | 路径 | 上游 | 来源规则 | TLS |
|---|---|---|---|---|---|
| `mesh.<domain>` | 公网 `:80` | `/.well-known/acme-challenge/*`；其他请求重定向到 HTTPS | Caddy ACME | 任意 | 通配符证书（DNS-01）或内部 CA |
| `mesh.<domain>` | 公网 `:443` | `/sub/*`、`/usage/*`、`GET /api/v1/well-known/mesh`、精确的 `GET /api/v1/bootstrap/<32 个小写十六进制>`；其他所有内容（包括 `/`、其他 `/api/*`、畸形引导路径和 `/healthz`）为 404 | `unix:///run/ownmesh/control/app.sock` | 任意；门户按令牌/源 IP 限流，引导查询按源 IP 限流（`rate_limit.bootstrap_per_ip`） | 通配符证书 |
| `hs.<domain>` | 公网 `:443` | 仅为固定版本 Headscale 生成的路由/方法允许列表，覆盖客户端加入与 DERP 所需的 Tailscale 节点控制/Noise/DERP HTTP 路由（例如 `/ts2021`、固定的密钥/节点映射端点、`/derp*`，以及仅在允许列表要求时的健康检查）；`/headscale.v1.HeadscaleService/*` 及一切管理/指标/调试/swagger/API 路径和未知路径/方法**绝不**被代理并返回 404 | 仅 `127.0.0.1:8080`（HTTP/API/DERP）；gRPC `50443` 绝不路由 | 任意 | 通配符证书 |
| `admin.<domain>` | `:443` 共享监听器（仅覆盖网络） | `/` 与静态资源、除 well-known 和不存在的引导查询之外的所有 `/api/v1/*`（`404`）、SSE `/api/v1/traffic/stream` | `unix:///run/ownmesh/control/app.sock` | `remote_ip` 位于覆盖网络 CIDR 内，且控制平面检查来源 | 通配符证书；仅 TLS 1.3 |
| `internal.<domain>` | `:443` 共享监听器（仅覆盖网络） | 仅 `/internal/v1/egress/auth`、`/internal/v1/egress/register`、`/internal/v1/egress/tls` 和 `/internal/v1/host-policy` | `unix:///run/ownmesh/control/app.sock` | `remote_ip` 位于覆盖网络 CIDR 内；出口认证/tls 使用服务令牌，register 使用一次性加入令牌加服务身份，host-policy 使用 Target 认证（生效目标源地址） | 通配符证书；仅 TLS 1.3 |

- Caddy 必须设置 HSTS、`X-Content-Type-Options`、`Referrer-Policy`、管理控制台上的限制性 CSP 以及请求体限制（除按大小限制的 API 上传外为 1 MiB）。公网引导查询仅支持 GET、无请求体、无 cookie/CORS、`Cache-Control: no-store`、无 ETag/Last-Modified，且应用强制引导包 JSON 响应上限 ≤8 KiB（签发时拒绝更大的签名引导包）；Caddy 仅路由精确的允许列表路径，且绝不为它添加或剥离凭据。SSE 必须禁用代理缓冲和超时。
- **公网门户路由表（与 02/04 对齐，G3-01）：** 公网 `mesh.<domain>` 的服务集合恰为 `/sub/*`、`/usage/*`、`GET /api/v1/well-known/mesh` 和 `GET /api/v1/bootstrap/{32 个小写十六进制}`（加上 `:80` 上的 ACME）；其他每个路径/方法（包括其他 `/api/*` 及畸形/大写/多余段的引导路径）返回 404。引导路由为精确大小写的 32 位小写十六进制，绝不出现在 `admin.<domain>`、`internal.<domain>`、`hs.<domain>`、回环 `8002/8003` 或任何出口监听器上。`GET /api/v1/bootstrap/{id}` 仅在 `status='issued' ∧ erased_at IS NULL ∧ expires_at > now ∧ 设备状态 ∈ {pending, active}` 时返回 200 `no-store`，使用当前主密钥纪元解密存储的密封规范字节，在验证 `bundle_sha256`/长度后原样返回，从不消费引导包；其他所有状态（未知、已擦除、过期、已消费、已被取代、已撤销、已禁用、未签发）返回统一 `404 not_found`。Caddy 和应用访问日志将 ID 脱敏为 `/api/v1/bootstrap/[redacted]`，绝不记录原始定位符 ID。
- **Caddy server 协议（G3-06）：** 每个配置档案中渲染的每个 server 块都设置 `protocols h1 h2`；不存在 h3/QUIC，`ports.https` 仅 TCP，渲染配置校验拒绝任何缺少显式 `protocols h1 h2` 或启用 h3 的 server。Caddy 与公网 HY2 在不同传输上共存于 443 端口：Caddy 拥有 TCP 443；`egress-proxy` 拥有 UDP 443（默认 `0.0.0.0:443/udp`）。测试断言 HTTPS h1/h2 成功、Caddy 无 UDP 443 套接字（`ss`/进程），以及 Caddy 运行时真实外部 HY2 连接成功（D-36）。
- 信任：控制平面套接字上的 `Host` 与 `X-Forwarded-For/Proto` 可信，仅因为该套接字只有 Caddy 可访问（目录 `0750` 所有者 `10001:ownmesh-http`，套接字 `0660`，Caddy 属于该组）。回环监听器 `127.0.0.1:8002` 与 `127.0.0.1:8003` 必须忽略转发头。其他任何容器/来源都无法访问 `app.sock`。
- 缓存策略（A-12）：认证 API GET 和门户 GET（`/sub/*`、`/usage/*`）使用 `Cache-Control: private, no-cache` 与强 ETag，并对 `If-None-Match` 返回 `304`。门户/静态响应体 ETag 为 `"<base64url_nopad(SHA-256(exact bytes))>"`；API JSON ETag 为 `"<domain_rev>-<first 16 hex of SHA-256(canonical JSON)>"`。含密钥的响应（注册引导包、令牌、携带登录会话/CSRF 的 `GET /api/v1/session`、SSE、错误、内部端点和公网引导查询）使用 `no-store`；引导查询无 ETag/Last-Modified、无 `Set-Cookie`、无 CORS 头，且从不缓存。`/api/v1/well-known/mesh` 使用 `public, max-age=300` + ETag。
- **Caddy 管理接口禁用：** Caddy 在每个配置档案中以 `admin off` 运行。不存在 `127.0.0.1:2019` 监听器、管理套接字或配置 API。配置变更仅由 `meshctl`/操作员应用：校验渲染配置（`caddy validate`），原子替换配置文件（临时文件 + fsync + 重命名），然后重启 Caddy 服务/容器（`meshctl caddy apply-config`）。健康检查探测公网/覆盖网络 HTTPS vhost 和 `meshctl status`；它们绝不使用管理 API。验收测试必须从共享主机网络的实际 Headscale、`egress-proxy` 和 `egress-ctl` 容器尝试读取/写入/加载/停止 Caddy 配置，并证明每次尝试都失败（无管理套接字/端口）。Caddy 不得打开 UDP 443：UDP 443 仅属于 `egress-proxy` HY2，且每个 server 的 `protocols h1 h2` 禁用 HTTP/3/QUIC。
- **固定版本 Headscale 允许列表：** `hs.<domain>` 路由表为首次引导/发布时所选的固定 Headscale 版本生成，仅包含该版本客户端加入与 DERP 所需的 Tailscale 节点控制/Noise/DERP HTTP 路由；生成的允许列表随 Headscale 镜像摘要版本化，并在任何 Headscale 升级时重新生成（未知的固定版本会使渲染失败，直到允许列表经过审阅）。Headscale gRPC（`127.0.0.1:50443`）仅运维私有或禁用；控制适配器只使用回环 HTTP API `127.0.0.1:8080`。负向测试公开请求 `/headscale.v1.HeadscaleService/*`（h2c 与 HTTP/1.1）、`/api/v1/*`、`/metrics`、`/debug/*`、`/swagger/*`、`/admin/*` 以及未知路径/方法，并预期 404；真实固定版本的 Tailscale/sing-box 客户端必须通过 `https://hs.<domain>` 加入并使用 DERP。
- Caddy 指标默认关闭。Headscale 指标、管理和调试端点绝不通过 `hs.<domain>` 暴露（它们仅回环或禁用）。访问日志必须脱敏 `/sub/<token>`、`/usage/<token>` 和 `/api/v1/bootstrap/<bootstrap_id>`（写入路由模板 `/api/v1/bootstrap/[redacted]`，绝不记录原始引导包 ID 或定位符查询），不得记录 admin 或 internal 路由上的查询字符串，也不得记录定位符查询字符串或完整请求/响应体。

### 4.2 ACME 与证书生命周期

- 默认 `tls.provider = "acme"` 通过 ACME DNS-01 获取一张覆盖 `mesh`、`hs`、`admin` 和 `internal` 的通配符证书 `*.<domain>`，因此证书透明度日志只揭示 `*.<domain>`，绝不揭示仅覆盖网络名称。`admin.<domain>` 与 `internal.<domain>` 没有公网 `A`/`AAAA` 记录。不支持为仅覆盖网络名称做按名称 DNS-01，也不对仅覆盖网络名称使用 HTTP-01。若存在 CAA 策略，必须授权所选 CA。HY2 出口主机保留其独立证书和固定值（§4.3）。
- DNS-01 凭据限定到实例区域，存储为 `secrets/caddy/acme-dns.env`，所有者 `20001:20001`（`0400`，仅只读挂载到 Caddy，控制平面永不可读），由编译进所选 Caddy 镜像的 DNS 提供程序模块使用。提供程序在首次引导时通过 `--dns-provider` 选择，支持 API 令牌提供程序或 RFC 2136。
- 续期在到期前 30 天开始，由 Caddy 在进程内处理，无需配置变更、重启或管理 API；续期失败时 Caddy 继续使用旧证书并记录事件。任何实际配置变更始终遵循校验 → 原子替换 → 重启（§4.1）。`meshctl doctor` 报告剩余有效期，低于 14 天即失败，且若 `admin.<domain>` 或 `internal.<domain>` 有公网 `A`/`AAAA` 记录或通配符证书不覆盖公网名称也会失败。`tls.provider = "internal-ca"` 仅限实验室和气隙部署：Caddy 内部 CA 为所有名称签名，客户端和主机信任作为 `control_ca`（base64url DER）在引导包中交付的 CA。测试和夜间任务必须使用本地 ACME 服务器，绝不使用生产 CA；部署锁记录 Caddy 版本和 DNS 提供程序模块版本，更换提供程序会重建镜像。

### 4.3 Hysteria 2 证书固定与续期

- 默认 `pinned-self-signed`：首次引导为 `instance.egress_host` 和流量/指标/健康监听器生成 P-256 密钥及 365 天证书，位于归 `egress-ctl` 所有的可写目录 `/var/lib/ownmesh/egress-tls`（卷 `egress-tls`，所有者 `10003:ownmesh-egress`，模式 `0750`）：`hy2/` 保存证书（`0644`）与密钥（`0440` `10003:ownmesh-egress`，通过其附加组 `ownmesh-egress` 供 `egress-proxy` 组读取），`metrics/` 保存仅 `egress-ctl` 可读的流量/指标/健康对（目录 `0700` `10003:10003`，密钥 `0400`）。它从来不是不可变根或只读挂载；`egress-proxy` 仅挂载 `hy2/`（只读），绝不挂载 `metrics/`。客户端验证主机名及渲染进订阅的 SPKI SHA-256 固定值；它们不会为此端点构建 CA 链。
- 剩余 30 天时同密钥续期复用同一密钥，因此固定值不变，客户端无需更新。`egress-ctl` 在到期前续期，通过 `hy2/` 或 `metrics/` 相应子目录内的临时文件 + fsync + 原子重命名写入新证书（保留模式/所有权，绝不暴露部分或不匹配的对），并通过 `/run/ownmesh/egress/proxy/control.sock`（代理检查对端 UID 10003）通知 `egress-proxy` 重载 HY2，同时重载自己的流量/指标/健康监听器；任何进程都不得提供证书/密钥不匹配的服务。指标 P-256 凭据用于认证由 `egress-ctl` 提供的覆盖网络流量/指标/健康监听器 `:9100`（`/traffic` JSON 采集器、`/metrics` Prometheus 文本、`/healthz`；每个请求 Bearer `egress.metrics_token` 常量时间校验，`no-store`），其 SPKI 固定值由控制平面在 `egress-ctl` 注册时记录。`doctor` 在低于 14 天或已安装固定值与预期不匹配时失败。
- **带暂存固定值的密钥轮换 / 新密钥对（单主机和分离）：** `meshctl keys rotate egress-tls`（或操作员发起的续期）使 `egress-ctl` 在 `egress-tls` 内通过临时文件 + fsync + 原子重命名生成新的 HY2 密钥/证书和新的指标密钥/证书，同时旧对继续服务。`egress-ctl` 通过 `POST /internal/v1/egress/tls` 向控制平面暂存新的 HY2 与指标 SPKI 固定值（stage；服务令牌认证；仅由 `egress-ctl` 经其狭窄出站允许列表执行）。控制平面将新固定值加入订阅固定值集合（HY2 与指标固定值），递增 `subscription_rev`，并使档案失效/重新渲染——全部在任何监听器切换之前完成。在至少 `profiles.refresh_interval`（默认 1 h）的旧固定值排空窗口或操作员显式确认之后，`egress-ctl` 原子替换 `hy2/` 与 `metrics/` 中的证书/密钥，通知 `egress-proxy` 通过 `/run/ownmesh/egress/proxy/control.sock`（检查对端 UID 10003）重载 HY2，并重载自己的流量/指标/健康监听器；随后控制平面通过同一 TLS 端点退役旧固定值（retire）。暂存、传播、替换或重载期间任何失败都保持旧对和旧固定值生效，并幂等重试；客户端绝不能被搁置，也绝不能提供“仍然信任”。该序列在只读 rootfs、真实 UID/GID `10002:10002`（`egress-proxy`）与 `10003:10003`（`egress-ctl`）下于单主机和分离配置中测试。
- `acme` 模式：Caddy 获取出口证书，`egress-ctl` 将续期后的对原子复制到其 `egress-tls` 目录（应用相同的 `hy2/`/`metrics/` 所有权和暂存固定值流程），且每次密钥变更都遵循相同暂存固定值流程。它受支持但不是默认，因为它将出口可用性与 ACME 签发耦合。

### 4.4 DNS 引导

| 名称 | 公网 DNS | 覆盖网络解析 | 备注 |
|---|---|---|---|
| `mesh.<domain>` | 指向主机的 `A`/`AAAA` | 正常公网解析 | 迁移期间 TTL 300，稳定后 3600 |
| `hs.<domain>` | 指向主机的 `A`/`AAAA` | 正常公网解析 | 第一台设备注册前必需；加入档案 `control_url` |
| `egress.<domain>` | 指向出口公网地址的 `A`/`AAAA` | 正常公网解析 | Hysteria 2 必需；仅 SOCKS5 使用时可选 |
| `admin.<domain>` | **无** | 签名档案 DNS 规则指向控制节点的已采纳覆盖网络地址 | 公网记录是安全缺陷，由 `doctor` 报告 |
| `internal.<domain>` | **无** | 签名档案 DNS 规则指向控制节点的已采纳覆盖网络地址；受管主机在注册时获得限定范围的解析器条目 | 仅出口节点和受管主机使用 |
| `*.<magic_dns_suffix>`（`*.mesh.internal`） | 无 | Headscale MagicDNS | 设备名，绝不是管理端点 |

首次引导和出口注册在引导包与订阅内以显式签名 DNS 规则交付仅覆盖网络名称解析，因此客户端不依赖 DHCP 提供的 DNS、公网通配符或 hosts 文件编辑。模板在每个节点加入后根据已采纳基础设施地址渲染，且必须在基础设施地址变化时重新渲染（少见：首次引导、出口注册、重新注册）；客户端在订阅刷新时获得新规则。订阅渲染分两阶段：**加入档案**（`phase=join`）是最小 sing-box 配置，含 `tailscale` 端点（`control_url = bundle.headscale_url = https://hs.<domain>`、一次性 `auth_key`、持久 `state_directory`）和无路由引导 TUN 入站、仅链路本地地址（无全局/覆盖网络路由；校验器禁止重叠，除显式仅链路本地地址外）；**最终档案**（`phase=final`）在设备激活后使用其 Headscale 分配地址、完整覆盖网络/出口路由和 TLS 固定值渲染，复用同一状态目录且不产生新节点身份。校验按阶段区分：最终覆盖网络地址必须位于已配置支持的覆盖网络前缀内，并与清单/状态报告中的已采纳地址匹配；它们不会因“与覆盖网络重叠”被拒绝。仅代理设备一次性获得最终档案；重连的现有节点直接获取最终档案。当 `egress.phase=pending` 时，档案省略出口出站/SOCKS 端点并携带 `egress_available:false`；活跃档案添加已注册的出口端点和固定值。控制平面必须拒绝有效来源不在对等端清单或已批准管理网络中的管理请求，即使它们通过了 Caddy。公网名称不得有通配符 `A`/`AAAA` 记录；`AAAA` 记录若存在，必须端到端可达。通配符证书签发仅在 `_acme-challenge.<domain>` 下写入 ACME TXT 记录，证书透明度日志只暴露 `*.<domain>`。

### 4.5 防火墙、主机网络监听器与公网暴露

| 监听器 | 暴露范围 | 服务 | 用途 | 必需性 |
|---|---|---|---|---|
| `80/tcp` | 公网 | Caddy | HTTPS 重定向与 ACME 端点（默认通配符 DNS-01） | 是 |
| `443/tcp` | 公网 | Caddy | 公网 `mesh`/`hs` vhost；受覆盖网络来源限制的 `admin`/`internal` vhost；每个 server 显式设置 `protocols h1 h2`（无 HTTP/3/QUIC，无 UDP 443） | 是 |
| `3478/udp` | 公网 | Headscale | DERP STUN | 可选 |
| `443/udp` | 公网（所配置的公网/通配符 UDP 地址，默认 `0.0.0.0:443/udp`） | `egress-proxy`（UID 10002） | Hysteria 2；公网入口独立于已采纳覆盖网络身份 | 仅启用出口时 |
| `21080/tcp`, `21100-21199/udp` | 仅覆盖网络 | `egress-proxy`（UID 10002） | GOST SOCKS5 与 UDP 中继；绑定到出口节点的已采纳覆盖网络地址（绝不公网） | 仅启用出口时 |
| `9100/tcp` | 仅覆盖网络 | `egress-ctl`（UID 10003） | HTTPS 流量/指标/健康（`GET /traffic` JSON 采集器、`GET /metrics` Prometheus 文本、`GET /healthz`；P-256 SPKI 固定值、Bearer `egress.metrics_token` 常量时间校验、`no-store`）；绑定到已采纳覆盖网络地址 | 仅启用出口时 |
| `127.0.0.1:21090/tcp`, `127.0.0.1:21091/tcp` | 仅回环 | `egress-proxy`（UID 10002） | HY2 trafficStats 与 GOST API/metrics，以 proxy-owned `0400` 配置中的独立随机 secret 保护；由 `egress-ctl` 携带 secret 轮询；仅入站监听器，绝不是客户端流量的出站回环例外 | 仅启用出口时 |
| `127.0.0.1:8080` | 仅回环 | Headscale | HTTP API/DERP；仅通过生成的 `hs.<domain>` 允许列表公网暴露；由控制适配器使用 | 是 |
| `127.0.0.1:50443` | 回环，运维私有 | Headscale | gRPC；未使用时禁用；绝不由 Caddy 代理，绝不公网 | 否（默认禁用，除非运维工具需要） |
| `127.0.0.1:8002` | 仅回环 | control-plane | 出口认证；仅 bearer 服务令牌；忽略转发头 | 是 |
| `127.0.0.1:8003` | 仅回环 | control-plane | 运维：`/healthz`、`/readyz`、`/metrics`、`POST /ops/v1/maintenance/freeze`、`POST /ops/v1/maintenance/thaw`、`POST /ops/v1/egress/join-tokens`；运维控制使用 bearer `secrets.dir/ops.token`；绝不由 Caddy 路由 | 是 |
| `127.0.0.1:2019` | **不存在** | — | Caddy 以 `admin off` 运行；任何配置档案中都不存在管理 API 监听器 | — |
| `/run/ownmesh/control/app.sock` | Unix 套接字，Caddy 组 | control-plane | 唯一面向 Caddy 的控制平面端点；目录 `0750` `10001:ownmesh-http`，套接字 `0660` | 是 |
| `/run/ownmesh/egress/auth.sock`、`/run/ownmesh/egress/gost-auth.sock`、可选 `/run/ownmesh/egress/proxy-stats.sock` 与 `/run/ownmesh/egress/proxy/control.sock` | 仅本地（Unix 套接字，运行时目录） | `egress-ctl`（`auth.sock`/`gost-auth.sock` 与可选 `proxy-stats.sock` 提供程序；拥有父目录）/ `egress-proxy`（`control.sock` 提供程序；拥有 `proxy/` 子目录） | HY2 认证（`/auth/hy2`）、GOST gRPC 插件认证（按组仅限代理；无 IP 回环）、可选辅助/诊断统计（非唯一统计来源）与 TLS 重载控制；父目录 `/run/ownmesh/egress` `0750` `10003:ownmesh-egress`（组可穿越），`/run/ownmesh/egress/proxy` `0750` `10002:ownmesh-egress`，套接字 `0660`；`egress-ctl` 在 `auth.sock`/`gost-auth.sock`/可选 `proxy-stats.sock` 上仅接受对端 UID 10002；`egress-proxy` 在 `control.sock` 上仅接受对端 UID 10003；绝不暴露给客户端 | 仅启用出口时 |
| `22/tcp` | 运维允许列表 | 控制主机 sshd | 应急管理；仅密钥 | 建议 |
| `22380/tcp` | 仅覆盖网络 | `services/host-agent`（Windows 和 Linux） | 受管主机 SSH 端点；进程内 SSH 服务器；仅覆盖网络客户端 | 有受管主机时 |
| `5900/tcp`（或 Linux Unix 套接字） | 仅回环/代理 | 受管主机上的原始 VNC | 远程桌面；仅主机代理服务身份可访问；绝不公网、LAN 或覆盖网络 | 启用远程桌面时 |

- 不存在 Docker 桥接网络，也不存在 Compose `ports:` 发布；每个服务以 `network_mode: host` 运行并绑定本表中的显式地址。出口覆盖网络监听器（`egress-proxy` SOCKS `21080/tcp` 与 UDP 中继 `21100-21199`；`egress-ctl` 流量/指标/健康 `9100/tcp`）必须绑定实际已采纳覆盖网络地址（绝不 `0.0.0.0`），因此从公网接口不可达；仅 HY2 在 `egress-proxy` 上使用所配置的公网/通配符 UDP 地址（默认 `0.0.0.0:443/udp`）。一个覆盖网络身份不等于一个监听地址：已采纳覆盖网络地址是仅覆盖网络服务使用的覆盖网络身份，而 HY2 的公网通配符绑定独立于它。主机/服务商防火墙阻止任何意外绑定。`doctor --security` 将主机监听器与本表比对，并在出现任何额外绑定、公网 `admin`/`internal` DNS 记录或仅回环/套接字服务被公网可达时失败。
- **出口进程身份、目的地防火墙与 UDS 矩阵（G3-04，两种配置档案均强制，非可选）：**

| 服务（镜像入口） | UID:GID / 组 | 入站 | 出站允许列表 | 拒绝的出站 | 可写挂载 / 密钥 |
|---|---|---|---|---|---|
| `egress-proxy` | `10002:10002` + 附加组 `ownmesh-egress` | 公网通配符 HY2 默认 `0.0.0.0:443/udp`；已采纳覆盖网络 `:21080/tcp`、`:21100-21199/udp`；仅回环统计 API `127.0.0.1:21090/tcp`（HY2 trafficStats）与 `127.0.0.1:21091/tcp`（GOST API/metrics）以 proxy-owned secret 保护；连接 `auth.sock`/`gost-auth.sock`（+ 可选 `proxy-stats.sock` 仅辅助/诊断）；提供 `control.sock` | 经认证代理客户端选择的公网互联网目的地（若启用域名 SOCKS 目标，仅公网互联网 DNS 解析器——绝不用主机回环存根或私有解析器）；到 `egress-ctl` 的本地 UDS（非 IP） | 所有回环、RFC1918 私有、链路本地、CGNAT/覆盖网络（`100.64.0.0/10`、`fd7a:115c:a1e0::/48`）、组播、元数据（`169.254.169.254`、`169.254.0.0/16`、`fd00:ec2::254`）、主机本地目的地；控制 `8002/8003`、覆盖网络 `internal`/`admin`、主机 LAN；SMTP 端口 `25/465/587`（回环统计绑定为入站监听器，不是出站例外） | 无令牌或控制凭据；配置（ro，含统计 API secret `0400`）、`egress-tls/hy2/`（ro，组可读）、共享 `/run/ownmesh/egress`；仅 tmpfs `/tmp`；rootfs 只读 |
| `egress-ctl` | `10003:10003` + 附加组 `ownmesh-egress` | 仅已采纳覆盖网络地址 `:9100/tcp` HTTPS（`/traffic` JSON 采集器、`/metrics` Prometheus 文本、`/healthz`；Bearer `egress.metrics_token` 常量时间校验，`no-store`）；发布 `auth.sock`/`gost-auth.sock`（+ 可选 `proxy-stats.sock` 仅辅助/诊断，非唯一统计来源）；连接 `control.sock`；**无公网入站** | 回环 `127.0.0.1:8002` 或 `[::1]:8002`（单主机）、用于携带各自 secret 轮询本地 HY2/GOST 统计 API 的回环 `127.0.0.1:21090`/`127.0.0.1:21091`，**或**覆盖网络 `internal.<domain>` TCP 443（分离），**外加**出口节点所需的一个配置 DNS 解析器（UDP/TCP 53），用于解析内部源（无其他私有/回环/链路本地/CGNAT/元数据目的地）；本地 UDS | 所有其他回环/私有/链路本地/CGNAT/覆盖网络/元数据/组播目的地；任何公网入站 | `egress-state`（rw）、`egress-tls`（rw，拥有）、服务/指标令牌（ro）、配置（ro）、共享 `/run/ownmesh/egress`（rw，创建套接字）；无主密钥、签名密钥、Caddy DNS 密钥或 auth-secrets |

- **实施：** 按真实 `egress-proxy`/`egress-ctl` UID/cgroup 设置的主机防火墙或 cgroup-v2/eBPF 套接字规则由 `meshctl bootstrap`/升级安装并记录在部署锁中；它们默认拒绝，若规则缺失或比矩阵更宽，出口服务必须启动失败（且 `doctor` 失败）。`egress-ctl` 的认证/注册/TLS 调用与本地统计轮询只能使用其允许列表；`egress-proxy` 没有客户端流量的 IP 回环例外——它到 `egress-ctl` 的唯一路径是本地 UDS（`auth.sock`、`gost-auth.sock`），其回环统计绑定仅为入站监听，因此代理绝不可能将客户端请求代理到回环、控制 `8002/8003`、覆盖网络 `internal`/`admin`、私有/LAN、链路本地、CGNAT/覆盖网络、元数据或组播目的地。UDS 是本地（非 IP），由运行时目录 `0750` 所有者 `10003:ownmesh-egress` 与套接字模式 `0660` 许可；`egress-ctl` 在 `auth.sock`/`gost-auth.sock`（+ 可选 `proxy-stats.sock`，仅辅助/诊断，非唯一统计来源）上检查对端 UID 10002，`egress-proxy` 在 `control.sock` 上检查对端 UID 10003；套接字绝不被客户端访问。`ps` 与 `ss -lunpt` 套接字所有权断言在 D-01、D-35 和 D-36 中运行。
- **Linux nftables 启动检查。** 两个程序在读取凭据或开放监听之前，各自通过独立只读挂载的 `/run/ownmesh/firewall/check.sock` 发起实时检查。主机的套接字单元为每个连接启动一次校验程序，只授予读取 nftables 状态所需的能力。校验程序不从套接字接收参数。它读取两份受保护的配置和运维人员明确指定的分离部署控制地址、解析器地址，用同一生成器重建预期表，逐项比较去除计数值、使用数字表示的完整有序规则。仅当规则一致时，才返回限定长度的网络命名空间标识和两份已解析配置文件的 SHA-256。调用方校验对端 root 身份、自身 UID、命名空间和自身配置摘要。规则缺失、变更或不可识别均阻止启动。出口主机的 `meshctl doctor` 同时核验两份摘要。前提是信任主机 root 并保护好配置目录。启动检查无法检测之后的特权修改，规则变化后应重新校验并重启两个服务。其他防火墙后端需提供独立验证过的校验程序才能启用。
- 受管主机监听器：Windows 与 Linux 都运行统一的 `services/host-agent`，监听受管主机 Headscale 分配的覆盖网络地址 `:22380`，由 mesh 防火墙/ACL 限制为仅覆盖网络客户端。代理的进程内 SSH 服务器仅接受 `sftp` 子系统（路径受限）、主机拥有的 `ownmesh-transfer` 子系统（二进制/分帧 begin/resume/write/commit/abort/status；主机分配的不透明 `transfer_id` 和随机 `.ownmesh-part-<uuid>` 临时文件；客户端绝不发送临时/回收站路径）、`ownmesh-rfb` 中继子系统（在代理内由主机侧 RFB 策略守卫终结）以及固定文件操作/剪贴板/密码轮换 exec 请求；通用 `direct-tcpip`（包括到 5900）、`shell`、任意 exec、代理/X11 转发以及远程/Unix 套接字转发均未实现且必须拒绝。原始 SFTP 与固定 `file-op` 拒绝隐藏的内部临时/回收站名称（`.ownmesh-part-*`、`.ownmesh-trash*`），且无法读取、重命名或删除另一传输的临时/回收站元数据。主机代理在其受保护的本地状态中持久化最小传输记录（transfer_id、主体/设备 ID、账户、目标根哈希、目标路径哈希/加密、临时文件基名、源大小/mtime、到期时间、状态）；记录按策略到期并清理，临时文件以 `0600` 独占创建，跨会话恢复要求同一经认证的主体/设备绑定和目标/根。原始 VNC（UltraVNC/X0tigervnc）仅监听回环（`127.0.0.1:5900`），且仅代理服务身份可访问：Linux 上通过限制为代理 UID/组并带限制性权限的 Unix 套接字或回环端口，Windows 上通过回环加防火墙/服务身份限制。主机防火墙阻止来自覆盖网络和 LAN 的 5900。密码认证已禁用；SSH 仅允许由签名主机策略交付密钥的公钥认证。不存在系统 OpenSSH 守护进程、`authorized_keys` 块、强制命令闸门，也不存在客户端可达的 VNC 路径。主机代理还在操作系统保护的文件中存储持久的主机策略/密码票据密钥固定值——Linux `/var/lib/ownmesh/host-agent/policy-keys.json`（`0600`，目录 `0700`，root/服务 UID）；Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json`（ACL 限于主机代理服务身份/SYSTEM 和管理员）——仅包含 schema 版本、不可变公钥绑定（`kid`、`purpose`、`public_key`、`not_before`、`not_after`）、状态/退役/墓碑记录以及最后验证的 `policy_revision`（仅显示；无密钥材料，无授权）。安装固定值配置仅在该文件不存在时初始化它（首次启动）；启动时加载已持久化固定值；损坏的文件故障关闭并要求重新注册；任何重启后授权和租约截止时间仅驻留内存，因此代理使用已持久化固定值获取带新 nonce 的主机策略响应，并在验证新租约前拒绝所有 SSH（不复用过期授权）。写入使用临时文件 + `fsync` + 原子重命名 + 目录 `fsync`，并在任何新授权应用之前完成。主机固定值状态为节点本地，跨升级保留，且不属于服务器备份。
- 公开禁止的端口包括 VNC（`5900`、`5901`）、所有数据库或指标端口，以及主机闸门的任何公网绑定（旧版 `6767`/`17899` 闸门已退役）。控制主机 SSH 应为仅密钥、禁用密码和 root 登录，并尽可能在服务商防火墙处限制来源。

### 4.6 管理平面来源限制

四层独立防护必须同时成立：（1）管理名称无公网 DNS 记录；（2）Caddy 对 `admin` 与 `internal` 在覆盖网络 CIDR 之外拒绝 `remote_ip`；（3）控制平面根据对等端清单校验来源，加登录会话来源绑定和 CSRF/Origin 检查（`01-system-architecture.md` §3.2），`Host`/`X-Forwarded-*` 仅在 Caddy 套接字上受信，绝不在回环 `8002`/`8003` 上受信；以及（4）出口 SOCKS/UDP 中继和流量/指标/健康仅绑定已采纳覆盖网络地址（HY2 使用独立的公网通配符绑定；代理回环统计 API 是仅回环入站监听器），配合强制的按 UID 防火墙/cgroup 目的地矩阵。控制平面没有面向 Caddy 的 TCP 监听器；`127.0.0.1:8003` 上的运维端点仅回环且绝不由 Caddy 路由；Caddy 无管理 API（`admin off`），每个 server 设置 `protocols h1 h2`，无 HTTP/3/QUIC，也无 UDP 443 监听器。移除任何一层都不得暴露管理控制台。`meshctl doctor --security` 验证第 1、2、4 层，向 `admin.<domain>` 发起公网路径请求并预期 403 或连接失败，检查公网 `mesh.<domain>` 对 `/`、除 well-known 和有效已签发 `GET /api/v1/bootstrap/<32 个小写十六进制>` 之外的所有其他 `/api/*` 以及 `/healthz` 返回 404，检查引导查询在 admin/internal vhost 和回环 8002/8003 上不存在并在日志中脱敏其路径/ID，检查 `hs.<domain>` 对所有 Headscale 管理 gRPC/API/指标/调试/swagger 路径及非允许列表路由返回 404，从公网接口探测 `8002`/`8003`/`8080`/`50443` 并预期拒绝，验证 Caddy server 声明 `protocols h1 h2` 且无 Caddy UDP 443 套接字，验证出口 UID 防火墙规则符合 §4.5 矩阵和 UDS 对端 UID 限制，并验证没有 `127.0.0.1:2019`（或任何 Caddy 管理套接字）在监听，以及从实际 Headscale、`egress-proxy` 和 `egress-ctl` 容器尝试读取/写入/加载/停止 Caddy 配置均失败。

## 5. 生命周期运维

### 5.1 升级与回滚

发布是签名清单，按摘要固定每个镜像、列出迁移修订号，并声明最低先前版本。`meshctl upgrade apply --to <version>` 必须根据固定锚验证清单签名，拒绝未签名或无摘要的清单，检查可用磁盘（至少为当前数据大小的三倍），验证 NTP 偏差低于 2 s，并在做任何变更之前通过主机侧 `meshctl backup` 辅助程序进行升级前备份。`meshctl upgrade check` 报告版本和破坏性变更说明且无副作用；仅支持 `stable` 通道，安全发布应在公告窗口内应用。

发布制品遵循 A-15：CI 构建任务生成未签名制品及哈希、SBOM 和来源证明；离线发布签名环境（气隙工作站或硬件令牌）用绝不出现在通用 CI 中的密钥签署 Ed25519 发布清单和平台包（Windows Authenticode、APK、HAP）。首次发布时，单一维护者使用硬件令牌进行离线签名；第二位维护者任命后要求双人保管，且在此时之前发布流程不得声称双重控制。每次发布都记录所有者批准的保管与签名证据（签名者、硬件令牌/密钥指纹、构建和签名时的制品哈希、仪式日期）。CI 发布/发布任务只验证签名并发布。容器镜像在发布工作流中使用 Sigstore/OIDC 进行无密钥签名并附带来源证明；Android 和 HarmonyOS 包签名不在普通 CI 中运行。HarmonyOS 发布标签构建在受保护的自托管 Windows runner/构建机上强制执行（要求未签名 HAP 标签构建，缺失标签构建证据即为 BLOCKED；PR 检查仅为静态检查，可选的夜间冒烟构建是独立的、非门禁信号）。官方构建应包含 Windows Authenticode；未签名构建仅允许在发布说明、制品名称/元数据和更新器 UI 中明确标记 `unsigned`，且 `--require-platform-signatures` 为官方签名发布强制签名。`meshctl` 在应用前验证清单签名和制品哈希。

```mermaid
flowchart LR
    A["meshctl upgrade apply --to X"] --> B{"预检通过？<br/>签名、磁盘、时钟、备份"}
    B -- 否 --> B1["中止，不做任何变更"]
    B -- 是 --> C["主机侧备份辅助程序：<br/>冻结、静默、快照<br/>记录当前摘要"]
    C --> D["按摘要拉取镜像<br/>验证签名"]
    D --> E["运行扩展迁移任务"]
    E -- 失败 --> R["将备份恢复到隔离状态<br/>先前摘要"]
    E -- 成功 --> F["重建 headscale、control-plane、<br/>egress-ctl、egress-proxy；通过原子替换 + 重启<br/>应用已校验的 Caddy 配置"]
    F --> G{"健康与 doctor 通过？"}
    G -- 是 --> H["写入升级记录"]
    G -- 否 --> R
```

- 迁移仅向前，并遵循扩展/收缩：发布添加列和表而不要求先前二进制失败；破坏性移除仅在至少一个次版本发布之后进行。迁移任务运行一次且幂等。
- 创建顺序为 Headscale、control-plane、`egress-ctl` 与 `egress-proxy`、Caddy（已校验配置 → 原子替换 → 重启；不存在管理 API），然后 `doctor` 和订阅/认证冒烟测试。迁移窗口内预期有停机；1.x 不承诺零停机升级。主机代理升级保留 `policy-keys.json` 和固定的主机身份（D-37）；服务器升级保持按 UID `10002`/`10003` 设置的强制出口 UID 防火墙规则。
- 自动回滚仅限于迁移提交之前的失败。迁移提交后，`meshctl upgrade rollback --to <recorded revision>` 恢复升级前备份和先前摘要，并在磁盘上的 schema 比目标二进制更新时拒绝。任何备份恢复（包括升级回滚）都会进入隔离状态，并必须在服务流量之前完成 §5.2 的 `meshctl restore --quarantine` 核对；不存在静默恢复路径。操作员不得手工编辑 schema 或降级二进制；发布候选需要 `--to 1.x.y-rc.n`。

### 5.2 备份与恢复

备份由**主机侧 `meshctl backup` 辅助程序**编排，它以 root/操作员（或具有文档化访问权限的专用备份 UID）运行，而不是由进程内控制 API 执行。辅助程序在控制节点上（分离配置中在出口节点上）具有显式本地卷读取权限；控制平面 API 仍然没有 Headscale 数据库、出口 TLS 私钥或备份签名密钥。分离配置生成**复合备份**，其控制节点和出口节点制品共享一个 `backup_id`，并一起验证/恢复。

| 项目 | 是否包含 | 方法 | 备注 |
|---|---|---|---|
| 控制数据库（设备、访问、审计、流量、密封的已签发引导包） | 必需 | 辅助程序在 `127.0.0.1:8003` 调用回环维护冻结端点 `POST /ops/v1/maintenance/freeze`（bearer `secrets.dir/ops.token`，主机 `${state_root}/secrets/ops.token`，`0400`，所有者 `10001:10001`，位于只读不可变密钥根中，绝不在 auth-secrets 中；主机 root/操作员辅助程序可读），它设置数据库设置 `settings.maintenance_freeze`（设置名，不是 API 错误码）及 `freeze_id`、`expires_at`（默认 10 分钟，可续期）；写入方排空，然后辅助程序对 WAL 做检查点并运行 SQLite 备份 API | 冻结响应返回 `inventory_rev`、按主体高水位快照和到期时间；变更返回 `503 maintenance_in_progress`（`Retry-After`；唯一的维护错误码），SSE/后台写入方/采集器暂停；在控制数据库、Headscale、密钥和计数器之间捕获一个一致边界；包含密封的 `bundle_ciphertext`/`bundle_key_epoch` 行，恢复时进入隔离并在服务前擦除 |
| Headscale `state.sqlite` | 必需 | 辅助程序对 Headscale 做静默：短暂停止 Headscale 容器（或采用文档化的上游静默机制），使用 SQLite 备份 API/复制，重启容器；切换期间不会发生并发注册 | 必须与清单中的 Headscale 版本匹配；记录节点身份和已采纳地址；冻结/解冻协调切换 |
| 不可变密钥与签名密钥、出口服务/指标令牌、运维令牌 | 必需 | 辅助程序快照各服务 `secrets/` 子目录并保留所有权/模式；控制平面签名密钥包括 `signing/audit-archive-<kid>.key`；包含主密钥，它也是密封已签发引导包存储的 HKDF 根（无额外密钥文件） | 恢复按服务所有权（control-plane `10001:10001` 含 `secrets.dir/ops.token` `0400`，Caddy DNS `20001:20001`，Headscale `20002:20002`，出口令牌 `10003:10003`（仅 ctl 存在副本；代理无），覆盖网络加入 `20003:20003`），目录 `0700`，文件 `0400`；主密钥和目标权威丢失则不可恢复 |
| 出口 TLS 状态（分离出口节点；单主机同一卷） | 启用出口时必需 | 辅助程序在同一 `backup_id` 下快照出口节点上可写的 `egress-tls` 目录/卷；API 进程从不读取它 | 恢复按服务所有权（`10003:ownmesh-egress`，目录 `0750`；`hy2/` 证书 `0644` + 密钥 `0440` 供 `egress-proxy` 组读取，`metrics/` 目录 `0700` `10003:10003` 密钥 `0400`）；复合恢复要求两个节点的制品并保持 `egress-ctl` 为唯一写入方 |
| 受管主机策略密钥固定值（`policy-keys.json`） | 不包含 | 各受管主机上的节点本地操作系统保护文件（Linux `/var/lib/ownmesh/host-agent/policy-keys.json`，Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json`）；主机侧备份辅助程序绝不将其复制到服务器备份 | 节点本地配置，不是服务器密钥；丢失或损坏需要重新注册主机；仅包含公钥固定值/墓碑，无凭据或授权 |
| 可变认证密钥（`admin.verifier`、`admin.totp`） | 必需 | 冻结期间快照可写 auth-secrets 卷 | 恢复到 `/var/lib/ownmesh/secrets/`，`0700`/`0400`，所有者 `10001:10001` |
| 审计归档 | 必需 | 控制平面用只读的 `signing/audit-archive-<kid>.key`（用途 `audit_archive`）导出并为每个归档签名，然后才修剪已覆盖行；辅助程序将保留的归档连同备份复制到异地 | 归档清单在固定的 `audit_archive` 公钥下验证；辅助程序副本保留归档 SHA-256/大小 |
| 计数器与逻辑元数据 | 必需 | 加密后记录在分离式清单中：`backup_id`、`created_at`、`format_version`、`schema_version`、`inventory_rev`、按主体清单 `sequence` 高水位映射、Headscale 快照元数据（版本、快照时间戳、节点数/身份摘要）、按需的逻辑输入哈希，以及每个加密制品的名称、字节大小和密文 SHA-256 | 用于检测信任状态回滚以及不解密验证；绝不用来绕过恢复时的重新授权 |
| 配置与锁 | 必需 | `deployment.toml`、渲染配置、部署锁 | 配置副本排除密钥 |
| 主机侧备份签名密钥 | 不在 API 快照中 | 仅存在于 `/etc/ownmesh/backup-signing-<kid>.key`（`0400`，root/操作员或备份 UID）；公钥离线固定在 `backup-recipient`/配置中 | 主机保管；绝不挂载到控制平面 API 或由其签名 |
| Caddy 证书缓存、日志、镜像 | 不包含 | 重新签发、轮换或已清理 | 恢复后适用 ACME 速率限制；同密钥出口续期保持固定值稳定 |

- **冻结/静默序列（`meshctl backup create`）：** 辅助程序读取 `secrets.dir/ops.token`（`${state_root}/secrets/ops.token`，`0400` `10001:10001`，绝不用 auth-secrets）处的只读不可变根令牌，并调用 `POST /ops/v1/maintenance/freeze`（bearer 令牌、`freeze_id`、`expires_at` 默认 10 分钟，可续期）→ API 记录数据库设置 `settings.maintenance_freeze`，暂停 SSE 和后台写入方/采集器，排空当前事务，并返回 `inventory_rev`、按主体高水位和到期时间 → 变更返回 `503 maintenance_in_progress` → 辅助程序对 `control.db`（包括密封的已签发引导包 blob）做检查点并 SQLite 备份 → 辅助程序对 Headscale 做静默（短暂停止容器/静默），快照 `state.sqlite`，重启 Headscale → 快照各服务 `secrets/`（包括 `master.key` 和 `secrets.dir/ops.token`）、auth-secrets 以及（分离/单主机）出口 TLS 状态 → `POST /ops/v1/maintenance/thaw`（幂等，仅释放匹配的 `freeze_id`）→ 辅助程序先加密制品，对密文哈希，写入包含密文名称/大小/SHA-256 及逻辑元数据/高水位的分离式清单，用主机侧备份签名密钥 `/etc/ownmesh/backup-signing-<kid>.key` 签名，并原子写入 `paths.backup_dir`。清单签名在离线固定于 `backup-recipient`/配置的备份签名公钥下验证。`meshctl upgrade` 采取相同升级前备份；备份任务使用专用锁，使并发备份快速失败，而不是与迁移争用。
- **崩溃安全：** `settings.maintenance_freeze` 设置在 `expires_at` 自动过期（默认 10 分钟，辅助程序存活期间可续期），并在控制平面重启时清除并记录审计事件；过期冻结被清除并审计，绝不在到期后阻塞写入；API 返回的唯一维护错误码是 `503 maintenance_in_progress`（`maintenance_freeze` 绝不是 API 错误码）。辅助程序幂等重试和中止（`meshctl backup abort`/超时释放同一 `freeze_id`），移除部分输出，并保持先前备份不受影响；若辅助程序死亡，Headscale 被重启/验证，冻结自动过期，下一次运行从干净状态开始。审计记录冻结、中止、解冻和过期冻结清除。
- 保留默认值：7 个每日、4 个每周、6 个每月，至少一份异地副本。备份文件为 `0600`，目录为 `0700`，归 root/操作员（或专用备份 UID）所有。每晚的主机侧 `meshctl backup verify` 仅检查分离式清单签名及每个加密制品的密文 SHA-256/大小；它绝不解密，主机绝不持有 age 私钥身份。失败即告警。
- **恢复绝不静默恢复运行。** 解密和恢复演练至少每季度在持有离线 age 身份的离线工作站（不在服务器上）执行。`meshctl backup restore --file <archive>`（接受的别名：`meshctl restore --file <archive>`；较旧的 `--from` 拼写不属于契约）验证签名清单，解密，拒绝比已安装发布更新的 schema 版本，恢复按服务所有权/模式（控制平面 `10001:10001` 包括 `secrets.dir/ops.token`，Caddy DNS `20001:20001`，Headscale `20002:20002`，出口令牌 `10003:10003` 仅用于 `egress-ctl`，`egress-tls` 目录 `10003:ownmesh-egress` `0750`，`hy2/` 证书 `0644`/密钥 `0440`，`metrics/` 目录 `0700` `10003:10003`/密钥 `0400`，覆盖网络加入/状态 `20003:20003`，auth-secrets `10001:10001`；目录 `0700`，文件 `0400`），运行完整性检查，并**以隔离状态**启动恢复的实例。分离配置中，辅助程序在同一 `backup_id` 下恢复两个节点的制品；缺少/不匹配出口制品的复合恢复故障关闭。隔离期间，出口认证被拒绝，主机策略租约为空（不提供任何授权）直到显式批准，管理 UI 显示持久恢复通知直到核对完成。
- **隔离核对：** 操作员必须运行 `meshctl restore --quarantine`，它（1）轮换目标权威、主机策略和密码票据密钥，（2）强制每台设备和主机使用新引导包重新注册/重新授权（客户端和主机在未知密钥上故障关闭），（3）将 Headscale 节点与预期生效列表核对，删除未显式确认的节点，并通过 `reset-enrollment` → `pending` → `enroll` 移动节点无效/缺失的禁用覆盖网络设备，而不是提供死胡同式的启用，（4）轮换实例主密钥（新的出口凭据纪元和新的 `bundle_key_epoch`），并在同一事务中取代/擦除所有恢复的已签发引导包 blob（设置 `erased_at`、密文置 NULL、仅保留审计元数据），使隔离解除后没有任何恢复的已签发引导包可被检索，（5）撤销所有登录会话和待定质询，（6）然后才解除隔离。不存在保留客户端/主机高水位而不重新授权的恢复模式；订阅、授权和流量历史作为数据保留，但在核对完成之前不视为授权。解除后，验证订阅、出口认证（包括出口注册/固定值重新建立）、主机策略、审计链、已撤销主体，以及恢复的引导查询返回统一 404（需要新的注册引导包）；运行验收行 D-11、D-12、D-13、D-38 和 D-39 并记录日期与结果。在新主机上恢复需要相同的域、覆盖网络 CIDR 和密钥。
- 目标默认 RPO 24 h（每小时备份可将其降至 1 h），在预构建主机下 RTO 1 h；当最新的主机验证备份早于 26 h 时告警。备份签名公钥和 age 接收者固定值必须离线可用，以便控制主机丢失后的恢复能验证归档。

### 5.3 密钥轮换

| 材料 | 命令 | 效果与客户端影响 | 频率 |
|---|---|---|---|
| 实例主密钥 | `meshctl keys rotate instance-master` | 为所有出口凭据生成新的 HKDF 纪元及新的 `bundle_key_epoch`；旧纪元所有未完成的密封已签发引导包 blob 在同一轮换事务中被取代/擦除（设置 `erased_at`，密文置 NULL）（已签发引导包存活 ≤15 分钟；设备接收新引导包）；订阅必须刷新；旧纪元立即被拒绝；出口以新纪元重新加入/认证 | 12 个月或存疑时 |
| 管理员密码 / TOTP | `meshctl admin set-password`、`meshctl admin totp rotate` | 原子写入 auth-secrets 卷；密码变更撤销由密码签发的会话并保留可信设备；TOTP 轮换立即拒绝旧种子 | 12 个月 / 存疑时 |
| 主机策略密钥 | `meshctl keys rotate host-policy --overlap 7d` | 重叠期间每个主机策略响应由生效密钥和每把退役密钥签名；主机在其已持久化的既有固定密钥集合下验证至少一个签名（未知/未固定的见证签名被忽略），提取已签名的密钥公告数组，并在应用授权之前将新的绑定/墓碑原子持久化到 `policy-keys.json`。重叠结束后仅生效密钥签名；重启使用已持久化固定值（绝不使用过时的安装固定值），并要求在 SSH 之前获取新的 nonce/租约；授权/租约仅驻留内存。离线超过重叠期的主机需要新引导包/重新注册。不重写 `authorized_keys`；租约仍每 15 s 续租（最大 30 s） | 12 个月或失陷时 |
| 密码票据密钥 | `meshctl keys rotate password-ticket --overlap 7d` | 重叠期间主机策略响应为多重签名，并同时携带 `host_policy_keys` 与 `password_ticket_keys` 公告；目标在已持久化的固定票据密钥下验证至少一个签名，并将新票据密钥持久化到同一 `policy-keys.json` 固定值/墓碑状态中。重叠结束后仅生效密钥签名；票据在 120 s 内过期；未知/未固定的见证签名被忽略，畸形/重复 kid 信封故障关闭 | 12 个月或失陷时 |
| 目标权威 | `meshctl keys rotate target-authority` | 新密钥在签名清单中公告；清单信封在 30 天重叠期内双签（旧 + 新），以便离线客户端验证并获知新权威。退役旧权威之前，所有生效目标证书都以新权威重新签发（更高的 `revision`、新的 `certificate_id`）；退役密钥保留在客户端的仅验证信任集中，直到其签署的每张证书过期（最长 180 天）。仅在首次注册、重新注册、恢复或支持窗口之后才需要引导包；已签发引导包期间轮换权威密钥不改变存储的密封引导包字节或定位符指纹。重叠期间不强制重新导入引导包 | 24 个月或失陷时立即 |
| 备份签名密钥（主机侧辅助程序） | `meshctl keys rotate backup-signing --overlap 7d` | 新密钥位于 `/etc/ownmesh/backup-signing-<kid>.key`（`0400`，root/操作员或备份 UID）；新的分离式清单使用新 `kid`；旧公钥继续离线固定用于现有归档；重叠期间辅助程序与主机验证同时接受两者；绝不在 API 进程中 | 12 个月或失陷时 |
| 审计归档签名密钥（控制平面只读） | `meshctl keys rotate audit-archive --overlap 7d` | 控制平面在修剪行之前用只读 `signing/audit-archive-<kid>.key`（用途 `audit_archive`）签署导出的审计归档；旧公钥继续固定以验证现有归档；辅助程序将已验证归档复制到异地 | 12 个月或失陷时 |
| 出口 TLS 密钥 | `meshctl keys rotate egress-tls` | `egress-ctl` 在归 `egress-ctl` 所有的 `egress-tls` 目录（`0750` `10003:ownmesh-egress`；`hy2/` 密钥 `0440` 供 `egress-proxy` 组读取，`metrics/` 密钥 `0400` 仅 ctl）中生成新的 HY2 与指标密钥/证书；通过 `POST /internal/v1/egress/tls` 暂存新的 HY2+指标 SPKI 固定值（stage；仅 ctl），控制平面将其加入订阅固定值集合；控制平面递增 `subscription_rev` 并重新渲染档案；在旧固定值排空窗口（`≥ profiles.refresh_interval` 或操作员确认）之后，`egress-ctl` 原子替换证书/密钥，并通过 `control.sock` 通知 `egress-proxy` 重载（对端 UID 10003），随后控制平面退役旧固定值；失败保持旧对和旧固定值生效；尚未刷新的旧客户端故障关闭，而非继续信任 | 12 个月或存疑时 |
| 出口服务令牌 | `meshctl egress rotate-token` | 重叠窗口内控制平面同时接受旧令牌与新令牌；轮换只写入控制平面验证副本（`10001:10001`）和 `egress-ctl` 存在副本（`10003:10003`）——`egress-proxy` 从不持有令牌；无客户端影响 | 6 个月或人员变动时 |
| 设备订阅令牌 / 凭据 | `meshctl device rotate-token <name>`、`meshctl device rotate-credential <name>` | `rotate-token` 立即撤销旧令牌并返回 `reauth` 引导包（无 `membership_key`）；设备导入它以获取新令牌。`rotate-credential` 仅返回 `{credential_epoch, subscription_rev}` 元数据，并触发使用现有令牌的档案刷新；它绝不返回引导包/令牌 | 存疑时、设备丢失流程或凭据轮换 |
| 设备禁用/启用/重置注册 | `meshctl device disable\|enable\|reset-enrollment <name>` | 禁用保留 Headscale 节点、令牌和密钥，对 `/sub` 返回 404，撤销会话，拒绝出口/主机访问。启用：`proxy_only` 无需任何 Headscale 节点即可成功；具有有效节点/地址的覆盖网络设备恢复活跃；两者都要求 `reauth` 引导包，因为客户端在收到 404 后停止轮询。节点缺失/无效的覆盖网络设备返回 `409 device_state_invalid` 与 `recovery:"reset-enrollment"`。Fresh `reset-enrollment`（仅可从节点无效的 `disabled` 覆盖网络设备执行，绝不可从 `revoked`）撤销令牌/凭据/密钥/证书/授权/会话，将 `headscale_delete_node`/`egress_kick`/`host_revoke` 入队，清除固定地址，将同一设备 id/名称设为 `pending`，递增修订号，且仅返回元数据；随后的 `enroll` 返回新的一次性引导包（`--enroll` 合并 CLI 调用）。`revoked` 为终态 | 事件/维护时 |
| 目标证书重新签发 | `meshctl target enroll`、控制台 `enroll-target`/`rotate-host-key` | 新证书具有严格更高的按目标 `revision` 和新的随机 128 位 `certificate_id`（32 个小写十六进制）；仅当 `revision` 严格高于该目标上次接受的修订号（或同文档重放）时客户端才接受，绝不比较随机 ID；显示名称不参与签名 | 主机密钥变更、权威轮换或剩余 <30 天时 |
| 发布信任锚 | 离线流程（`13-open-source-governance.md` §6，ADR-0010） | `meshctl` 和客户端在重叠期间接受旧密钥和新密钥；绝不在服务器上或通用 CI 中执行。发布时由单一维护者使用硬件令牌签名；任命第二位维护者后实行双人保管；记录所有者批准的证据 | 每年 |
| 备份加密接收者 | `meshctl backup rewrap --recipient <key>` | 未来归档使用新接收者；旧身份对现有归档仍然有效 | 操作员密钥变更时 |

每次轮换都必须写入审计事件，必须在重叠期内保留旧公开材料，且必须仅在重叠结束并完成一次已验证备份后才销毁退役的私有材料。夜间任务演练实例主密钥、主机策略、设备令牌和出口 TLS 密钥的轮换（包括生效密钥 + 每把退役密钥的主机策略多重签名重叠、已持久化固定值重启、密封引导包擦除/轮换，以及目标证书重新签发顺序）。

### 5.4 设备撤销与主机代理生命周期操作手册

用于丢失、被盗、退役或更换的设备。撤销立即对新认证和订阅生效。敏感控制台操作（`disable`、`enable`、`reset-enrollment`、`revoke`、`rotate-token`、`enroll-target`、`rotate-host-key`、授权/密钥管理）要求 **Fresh** 密码+TOTP 会话；仅可信设备或过期会话必须失败并返回 `403 fresh_login_required`，且须先 step-up。主机代理每 15 s 轮询主机策略（最大 30 s）；每个验证通过的响应都是签名租约，`expires_at` 默认 120 s（最大 300 s），对所有新认证及所有活跃 SSH 通道/中继具有权威效力。在 `policy_revision` 变化或授权移除时，代理立即检查通道；租约到期时（包括获取/验证失败，或目标被撤销/禁用并在有界排空窗口内收到签名的空授权策略），它们关闭所有 OwnMesh 会话/通道/中继并拒绝新认证。不存在需要重写的 `authorized_keys` 块。`--close-sessions` 是可选的额外强制终止路径，不是主要机制。

1. 在审计日志中确认设备身份与原因，然后运行 `meshctl device revoke --name <device>`（可选添加 `--close-sessions`，在默认主机代理租约路径之外额外强制终止活动会话）。它按以下步骤执行并提供可重试状态，当某一步骤需要人工跟进时以 4 退出。
2. 控制平面（单一事务）：禁用设备，删除其会话和可信设备密钥，撤销订阅令牌，递增凭据纪元使派生代理凭据失效，撤销目标证书，递增 `policy_rev`/`inventory_rev`/`inventory_sequence`，并将 outbox 作业 `headscale_delete_node`、`headscale_expire`（后备）、`egress_kick`、`cert_revoke` 和 `host_revoke` 入队；审计每次变更。
3. 覆盖网络：`headscale_delete_node` outbox 作业移除 Headscale 节点及其预授权密钥，并幂等重试；`headscale_expire` 为后备。若 Headscale 不可达，撤销保持待处理并重试；`doctor` 在解决前持续报告。
4. 受管主机（若该设备是目标）：策略修订号变化/空授权签名策略会从下一个主机策略响应中移除该目标的授权；主机代理在修订号变化时立即关闭受影响的活动通道/中继，最迟在租约到期时关闭（≤300 s，默认 120 s）。怀疑失陷时轮换 VNC 密码并重新签发目标证书。主机代理的 `policy-keys.json` 仅保存公钥固定值/墓碑（不含授权或凭据），且仅在卸载时移除；活动授权仅驻留内存，由签名策略清空/过期；`authorized_keys` 中不存储任何凭据。
5. 出口：终止该设备的活跃代理会话（`egress-proxy` 中的 Hysteria 2 会话终止和 SOCKS 监听器状态，由 `egress-ctl` 协调），或在无法按设备终止时重启出口监听器。纪元递增已经拒绝新认证。
6. 验证：`meshctl device show` 报告 `revoked`；`meshctl doctor egress` 显示撤销后该设备成功认证数为零；主机会话最迟在租约到期时关闭；管理控制台不列出任何会话。
7. 怀疑失陷时，还应轮换实例主密钥、管理员密码、主机策略密钥和目标权威，并检查受管主机是否存在持久化痕迹。

**禁用、启用、重置注册与重新注册操作手册。** 按设备的 `status` 和设备类型对禁用设备进行分类处理；控制台绝不提供不可能的 `enroll` 动作：

- **`proxy_only`（无 Headscale 节点）：** `enable` 立即恢复生效令牌/凭据并返回 `reauth` 引导包；不发生 Headscale 操作，也不创建覆盖网络节点。
- **具有有效 Headscale 节点/地址的覆盖网络设备：** `enable` 将设备恢复为 `active` 并返回 `reauth` 引导包（客户端因 404 停止轮询）。节点、地址和身份得以保留。
- **Headscale 节点/地址缺失或无效的覆盖网络设备：** `enable` 返回 `409 device_state_invalid` 与 `recovery:"reset-enrollment"`。在 UI 中操作员使用 **重置注册**（Fresh）；通过 CLI 运行 `meshctl device reset-enrollment <name>`（可选 `--enroll`，它会立即调用 `enroll` 并返回新的一次性引导包）。重置注册运行一个 Fresh 授权的单一事务：撤销令牌/凭据/密钥/证书/授权/会话，将 `headscale_delete_node`/`egress_kick`/`host_revoke` 入队，清除固定地址，将同一设备 id/名称设为 `status='pending'`，审计 `reset-enrollment`，并递增修订号；它仅返回元数据。操作员随后从 `pending` 调用 `enroll` 获取新的一次性引导包，客户端以新节点身份、使用新预授权密钥和身份加入。
- **`revoked`：** 终态；既不允许启用也不允许重置注册。若重新采用该设备，创建并注册新的设备主体，并显式更新授权。
- `meshctl doctor overlay` 报告孤立 Headscale 节点、成员关系无效的禁用设备，以及中断的重置遗留的过时 outbox 作业；重新运行幂等转换，直到 `device show` 达到预期状态。绝不手工编辑数据库（§5.6）。

**主机代理安装、升级、回滚与卸载。** 统一的 `services/host-agent` 包已签名，并在安装前由主机验证；Linux 安装 systemd 单元，以专用服务账户运行，Windows 安装以服务身份运行的服务。注册使用控制台 `enroll-target` / `rotate-host-key` 动作或 `meshctl target enroll --transport linux-ssh|exchange`（枚举名保留为平台变体；两者运行同一个 Go 代理）。代理在本地生成其 SSH 主机密钥，操作员离线核验其指纹，固定的密钥包含在已签名目标证书中。原始 VNC 仅代理服务身份可达。代理暴露允许列表中的 `sftp`、`ownmesh-transfer` 和 `ownmesh-rfb` 子系统，以及固定的文件操作/剪贴板/密码轮换 exec 请求；主机拥有的 `ownmesh-transfer` 子系统在其受保护的本地状态中持久化最小传输记录（transfer_id、主体/设备 id、账户、目标根哈希、目标路径、临时文件基名、源大小/mtime、到期时间、状态）和随机 `.ownmesh-part-<uuid>`（0600）临时文件，按策略到期/清理，且原始 SFTP/文件操作拒绝隐藏的内部临时/回收站名称。

**持久的主机策略密钥固定值（G3-03）。** 主机代理将其主机策略和密码票据密钥固定值持久化在受操作系统保护的本地文件中：Linux `/var/lib/ownmesh/host-agent/policy-keys.json`（所有者 root/服务 UID，文件 `0600`，目录 `0700`）；Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json`（ACL 仅限主机代理服务身份/SYSTEM 和管理员）。内容：schema 版本、主机策略与密码票据密钥的不可变固定密钥绑定（`kid`、`purpose`、`public_key`、`not_before`、`not_after`）、状态/退役/墓碑记录（已移除/退役的 kid 保留为墓碑），以及最后验证的 `policy_revision`（仅显示）。该文件不包含密钥材料，也不包含授权；它是由操作系统 ACL 保护的本地状态。写入使用临时文件 + `fsync` + 原子重命名 + 目录 `fsync`；新状态在任何新授权应用之前原子持久化。安装配置**仅在不存在持久化状态文件时**（首次启动）提供初始固定值。启动时加载已持久化密钥状态；存在安装配置但文件缺失时，仅因文件不存在（首次启动）而使用初始固定值，而损坏的状态文件故障关闭并要求重新注册。一旦存在持久化状态，重启不得回退到过时的安装固定值。主机策略信封仅当至少一个签名可在验证时未退役的已持久化既有固定密钥下验证通过时才被接受（`{payload, signatures:[{kid,signature}]}`；未知/未固定的见证签名被忽略；畸形签名编码、重复 `kid`、未知信封/载荷字段、未知 `kid` 但签名已知却不验证、无效密钥对象以及载荷/固定值不匹配均故障关闭）。服务器用其生效密钥为每个响应签名，重叠期间用生效密钥和每把退役密钥签名；密码票据使用相同的已持久化固定值规则。授权、对等端列表和租约截止时间仅驻留内存：任何重启后，代理必须使用已持久化固定值获取带新 nonce 的主机策略响应，并在验证新租约前拒绝所有 SSH（不复用过期授权）。已持久化固定值在代理升级期间保留，回滚也不会改动；回滚重新安装先前已签名包并重新验证主机密钥、从 `policy-keys.json` 重新加载的已持久化固定值、策略租约、RFB 护栏和传输路径策略。主机代理传输状态、临时/回收站文件及 `policy-keys.json` 为节点本地，**绝不**属于服务器备份；到期清理和卸载移除传输/临时状态，卸载还会移除 `policy-keys.json`、防火墙规则和代理拥有的 VNC 访问，之后操作员在控制平面撤销该目标（或重新注册它）；若固定值状态丢失或损坏，主机需要重新注册且无法从控制平面恢复。验收行 D-15、D-22、D-23、D-33 和 D-37 覆盖这些流程。

### 5.5 日志、指标、健康与告警

- 日志是 stdout 上的结构化 JSON，包含 `ts`、`level`、`service`、`event`、`request_id` 和设备标识符；令牌、cookie、密码、完整订阅 URL 和消息体必须脱敏。审计事件以哈希链事务性地存储在 SQLite 中，且仅在签名的导出归档验证通过后才按 `control.audit_retention_days` 修剪；归档失败必须阻止修剪。主机日志遵循主机的 journald 策略。
- `/healthz` 是存活探针，`/readyz` 在回环 `127.0.0.1:8003` 上仅报告进程可服务性（配置已加载、数据库已打开/可写、schema 位于最新版本、写入进程存活、签名密钥已加载）；它们绝不由 Caddy 路由，也不存在 Caddy 管理 API。Headscale、出口（`phase` pending/active/degraded）、维护冻结和流量采集器状态出现在 `dependencies` 与指标中，绝不改变 200/503 就绪状态。回环上的 Headscale `/health` 和 `egress-ctl` `/healthz`（HTTPS 覆盖网络 `:9100`）供给 Docker 健康检查；Caddy 健康检查探测其公网/覆盖网络 HTTPS vhost。
- 指标仅在内部暴露：控制平面 `/metrics` 位于回环 `127.0.0.1:8003`，`egress-ctl` `/metrics` Prometheus 文本（以及 `/traffic` JSON 采集器和 `/healthz`）位于已采纳覆盖网络地址并使用 HTTPS P-256 固定值和 Bearer `egress.metrics_token` 常量时间校验、`no-store`（`egress-proxy` 除由 ctl 以 proxy-owned secret 轮询的仅回环 `127.0.0.1:21090`/`:21091` 外不暴露网络统计监听器；可选 `proxy-stats.sock` 仅辅助/诊断，非唯一统计来源），Headscale 指标仅回环（绝不经 Caddy）。必需的指标序列包括 `ownmesh_http_request_duration_seconds`、`ownmesh_sqlite_lock_wait_seconds`、`ownmesh_traffic_collector_lag_seconds`、`ownmesh_egress_auth_requests_total{result}`、`ownmesh_egress_phase`、`ownmesh_egress_registration_total{result}`、`ownmesh_maintenance_freeze_active`、`ownmesh_cert_expiry_seconds`、`ownmesh_backup_last_success_timestamp_seconds`、`ownmesh_backup_verified_timestamp_seconds`、`ownmesh_device_online` 和 `ownmesh_overlay_node_last_seen_seconds`。
- **Fresh 授权与 step-up：** 会话仅当由密码+TOTP 签发且 `fresh_until > now`（默认 300 s，可配置 60–900 s）时才为 Fresh；仅可信设备会话永不为 Fresh。敏感端点/动作（设备创建/注册/禁用/启用/重置注册/撤销/轮换令牌/enroll-target/rotate-host-key、访问规则写入、可信密钥注册/撤销，以及签名/密钥管理 API）要求 Fresh，否则返回 `403 fresh_login_required`。`POST /api/v1/session/step-up` 接受密码 + 可选 TOTP，限流同登录，要求存在现有会话，保留会话 id/cookie，并延长 `fresh_until`；UI 打开 step-up 对话框，保留草稿并重试一次。step-up 凭据拒绝/限流仅停留在对话框内（403 `step_up_failed` / 429 `rate_limited`）；只有确实无效/过期的会话才返回 401 `session_invalid` 并触发全局登出。登录和 step-up 失败均被审计。
- 告警由操作员的 Prometheus/Alertmanager 或外部可用性监控使用 `deploy/alerts/ownmesh.rules.yml` 投递。产品在 1.x 中不发送任何出站通知，也不采集遥测。

| 告警 | 条件 | 级别 | 首要动作 |
|---|---|---|---|
| 磁盘压力 | 可用空间低于 15%，或预计 7 天内写满 | Critical | 清理镜像和日志、将备份移出主机、检查保留策略 |
| 证书到期 | 任一主机证书剩余低于 14 天或续期错误 | Critical | `meshctl doctor tls`；检查 DNS-01 凭据、通配符 DNS 和 CAA |
| 备份过时或未验证 | 最新的主机验证备份早于 26 h，或清单/密文验证失败 | Critical | 运行备份/验证；检查磁盘、备份签名密钥固定值和 age 接收者 |
| 恢复隔离处于活动状态 | 恢复的实例处于隔离中或核对未完成 | Critical | 完成 `meshctl restore --quarantine`（§5.2）；在解除前验证重新注册和 Headscale 核对 |
| 校验器写入失败 | 重复出现 `verifier_upgrade_failed` 或启动摘要不匹配 | Critical | 检查 auth-secrets 卷所有权/模式和可用空间；不得绕过登录 |
| 出口认证错误 | 错误率超过 5% 持续 5 分钟 | Warning | 检查令牌纪元、`egress-ctl` 对单主机 `127.0.0.1:8002` 或分离 `internal.<domain>` 的狭窄允许列表可达性、UDS `/run/ownmesh/egress/auth.sock`（HY2 `/auth/hy2`）与 `/run/ownmesh/egress/gost-auth.sock`（GOST gRPC）对端 UID 10002、时钟偏差 |
| 出口待定或降级 | 加入/引导后 `egress.phase=pending` 持续超过 15 分钟，或处于 `degraded`（指标/认证/监听器故障） | Critical | 运行 `meshctl doctor egress` 和 `meshctl status`；检查两个出口服务是否已启动、出口加入令牌/服务令牌、`egress-ctl` 的 `POST /internal/v1/egress/register`、覆盖网络、TLS 固定值暂存/认证日志、UDS 权限/对端 UID 和监听器绑定；重新运行幂等注册 |
| 维护冻结卡住 | `maintenance_freeze` 在 `expires_at` 之后仍保持设置，或过时冻结在重启时被清除并审计，或备份辅助程序死亡 | Warning | 检查辅助程序日志和 `settings.maintenance_freeze`；使用冻结 id 运行 `meshctl backup abort`，依赖自动过期/控制平面重启时清除并审计，验证 Headscale 已重启 |
| Headscale 依赖不可用 | `dependencies.headscale` 不正常或抓取目标不可用持续 2 分钟；`/readyz` 保持 200 | Critical | 检查 Headscale 日志和 DB 卷；注册和撤销暂停 |
| DB 锁延迟 | p95 锁等待超过 1 s 持续 10 分钟 | Warning | 检查备份、迁移、外部 sqlite 客户端、慢速磁盘 |

### 5.6 故障排查

| 症状 | 可能原因 | 诊断 | 修复 |
|---|---|---|---|
| ACME 通配符签发失败 | DNS API/RFC 2136 拒绝了 `_acme-challenge` TXT 记录、区域错误，或 CAA 拒绝该 CA | `meshctl doctor tls`；检查 `_acme-challenge.example.test` TXT；检查 CAA | 修复 DNS 提供商凭据/区域或 CAA；仅实验室/离线时切换到 `internal-ca` |
| 管理控制台不可达、403 或 502 | 请求并非来自覆盖网络源（拆分隧道、缺失 DNS 规则、主机覆盖网络客户端停止）；公网 `admin` DNS 不得存在；或 Caddy 无法访问 `app.sock` | `resolvectl query admin.example.test`；`meshctl doctor overlay`；检查 `/run/ownmesh/control` 模式 `0750`、所有者 `10001:ownmesh-http`、Caddy 组成员关系，以及控制平面是否在运行 | 使用两阶段加入/最终档案重新导入/重新注册引导包；恢复覆盖网络和签名 DNS 规则；绝不添加公网 DNS；修复套接字组/权限 |
| TLS 不匹配或证书过期 | vhost 错误、Caddy 卷过时、DNS-01 令牌过期 | Caddy 日志；`meshctl doctor tls`；比较实际提供与配置的证书 | 续期或重新签发，修复凭据，通过 `meshctl caddy apply-config` 应用已校验配置（校验 → 原子替换 → 重启；无管理 API）；客户端不得绕过警告 |
| Caddy 配置变更无效 / 管理 API 调用失败 | 预期行为：Caddy 以 `admin off` 运行，且没有 `127.0.0.1:2019` 监听器；操作员编辑了配置文件但未重启，或渲染无效 | `caddy validate` 输出；`meshctl caddy apply-config` 日志；`ss -ltnp` 显示无 2019 监听器；验证每个 server 设置 `protocols h1 h2` 且 `ss -lunp` 显示无 Caddy UDP 443 | 重新渲染配置，运行 `meshctl caddy apply-config`；绝不启动 Caddy 管理监听器；绝不启用 h3/QUIC 或通过管理 API 重载 |
| 订阅返回 404 | 令牌已撤销、已禁用或输入错误；主机名错误 | `meshctl device show <name>`；审计日志 | 原样使用 `/sub/<token>`（绝不记录令牌）。对于禁用设备：节点有效或设备为 `proxy_only` 时使用 `enable`，返回 `reauth` 引导包；若 Headscale 节点缺失/无效，运行 Fresh 的 `meshctl device reset-enrollment <name>`（同一设备 → pending），然后 `enroll`（或 `--enroll`）获取新的一次性引导包；`revoked` 为终态 |
| 设备始终未出现在覆盖网络 | `headscale_url` 错误（档案须对 `https://hs.<domain>` 校验，绝不对 `admin.<domain>` 校验）、预授权密钥过期、引导包未通过 `X-OwnMesh-Bootstrap` 消费、加入档案未切换到最终档案、时钟偏差、DERP 不可达 | `meshctl doctor overlay`；Headscale 和客户端 VPN 日志 | 重新签发注册、修复时钟/DNS/端口、验证 `https://hs.example.test`；重试加入/最终档案；若设备节点已被移除，使用 `reset-enrollment` → pending → `enroll` |
| 覆盖网络地址冲突或隔离 | Headscale 分配的地址超出配置前缀，或与另一节点重复 | `meshctl doctor overlay`；Headscale 节点列表；控制平面日志 | 修复 Headscale 顺序分配/前缀配置；移除冲突节点并重新注册；绝不手工配置地址 |
| TOTP 被拒绝 | 时钟偏差超过 30 s 或种子不匹配 | `timedatectl`、NTP 状态 | 修复 NTP；若种子已变更，从主机 shell 重新注册 TOTP |
| 校验器升级返回 503 | auth-secrets 卷不可写、所有权/模式错误，或磁盘已满；不创建会话 | 控制平面日志；`meshctl doctor`；通过辅助程序检查 `/var/lib/ownmesh/secrets` | 修复卷所有权 `10001:10001`、模式 `0700`/`0400` 和可用空间；重试登录；绝不将 `admin.verifier` 移入只读根 |
| 出口认证始终拒绝 | 服务令牌不匹配、控制平面不可达、纪元不匹配、分离配置内部 vhost/覆盖网络故障、`egress-ctl` 允许列表缺少回环 8002、回环统计 21090/21091，或覆盖网络 443/解析器 53、UDS 对端 UID 或权限错误 | `meshctl doctor egress`；`egress-ctl`/`egress-proxy`/控制平面日志；令牌纪元；UID 10003 的主机防火墙规则；UDS `ss`/权限 | 轮换出口服务令牌（仅写入 ctl 存在副本），恢复单主机回环 `127.0.0.1:8002` 或分离 `internal.<domain>` 对 UID 10003 的可达性及解析器 53，修复 `/run/ownmesh/egress` 目录 `0750` `10003:ownmesh-egress` 和套接字 `0660`；绝不扩大代理矩阵 |
| 出口代理对私有/控制/元数据目标的请求失败（预期） | `egress-proxy` 的强制 UID 防火墙拒绝回环/私有/链路本地/CGNAT/覆盖网络/组播/元数据；代理不持有令牌，仅通过 UDS 访问 ctl；缺少 `ownmesh-egress` 组或 `hy2/` 密钥模式错误 | `ss -lunpt`/`ps` 所有权；UID 10002 的防火墙列表；`meshctl doctor egress`；检查 `hy2/` 证书/密钥模式 | 保持矩阵；不添加回环/私有/覆盖网络例外；修复 `ownmesh-egress` 组成员关系（`hy2/` 密钥 `0440`）、UDS 对端检查和所需主机防火墙规则 |
| 出口保持待定 | 出口未加入/两个服务未启动、加入令牌已消费/过期、服务令牌不匹配、地址采纳不匹配、`egress-ctl` 注册调用失败、TLS 固定值不可用 | `meshctl egress status`；`meshctl doctor egress`；控制平面和出口日志；`egress_registration` 阶段 | 重新运行 `meshctl egress join`（启动 `egress-proxy` 与 `egress-ctl` 并等待 ctl 注册）/ `register`，若令牌过期则使用新的加入令牌幂等重试；修复覆盖网络/地址采纳和 ctl 服务令牌；绝不手写指标 URL 或固定值 |
| 出口指标或健康错误 | `egress-ctl` 监听器未绑定到实际已采纳覆盖网络地址、P-256 固定值过时/不匹配、指标令牌错误、采集器滞后、阶段降级 | `meshctl doctor egress`；检查主机上的监听器和 UID（`ss -lunpt`）；比较注册时记录的固定值 | 修复 `egress-ctl` 监听器/已采纳地址绑定，重新运行出口加入/注册/认证自检以记录固定值，修复指标令牌，解决锁；空缺保持为空缺 |
| Hysteria 2 握手失败（出口侧） | `hy2/` 证书/密钥对 `egress-proxy` 组不可读、经 `control.sock` 重载失败、UDP 443 冲突、固定值过时 | `meshctl doctor tls --hy2`；检查 `/var/lib/ownmesh/egress-tls/hy2` 模式/组和 `egress-proxy` 组成员关系；`ss -lunp` UDP 443 所有者；日志 | 修复 `ownmesh-egress` 组 / `hy2/` 密钥 `0440`；通过 `/run/ownmesh/egress/proxy/control.sock` 发出重载信号（对端 UID 10003）或重启两个服务；确保没有 Caddy/其他 UDP 443 监听器；绝不绕过固定值验证 |
| 流量缺失或过时 | 指标端口不在覆盖网络地址上、令牌错误、采集器滞后、DB 锁 | `meshctl doctor egress`；从控制节点访问 `/metrics`；采集器日志 | 修复覆盖网络绑定或出口指标令牌，解决锁；空缺保持为空缺 |
| `database is locked` | 长时间备份/冻结、迁移、外部 SQLite 客户端、网络文件系统 | 控制平面日志；`meshctl doctor db`；确认状态根位于本地；检查 `maintenance_freeze` 到期时间 | 停止外部写入方，让备份完成/自动过期，使用冻结 id 中止卡住的冻结，将状态移出 NFS |
| 备份辅助程序失败或冻结卡住 | 辅助程序进程被杀、Headscale 静默/重启失败、冻结未解冻、磁盘已满、辅助程序无法读取 `secrets.dir/ops.token` | 辅助程序日志；`settings.maintenance_freeze` 状态/到期时间；Headscale 容器状态；验证 `${state_root}/secrets/ops.token`（`0400` `10001:10001`，只读根，root/操作员可读）；变更仅返回 `503 maintenance_in_progress` | 重新运行 `meshctl backup create`（幂等），对旧冻结 id 运行 `meshctl backup abort`，确认 Headscale 已重启且冻结已过期/被清除并审计，释放磁盘；从只读根恢复令牌路径/权限（绝不用 auth-secrets）；旧备份保持不受影响 |
| 主机策略未应用或会话保持打开 | 主机无法访问 `internal.<domain>`（Target 认证需要生效的目标源地址）、租约过期、签名不匹配、时钟、15 s 轮询定时器未激活、过时/未固定的密钥 | 主机代理日志；`meshctl target list`；比较持久化在 `policy-keys.json` 中的主机策略公钥对象（不是过时的安装固定值） | 修复主机 DNS/覆盖网络，修复 NTP，重启主机代理以使用已持久化固定值获取新的带 nonce 响应；按设计租约到期会关闭会话；不存在主机令牌；若固定值损坏，重新注册主机 |
| 主机代理 `policy-keys.json` 缺失/损坏或 ACL 缺陷 | 状态文件被删除/损坏、Linux 所有权/模式错误（`0600`，目录 `0700`）或 Windows ProgramData ACL 缺少服务/SYSTEM/管理员限制，或修改了安装固定值而非持久化状态 | 主机代理日志；检查 `/var/lib/ownmesh/host-agent/policy-keys.json` 或 `%ProgramData%\OwnMesh\host-agent\policy-keys.json` 的所有权/ACL 和内容（仅公钥固定值/墓碑） | 仅移除确实损坏的状态文件并重新注册主机（初始安装固定值仅在首次启动文件不存在时适用）；绝不强制回退到过时的安装固定值；修复 ACL 并重启 |
| 引导查询返回 404 | 引导包未知、已擦除、已过期、已消费、已被取代、已撤销、已禁用，或主密钥纪元已轮换；路径畸形/路由错误 | `meshctl device show`；审计/管理查询元数据（绝不记录 ID/字节）；验证仅在公网 `mesh` 上的精确 `GET /api/v1/bootstrap/<32 个小写十六进制>`；通过只读 DB 检查 `erased_at`/纪元 | 为设备签发新的一次性引导包；绝不重新生成存储字节、绕过擦除或扩大 Caddy 允许列表；检查主密钥轮换是否取代了旧纪元引导包 |
| 主机代理通道被拒绝 | 客户端尝试 `direct-tcpip`、shell、任意 exec 或转发；原始 SFTP/文件操作尝试 `.ownmesh-part-*`/`.ownmesh-trash*` 或另一主体的传输；直接连接原始 VNC | 主机代理日志；客户端配置 | 仅使用 `sftp`、`ownmesh-transfer`、`ownmesh-rfb` 和带主机分配传输 id 的固定 exec 通道；将客户端升级到进程内 SSH；原始 VNC 保持仅回环、仅代理可访问 |
| 恢复的实例拒绝出口/主机 | 恢复后预期的隔离状态 | 管理 UI 恢复通知；`meshctl doctor` | 运行 `meshctl restore --quarantine`，使用新引导包重新注册设备/主机，核对 Headscale 节点；绝不绕过隔离 |
| Hysteria 2 握手失败（客户端侧） | UDP 443 被阻止、轮换后固定值过时、客户端未刷新 | 将订阅固定值与 `meshctl doctor tls --hy2` 比较；测试 UDP | 开放 UDP 443；固定值不匹配时刷新订阅或重新注册 |
| 移动端 VPN 断开或卡顿 | 电池优化、VPN 权限、按应用路由、MTU | 设备 VPN 设置；客户端日志；与桌面客户端比较 | 将应用排除在电池优化之外，保持前台服务，重新导入档案 |

## 6. 资源与加固

单主机配置档案、十台设备和一个出口节点的基线（预算记录在 `11-performance-engineering.md` 中，并按其夜间/每周任务度量）：

| 组件 | 空闲内存 | 峰值 / 备注 | CPU 备注 |
|---|---|---|---|
| Caddy | 30–60 MB | 带 TLS 和访问日志时 P95 低于 100 MB | 50 次 TLS 握手/s 时低于 5%；ACME 期间出现尖峰 |
| Headscale（内嵌 DERP） | 60–120 MB | DERP 中继状态随活跃会话缓慢增长 | 十台设备低于 0.2 vCPU |
| control-plane（API、SSE、采集器） | 150–300 MB | 备份或迁移期间 350 MB | 有实时流量和少量 SSE 客户端时 0.2–0.5 vCPU |
| `egress-proxy`（Hysteria 2、GOST SOCKS5） | 60–130 MB | 随并发 QUIC/SOCKS 会话扩展；无令牌或可写状态 | 每转发 100 Mbit/s 约 0.2–0.4 vCPU |
| `egress-ctl`（认证适配器、流量/指标/健康、TLS 管理器） | 20–50 MB | 状态小；每个出口节点一个进程 | 控制/认证可忽略；仅在 TLS 暂存/重载期间出现尖峰 |
| 覆盖网络客户端（主机网络） | 30–50 MB | 持久 Tailscale/sing-box 状态；无预分配地址 | 管理流量可忽略 |

- 最低 VPS：2 vCPU、2 GB RAM、20 GB SSD、公网 IPv4；启用出口和家庭规模 mesh 时推荐：2 vCPU、4 GB RAM、40 GB SSD。1–2 GB 交换文件可选；升级预检防止迁移期间 OOM。
- 容量：固定摘要镜像使用约 1.2–1.8 GB。保留期过后，每小时流量桶每个活跃设备每月增长约 0.3–0.5 MB；日志通过轮转限制；审计和订阅每月增加几 MB。按默认保留策略，十台设备每年增长低于 1 GB，因此 20 GB 为镜像、主机侧暂存和升级留出空间。保持至少 20% 空闲，并将备份复制到主机之外。
- 加固与密钥：服务身份按服务划分且为数字 UID，绝不一刀切：`control-plane` `10001:10001`、`caddy` `20001:20001` 加附加组 `ownmesh-http`、`headscale` `20002:20002`、`egress-proxy` `10002:10002` 加附加组 `ownmesh-egress`、`egress-ctl` `10003:10003` 加附加组 `ownmesh-egress`、`overlay-client` `20003:20003`；主机侧备份辅助程序以 root/操作员（或专用备份 UID）运行。所有服务容器使用 `read_only: true` rootfs，仅带文档化的可写挂载（控制平面：`control-data`、`auth-secrets` 和套接字目录；Caddy：`caddy-data`/`caddy-config`；Headscale：`headscale-data`；`egress-ctl`：`egress-state` 和 `/var/lib/ownmesh/egress-tls` `0750` `10003:ownmesh-egress`；两个出口服务：共享 `/run/ownmesh/egress` 运行目录，`egress-proxy` 无可写状态卷；覆盖网络：`overlay-state`），`/tmp` 使用 `tmpfs`，`cap_drop: [ALL]` 配合 `no-new-privileges: true` 和默认 seccomp；Caddy 与 `egress-proxy` 仅在主机网络下绑定 TCP 80/443 和 UDP 443 所需时保留 `CAP_NET_BIND_SERVICE`（或主机为这些端口设置 `net.ipv4.ip_unprivileged_port_start=0`），覆盖网络客户端仅拥有所需的 `NET_ADMIN` 和 `/dev/net/tun` 访问。绝不将 Docker 套接字挂载到应用容器，也绝不通过 TCP 暴露 Docker 守护进程。不可变密钥根归其消费服务所有（控制平面 `10001:10001` `0700`/`0400`、Caddy DNS `20001:20001` `0400`、Headscale `20002:20002`、出口令牌 `10003:10003` 仅挂载到 `egress-ctl`、覆盖网络加入 `20003:20003`）并以只读方式挂载；`egress-proxy` 不挂载任何令牌；`secrets.dir/ops.token`（`0400` `10001:10001`）保留在只读根中，主机上 root/操作员辅助程序可读，绝不在 auth-secrets 中；auth-secrets 仅可在 auth-secrets 卷中写入（`10001:10001`，`0700`/`0400`，原子替换）；出口 TLS 密钥/证书仅可在 `/var/lib/ownmesh/egress-tls` 中变更（`10003:ownmesh-egress` `0750`；`hy2/` 证书 `0644` + 密钥 `0440` 供 `egress-proxy` 组读取，`metrics/` 目录 `0700` `10003:10003`、密钥 `0400`；仅 `egress-ctl` 写入）；备份签名密钥仅存在于主机侧（`/etc/ownmesh/backup-signing-<kid>.key`，`0400`），审计归档签名密钥在控制平面中为只读（`signing/audit-archive-<kid>.key`）；基于文件的交付；日志或镜像中无密钥；加密的异地备份并带主机侧密文哈希/大小验证。age 私有身份保持离线（绝不在主机上）；恢复演练证明所有权和权限得以保留且隔离得到执行。Caddy 以 `admin off` 运行；不存在桥接网络；主机监听器遵循 §4.5。按真实 `egress-proxy`/`egress-ctl` UID 设置的主机防火墙/cgroup 目的地矩阵（§4.5）在启用 `features.egress` 时为强制项而非可选：对代理默认拒绝私有/回环/链路本地/CGNAT/覆盖网络/元数据/组播及 SMTP 端口，仅允许代理访问公网互联网及其 UDS（其回环统计 API `21090`/`21091` 为入站监听，不是出站例外），并仅允许 `egress-ctl` 访问回环 `8002`、用于本地统计 API 的回环 `21090`/`21091`，或覆盖网络 `internal` 443 及所配置解析器；若规则缺失或更宽，启动与 `doctor` 故障关闭。受管主机的 `policy-keys.json` 仅在操作系统 ACL 下保存公钥固定值/墓碑（`0600`，目录 `0700`），绝不属于服务器备份。
- 主机与供应链：服务商防火墙外加主机监听器规则、仅密钥且带来源允许列表的 SSH、自动安全更新、NTP，以及安装后和每次升级后的外部端口扫描。发布清单和平台包仅在离线/硬件令牌签名环境中签名；发布时由单一维护者离线签名并记录所有者批准的证据，存在第二位维护者后实行双人保管；CI 发布任务仅验证并发布；容器镜像使用 Sigstore/OIDC 无密钥签名并附来源证明。升级验证发布清单和镜像摘要；镜像仅从摘要运行；夜间任务扫描镜像的已知漏洞，CVE 分级处置遵循 `13-open-source-governance.md` §6。

## 7. 从旧私有部署迁移

旧版部署由许多主机脚本、nginx 与 Certbot、systemd 单元、硬编码的个人域名、地址和设备列表、OpenSSH/authorized_keys/强制命令闸门、VNC direct-tcpip 转发以及 Windows DPAPI 保护的密钥组成。这些脚本、取值或密钥均不在此仓库中发布。迁移是一次性操作员任务：`meshctl migrate-legacy --from <legacy-dir> --config <control.toml> [--dry-run|--apply]` 自动化数据导入，而 DNS 切换、密钥导出、主机代理安装和客户端重新注册仍为人工步骤。绝不通过将旧配置文件复制到新密钥目录来迁移。

| 旧版制品 | 目标 | 自动化 | 备注 |
|---|---|---|---|
| 设备、访问、审计和流量 SQLite 文件 | 控制数据库 | `meshctl migrate-legacy --from <legacy-dir> --config <control.toml> --dry-run`，然后 `--apply` | 映射表、去重设备、校验授权；保留保留期内的 2 s、60 s 和 3600 s 流量采样（保留空缺）；保留订阅令牌哈希、可信设备 P-256 密钥和 SSH 公钥。旧版硬编码地址预分配不被导入；地址在加入后从 Headscale 采纳 |
| Headscale 状态与 ACL | Headscale 卷、清单和策略编译器 | 停止旧服务后复制状态；验证节点并采纳其报告的地址（前缀/唯一性检查，冲突被隔离） | Headscale 版本必须与固定镜像匹配；分配使用受支持前缀顺序进行（IPv4 `/16`–`/24` 包含于 `100.64.0.0/10`，IPv6 `/48`–`/64` 包含于 `fd7a:115c:a1e0::/48`）；ACL 由授权重新生成，而非复制 |
| nginx 与 Certbot 配置 | Caddy vhost 和 ACME | 人工 | 证书重新签发；通配符 DNS-01 凭据和 CAA 记录重新设置 |
| systemd 单元和多阶段脚本 | Compose 服务 | 人工 | 启动顺序由 `meshctl` 负责；主机级服务器单元已退役。旧版主机脚本（OpenSSH、`authorized_keys`、强制命令、VNC 转发）由已签名的 `services/host-agent` 包和重新注册取代 |
| 管理员校验器和 TOTP 种子 | 可写 auth-secrets 卷 `/var/lib/ownmesh/secrets/admin.verifier`、`/var/lib/ownmesh/secrets/admin.totp` | 格式检测导入；旧版 scrypt `salt_hex:hash_hex`（N=16384，r=8，p=1，dklen=32）被接受，并在首次登录时通过原子写入路径重新哈希；无法解析的校验器使迁移失败，绝不重置密钥 | 保留可信设备注册；导入 TOTP 种子；不可变根保持只读 |
| 主机策略和密码票据密钥 | `secrets/signing/host-policy-<kid>.key`、`secrets/signing/password-ticket-<kid>.key` | 旧版 `desktop.sign` 仅作为主机策略密钥 `kid=host-policy-legacy-1` 导入；生成新的独立密码票据密钥，并在使用密码票据之前通过已签名主机策略公告数组（重叠期间多重签名）将所有密钥对象分发给主机 | 绝不复用同一密钥用于两种用途；主机代理仅从由已持久化既有固定密钥验证的主机策略响应中原子持久化固定值/墓碑到 `policy-keys.json`（安装固定值仅在不存在状态文件时适用）；授权/租约仅驻留内存，重启后需要新租约 |
| 目标权威密钥 | `secrets/signing/target-authority-<kid>.key` | 复用可保持现有客户端锚有效，或按 30 天多重签名重叠轮换并重新签发所有生效目标证书 | 需要从 Windows 管理机导出离线密钥；无法在 Linux 上自动化 |
| 代理凭据和出口认证 | HKDF 派生凭据和服务令牌 | 在新 HKDF 纪元重新签发 | 不导入旧的明文派生密码；无旧版校验器宽限期；订阅刷新区获取新凭据 |
| 订阅令牌、可信设备密钥、SSH 公钥 | 现有控制平面行 | 保留 | 旧版十六进制令牌哈希转换为 32 字节 SHA-256 摘要，因此现有 `/sub/<token>` URL 继续可用；可信设备 P-256 密钥和 SSH 公钥经长度检查后保留 |
| 清单、显示名称、SSH 指纹 | 控制数据库中的清单表 | 导入并重新校验 | SSH 主机密钥再次离线验证；目标证书以新的 `revision`/`certificate_id` 重新签发；显示元数据不授予任何权限 |
| 双角色桌面端（承载传输） | `kind:"target"` 设备（带主机密钥对象）或带有活动 `targets` 行的 `client` 设备 | 迁移映射；两者都保持源资格 | 源资格为任何具有 `kind ∈ {client,target}` 的活动设备；目标资格要求活动 `targets` 行且 `kind ∈ {client,target}`；`infrastructure`/`proxy_only` 永不作源或目标；`enroll-target`/`rotate-host-key` 对活动 client 或 target 设备允许。测试覆盖两台双向 Windows/Linux 桌面端 |
| 通过 DPAPI 持有的发布签名密钥 | 离线项目或操作员发布密钥 | 人工、离线 | 仅安装公钥锚；私钥绝不进入主机 |

迁移序列：(1) 冻结旧实例并对所有数据库、密钥和配置做加密离线备份；(2) 提前 24 h 降低 DNS TTL；(3) 以暂存名称（例如 `new.example.test`）将新主机与旧主机并排部署，并运行 `meshctl migrate-legacy --from <legacy-dir> --config <control.toml> --dry-run` 审查计数和被拒绝的行；(4) 应用导入（`--apply`），然后运行引导/覆盖网络采纳，端到端注册一台设备和一个目标；(5) 做最终备份，停止旧服务，应用最后一次增量导入，切换 DNS，并启动出口；(6) 验证订阅、出口认证、流量和撤销，并保持旧主机停止但完整保留七天作为回滚路径；(7) 撤销所有旧预授权密钥、会话和设备凭据，移除旧公网 DNS 记录（尤其是任何 admin 记录），移除旧版主机 SSH/VNC 暴露，并关闭旧防火墙。

无法自动化且必须明确规划的事项：

- **DNS 与 ACME：** 区域变更、通配符 DNS-01 凭据、CAA 更新和证书重新签发。不得复制旧证书。
- **离线密钥导出：** DPAPI 保护的签名密钥需要原始 Windows 管理员账户；将其导出到离线加密介质，然后按服务所有权/模式导入（控制平面签名密钥 `10001:10001` `0400`；出口对导入归 `egress-ctl` 所有的可写 `egress-tls` 目录 `10003:ownmesh-egress` `0750`，其中 `hy2/` 证书 `0644` + 密钥 `0440` 供 `egress-proxy` 组读取，`metrics/` 目录 `0700` `10003:10003` + 密钥 `0400`；Caddy DNS 密钥 `20001:20001` `0400`），或轮换到新密钥。备份签名密钥在主机侧生成于 `/etc/ownmesh/backup-signing-<kid>.key`（`0400`），而非导入 API。
- **主机身份：** 每个受管目标上的 SSH 主机密钥验证是离线人工步骤；指纹通过 `meshctl target enroll` 重新固定。旧版系统 OpenSSH、`authorized_keys`、强制命令闸门和 VNC direct-tcpip 转发已退役；主机安装 `services/host-agent`，原始 VNC 变为仅回环、仅代理可访问。新代理在首次注册时于平台路径创建自己的节点本地 `policy-keys.json`（安装固定值仅在不存在状态文件时适用）；旧版主机文件绝不被导入为可信固定值。
- **客户端信任：** 编译了域名、地址和锚的旧客户端构建无法连接新实例。用户安装运行时引导构建并导入新引导包（紧凑定位符二维码/深链接，带显式“获取引导包”确认，或粘贴/导入完整 JSON ≤8 KiB）；移动设备扫描/打开定位符，浏览器需要新引导包交付的覆盖网络 DNS 规则。
- **管理员因子与凭据：** 保留管理员校验器（旧版 scrypt `salt_hex:hash_hex` 被解析，并在首次登录时重新哈希到 auth-secrets 卷；无法解析的校验器使迁移失败而非重置凭据），并有意识地导入 TOTP 种子；恢复码重新生成。旧 Hysteria 2/SOCKS 密码和 Clash 链接按设计失效；客户端在切换后刷新到新 HKDF 纪元凭据。复用旧版证书/密钥时保留 HY2 固定值，否则新固定值随订阅刷新到达。

保留旧版客户端身份与数据：

- **包与引导包标识符：** 更改应用 id 会破坏升级、签名连续性和数据目录。新的开源构建使用中性默认标识符；现有安装的操作员可通过文档化的构建时覆盖，使用旧标识符构建品牌变体。这些变体保留应用数据目录、HUKS/Keystore 别名和操作系统凭据存储条目并可原地升级，但每台设备仍作为新设备主体注册到新实例。
- **浏览器可信密钥：** 只要管理源不变，可信设备 P-256 密钥得以保留并继续可用。若操作员更改管理主机名，来源绑定的可信设备密钥必须在密码登录后重新注册；迁移不得静默丢弃已保留的密钥。
- **名称、授权与设备数据：** 迁移期间清单名称和地址可能变化，因此授权必须依据导入的设备名称重新校验；权限绝不从显示元数据推断。对于保留标识符的构建，桌面端设置、传输日志和已配对目标引用保留在应用数据目录中，但身份发生变化的目标必须重新验证。订阅令牌哈希、可信设备 P-256 密钥和 SSH 公钥保留；代理凭据在新 HKDF 纪元重新签发。任何内容都不会静默迁移。
- **仓库中的旧标识符：** 无。测试和示例仅使用 `example.test`、`100.64.0.x`、合成设备名和测试密钥；`13-open-source-governance.md` §5 中的个人数据护栏强制执行此点。

## 8. 部署验收矩阵

门禁：**PR** 在 CI 中运行静态和配置检查；**夜间** 运行 180 分钟作业，覆盖短浸泡、Compose 集成和性能采样；**每周** 在标记 `soak` 的专用自托管 Linux runner/VM（或外部监管 VM）上运行 24 h 浸泡，带连续 24 小时工作负载、持久证据上传（指标、日志、校验和、时间戳）和清理（销毁/回收栈、轮换临时凭据、确认无残留容器/卷）；GitHub 托管作业（6 小时上限）仅可编排/调度并收集制品，绝不得声称完成浸泡；runner 缺失或证据缺失为 **BLOCKED**，不得豁免，也不得以多次新的更短运行替代；**发布** 在确切发布的摘要上运行完整行。1.0 之前需要 24 h 浸泡加基准账本（`11-performance-engineering.md`）。测试框架在 `12-quality-testing-release.md` 中规定。

| ID | 领域 | 场景与方法 | 通过标准 | 门禁 |
|---|---|---|---|---|
| D-01 | Compose 与监听器配置 | 对单主机和分离（控制、带 `egress-proxy` 与 `egress-ctl` 的出口）运行 `meshctl config validate --strict` 和 `docker compose config --quiet`；检查渲染后的服务定义、UID、挂载，以及 Caddy/Headscale 渲染配置 | 有效、无渲染出的密钥、每个镜像按摘要固定、无 `:latest`；每个服务具有 `network_mode: host`，无桥接网络，无发布的端口映射；两个出口服务定义来自同一摘要且 `user:` 不同（`egress-proxy` `10002:10002`，`egress-ctl` `10003:10003`）；控制平面仅有 `app.sock`、`127.0.0.1:8002`、`127.0.0.1:8003`；Caddy 公网 80/443 TCP 带 **`admin off`**，每个 server 显式 `protocols h1 h2`（无 HTTP/3/QUIC，无 Caddy UDP 443），且无 `127.0.0.1:2019` / 管理套接字；Headscale 回环 8080 及运维私有或禁用的 50443 + STUN；生成的 `hs` 允许列表仅有固定的节点控制/Noise/DERP 路由，且无 `/headscale.v1.HeadscaleService/*`；按服务 UID/GID/挂载矩阵（控制平面 `10001:10001`，Caddy `20001:20001` + `ownmesh-http`，Headscale `20002:20002`，`egress-proxy` `10002:10002` + `ownmesh-egress` 且无令牌/可写状态，`egress-ctl` `10003:10003` + `ownmesh-egress`，覆盖网络 `20003:20003`，`egress-tls` 目录 `/var/lib/ownmesh/egress-tls` `0750` `10003:ownmesh-egress` 配 `hy2/` 证书 `0644`/密钥 `0440` 及 `metrics/` 目录 `0700` `10003:10003`/密钥 `0400`，共享 `/run/ownmesh/egress` `0750` `10003:ownmesh-egress` 套接字 `0660`，Caddy DNS 密钥 `secrets/caddy/acme-dns.env` `20001:20001` `0400`，出口令牌 `10003:10003` 仅在 `egress-ctl`，`secrets.dir/ops.token` `0400` `10001:10001` 位于只读密钥根且不在 auth-secrets 中，主机侧备份签名密钥 `/etc/ownmesh/backup-signing-<kid>.key`）；已移除的键（`overlay.control_address`、`overlay.egress_address`、`server.bind`、`server.internal_bind`、`server.behind_proxy`、`server.trusted_proxies`、地址预分配）和不支持的覆盖网络前缀被拒绝；套接字目录 `0750` `10001:ownmesh-http`；不可变根 ro，auth-secrets 卷 rw；缺少 `protocols h1 h2`/启用 h3 的渲染 Caddy 配置被拒绝 | PR |
| D-02 | 发布与镜像完整性 | 验证离线签名的发布清单、平台包签名、无密钥 OIDC 镜像签名、镜像摘要和记录的保管证据；发布任务重新验证 | 清单签名在固定发布密钥下验证通过；摘要匹配；SBOM 和来源证明存在；镜像携带无密钥 Sigstore/OIDC 签名；发布任务仅验证并发布；发布时记录单一维护者硬件令牌签名和所有者批准的证据，且不声称双重保管，任命第二位维护者后要求双人保管；构建/签名/发布哈希匹配；HarmonyOS 发布标签 HAP 构建在受保护的自托管 Windows runner 上强制执行，缺失标签构建证据为 BLOCKED，PR 检查仅为静态检查，可选的夜间冒烟构建独立且非门禁 | 发布 |
| D-03 | 健康与运维边界 | 在 2 vCPU 上启动所有服务；在停止 Headscale 和出口服务时轮询 `/healthz`、`/readyz`、Docker 健康检查；从 Caddy/公网网络探测 `127.0.0.1:8003`；分别携带/不携带来自 `secrets.dir/ops.token` 的 bearer 调用 `POST /ops/v1/maintenance/freeze`、`/ops/v1/maintenance/thaw` 和 `/ops/v1/egress/join-tokens` | 3 分钟内健康；`/readyz` 在依赖报告不可用时保持 200（仍报告出口阶段）；仅进程故障（配置、DB/schema、写入进程、签名密钥）使其为 503；运维监听器仅在回环响应，绝不由 Caddy 路由或公网可达；运维端点要求回环加 bearer `secrets.dir/ops.token`（`0400` `10001:10001` 只读根，不是 auth-secrets）；Caddy 健康检查使用 HTTPS vhost 和 `meshctl status`，绝不使用管理 API；冻结期间变更返回 `503 maintenance_in_progress` | 夜间 |
| D-04 | 干净引导 | 按 §2.4 在全新主机上使用 `example.test`、`100.64.0.0/16`、`fd7a:115c:a1e0::/48` 引导；追踪顺序、监听器和生成的文件/日志 | 固定无环顺序成立：本地预备/密钥/schema/种子 → Caddy+Headscale → 控制节点覆盖网络加入与已采纳地址 → 实际地址渲染 → control-plane（出口待定）→ 首个引导包 → 出口加入 + 注册 + 活跃 → doctor；控制平面启动前即可通过固定的节点控制/Noise/DERP 允许列表访问公网 `hs.<domain>`；无预分配地址；首台设备导入后管理登录可用；无旧版域名、IP、名称或路径；按 §1.1/§3.2 的服务所有权/模式和套接字 `0750`/`0660`；控制平面 `10001`、Caddy `20001` 属 `ownmesh-http`、Headscale `20002`、`egress-proxy` `10002` + `ownmesh-egress`、`egress-ctl` `10003` + `ownmesh-egress`、覆盖网络 `20003`、主机侧备份密钥；Caddy `admin off` 配 `protocols h1 h2`（无 UDP 443）；`egress-ctl` 注册且两个服务启动；重启后密封的首个引导包查询可用 | 夜间 |
| D-05 | 配置档案、寻址与两阶段档案 | 单主机和分离（控制节点加出口节点），使用反转/并发加入顺序、过期预授权、地址空洞、重启；无缓存档案的首个客户端；出口加入/注册；IPv4 和 IPv6 加入及不匹配/冲突拒绝 | Headscale 顺序分配器为权威；控制平面采纳/校验位于配置受支持前缀内且唯一的地址，并隔离冲突；无配置的控制/出口地址；加入档案使用无路由仅链路本地地址，并通过公网门户使用 `control_url = bundle.headscale_url = https://hs.<domain>`，以 `X-OwnMesh-Bootstrap` 消费引导包，在 ≤60 s 内切换到具有已采纳前缀内地址和同一状态目录的最终档案（无新节点身份）；具有前缀外/不匹配地址的最终档案被拒绝；出口覆盖网络监听器（代理 SOCKS/UDP 中继、ctl 流量/指标/健康）绑定实际已采纳覆盖网络地址，而 HY2 绑定所配置的公网通配符；单主机出口为仅覆盖网络监听器共享控制身份/地址，分离使用独立基础设施设备；认证和指标仅经覆盖网络；公网端口仅在预期位置存在；控制平面不可达时拒绝 | 夜间 |
| D-06 | 公网暴露、Caddy admin-off 与 Headscale 允许列表 | 在公网 mesh 上及从非覆盖网络源请求 `/`、`/api/*`、`/healthz`、`/api/v1/well-known/mesh`、`/sub/*`、`/usage/*`、有效/无效/大写/多余段的 `/api/v1/bootstrap/<...>`；在 admin/internal 和回环 8002/8003 上请求引导查询；从公网和覆盖网络请求 admin/internal；请求 `hs` 的 `/headscale.v1.HeadscaleService/*`（h2c 与 HTTP/1.1）、`/api/v1/*`、`/metrics`、`/debug/*`、`/swagger/*`、`/admin/*` 以及未知路径/方法；通过 `hs` 运行真实固定版本 Tailscale/sing-box 客户端加入和 DERP；从实际的 Headscale、`egress-proxy` 和 `egress-ctl` 容器（主机网络）尝试通过 `127.0.0.1:2019` 和任何管理套接字读取/写入/加载/停止 Caddy 配置；从公网探测 8002/8003/8080/50443；向回环监听器伪造 `Host`/`X-Forwarded-*` | 公网 mesh 对 `/`、除 well-known 和精确 `GET /api/v1/bootstrap/<32 个小写十六进制>` 之外的所有 `/api/*`、畸形引导路径和 `/healthz` 返回 404；well-known 返回 200 且带 `public, max-age=300`；有效的已签发引导查询返回 200 完整签名引导包 JSON ≤8 KiB，no-store，无 ETag/Last-Modified/Set-Cookie/CORS，无认证/cookie，并对未知/过期/已消费/已被取代/已撤销/已禁用/已擦除状态返回统一 404；引导路径/ID 在 Caddy/应用日志中脱敏，且不存在于 admin/internal/8002/8003/hs/egress；admin/internal 无公网路由或 DNS 记录，仅从覆盖网络返回 200；每个 Caddy server 声明 `protocols h1 h2`（禁用 HTTP/3/QUIC，无 Caddy UDP 443 套接字），且 HTTPS 在 h1.1 和 h2 上均工作；`hs` 仅提供固定的节点控制/Noise/DERP 允许列表，对所有管理 gRPC/API/指标/调试/swagger/未知路径返回 404，且绝不代理 50443；真实客户端成功加入并使用 DERP；来自 Headscale/`egress-proxy`/`egress-ctl` 容器的**所有** Caddy 管理读取/写入/加载/停止尝试均失败（无 2019，无管理套接字），且没有 127.0.0.1:2019 在监听；控制平面 8002/8003/Headscale 不可公网或经 Caddy 访问；`app.sock` 仅 Caddy 所属组可达；回环监听器忽略伪造的转发头（出口认证仅 bearer） | 夜间、发布 |
| D-07 | TLS 生命周期 | 签发通配符（DNS-01）、internal-ca 和 HY2/指标固定证书；模拟续期和过期 DNS 凭据；`egress-ctl` 通过 `/internal/v1/egress/tls` 暂存新的 HY2+指标固定值，验证注册时的指标固定值，并强制 stage/替换/重载失败 | 通配符证书覆盖公网和覆盖网络名称；CT 日志绝不列出 admin/internal；admin/internal 无公网 A/AAAA；固定值有效；同密钥续期保持固定值；指标固定值与注册匹配；`egress-tls` 归 `egress-ctl` 所有（`0750` `10003:ownmesh-egress`；`hy2/` 证书 `0644`/密钥 `0440` 供 `egress-proxy` 组读取，`metrics/` 目录 `0700` `10003:10003` 密钥 `0400`）；暂存的新固定值在任何监听器切换之前进入档案；`egress-ctl` 原子替换对并通过 `control.sock` 通知 `egress-proxy` 重载（对端 UID 10003）；旧固定值在排空后退役；失败保持旧证书/对生效，并在低于 14 天时告警；配置变更仅通过校验 + 原子替换 + 重启 | 夜间 |
| D-08 | 订阅、定位符与引导包生命周期 | 使用有效、已撤销、错误、跨设备令牌获取 `/sub/<token>`；演练 purpose 为 `enroll`/`reauth`、条件性 `membership_key`/`headscale_url`、定位符解析/获取/确认（二维码容量 Q/H、URL ≤512、仅按顺序携带 s/b/f、规范百分号编码、二维码中无引导包/令牌/成员密钥、GET 前显式获取引导包、无 cookie/令牌/请求体、重定向/代理关闭、8 KiB、`portal_origin==s`/`bootstrap_id==b`/指纹==`f` 不匹配），检查 `bootstrap_bundles` 密封列（`bundle_ciphertext`/`bundle_nonce`/`bundle_aead`/`bundle_key_epoch`/`bundle_sha256`/`bundle_bytes`/`erased_at`）及 HKDF/AAD 输入；验证公网查询不消费/issued ∧ erased_at IS NULL ∧ 未过期 ∧ 设备状态 pending/active 规则/统一 404/no-store/无 ETag/无 cookie/CORS/按 IP 限流/日志脱敏、控制台关闭、控制平面重启和权威轮换后查询字节/指纹不变、主密钥轮换取代/擦除、密文/AAD 篡改、真实 Caddy 路由、手动 JSON 粘贴/文件 ≤8 KiB 不发起获取、旧版定位符拒绝、破坏性重新引导在新状态存储前保留旧状态、`X-OwnMesh-Bootstrap` 消费与重放、过期引导包、`rotate-token`、`rotate-credential`、`disable`、`enable`（proxy_only、有效覆盖网络、无效覆盖网络）、`reset-enrollment` 和 `revoked`；比较格式、ETag/304、Cache-Control、固定值 | 200 且格式与固定值符合预期；门户/API 正常响应的 ETag/304 使用 `private, no-cache`；引导查询返回 200 完整签名引导包 JSON ≤8 KiB，以指定的 HKDF-SHA256 密钥/AAD 存储为 AES-256-GCM，且仅在 issued ∧ `erased_at IS NULL` ∧ 未过期 ∧ 设备状态 pending/active 时返回；重复查询（包括重启和权威轮换后）返回相同字节/指纹而不消费或重新生成；未知/过期/已消费/已被取代/已撤销/已禁用/已擦除的有效格式状态返回统一 404；畸形路径在 Caddy 允许列表返回 404；no-store/无 ETag/无 cookie/CORS 且日志中无引导包 ID；`/sub` 首次档案要求引导包头并原子消费，在此之前查询不消费；主密钥轮换在同一事务中擦除/取代旧纪元密封 blob；密文/AAD 篡改故障关闭；重放返回 `409 bootstrap_consumed`；过期/未使用失败；定位符无效/s/b/f 不匹配/指纹不匹配/旧版/>8 KiB 以 `bootstrap_invalid` 失败，获取网络/TLS/404/429/超限以 `bootstrap_fetch_failed` 失败，保留旧信任且绝不存储部分状态；reauth 无成员密钥；rotate-credential 仅返回元数据；disable 返回 404 并撤销会话；`proxy_only` enable 无需 Headscale 即可成功；有效覆盖网络 enable 返回 reset/reauth 引导包；无效覆盖网络 enable 返回 `409 device_state_invalid` 与 `recovery:"reset-enrollment"`；`reset-enrollment` 将同一禁用设备移至 `pending` 且仅返回元数据，随后 `enroll` 返回新的一次性引导包；`revoked` 拒绝 enable/reset | PR（单元）、夜间（实际） |
| D-09 | 代理、出口认证、注册与指标信任 | 通过真实 `egress-proxy`（UID 10002）→ `/run/ownmesh/egress/auth.sock`（`/auth/hy2` 命令 helper）以及 GOST SOCKS5 经 `/run/ownmesh/egress/gost-auth.sock`（gRPC 插件）→ `egress-ctl`（UID 10003）→ 控制平面，使用有效、错误、已撤销纪元和跨设备凭据认证 HY2 与 SOCKS5；验证仅回环统计 API `127.0.0.1:21090`/`:21091` 要求 proxy-owned secret，且可选 `proxy-stats.sock` 仅辅助/诊断；停止控制平面；测试单主机回环 8002 和分离内部 vhost；尝试伪造转发头；`egress-ctl` 使用一次性加入令牌/服务令牌以已采纳地址+SPKI+指标端口+节点 id 注册；出口待定时干净启动分离配置；注册失败并重试；重启 | 仅允许有效设备和纪元；撤销在 30 s 内生效；控制平面不可达时故障关闭；单主机出口认证仅在 `127.0.0.1:8002` 上以仅 bearer 工作，分离仅经覆盖网络 `internal.<domain>` 且仅由 `egress-ctl` 调用；采集器按 `egress.metrics_url`（以 `/traffic` 结尾）拉取，同一监听器提供 `/metrics` Prometheus 与 `/healthz`，每个请求 Bearer `egress.metrics_token` 常量时间校验、`no-store` 且不暴露代理统计；ctl 出站仅回环 8002、回环统计 `21090`/`21091`，或覆盖网络 internal 443 加 DNS；`egress-proxy` 不持有服务/指标令牌或控制凭据；转发头被忽略；出口服务令牌与指标令牌不同，仅挂载到 `egress-ctl`，错误令牌返回 401；指标 TLS 必须匹配 `egress-ctl` 注册时记录的 SPKI 固定值；注册拒绝不属于该出口 Headscale 节点的地址或错误传输方式；待定状态渲染 `egress_available:false`，省略 SOCKS/指标 URL，不轮询采集器；注册失败保持待定并可重试，不产生占位符；原子激活递增 `subscription_rev`、重新渲染档案、启动采集器；重启保留活跃 | 夜间 |
| D-10 | 流量计量 | 生成流量、重启出口、回滚计数器、跨越配额边界、使保留过期；按 `02-control-plane-data-api.md` §4.2/§8.1 契约查询/SSE 行为 | 2 s 节奏；空缺为 null，绝不为零；周期和配额使用 `instance.timezone` 与配置匹配；修剪遵循保留策略；SSE 上限 12，心跳 15 s | 夜间 |
| D-11 | 备份创建（主机侧辅助程序） | 在写入负载下以 root/操作员运行主机侧 `meshctl backup create`；检查冻结（`POST /ops/v1/maintenance/freeze`）、写入方排空、Headscale 静默/重启、快照、归档、分离式签名清单、主机验证、权限；在单主机和分离中执行 | 辅助程序在 API 之外运行，具有本地卷访问权限，并从其实际只读主机路径（`${state_root}/secrets/ops.token`，`0400` `10001:10001`，不是 auth-secrets）读取 bearer `secrets.dir/ops.token`；维护冻结暂停变更（仅 `503 maintenance_in_progress`——无 `maintenance_freeze` 错误码；`settings.maintenance_freeze` 仅为 DB 设置）、SSE/后台写入方/采集器，排空写入方，并返回 `inventory_rev` + 按主体高水位；控制 DB 检查点 + SQLite 备份包含密封的已签发引导包 blob；Headscale 短暂静默并快照且无并发注册，然后解冻并重启；快照按服务密钥（包括 Caddy DNS 密钥/审计归档密钥/出口令牌）、auth-secrets、主机侧备份签名密钥文件和出口 TLS 状态；分离在同一 `backup_id` 下生成一个复合备份；制品先加密；清单包含 `backup_id`、`created_at`、`format_version`、`schema_version`、`inventory_rev`、高水位映射、Headscale 元数据，以及每个制品的密文名称/字节大小/SHA-256；清单签名在离线固定的主机侧备份密钥下验证通过；密文哈希/大小在不解密的情况下检查；主机不持有 age 身份；归档 `0600` 且归辅助程序所有 | 夜间 |
| D-12 | 恢复与隔离 | 在持有 age 身份的离线工作站上，将撤销前的备份（单主机和分离复合）解密并恢复到干净主机；在核对前尝试登录、出口认证、主机策略和已撤销访问；运行 `meshctl restore --quarantine` | 恢复验证清单/完整性，恢复按服务所有权/模式（控制平面 `10001` 含 `secrets.dir/ops.token`，Caddy DNS `20001`，Headscale `20002`，`egress-ctl` `10003` + `egress-tls` `0750` `10003:ownmesh-egress` 配 `hy2/` 证书 `0644`/密钥 `0440` 及 `metrics/` 目录 `0700` `10003:10003`/密钥 `0400`，`egress-proxy` `10002` 无令牌，覆盖网络 `20003`），并以隔离状态启动：出口认证被拒绝、主机策略租约为空、管理 UI 显示恢复通知；缺少/不匹配出口制品的分离复合恢复故障关闭；核对轮换目标权威/主机策略/密码票据密钥和实例主密钥，在同一事务中擦除新主密钥纪元下所有恢复的已签发引导包 blob（设置 `erased_at`，密文置 NULL），撤销会话/质询，强制使用新引导包重新注册/重新授权，核对 Headscale 节点并删除未确认的节点，将节点无效的禁用覆盖网络设备经 reset-enrollment→pending→enroll 移动，然后解除隔离；解除后恢复的引导查询返回统一 404；现有客户端/主机在未知密钥上故障关闭；已撤销访问绝不复活；不存在保留高水位的静默恢复模式；记录验收结果 | 季度演练 |
| D-13 | 升级与回滚 | 带迁移从 N-1 升级到 N；强制迁移后失败；回滚 | 清单和平台签名已验证；主机侧备份辅助程序的升级前备份先于迁移；Caddy 配置通过校验 + 原子替换 + 重启应用；健康通过；回滚恢复备份和摘要；不兼容降级被拒绝；基于恢复的回滚进入隔离，并在服务前完成核对 | 夜间、发布 |
| D-14 | 密钥轮换 | 轮换实例主密钥、带重叠的主机策略密钥、密码票据密钥、备份签名密钥（主机侧）、审计归档密钥（控制平面只读）、目标权威、设备令牌/凭据、出口 TLS 密钥；测试离线主机在重叠期间返回、旧签名者停止后的完整主机重启（已持久化固定值、新租约）、已签发引导包跨越权威轮换，以及剩余 150 天的证书 | 旧纪元被拒绝；重叠期间主机策略/密码票据响应携带生效密钥和每把退役密钥的签名，离线主机使用旧已持久化密钥验证、获知新密钥、原子持久化固定值/墓碑，并在重启后使用已持久化固定值（不是安装固定值）在 SSH 前获取新的 nonce/租约；目标权威清单双签，所有生效目标证书在退役前重新签发，旧密钥保持仅验证直到其过期；已签发引导包期间轮换权威不改变密封引导包字节/指纹；主密钥轮换在同一事务中取代/擦除旧纪元密封的已签发引导包；仅在支持窗口之后或旧纪元轮换时才重新注册引导包；出口轮换暂存新的 HY2+指标固定值（stage → 固定值集合/`subscription_rev`/渲染 → 排空 ≥ 刷新间隔或操作员确认 → `egress-ctl` 原子替换 + 经 `control.sock` 重载代理 → 退役旧固定值），失败保持旧对和旧固定值生效；备份清单使用新主机侧 kid 验证，旧归档继续可验证；审计归档使用新/旧 audit_archive 公钥验证；设备令牌/凭据语义按 D-08；重叠后退役旧材料 | 夜间 |
| D-15 | 设备撤销 | 撤销一个具有活跃 SSH/远程桌面会话和代理连接的已注册设备；检查主机、出口、Headscale | 订阅和新认证被拒绝；`headscale_delete_node` 入队并幂等重试；主机代理应用修订号变化/空授权策略，最迟在租约到期时关闭所有 OwnMesh 通道/中继（默认 120 s，最大 300 s；轮询 15 s/最大 30 s）；目标访问被移除；记录审计；`--close-sessions` 保持可选；不写入 `authorized_keys` | 夜间 |
| D-16 | DNS 与覆盖网络 | 从公网和覆盖网络解析器解析 admin/internal；验证加入档案控制 URL；基础设施地址变化后重新渲染模板；重新注册后重测 | 无公网应答；覆盖网络应答为已采纳控制覆盖网络地址；不依赖 DHCP DNS；加入档案连接 `https://hs.<domain>`，绝不连接 `admin`；模板/DNS/端点在地址变化时重新渲染且客户端刷新；无地址预分配或 `address_index` | 夜间 |
| D-17 | 旧版迁移 | 在 dry-run 和 apply 中导入合成旧版夹具（多个 DB、令牌哈希、可信/SSH 密钥、scrypt 校验器、旧版 `desktop.sign`、流量采样宽度、承载传输的桌面端、主机脚本）；测试无法解析的校验器 | 计数匹配；不导入明文密码；令牌哈希/可信密钥/SSH 密钥/管理员校验器保留到 auth-secrets 卷；旧 `desktop.sign` 仅作为 `host-policy-legacy-1`；生成新的独立密码票据密钥；保留 2 s/60 s/3600 s 流量并保留空缺；新 HKDF 纪元凭据无宽限期；无法解析的校验器失败但不重置；映射为目标或 client+targets 行的双角色桌面端保持源资格；主机脚本映射到主机代理；回滚恢复旧栈 | 夜间 |
| D-18 | 资源基线与浸泡 | 十台合成设备和一个出口节点；夜间 180 分钟作业（短浸泡 + Compose 集成 + 性能）；每周在标记 `soak` 的专用自托管 Linux runner/VM（或外部监管 VM）上 24 h 浸泡 | 内存和 CPU 在 §6 范围内；RSS 增长不超出预算；磁盘增长在预测内；夜间作业在 180 分钟内完成；每周作业运行连续 24 h 工作负载，上传持久证据（指标、日志、校验和、时间戳），清理栈（销毁/回收、轮换临时凭据、确认无残留容器/卷）；托管 6 小时作业仅编排/调度且绝不声称完成浸泡；runner/证据缺失为 BLOCKED，绝不以多次新的 6 小时运行替代；1.0 之前记录 24 h 浸泡加 `11` 基准账本 | 夜间（180 分钟）、每周（24 h，自托管） |
| D-19 | 加固 | 检查容器、rootfs、挂载、UID/GID、密钥所有权/模式、主机监听器、网络命名空间，以及公网端口扫描 | 按服务非 root UID：控制平面 `10001:10001`，Caddy `20001:20001` + `ownmesh-http`，Headscale `20002:20002`，`egress-proxy` `10002:10002` + `ownmesh-egress`（无令牌），`egress-ctl` `10003:10003` + `ownmesh-egress`，覆盖网络 `20003:20003`；控制平面 rootfs 只读，审计归档密钥只读，备份签名密钥仅主机侧，`secrets.dir/ops.token` `0400` `10001:10001` 位于只读根（不在 auth-secrets 中），`egress-tls` 仅 `egress-ctl` 可在 `0750` `10003:ownmesh-egress` 下写入，其中 `hy2/` 证书 `0644`/密钥 `0440` 且 `metrics/` 目录 `0700` `10003:10003`/密钥 `0400`，Caddy DNS 密钥 `20001:20001`；能力已丢弃，无 Docker 套接字；不可变根按服务只读，auth-secrets 卷可写且带 `0700`/`0400`；套接字目录 `0750`，套接字 `0660`，出口运行目录 `0750` `10003:ownmesh-egress`；无桥接网络；监听器符合 §4.5，无 Caddy 管理端口/套接字，Caddy `protocols h1 h2`，无 Caddy UDP 443，HY2 UDP 443 归 `egress-proxy`；覆盖网络端口不可公网访问；主机代理原始 VNC 不可从覆盖网络/公网访问；主机代理 `policy-keys.json` ACL 为 `0600`/目录 `0700`（Windows 服务/SYSTEM/管理员 ACL） | 发布 |
| D-20 | 文档 | 在干净主机上使用暂存 DNS 提供商和本地 ACME CA，逐字执行 §2.4（包括步骤 0 发布验证和干净主机验收清单） | 发布密钥指纹与独立渠道匹配；OpenSSL/minisign 验证 `SHA256SUMS`；每条命令成功；首台设备导入后管理控制台可达；清单通过；回滚已记录文档 | 发布 |
| D-21 | 签名清单 | 从覆盖网络 admin vhost 获取 `/api/v1/inventory`；使用固定/多重签名权威密钥、主体绑定、到期时间、按主体 `sequence`/`revision`、ETag `"rev-<revision>-seq-<sequence>"`/304 验证签名；运行两个客户端跨越 >2 个 TTL 轮询，包含不相关和相关变更；测试篡改、回滚、错误主体、未知 kid 文档 | 有效文档验证通过；篡改/过时/回滚/错误主体/未知 kid 被拒绝；一个主体的签发绝不使另一主体失效且不发出全局失效；会话仅在相关内容变化时更新；304 稳定；两个客户端显示有界的按主体签发且无不相关断开；显示名称绝不授权 | 夜间 |
| D-22 | 主机代理 SSH/RFB/传输与监听器 | 在 Linux 和 Windows 受管主机上，从覆盖网络客户端和公网连接；尝试 `direct-tcpip`（包括 5900）、shell、任意 exec、转发，以及从覆盖网络客户端直接访问原始 VNC；运行原始 RFB 策略测试；尝试以原始 SFTP/文件操作访问 `.ownmesh-part-*`/`.ownmesh-trash*` 和另一主体的临时/传输 | 统一 `services/host-agent` 仅监听覆盖网络 `:22380`；公网连接被拒绝；主机密钥已验证并固定；仅 `sftp`、`ownmesh-transfer`、`ownmesh-rfb` 和固定 exec 通道可用；所有通用转发/shell/agent/X11 被拒绝；RFB 护栏按已验证策略租约执行查看/控制/剪贴板权限，并在策略违规时关闭；客户端提供的内部临时/回收站路径被拒绝；回环/Unix 套接字上的原始 VNC 仅代理服务身份可达；无系统 OpenSSH、`authorized_keys` 或强制命令闸门 | 发布 |
| D-23 | 主机策略租约 | 授权不变的正常运行主机持续 >1 h；控制平面分区；完整进程/操作系统服务重启；目标禁用；活动会话过期；策略修订号变化；主机离线超过密钥重叠期 | 每 15 s 轮询（最大 30 s）；验证通过的响应具有默认 120 s / 最大 300 s 租约；续租绝不假装授权变化或重写状态；分区期间内存中最后一个有效租约保持到 `expires_at`，随后所有 OwnMesh 会话/通道/中继关闭且新认证被拒绝；任何进程/操作系统重启后授权和租约截止时间消失，代理使用已持久化固定值（`policy-keys.json`）获取新的带 nonce 响应，并在验证新租约前拒绝所有 SSH（无过期授权）；撤销/禁用期间在有界排空内发出签名空授权或到期；策略修订号变化立即检查；离线超过重叠期的主机需要新引导包 | 夜间 |
| D-24 | 可变校验器存储 | 以 UID 10001 运行控制平面，rootfs 只读且不可变根只读；使用旧版 scrypt 首次登录；使 auth-secrets 卷不可写；中断替换；更改校验器摘要并重启；运行 `meshctl admin` | scrypt 通过临时文件+fsync+原子重命名重新哈希为 `/var/lib/ownmesh/secrets/admin.verifier` 中的 Argon2id，保留所有者/模式；写入失败返回 `503 verifier_upgrade_failed` 且无会话；中断替换留下完整旧文件或新文件；启动摘要核对递增 `verifier_rev` 并撤销由密码签发的会话；`meshctl admin` 使用相同路径/原子性 | 夜间 |
| D-25 | Fresh 与 step-up | 使用仅可信设备和过期会话访问每个敏感动作与端点；使用密码+TOTP step-up；测试错误密码/TOTP、重放 TOTP、限流，然后成功；测试草稿/会话保留 | 仅可信设备/过期会话以 `403 fresh_login_required` 失败；Fresh 密码+TOTP 会话成功；step-up 要求现有会话，保留会话 id/cookie，延长 `fresh_until`；错误密码/重放 TOTP 返回 `403 step_up_failed`，限流返回 `429 rate_limited`，且不销毁会话/草稿；只有确实无效/过期的会话才返回 `401 session_invalid` 并触发登出；UI 保留草稿并重试一次；失败被审计 | 夜间 |
| D-26 | 护栏恢复（`15-guards.md`） | 演练签名恢复授权、WFP 持久对象与动态对象、nftables 回复方向规则，以及连接仍打开时的到期；参见 `15-guards.md` §7 | 救援端点默认永不允许；仅当有效的 ≤300 s 单次使用 nonce 授权绑定到确切策略指纹时才允许；WFP 持久提供程序/子层/筛选器在安装程序退出和重启后存活，而恢复使用在到期时自动移除的动态会话；nftables 仅接受 `ct direction reply` 回复且不影响其他 UID；到期时仍打开的恢复 TCP 连接被强制关闭，UDP 残留有界/已记录；移除护栏仅删除 OwnMesh 对象；护栏默认保持禁用 | 夜间 / 自托管（PR 上单元测试） |
| D-27 | 双角色与证书顺序 | 两台 Windows 和两台 Linux 桌面端，彼此相互控制并相互提供服务；迁移承载传输的桌面端；轮换目标主机密钥，使新的随机 `certificate_id` 排序低于前一个；测试剩余 150 天的证书有效性 | 两台设备都保持源和目标资格；enroll-target/rotate-host-key 对活动 client 或 target 设备有效；客户端仅接受严格更高的 `revision`（或同文档重放），绝不比较随机 ID；`certificate_id` 为 32 个小写十六进制；显示名称不签名；未过期证书在权威轮换后仍可验证 | 夜间 |
| D-28 | 出口待定、注册与单主机身份 | 无出口指标 URL/固定值的干净分离启动；`meshctl egress join` 启动两个服务并等待 `egress-ctl` 以有效和无效的已采纳地址/传输方式/服务令牌注册；注册失败并重试；重启；单主机共置出口 | 控制平面以 `pending` 启动并提供 `egress_available:false` 的档案（无出口端点、ETag 稳定），健康报告待定，无采集器轮询，无占位 URL；注册仅由 `egress-ctl` 经其狭窄允许列表执行，验证已采纳地址属于该出口 Headscale 节点且传输方式符合预期，原子存储单一端点/固定值集合，设为 `active`，递增 `subscription_rev`，重新渲染档案，启动采集器；`egress-proxy` 不持有令牌；注册失败保持待定并重试；重启保留活跃；运行时故障时降级；单主机使用一个覆盖网络身份（控制基础设施设备），仅覆盖网络监听器位于同一地址，HY2 位于公网通配符绑定；分离使用独立基础设施设备 | 夜间 |
| D-29 | Caddy admin off、协议与 Headscale 公网允许列表 | 检查 Caddy 配置包含 `admin off`、无 `127.0.0.1:2019` 且每个 server 显式 `protocols h1 h2`；从实际的 Headscale、`egress-proxy` 和 `egress-ctl` 容器及主机尝试读取/写入/加载/停止配置；请求公网 `hs` 的管理 gRPC（`/headscale.v1.HeadscaleService/*`）、`/api/v1`、`/metrics`、`/debug`、`/swagger`、未知路径；在 Headscale 升级时重新生成允许列表；真实固定版本 Tailscale/sing-box 客户端加入+DEPR | 每个配置档案中无 Caddy 管理监听器或套接字；来自相邻容器的每次 Caddy 管理调用均失败；Caddy 配置仅经 `caddy validate` + 原子替换 + 重启更改；健康/状态绝不调用管理 API；每个 Caddy server 设置 `protocols h1 h2` 且禁用 HTTP/3/QUIC（无 Caddy UDP 443 套接字）；`hs` 仅代理固定版本的节点控制/Noise/DERP HTTP 允许列表；管理 gRPC/API/指标/调试路径返回 404；Headscale gRPC 为运维私有或禁用；控制适配器使用回环 8080 HTTP；真实客户端加入并使用 DERP；版本变更时要求重新生成允许列表 | 夜间、发布 |
| D-30 | 维护冻结崩溃安全 | 通过 `POST /ops/v1/maintenance/freeze` 冻结；让 `expires_at` 到期；冻结期间杀死/重启控制平面；运行中杀死备份辅助程序；重试/中止；冻结期间尝试变更 | 变更返回 `503 maintenance_in_progress`（唯一维护错误码；`settings.maintenance_freeze` 仅为 DB 设置名，绝非 API 错误码）；SSE/后台写入方/采集器暂停且写入方排空；冻结在 `expires_at` 自动过期，并在控制平面重启时清除并审计；过时冻结被清除并审计，绝不在到期后阻塞写入；辅助程序重试/中止（`meshctl backup abort`）幂等，移除部分输出，并保持先前备份不受影响；辅助程序死亡后 Headscale 被重启/验证；记录审计事件 | 夜间 |
| D-31 | 服务身份、密钥与出口 TLS 续期 | 检查每个服务的 UID/GID、挂载、读写访问和 rootfs；以 `10001` 运行控制平面、`20001` 运行 Caddy、`20002` 运行 Headscale、`10002` + `ownmesh-egress` 运行 `egress-proxy`、`10003` + `ownmesh-egress` 运行 `egress-ctl`、`20003` 运行覆盖网络；尝试跨服务读取密钥；在只读 rootfs 下于单主机和分离配置中暂存出口证书/密钥续期 | 每个服务仅挂载自己的密钥，具有文档化的 rw/ro 访问和模式；Caddy 的 DNS 密钥对控制平面不可读（`20001:20001` `0400`）；`egress-proxy` 无令牌/控制凭据，仅读取 `hy2/`（组可读密钥 `0440`），无法读取 `metrics/`；仅 `egress-ctl` 拥有出口令牌、可写 `egress-tls`（`0750` `10003:ownmesh-egress`；`metrics/` `0700` 且密钥 `0400`）和 `egress-state`；`secrets.dir/ops.token` 仅在只读根中（`0400` `10001:10001`），绝不在 auth-secrets 中；备份签名密钥不存在于任何 API 挂载中；续期原子写入新对，通过 `/internal/v1/egress/tls` 暂存新的 HY2+指标 SPKI，控制平面在监听器切换前添加固定值 + 递增 `subscription_rev` + 渲染，`egress-ctl` 通过 `control.sock` 通知代理重载，旧固定值在排空 ≥ 刷新间隔/操作员确认后退役；stage/重载失败保持旧对生效；测试真实 UID 和只读 rootfs | 夜间 |
| D-32 | 禁用、启用、重置注册、撤销 | 禁用/启用 `proxy_only` 设备；禁用/启用具有有效节点的覆盖网络设备；移除禁用覆盖网络设备的 Headscale 节点并跟进 UI/CLI 恢复；对节点有效的禁用设备以及已撤销设备尝试重置注册 | `proxy_only` 启用无需 Headscale 节点即可成功并返回 reauth 引导包；有效覆盖网络启用返回 active + reauth 引导包；无效节点启用返回 `409 device_state_invalid` 与 `recovery:"reset-enrollment"`，UI 提供重置注册（不提供不可能的 enroll）；Fresh `reset-enrollment` 将同一禁用设备移至 `pending`（撤销令牌/凭据/密钥/证书/授权/会话，将节点删除/kick/主机撤销入队，清除固定地址，审计，返回元数据），随后 `enroll` 返回新引导包；`revoked` 为终态并拒绝 enable/reset；UI 绝不进入死路 | 夜间 |
| D-33 | 主机拥有的传输子系统 | 通过 `ownmesh-transfer` 进行真实上传/恢复/提交/中止/状态查询并回读验证；客户端崩溃/恢复；通过子系统和原始 SFTP/文件操作尝试跨主体 `transfer_id`/临时文件；到期/清理；安装/升级/卸载 | 主机在目标目录分配不透明 `transfer_id` 和随机 `0600` `.ownmesh-part-<uuid>` 临时文件；begin 绑定已认证主体、授权、根、目标、大小/mtime；仅可从同一主体/设备/根恢复；commit 在主机侧验证 SHA-256 并执行无替换重命名；abort/到期移除临时文件；客户端提供的临时/回收站路径和跨主体访问故障关闭且不提供预言机；传输状态持久化在代理受保护状态中并带到期/清理；原始 SFTP/文件操作拒绝内部名称；卸载/升级处理本地状态；服务器备份绝不含主机代理传输状态 | 发布 |
| D-34 | 受支持前缀与分阶段档案校验 | 使用位于和超出 `100.64.0.0/10` 的 `overlay.ipv4_cidr` 以及位于和超出 `fd7a:115c:a1e0::/48` 的 `overlay.ipv6_cidr`（包括 `fd00:64::/48`）校验部署配置；渲染 Headscale 模板；测试 IPv4 和 IPv6 上的加入→最终档案及冲突/不匹配拒绝 | `config validate --strict` 拒绝 `100.64.0.0/10` 之外或不是 `/16`–`/24` 的 IPv4 前缀，以及 `fd7a:115c:a1e0::/48` 之外或不是 `/48`–`/64` 的 IPv6 前缀（例如 `fd00:64::/48`）；接受的前缀原样渲染进 Headscale 分配模板；加入档案使用仅链路本地地址且无覆盖网络路由；最终档案要求前缀内的已采纳地址并与清单/状态匹配，并拒绝不匹配/冲突；有效 IPv4 和 IPv6 加入→最终转换通过 | 夜间 |
| D-35 | 出口进程拆分、UID 防火墙与 UDS 对端检查（G3-04、G4-01） | 在具有真实 UID（`egress-proxy` `10002:10002`、`egress-ctl` `10003:10003`）且已安装强制主机防火墙/cgroup 规则的单主机和分离配置中，运行 `meshctl egress join`；验证在确切生产 UID/挂载/模式矩阵下干净创建及重启/重新绑定 `/run/ownmesh/egress/proxy/control.sock`；验证两个服务启动并等待 `egress-ctl` 注册；完成注册/TLS 暂存和一次公网 HY2 认证；以 `egress-proxy` 身份尝试直接代理客户端请求到回环、控制 8002/8003、覆盖网络 internal/admin、主机 LAN/私有、元数据、链路本地、组播；以 `egress-ctl` 身份尝试不允许的目的地；测试 UDS 对端 UID 限制、回环统计 API secret 认证和 TLS 续期失败/重载 | 两个服务以不同 UID/组在主机网络运行；`egress-proxy` 不持有服务/指标令牌或控制凭据；`egress-ctl` 注册一次，控制平面存储单一端点/固定值集合；父目录 `/run/ownmesh/egress` 为 `0750` `10003:ownmesh-egress`，提供程序拥有的子目录 `/run/ownmesh/egress/proxy` 为 `0750` `10002:ownmesh-egress` 且组可穿越访问；代理在干净启动/重启时于该处创建并重新绑定 `control.sock` `0660`，ctl 经组连接并拒绝对端 UID ≠ 10003；公网 HY2 认证经 proxy → `auth.sock`（`/auth/hy2`）→ ctl → control 完成；GOST 认证经 `gost-auth.sock` gRPC 插件；代理以 proxy-owned secret 绑定仅回环统计 API `127.0.0.1:21090`/`:21091`（入站监听，无客户端出站回环例外）；代理对回环/控制/覆盖网络/私有/链路本地/元数据/组播的请求失败；ctl 仅到达回环 8002、回环统计 `21090`/`21091`，或覆盖网络 internal 443 及所配置解析器 53，并仅在已采纳覆盖网络上提供 9100（`/traffic`、`/metrics`、`/healthz`）；父目录中的 `auth.sock`/`gost-auth.sock`（及可选 `proxy-stats.sock`，仅辅助/诊断）为 `0660`，ctl 拒绝对端 UID ≠ 10002；固定值 stage/替换/重载失败保持旧对生效，成功重载在重新绑定后工作；`ss`/`ps` 套接字所有权断言通过 | 夜间 |
| D-36 | UDP 监听器所有权、Caddy 协议与公网 HY2 共存（G3-06） | 一起启动 Caddy 和两个出口服务；使用 `ss -lunpt`/`ss -lunp` 和进程 UID 检查套接字；通过 HTTP/1.1 和 HTTP/2 运行 Caddy HTTPS 请求；从覆盖网络外部连接真实外部 HY2 客户端；验证 SOCKS/流量/指标在单主机和分离中保持仅覆盖网络；校验渲染的 Caddy 配置 | Caddy 仅提供 HTTPS h1 与 h2；每个 Caddy server 配置显式设置 `protocols h1 h2`（无 HTTP/3/QUIC）；Caddy 不拥有 UDP 443 套接字且不打开 2019；UDP 443 仅归 `egress-proxy`（UID 10002）所有，位于默认 `0.0.0.0:443/udp`（或所配置公网通配符），真实外部 HY2 连接经 UDS/ctl/control 认证；SOCKS 21080/tcp、UDP 21100-21199 和 ctl 9100/tcp（`/traffic`、`/metrics`、`/healthz`）仅绑定已采纳覆盖网络地址且不可公网访问；单主机和分离均通过 | 夜间 |
| D-37 | 主机代理持久策略密钥固定值与重启（G3-03） | 在 Linux 和 Windows 受管主机上：使用初始固定值注册；在主机仅知晓旧密钥时带重叠轮换主机策略/密码票据密钥；验证它接受由旧密钥签名的重叠响应，并在平台路径持久化新绑定/墓碑（`/var/lib/ownmesh/host-agent/policy-keys.json` `0600` 目录 `0700`，或带服务/SYSTEM/管理员 ACL 的 `%ProgramData%\OwnMesh\host-agent\policy-keys.json`）；停止旧签名者，完整重启代理/操作系统；在新租约前尝试 SSH，然后获取带 nonce 的策略并验证新租约；损坏/截断状态；在现有安装固定值存在时删除状态；升级/回滚/卸载 | 仅有旧密钥的主机验证重叠响应、获知新密钥、原子持久化（临时文件+fsync+重命名+目录 fsync），且文件仅包含 schema 版本、公钥绑定、墓碑和仅显示的 `policy_revision`（无密钥材料或授权）；完整进程/操作系统重启后使用已持久化固定值（绝不用过时安装固定值），在任何 SSH 前要求新 nonce/租约，且无过期授权；损坏状态故障关闭并要求重新注册；存在安装配置但状态缺失时故障关闭，而非使用过时安装固定值（初始固定值仅用于真正的首次启动）；未知/未固定见证签名被忽略；畸形签名、重复 kid、未知字段以及固定到退役密钥的载荷被拒绝；固定值在升级/回滚后保留，并在卸载时移除；服务器备份绝不含主机固定值状态；两条操作系统路径和原子写入测试均通过 | 发布（PR 上单元测试） |
| D-38 | 密封已签发引导包存储、公网路由与隔离擦除（G3-01） | 签发 enroll/reauth/proxy-only 引导包；关闭控制台；查询同一定位符；重启控制平面；在引导包已签发期间轮换目标权威；再次查询；检查 DB 列/AAD；尝试 >8 KiB 的已签发引导包；消费/过期/取代/重置/撤销/禁用；轮换实例主密钥；篡改密文/AAD；演练真实 Caddy `mesh` 路由和所有 404 状态；备份、恢复并运行 `meshctl restore --quarantine` | 引导包字节在返回定位符之前与行在同一已提交事务中，使用指定 HKDF-SHA256 密钥（`OwnMesh bootstrap-store v1`，info `instance_id\nbootstrap_id`）、96 位 nonce、AAD 和 `bundle_key_epoch` 以 AES-256-GCM 密封存储；`bundle_ciphertext`/`bundle_nonce`/`bundle_aead`/`bundle_key_epoch`/`bundle_sha256`/`bundle_bytes`/`erased_at` 存在；关闭、重启和权威轮换后查询返回相同字节/指纹而不重新生成或消费；签发拒绝 >8 KiB；仅对 `issued` ∧ `erased_at IS NULL` ∧ 未过期 ∧ 设备状态 pending/active 返回 200 `no-store`；禁用及所有终态返回统一 404；主密钥轮换在同一事务中取代/擦除旧纪元 blob；篡改故障关闭；备份包含密封 blob 和主密钥；恢复隔离在新纪元下擦除所有恢复的已签发 blob；真实 Caddy 公网路由仅提供精确的 32 个小写十六进制路径，且该路由在 admin/internal/hs vhost、回环 8002/8003 和出口监听器上不存在；日志脱敏 ID | 夜间 |
| D-39 | 维护令牌路径、冻结/解冻响应与唯一错误码（G3-08） | 使用主机侧备份辅助程序的实际 `secrets.dir/ops.token` 路径运行冻结/解冻；断言令牌文件为只读不可变根中的 `${state_root}/secrets/ops.token`（`0400` `10001:10001`）且不在 auth-secrets 中；分别携带/不携带 bearer 探测运维端点；冻结期间变更并检查 HTTP 状态/码、`Retry-After`、OpenAPI 错误映射和契约快照 | 辅助程序（root/操作员）读取实际只读路径并认证到回环 `127.0.0.1:8003`；冻结返回预期的 200 响应（`inventory_rev`、高水位、到期时间），解冻对匹配的 `freeze_id` 幂等；变更恰好返回 `503 maintenance_in_progress` 并带 `Retry-After`；没有任何 API 响应、OpenAPI 条目或契约快照包含 `maintenance_freeze` 错误码（`settings.maintenance_freeze` 仍仅为 DB 设置名）；控制平面只读挂载不可变根且 auth-secrets 中没有 `ops.token`；缺失/错误令牌按契约被拒绝且不泄漏 | 夜间 |
| D-40 | 打包桌面端 noVNC 来源与 RFB 验收（G3-05） | 构建桌面端包；验证 `apps/desktop/third_party/novnc/` 固定确切的上游 noVNC 发布版本（例如 1.7.0），并携带一方补丁、构建脚本、针对固定上游标签的可复现补丁应用，以及 MPL-2.0 许可证/声明；让打包的 noVNC 通过 Rust 回环 WebSocket 桥和真实主机 RFB 护栏对接真实 TightVNC/TigerVNC 运行 | 打包应用仅发布已打补丁的 noVNC（绝不发布未修改的上游）；补丁范围最小（规范 SetPixelFormat 32bpp/depth24/小端/真彩色，移位 16/8/0，仅允许列表中的编码，无 Continuous Updates/EnableContinuousUpdates，基于请求的节奏控制，不经 IPC 传输凭据）；MPL-2.0 源码/声明和 `THIRD_PARTY_NOTICES.md` 包含修改后的 noVNC；真实打包跟踪显示确切的线上提议、正确的红/绿/蓝首帧、每个质量预设的节奏控制和剪贴板门控；容器/构建验收不发布也不测试冲突的 noVNC | 发布 |
