# 架构与要求

[English](../../self-hosting/architecture-and-requirements.md) · 简体中文

本页说明目标服务器架构、所需资源与网络开放项，以及这些要求中哪些已有仓库测试证据。规范来源：
[设计 10 §1、§4、§6](../design/10-deployment-and-operations.md)、
[ADR-0004](../adr/0004-deployment-profiles.md) 与
[ADR-0003](../adr/0003-runtime-configuration-and-trust.md)。

## 主机与工具要求

| 项目 | 要求 |
|---|---|
| 主机 | Linux x86_64 或 arm64 VPS，Ubuntu 24.04 LTS 或 Debian 12+；公网 IPv4，无 CGNAT；root 或 sudo |
| 容量 | 最低 2 vCPU、2 GB 内存、20 GB SSD；启用出口时建议 2 vCPU、4 GB 内存、40 GB SSD。至少保留 20% 空闲，并把备份复制到主机之外 |
| 工具 | Python 3.12（运行 `meshctl`）、curl、OpenSSL 3.x、Docker Engine 27+ 与 Compose v2.29+；若用 OpenSSL 验证校验和签名，`minisign` 可选 |
| 域名 | 如 `example.test` 的 apex；`mesh`、`hs`、`egress` 的公网 `A`/`AAAA`；通配符 DNS-01（`*.<domain>`）所需的 DNS API 或 RFC 2136 凭据 |
| 公网入站 | Caddy 仅 `80/tcp` 与 `443/tcp` TCP；Hysteria 2 的 `443/udp`（仅启用出口时）；内嵌 DERP 的可选 `3478/udp` STUN。管理、控制、指标与镜像仓库端口绝不公开 |
| 出站 | 拉取镜像与 ACME 所需 HTTPS、DNS、NTP。运行时不需要任何云厂商 API、Kubernetes、外部数据库、邮件服务器或 GitHub 账户 |
| 状态文件系统 | 本地文件系统、绝对路径、无符号链接；不支持 NFS/SMB |

当前仓库环境没有 Docker 守护进程，也没有 Linux 防火墙，因此下面的容器、监听与所有权要求均未
端到端执行，仅由测试渲染与断言。请把每一项"已验证"理解为**单元/渲染层证据**，而不是运行时证据。

## 公网 DNS 与覆盖网络名称

| 名称 | 公网 DNS | 覆盖网络解析 | 说明 |
|---|---|---|---|
| `mesh.<domain>` | `A`/`AAAA` 指向控制主机 | 正常公网解析 | `/sub/*`、`/usage/*`、`GET /api/v1/well-known/mesh`、精确的 `GET /api/v1/bootstrap/<32 位小写十六进制>`；其余全部 404 |
| `hs.<domain>` | `A`/`AAAA` 指向控制主机 | 正常公网解析 | 仅渲染出的 Headscale 节点控制/Noise/DERP 允许列表；不暴露管理 gRPC/API/指标/调试/swagger |
| `egress.<domain>` | `A`/`AAAA` 指向出口公网地址 | 正常公网解析 | Hysteria 2 服务器名与证书 SAN；使用 HY2 必需，仅用 SOCKS5 时可省略 |
| `admin.<domain>` | **无** | 签名配置 DNS 规则解析到控制节点已采纳的覆盖地址 | 存在公网记录即安全缺陷 |
| `internal.<domain>` | **无** | 签名配置 DNS 规则解析到控制节点已采纳的覆盖地址；受管主机在注册时获得限定范围的解析条目 | 分离模式出口节点与受管主机策略拉取使用 |
| `*.<magic_dns_suffix>`（`*.mesh.internal`） | 无 | Headscale MagicDNS | 设备名称，绝不是管理端点 |

不要有通配符公网 `A`/`AAAA` 记录；如存在 `AAAA` 记录，必须端到端可达。基础设施地址**绝不通过
配置指定**：由 Headscale 分配，控制面在各节点加入后采纳。`overlay.ipv4_cidr` 必须是
`100.64.0.0/10` 内的 `/16`–`/24`（默认 `100.64.0.0/16`），`overlay.ipv6_cidr` 必须是
`fd7a:115c:a1e0::/48` 内的 `/48`–`/64`（默认且必需；`fd00:64::/48` 等任意 ULA 前缀会被拒绝）。

## 目标服务拓扑（单主机）

| 服务 | 镜像 | 监听 | 说明 |
|---|---|---|---|
| `caddy` | `ownmesh/caddy` | 公网 `:80/tcp`、`:443/tcp`；`admin off`；显式 `protocols h1 h2` | 唯一公网 TLS 终结者；把 `mesh`/`admin`/`internal` vhost 代理到 `/run/ownmesh/control/app.sock`，`hs.<domain>` 代理到 `127.0.0.1:8080` |
| `headscale` | 固定版本上游 Headscale | 回环 `127.0.0.1:8080` HTTP API/DERP、运维私有或禁用的 `127.0.0.1:50443` gRPC、可选 `3478/udp` STUN | 唯一权威地址分配者；顺序分配 |
| `control-plane` | `ownmesh/control-plane` | `/run/ownmesh/control/app.sock`、回环 `127.0.0.1:8002`（出口认证）、回环 `127.0.0.1:8003`（ops/健康/指标） | 无面向 Caddy 的 TCP 端口；单副本（SQLite） |
| `migrate` | `ownmesh/control-plane`（一次性） | 无 | 服务启动前的模式迁移 |
| `egress-proxy`（Compose 配置档案 `egress`） | `ownmesh/egress`（proxy 入口） | 公网通配 `0.0.0.0:443/udp`（HY2）；已采纳覆盖地址 `:21080/tcp`、`:21100-21199/udp`；回环统计 `127.0.0.1:21090/tcp` 与 `127.0.0.1:21091/tcp`；UDS 客户端 | 无 token 或控制凭据；无可写状态卷 |
| `egress-ctl`（Compose 配置档案 `egress`） | `ownmesh/egress`（ctl 入口） | 已采纳覆盖地址 `:9100/tcp` HTTPS（`/traffic`、`/metrics`、`/healthz`）；UDS 提供者 `auth.sock`、`gost-auth.sock`、可选 `proxy-stats.sock`；`proxy/control.sock` 客户端 | 出口服务/指标 token 的唯一持有者；可写 `egress-state` 与 `egress-tls` |
| `overlay-client` | 固定版本 Tailscale 客户端或原生客户端 | 无公网监听；host 网络、`/dev/net/tun`、`NET_ADMIN` | 配置管理；持久状态；不编译身份 |

分离配置档案：控制节点运行 `headscale`、`migrate`、`control-plane`、`overlay-client`、`caddy`；
出口节点运行 `overlay-client`、`egress-proxy`、`egress-ctl`。控制在 `egress-ctl` 注册成功前保持
`egress.phase=pending`，不渲染出口指标 URL 或固定值。

## 身份、UID/GID、目录与挂载矩阵

| 服务 | UID:GID（+ 组） | 进程/状态要点 |
|---|---|---|
| `control-plane` | `10001:10001` | 只读根文件系统；只挂载自己的不可变根、`auth-secrets` 读写、`control-data` 读写、套接字目录读写、非敏感配置只读 |
| `caddy` | `20001:20001` + `ownmesh-http` | 只挂载自己的 DNS 密钥与套接字目录；不挂载 Docker 套接字 |
| `headscale` | `20002:20002` | 配置/密钥 `20002:20002`；`headscale-data` 读写 |
| `egress-proxy` | `10002:10002` + `ownmesh-egress` | 只挂载配置、`egress-tls/hy2` 只读、统计密钥、共享运行时目录；无 token、无可写状态 |
| `egress-ctl` | `10003:10003` + `ownmesh-egress` | 挂载出口服务/指标 token 只读、`egress-state` 读写、`egress-tls` 读写、配置只读、共享运行时目录读写 |
| `overlay-client` | `20003:20003` | `overlay-state` 读写，生成的加入配置只读 |

| 路径 | 模式 / 属主 | 用途 |
|---|---|---|
| `/run/ownmesh/control` | `0750` `10001:ownmesh-http` | 共享套接字目录；`app.sock` `0660`，只有控制面与 Caddy 挂载 |
| `/run/ownmesh/egress` | `0750` `10003:ownmesh-egress` | 出口运行时目录；`auth.sock`、`gost-auth.sock`、可选 `proxy-stats.sock` 为 `0660`（仅接受对端 UID 10002） |
| `/run/ownmesh/egress/proxy` | `0750` `10002:ownmesh-egress` | 仅由首次引导/主机准备创建；代理创建/重绑定 `control.sock` `0660`（仅接受对端 UID 10003）；ctl 通过组穿越 |
| `/var/lib/ownmesh/egress-tls`（宿主机 `<state_root>/egress-tls`） | `0750` `10003:ownmesh-egress` | `hy2/` 证书 `0644` + 密钥 `0440`，代理组可读；`metrics/` 目录 `0700` `10003:10003`，密钥 `0400`，仅 ctl 可读 |
| `<state_root>/secrets` | `0700`，文件 `0400`，按服务分属 | 不可变根：`master.key`、`signing/*`、`ops.token`、token 文件、`headscale.api_key`、`caddy/acme-dns.env`（`20001:20001`）、`overlay/control_url`（`20003:20003`） |
| `<state_root>/volumes/auth-secrets` | `0700`，文件 `0400`，`10001:10001` | 可写 `admin.verifier`、可选 `admin.totp` |
| `/etc/ownmesh`（仅主机侧） | `0400` | 备份签名密钥与 `backup-encryption.key`；绝不挂载进控制面 API |

不可变根与运行时目录模式由 `meshctl` 测试断言；POSIX 所有权/模式尚未在真实 UID 的 Linux 主机上
验证。在 Windows/非 root 测试路径上，模式与 chown 是尽力而为，`meshctl bootstrap` 会把它记录在
`limitations` 中。

## 监听与暴露矩阵

| 监听 | 暴露 | 服务 | 必需 |
|---|---|---|---|
| `80/tcp`、`443/tcp` | 公网 | Caddy（仅 `h1 h2`，无 HTTP/3，无 UDP 443） | 是 |
| `3478/udp` | 公网 | Headscale STUN | 可选（内嵌 DERP） |
| `443/udp` | 公网通配，默认 `0.0.0.0:443/udp` | `egress-proxy` Hysteria 2 | 仅启用出口时 |
| `21080/tcp`、`21100-21199/udp` | 仅覆盖网络（已采纳覆盖地址） | `egress-proxy` GOST SOCKS5 / UDP 中继 | 仅启用出口时 |
| `9100/tcp` | 仅覆盖网络（已采纳覆盖地址） | `egress-ctl` HTTPS `/traffic`、`/metrics`、`/healthz`（Bearer 指标 token，P-256 固定） | 仅启用出口时 |
| `127.0.0.1:21090/tcp`、`127.0.0.1:21091/tcp` | 仅回环 | `egress-proxy` HY2 trafficStats 与 GOST API/metrics，使用独立密钥 | 仅启用出口时 |
| `127.0.0.1:8080` | 仅回环 | Headscale HTTP API/DERP | 是 |
| `127.0.0.1:50443` | 仅回环，运维私有或禁用 | Headscale gRPC | 否 |
| `127.0.0.1:8002` | 仅回环 | 控制面出口认证（仅 Bearer 服务 token） | 是 |
| `127.0.0.1:8003` | 仅回环 | 控制面 ops/健康/就绪/指标/冻结/加入 token（`ops.token`） | 是 |
| `127.0.0.1:2019` | **不存在** | Caddy `admin off` | — |
| `/run/ownmesh/control/app.sock`、出口 UDS 套接字 | 仅本地 UDS | 控制面与出口拆分 | 是 / 启用出口时 |
| `22380/tcp` | 仅覆盖网络 | 受管主机 `host-agent` SSH 端点 | 有受管主机时 |
| `5900/tcp` 或 Unix 套接字 | 仅回环 / 代理身份 | 受管主机上的原始 VNC | 使用远程桌面时 |

公网禁止：VNC 端口（`5900`、`5901`）、数据库、指标端口、控制/ops 监听与主机网关。入站
`22/tcp` SSH 应仅允许密钥登录并限制来源。

## 出口防火墙模型（目标）

按真实 UID 设置的宿主机防火墙或 cgroup-v2/eBPF 套接字规则是强制性的：

- `egress-proxy`（UID 10002）：只允许公网目的地。**拒绝**回环、RFC1918 私有、链路本地、CGNAT/
  覆盖网络、组播、元数据（`169.254.169.254`、`169.254.0.0/16`）、主机本地目的地以及 SMTP 端口
  `25/465/587`。代理链中没有任何回环放行；它到 `egress-ctl` 的唯一通道是本地 UDS。
- `egress-ctl`（UID 10003）：允许配置的 DNS 解析器 UDP/TCP 53、回环 `127.0.0.1:21090`/`21091`，
  以及单主机的回环 `127.0.0.1:8002`/`[::1]:8002` 或分离模式的覆盖网络 `internal.<domain>` TCP
  443；其余全部拒绝。本地认证/统计/重载套接字仅走 UDS。

`meshctl config render` 生成 `egress/firewall-matrix.json` 与 `egress/firewall.nft`；
`egress-ctl --print-firewall-plan nft|iptables` 只渲染计划、不安装。安装并执行这些规则（以及规则
缺失时拒绝启动）**尚未验证**，仍是 M0.5 门禁；两个服务自身目前都无法检查宿主机规则集。绝不要为了
"修复"出口而在规则中加入回环/私有/覆盖网络例外；私有目标失败是设计使然。

## 本页各项的验证状态

| 声明 | 今天的证据 |
|---|---|
| 配置 schema/前缀/源/端口/路径校验 | `meshctl config validate` 测试；示例配置校验成功并带警告 |
| Compose host 网络/无端口/UID/挂载/套接字不变量 | `meshctl` 测试解析并断言生成的 YAML；Docker 不存在时跳过 `docker compose config --quiet` 并给出 `CFG090` |
| Caddy `admin off`、`protocols h1 h2`、无 UDP 443、允许列表 | `meshctl` 渲染 JSON 自检；真实 `caddy validate` 与固定版本 DNS 模块的 ACME 未运行 |
| 真实 UID/GID 套接字、10002/10003 间 `SO_PEERCRED`、nftables/iptables 执行 | **未运行**——需要带 Docker 与真实二进制的 Linux 主机 |
| 真实 Headscale/Tailscale 加入、DERP、HY2/GOST 代理 | **未运行**——控制面使用伪 Headscale 适配器；出口镜像是桩 |
