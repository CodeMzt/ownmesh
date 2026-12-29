# OwnMesh 自托管指南

[单机部署](../../../deploy/SERVER.md) · [接入电脑和手机](../user-guide/connect-devices.md)

[English](../../self-hosting/README.md) · 简体中文

本指南面向运行 OwnMesh 服务器的人：控制节点，以及可选的出口节点。目标架构与运维模型由
[设计 10 · 部署与运维](../design/10-deployment-and-operations.md) 与
[ADR-0004 · 部署配置档案](../adr/0004-deployment-profiles.md) 定义。本指南把该目标映射到本仓库
实际存在的工具上，并标明哪些仍只是骨架。

> **试用说明。** 镜像为未签名的测试构建。保留可回退的网络和独立管理连接。
> 先用 [meshctl](../../../tools/meshctl/README.md) 签发首台设备的引导包，后续设备在管理台添加。
> [部署证据](../../reviews/m0.5-evidence-index.md)和[发布验收记录](../../reviews/release-readiness-v1.0.md)分别说明已验证的环境和交付范围。

## 部署配置档案

| 配置档案 | 运行位置 | 适用场景 |
|---|---|---|
| **单主机**（默认） | 一台 Linux 主机运行 Caddy、Headscale、控制面，以及（可选）Compose 配置档案 `egress` 下的两个出口服务 `egress-proxy` + `egress-ctl`，外加覆盖网络客户端。主机只有一个覆盖身份（`control` 基础设施设备） | 单台 VPS 上的个人实例 |
| **分离** | 控制节点运行 Caddy、Headscale、控制面及其覆盖客户端。出口节点运行 `overlay-client`、`egress-proxy`、`egress-ctl`，拥有自己的覆盖身份 | 把公网 UDP/HTTPS 出口角色隔离到第二台主机 |

所有服务端容器都使用 `network_mode: host`；没有 Docker 桥接网络，也没有 `ports:` 映射。Caddy
是唯一公网 TLS 终结者（`admin off`、每个 server 显式 `protocols h1 h2`、无 HTTP/3/QUIC、无
UDP 443）。控制面只通过 Unix 套接字 `/run/ownmesh/control/app.sock` 被 Caddy 访问；其唯一 TCP
监听是回环 `127.0.0.1:8002`（出口认证）与 `127.0.0.1:8003`（ops）。出口拆成 `egress-proxy`
（UID 10002，公网 Hysteria 2 UDP 443、已采纳覆盖地址上的 SOCKS5、不持有 token）与
`egress-ctl`（UID 10003，认证适配器、注册、TLS/固定值暂存、已采纳覆盖地址上的流量/指标/健康
检查，且是出口 token 的唯一持有者）。

DNS 只暴露三个公网名称：`mesh.<domain>`（订阅/用量门户与非消费型引导查询）、`hs.<domain>`
（Headscale 节点控制/Noise/DERP 允许列表）、`egress.<domain>`（Hysteria 2 服务器名）。
`admin.<domain>` 与 `internal.<domain>` 没有公网 DNS 记录，只通过签名覆盖 DNS 规则解析。

## 指南地图

| 页面 | 内容 |
|---|---|
| [架构与要求](architecture-and-requirements.md) | 目标拓扑、主机规格、DNS、端口、UID/GID 与挂载矩阵、防火墙模型、已验证与未验证项 |
| [配置](configuration.md) | `deployment.toml`、`meshctl config init/validate/render`、渲染产物、DNS/ACME/内部 CA、出口 TLS 与镜像锁 |
| [安装与首次引导](install-and-bootstrap.md) | 主机准备、状态树、dry-run 与 `--apply` 首次引导、启动服务栈（目标流程）、出口加入/注册（目标流程）、`doctor`、干净主机清单 |
| [运维](operations.md) | 健康/日志/指标、维护冻结、升级与回滚、带重叠期的密钥轮换、设备/主机生命周期手册、安全检查清单 |
| [备份、恢复与密钥](backup-restore-and-keys.md) | 主机侧备份助手、加密归档与签名清单、校验/合并、隔离恢复、`restore --quarantine` 对账、密钥轮换细节 |

## 运维者绝不能做的事

- 绝不要把密钥写进 `deployment.toml`；`.env` 是生成且不含密钥的。运行时密钥只存放在
  [设计 10 §3.2](../design/10-deployment-and-operations.md) 描述的密钥树中。
- 绝不要为 `admin.<domain>` 或 `internal.<domain>` 添加公网 DNS 记录。
- 绝不要启用 Caddy admin 监听、HTTP/3/QUIC 或 Caddy 的 UDP 443 套接字；UDP 443 属于
  `egress-proxy`。
- 绝不要添加 Docker 桥接网络、发布端口、挂载 Docker 套接字，或为回环/私有/覆盖网络/元数据目的地
  开放出口防火墙例外。
- 绝不要通过编辑数据库解除恢复隔离；运行 `meshctl restore --quarantine`。
- 绝不要在部署中复用 `contracts/` 里的固定仅测试用密钥。实例密钥由 `meshctl bootstrap` 在每台
  主机上用操作系统 CSPRNG 生成。
- 绝不要手工编辑 `control.db`；绝不要对线上数据库执行临时 `sqlite3` 写入。
