# OwnMesh 自托管指南

[English](../../self-hosting/README.md) · 简体中文

本指南面向运行 OwnMesh 服务器的人：控制节点，以及可选的出口节点。目标架构与运维模型由
[设计 10 · 部署与运维](../design/10-deployment-and-operations.md) 与
[ADR-0004 · 部署配置档案](../adr/0004-deployment-profiles.md) 定义。本指南把该目标映射到本仓库
实际存在的工具上，并标明哪些仍只是骨架。

> **请先读这里——当前状态（2026-12-23 UTC）。** M0.5 已按
> [ADR-0012](../adr/0012-solo-maintainer-gates.md) 的个人维护者适配门禁**关闭（CLOSED）**
> （基线 `3891ad4`，公网 CI `51276766366` **success**），M1 `E1–E11` 已由个人维护者签署。
> 已发布容器镜像仍为**未签名 M0.5 构建**——**M6 发布签名尚未完成**：
>
> - `meshctl` 已实现配置校验/渲染、dry-run 与 `--apply` 首次引导、first-boot、密钥状态/轮换计划、
>   主机侧备份助手、恢复隔离对账、`secret set acme-dns --stdin`、host-agent 固定值助手、
>   `egress join-token`、`egress adopt`、split `egress join` 配置包/身份流程与 `doctor`。
>   `meshctl egress register|status`、`meshctl device ...` 与 `meshctl target ...` 仍为明确的
>   退出码 4 占位命令（[tools/meshctl/README.md](../../../tools/meshctl/README.md)）。
> - 已完成的服务端与部署证据包索引见
>   [m0.5-evidence-index.md](../../reviews/m0.5-evidence-index.md)：
>   - [R13](../../reviews/r13-public-acme-evidence.md)：单主机公网 VPS ACME DNS-01（RFC 2136）
>     通配符签发、fail-closed/持久化重启与公网 TLS 外部 Hysteria 2（单次签发；自动续期未测，
>     DNS 与服务同 VPS）。
>   - [R14](../../reviews/r14-ghcr-cold-start-evidence.md)：未签名 M0.5 GHCR 发布工作流
>     （`release-images.yml`）、5/5 独立可复现重建摘要一致及摘要固定单主机 VPS 冷启动。
>   - [R15](../../reviews/r15-split-ghcr-kvm-evidence.md)：三虚拟机隔离 KVM split GHCR 验收
>     （自动化 `split.conf` drop-in、中断重试 `pending -> failed -> active`、计数核实的 split
>     拒绝矩阵、Caddy `h1`/`h2`、`eth1` Hysteria 2、覆盖网络 SOCKS5 TCP/UDP 与双机同时重启恢复）。
>   - [R16](../../reviews/r16-m05-closure-evidence.md)：单主机 R14 VPS 重启与外部 Hysteria 2、
>     真实 Caddy 下的 `G3-01` locator/轮换/隔离、隔离 KVM `CLOCK_REALTIME` `±1 s / ±6 s`
>     偏移探针，以及本地 Windows 11 DevEco Studio 未签名 HAP 构建。
> - `deploy/images.lock.example.toml` 仍包含**合成占位摘要**
>   （`status = "synthetic-example-unresolved"`，`resolved = false`，警告 `CFG092`）。R14 已发布
>   **未签名** GHCR 摘要（`status = "release-unsigned"`，`resolved = true`，独立 `CFG092` 未签名锁
>   警告）。离线 Ed25519 发布清单签名、`SHA256SUMS`、`THIRD_PARTY_NOTICES.md`、GPL/MPL 源码包
>   （`G2-15`）及发布前一次性 soak（`G2-14`）位于 **M6**；客户端下载流式传输（`G2-11`）与移动端
>   模拟器/目标机 SSH 集成位于 **M3–M5**。
>
> 请将未签名 M0.5 镜像视为预发布测试构建，而非已签名生产发行版；就绪度判断以已记录的证据边界
> 与 `ADR-0012` 为准。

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
