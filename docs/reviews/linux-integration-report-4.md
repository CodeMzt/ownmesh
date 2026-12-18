# Linux 集成复验 4 · 双 TUN、出口数据与实时流量

> **后续 R13 更新：** 本轮（2026-12-15 UTC）为历史运行记录；本报告“不涵盖公网
> ACME”等范围边界保持当时语气。后续
> [R13 单机公网 ACME 证据](r13-public-acme-evidence.md) 记录单机公网 ACME DNS-01
> （RFC 2136）真实 Let's Encrypt 通配符证书、默认系统信任公网 TLS、公网 VPS 重启
> fail-closed/persistent 与外部 HY2 public TLS；边界为 single-host、R9 未签名本地
> 镜像经一次性回环 registry（非 signed release）、一次 production 签发/未测自动
> 续期、DNS 同机（无 secondary NS）；split 公网 ACME、split 生产
> host-network/systemd、split external HY2/SOCKS、ACME 续期、DNS 冗余/独立故障域
> 与 signed release 仍 open。

本轮在 2026-12-15 UTC 使用隔离的 Linux amd64 Docker 环境执行。下表主体对应设备写入幂等改造后的 `fa83d6a` 批次短测；另有一轮基于 `3d8fef1` 的 172 文件同字节清单的一小时长测与同轮加密恢复，见下文。每轮创建独立 Compose 项目、临时密钥和状态目录。没有发布主机端口，没有修改主机路由或防火墙。服务共用项目中的 Headscale 网络命名空间，第一台客户端使用独立命名空间。两台客户端都使用真实 TUN，底层桥接网络设置为 `internal`。测试进程会先检查 IPv4 和 IPv6 均没有默认路由。

## 实测结果

| 验证范围 | 观察结果 |
|---|---|
| 冷启动与身份 | 从 meshctl 和 Alembic 开始。Caddy 内部 CA、UDS、控制面、Headscale 0.27.0 和两个 Tailscale 1.88.1 客户端实际运行。控制面镜像使用已核对 `requirements.txt` 一致的本地现有依赖层，仅覆盖本次 `app` 源码。两次加入的设备用户、预授权记录以及采纳的不同地址一致，最后逐个删除并确认不存在。 |
| 访问边界 | 门户 well-known 及 Headscale 公共 key 返回 200。门户和 Headscale 的管理 API、非 overlay 的管理与内部路由返回 404。管理会话从第一台客户端经 overlay 及 Caddy 建立。 |
| 设备写入幂等 | 在真实 Caddy 管理域、overlay 会话与 Headscale 上验证临时设备：创建同键重放返回原响应和 `Location`/`ETag`，异请求返回 `409 idempotency_conflict`；`enroll` 后同键重放仅返回 `ok`/`device`/`replay_secret_omitted` 非秘密回执，不回显 bundle、locator、token 或 membership key；DELETE 重放返回原 202 响应，活动设备列表恢复为创建前集合。 |
| 防火墙启动检查 | 真实内核加载 `egress-ctl` 生成的 nftables 表。缺表、扩大控制端口范围、使用其他网络命名空间时，两个进程都在读取服务凭据前返回失败。原表恢复后才允许启动。meshctl 的 NET003 校验在扩大范围时失败、原表下成功。 |
| 运行时隔离 | UID 10002 能访问仅在测试桥内配置的合成 /32。通过同一服务的私网地址访问超时。UID 10003 对上述两种地址都被阻断。观察到 nftables 丢包计数增加。HY2 ACL 单独拒绝私网目标。 |
| 注册与证书 | 从真实节点身份申请一次性加入令牌，注册 metrics TLS，并独立暂存 HY2 SPKI。以已登记公钥核对证书再建连，指标鉴权得到 401 和 200。HY2 客户端验证证书和预期服务器名称。 |
| 代理及负例 | Hysteria 2.14.0 通过命令适配器与 Unix socket 验证设备。GOST 3.3.3-ownmesh.1 通过 gRPC Unix socket 验证设备，错误凭据被拒。两个进程都传输双向 TCP 数据。 |
| 采集和归属 | 先等待两个来源均形成有效基线。每种传输各执行三次 65,536 字节上行及 262,144 字节下行，逐字节验证内容。5 分钟 API 中该设备的 HY2 增量为 196,608 / 786,432 字节，SOCKS 为 196,833 / 786,474 字节，后者包含协议开销。 |
| UDP | SOCKS5 UDP ASSOCIATE 只返回实际 overlay 地址和 21100–21199 范围内的端口。逐个校验 24 个 512 字节数据报的回包来源、端口及反转内容，该客户端增量为 12,603 / 12,542 字节。 |
| SSE | 本轮 35 秒持续测试（`OWNMESH_SMOKE_SOAK_SECONDS=35`）收到 19 个样本、完成 4 轮双协议 TCP/UDP 传输，最大采样时间差 2 秒；在管理域名上取得实时流量事件，携带 `Last-Event-ID` 重连收到更新且未过期的样本。 |
| 恢复隔离 | 在原库上重建控制面并开启隔离后，有效凭据也无法签发新加入令牌或注册出口，两项均返回 503 和 `restore_quarantined`。同一轮启用 `OWNMESH_SMOKE_RESTORE=1` 的加密快照恢复演练也通过，详见[加密快照与独立副本的恢复演练](restore-drill.md)；异机灾备介质仍待验收。 |

## 当前版本一小时长测与同轮恢复（`3d8fef1` 同字节清单）

以 `3d8fef1` 的 172 文件同字节清单为基础，在隔离的 Linux amd64 开发容器中执行：

```sh
OWNMESH_SMOKE_RESTORE=1 OWNMESH_SMOKE_DATAPLANE=1 OWNMESH_SMOKE_TUN=1 \
OWNMESH_SMOKE_SOAK_SECONDS=3600 python3 -Bu tools/smoke_compose.py
```

实际运行 3601 秒（2 TUN 合成实验），收到 1802 次采样，完成 325 轮，最大采样间隔 2 秒；
HY2、SOCKS、UDP 单轮事务延迟 p50/p95/max 分别为 2.08/5.36/7.99 ms、
4.39/5.11/5.98 ms、4.90/5.41/6.05 ms。同一轮启用
`OWNMESH_SMOKE_RESTORE=1`：恢复后的数据库重启仍保持隔离；续跑清理 2 个复制节点，主密钥
epoch 仅推进 1 次；完成 reconcile 后控制面恢复，隔离状态下未恢复凭据的签发与出口注册均
被拒绝。

边界：这是开发容器隔离网络、在线 SQLite 备份（未使用 Headscale quiesce hook）、无真实主机
防火墙、非拆分环境；不据此标记 M0.5 #4 已通过。该一小时结果与仍在运行的独立 3-TUN 清单
测试分开记录。

守卫隔离内核证据与版本记录在 [release readiness](release-readiness-m0.5.md) 与 guards README，本报告不重复列相同快照。

另用三个空白命名空间分别安装单机、分机和单个阻断端口的规则，保存 nftables 1.0.6 的真实数字输出作为回归夹具。内核对单元素集合输出标量，生成器已同步改用标量。三个夹具都要求整表一致，并拒绝改动后的规则。

初版互通时暴露了三处组件测试未能发现的问题。Hysteria 使用的 Go CIDR 匹配器会把 IPv4 映射前缀当作整个 IPv4 地址空间，因此生成器改为按地址族与实际形式匹配，保留 IPv4 禁止列表。GOST 原始 UDP 传输统计按目标端标记，补丁将统计移到已过滤来源的客户端一侧。镜像内证书父目录也必须允许代理主组穿越，部署时的补充组号可以改变。

## 复现

使用专用 Linux 测试机、Docker、Compose、Python 3 与 PyYAML。可另设 `OWNMESH_SMOKE_RESTORE=1` 在删除原节点之前执行独立的[恢复演练](restore-drill.md)。准备已校验的 Linux amd64 Tailscale 1.88.1 解包目录，归档 SHA-256 为 `eac9c76410ccf3ea76b2e758342a822e0b24ddd179157be8a36230537c1aa0e1`。需要容器内的 TUN 设备与隔离网络命名空间中的 NET_ADMIN。请勿将测试服务改成 host 网络。

下面命令用于从零重建；本轮实际运行的控制面镜像沿用已核对依赖层与当前源码，未重新安装依赖。

```sh
docker pull headscale/headscale:0.27.0
docker build -t ownmesh-local/control:dev -f deploy/images/control-plane/Dockerfile .
docker build -t ownmesh-local/egress:core -f deploy/images/egress/Dockerfile .
docker build -t ownmesh-local/egress:dev -f deploy/images/egress/Dockerfile.dataplane .
docker build -t ownmesh-local/probe:dev -f deploy/images/egress/Dockerfile.probe .
docker build -t ownmesh-local/caddy:dev -f deploy/images/caddy/Dockerfile .
docker build -t ownmesh-local/meshctl:dev -f - tools/meshctl <<'EOF'
FROM python:3.12-slim-bookworm
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
EOF
export CONTROL_IMAGE=ownmesh-local/control:dev EGRESS_IMAGE=ownmesh-local/egress:dev
export CADDY_IMAGE=ownmesh-local/caddy:dev MESHCTL_IMAGE=ownmesh-local/meshctl:dev
export PROBE_IMAGE=ownmesh-local/probe:dev TAILSCALE_BIN_DIR=/opt/tailscale-1.88.1
export OWNMESH_SMOKE_DATAPLANE=1 OWNMESH_SMOKE_SOAK_SECONDS=35
# 记录的一小时长测与恢复：再设置 OWNMESH_SMOKE_RESTORE=1 OWNMESH_SMOKE_TUN=1 OWNMESH_SMOKE_SOAK_SECONDS=3600
python3 -Bu tools/smoke_compose.py
```

不设置 `OWNMESH_SMOKE_SOAK_SECONDS` 时运行一次完整功能检查。短时稳定性测试接受 0–3600 秒。测试从数据传输阶段开始计时，连接保持期间每隔约 10 秒再传一轮 TCP 和 UDP，遇到过期样本、倒序、超过 6 秒的样本间隔、断开或载荷不一致即失败。临时控制面和代理凭据只在隔离的管道、受保护的文件和进程内传递。不要保存或发布原始容器日志。

## 构建来源与范围

本轮使用设备写入幂等改造后的当前版本源码。控制面镜像基于已核对 `requirements.txt` 一致的本地现有依赖层，仅覆盖本次 `app` 源码，未重装依赖；核心出口镜像在 Linux 上本地构建，上一轮的 DNS 版 Caddy、Tailscale 工具和 meshctl 依赖镜像沿用既有本地构建。Hysteria 取自[固定发布版](https://github.com/HyNetworks/hysteria/releases/tag/app%2Fv2.14.0)。GOST 使用[发布源码](https://github.com/go-gost/gost/releases/tag/v3.3.3)及仓库中的 UDP 补丁。由于远端下载慢，实际 GOST 阶段使用校验过的 Go 1.26.12 与离线模块镜像，运行构建脚本中的输入摘要校验。测试探针复用了已安装 iproute2 和 nftables 的镜像层，再复制同一出口镜像中的客户端与校验程序。

校验器在临时容器内通过 Unix socket 启动真实的一次性进程。主机 socket 单元的静态检查使用 systemd 249，将 ExecStart 可执行文件路径定向到临时目录中提取的相同二进制。未在使用中的工作机安装、激活主机单元或改写主机安全策略。

本报告不涵盖公网 ACME（历史范围；后续 [R13](r13-public-acme-evidence.md) 记录单机公网 ACME DNS-01，仍保留 single-host/未测续期/DNS 同机/R9 未签名本地镜像边界）、生产主机的 DNS 和路由、异机出口、真实故障切换、端到端证书轮换、IPv6 真实数据转发、原生 Windows WFP、移动真机或 24 小时稳定性；也不覆盖守卫的应用 socket 强制关闭或重启持久化。测试镜像没有发布签名，不得将本地镜像 ID 当作仓库 manifest digest。
