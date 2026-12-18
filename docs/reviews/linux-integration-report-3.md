# Linux 集成验证 3 · M0.5 单机控制链路

> **后续 R13 更新：** 本轮（2026-12-14）为历史运行记录，内部 CA 与“尚未验证公开
> ACME DNS 更新”等边界保持当时语气。后续
> [R13 单机公网 ACME 证据](r13-public-acme-evidence.md) 记录单机公网 ACME DNS-01
> （RFC 2136）真实 Let's Encrypt 通配符证书、默认系统信任公网 TLS、公网 VPS 重启
> fail-closed/persistent 与外部 HY2 public TLS；边界为 single-host、R9 未签名本地
> 镜像经一次性回环 registry（非 signed release）、一次 production 签发/未测自动
> 续期、DNS 同机（无 secondary NS）；split 公网 ACME、split 生产
> host-network/systemd、ACME 续期、DNS 冗余/独立故障域与 signed release 仍 open。

2026-12-14（America/Chicago，UTC 次日）。起点为 `8c30437`。复现脚本见
[`tools/smoke_compose.py`](../../tools/smoke_compose.py)。本轮通过隔离环境下的控制链路验收，完整 M0.5 门禁仍未通过。

## 运行范围和结果

| 实验 | 观察结果 |
| --- | --- |
| Docker 29.1.3，Compose 5.8.1 | 三份渲染的 Compose 均通过配置解析。单机子集实际启动，迁移退出 0，Headscale、控制面、Caddy、egress-ctl 健康检查通过 |
| Caddy 2.10.2 | 使用预热 Go 模块缓存的 builder 构建，`list-modules --versions` 包含 `dns.providers.rfc2136 v1.0.0`。默认 ACME JSON 通过 validate。运行测试使用内部 CA，curl 校验该根证书 |
| 首次安装与 Unix socket | meshctl 生成四种在线签名身份，迁移校验对应私钥并写入公钥，真实库存签名成功。app.sock 属主和模式为 10001:21001、0660。healthz 与 readyz 均返回 200 |
| HTTPS 路由 | 门户 well-known 和 Headscale /key 返回 200。门户管理路径、hs 管理 API、非 overlay 的 admin 及 internal 均返回 404 |
| Headscale 0.27.0 | 真实 API 密钥仅进入临时挂载，创建和过期预授权成功。两个 Tailscale 1.88.1 进程通过 Caddy 加入，设备用户与预授权 ID 匹配，recheck 采纳不同地址并激活设备，删除节点后查询确认消失 |
| 出口注册 | 首个客户端使用 userspace，第二个使用隔离网络命名空间内的 TUN。使用实际节点 ID 和双栈地址重新渲染，通过 ops 获得一次性令牌。Go ctl 注册并完成 HY2 初始 pin 暂存 |
| 指标 HTTPS | 从控制面 SQLite 读取已登记的 SPKI 和两个 pin，核对真实 TLS 公钥，使用已核验的证书和地址建立新连接。访问 /metrics 未认证返回 401，认证后返回 200 |
| 恢复隔离 | 在原数据库上以 `OWNMESH_RESTORE_QUARANTINE=1` 重建控制面，使用有效凭据调用签发加入令牌和出口注册，均返回 503 和 `restore_quarantined` |
| 回归 | Linux Python 3.12 控制面 131 通过，2 条弃用警告。meshctl 151 通过，含真实 Caddy 和 Go 配置加载。Go 1.24.5 egress 159 条 PASS、2 条 SKIP，go vet 通过。跳过项为独立运行时缺少 meshctl 夹具的跨语言测试及子进程辅助入口 |

本次本地镜像 ID 前缀为控制面 `bc1a6df9ec93`、Caddy `fd84e30ec36d`、出口 `3f541f1a8d29`、Headscale `7df600913703`。这些值仅标识本次运行，不能当作发布仓库的 manifest digest。

## 如何复现

在专用 Linux Docker 主机，从仓库根目录执行。需要 Python 3、PyYAML、Compose 和可信的构建环境。示例只生成本地测试镜像。工位机复用了已有的 Python 3.12 虚拟环境镜像以及同版本的 Caddy builder 模块缓存，避免慢速重复拉取。

```sh
docker pull headscale/headscale:0.27.0
docker build -t ownmesh-ci/control-plane:test -f deploy/images/control-plane/Dockerfile .
docker build -t ownmesh-ci/egress:test -f deploy/images/egress/Dockerfile .
docker build -t ownmesh-ci/caddy:test -f deploy/images/caddy/Dockerfile .
docker build -t ownmesh-ci/meshctl:test -f - tools/meshctl <<'EOF'
FROM python:3.12-slim-bookworm
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
EOF
python3 tools/smoke_compose.py
```

基础模式只测试控制面、迁移、Headscale、Caddy 和隔离拒绝。完整复现需额外提供已校验的 Linux amd64 Tailscale 1.88.1 解包目录，内含 `tailscale` 与 `tailscaled`。本次使用上游 `tailscale_1.88.1_amd64.tgz`，SHA-256 与上游校验值一致，为 `eac9c76410ccf3ea76b2e758342a822e0b24ddd179157be8a36230537c1aa0e1`。

```sh
export TAILSCALE_BIN_DIR=/opt/tailscale-1.88.1
# 两个 userspace 客户端
python3 tools/smoke_compose.py
# 第二个客户端使用 TUN，附加出口注册和指标校验
OWNMESH_SMOKE_TUN=1 python3 tools/smoke_compose.py
```

测试使用随机 Compose 工程名和临时状态目录。只读挂载源码，临时生成所有凭据。纯回环环境会让 Tailscale 暂停，客户端模式使用无外网的 Docker internal 网络。只有显式启用 TUN 时才向第二个测试容器提供 NET_ADMIN 和 /dev/net/tun，关闭该客户端的 netfilter 管理。脚本不使用宿主网络，不发布端口，结束时移除测试容器、卷、网络和临时状态。

## 边界

- 两个独立的客户端进程共享隔离网络命名空间。测试直接调用控制面设备服务执行 enroll 与 recheck，未覆盖管理员首次引导、用户扫码取订阅、跨主机传输、独立 DERP 中继或掉线重连。
- 测试替代了发行版 overlay-client 包装器，省略 egress-proxy。尚未验证 HY2/GOST 转发、端到端流量采集、配额、公开 ACME DNS 更新（历史边界；后续 [R13](r13-public-acme-evidence.md) 已记录单机公网 ACME DNS-01，仍保留 single-host、未测续期、DNS 同机与 R9 未签名本地镜像边界）、完整主机防火墙、分离部署及长期运行。
- 隔离测试只验证启动后的拒绝行为。加密备份还原、密钥轮换、状态对账和解除隔离仍需完整演练。
- 发布镜像锁仍为合成示例。未生成可发布的签名、SBOM、安装包或真机验收证据。
