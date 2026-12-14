# 安装与首次引导

[English](../../self-hosting/install-and-bootstrap.md) · 简体中文

本页用今天实际存在的命令，从空的 Linux 主机走到准备好的状态树，然后描述
[设计 10 §2.4](../design/10-deployment-and-operations.md) 中尚未完整实现的目标启动流程。

> **今天不要把它当作可用的生产安装。** `meshctl bootstrap --apply` 只准备本地状态树与渲染配置；
> 它不启动 Caddy、Headscale、控制面、覆盖客户端或首个设备 bundle。Dockerfile 尚未构建，出口镜像
> 是桩（退出码 70），控制面没有真实 Headscale 适配器或出口采集器，且 `egress join`、`device`、
> `target` CLI 命令是占位命令（退出码 4）。完整的干净主机运行是 **M0.5 门禁**，尚未通过。

## 0. 获取 `meshctl`

尚无发布产物（见[安装与验证](../user-guide/install-and-verify.md)）。目前请用 Python 3.12 从
仓库运行 `meshctl`：

```sh
py -3.12 -m venv .venv                                   # Windows；Linux: python3 -m venv .venv
.venv/bin/python -m pip install -r tools/meshctl/requirements.txt
PYTHONPATH=tools/meshctl .venv/bin/python -m meshctl --help
# 或安装控制台脚本：.venv/bin/pip install -e tools/meshctl
```

Windows 等价写法见 [tools/meshctl/README.md](../../../tools/meshctl/README.md)。发布件出现后，
目标流程是：下载 `meshctl.pyz`、`SHA256SUMS`、`SHA256SUMS.sig`、`release-key.pub`；通过独立渠道
核对发布密钥指纹；用 `minisign` 或 OpenSSL 验证校验和签名；核对哈希后运行
（[security/README.md](../../../security/README.md)、
[设计 10 §2.4](../design/10-deployment-and-operations.md)）。发布校验工具尚未提供。

## 1. 主机准备

设计要求（目标；值为示例）：

```sh
sudo install -d -m 0750 /srv/ownmesh
```

`deploy/scripts/host-prep.sh` 是 root 辅助脚本：创建 `ownmesh-http` 与 `ownmesh-egress` 组、
状态根下的绑定卷目录，以及运行时目录（包括 `/run/ownmesh/control`、`/run/ownmesh/egress` 与
G4-01 的 `/run/ownmesh/egress/proxy`，`0750` `10002:ownmesh-egress`）。
`deploy/scripts/ownmesh-runtime.conf` 是用于启动时重建 `/run/ownmesh/*` 的 `tmpfiles.d` 片段；
请把占位 GID 替换为 `.env` 中记录的 GID。两者都是运行前需审阅的辅助文件，在仓库测试环境中
**未执行**。

目标要求的目录树：

| 路径 | 属主 / 模式 | 说明 |
|---|---|---|
| `<state_root>/config` | root 可读 | 渲染配置与 Compose 副本 |
| `<state_root>/secrets` | `0700`，文件 `0400` | 不可变根，按服务分属 |
| `<state_root>/volumes/{control-data,auth-secrets,headscale-data,caddy-data,caddy-config,egress-state,overlay-state}` | 按服务 | 绑定支撑的命名卷；`docker compose up` 前必须存在 |
| `<state_root>/egress-tls` | `10003:ownmesh-egress` `0750` | 仅 `egress-ctl` 可写；含 `hy2/` 与 `metrics/` 子目录 |
| `/run/ownmesh/control` | `10001:ownmesh-http` `0750` | `app.sock` `0660` |
| `/run/ownmesh/egress` | `10003:ownmesh-egress` `0750` | 出口认证/统计/重载套接字 |
| `/run/ownmesh/egress/proxy` | `10002:ownmesh-egress` `0750` | 由主机准备/引导创建；代理拥有 `control.sock` |
| `/etc/ownmesh` | root/运维者 `0700` | 主机侧备份密钥 |

`ownmesh-http` 与 `ownmesh-egress` 的组 GID 在主机上分配并记录到 `.env`；传给 `meshctl`
（`--http-gid`、`--egress-gid`），或让以 root 运行的 `bootstrap --apply` 创建缺失的组。骨架默认值
21001/21002 会触发 `CFG091`。

## 2. 配置

```sh
meshctl config init --out /srv/ownmesh/deployment.toml
# 编辑 instance.domain、主机名、acme_email、覆盖 CIDR、路径、tls、features、traffic...
meshctl config validate --strict --config /srv/ownmesh/deployment.toml --profile single-host
```

正式渲染或引导前，请使用带发布摘要固定的真实镜像锁替换 `deploy/images.lock.example.toml`。
每个字段与约束见[配置](configuration.md)。

## 3. 首次引导演练（建议先做）

`bootstrap` **默认是 dry-run**。它打印计划并不写入任何内容：

```sh
meshctl bootstrap --config /srv/ownmesh/deployment.toml \
  --state-root /srv/ownmesh --profile single-host --with-egress --json
```

审阅计划。若希望引导生成 TOTP 种子并打印一次性 `otpauth://` 配置 URI，可加 `--with-totp`。

## 4. 应用首次引导

```sh
# 密码从环境变量（或 --admin-password-stdin）读取；生产环境绝不要通过命令行参数传递。
export MESHCTL_ADMIN_PASSWORD='choose-a-strong-password'
meshctl bootstrap --apply --config /srv/ownmesh/deployment.toml \
  --state-root /srv/ownmesh --profile single-host --with-egress \
  --admin-password-env MESHCTL_ADMIN_PASSWORD
unset MESHCTL_ADMIN_PASSWORD
```

今天 `--apply` 实际做的事（据 [tools/meshctl/README.md](../../../tools/meshctl/README.md)）：

1. 以尽力而为的模式创建状态树；以 root 在 Linux 上运行还会 chown，并通过 `groupadd` 创建缺失的
   `ownmesh-http`/`ownmesh-egress` 组。
2. 将非敏感配置渲染到 `<state_root>/config`（通过 `config render`）。
3. 生成 `master.key`（32 随机字节，base64url）、`signing/` 下互不相同的 Ed25519 签名种子
   （`host-policy-*`、`password-ticket-*`、`target-authority-*`、`audit-archive-*`），以及
   `<backup_key_dir>`（默认 `/etc/ownmesh`）下的主机侧备份签名密钥及其 `.pub.json`。
4. 将 `ops.token` 只写入不可变根（绝不写入 auth-secrets）、独立的出口服务/指标 token 副本、
   `headscale.api_key`、仅含注释的 `secrets/caddy/acme-dns.env` 占位文件、`admin.verifier`
   （Argon2id PHC），以及可选的 `admin.totp` 与一次性配置 URI。
5. 使用 `--with-egress` 时：额外生成 P-256 自签名 HY2/指标密钥对、SPKI `pins.json`、独立的代理
   统计密钥，以及本地加入 token 文件与集成计划，注明控制数据库 `egress_join_tokens` 表必须记录
   其哈希。

已有密钥绝不被覆盖（幂等；已存在的校验器会被保留并标记）。不打印也不默认任何密码。退出码：
0 成功、1 运行时失败、2 用法/配置错误。

**它目前不做的事：** 不启动服务、不加入覆盖网络、不采纳 Headscale 地址、不注册出口，也不签发
首个设备 bundle。在目标设计中这些是 `bootstrap` 的第 2–8 步（Caddy + Headscale、覆盖加入、
实际地址渲染、控制面、首个 bundle、出口加入/注册、doctor）；在当前骨架中，签发设备 bundle 与
出口编排需要管理 API / `meshctl device` / `meshctl egress join`，尚未实现。在 Windows 或非 root
下，POSIX 模式/chown 是尽力而为，并在 `limitations` 中报告。

## 5. 启动服务栈（目标流程——尚未验证）

生成的 Compose 项目位于 `<state_root>/config/compose/`。目标引导完成本地预备并生成密钥后，
预期命令为：

```sh
# 校验渲染出的项目
docker compose --env-file /srv/ownmesh/config/.env \
  -f /srv/ownmesh/config/compose/compose.single-host.yml config --quiet

# 单主机（出口是可选的 `egress` 配置档案）
docker compose --env-file /srv/ownmesh/config/.env --profile egress \
  -f /srv/ownmesh/config/compose/compose.single-host.yml up -d
```

分离模式：控制节点使用 `compose.split-control.yml`；出口节点加入后使用
`compose.split-egress.yml`。`deploy/README.md` 把这些命令记为"M0.5 集成之后"；本仓库**尚未运行
过它们**。必须先构建镜像（control-plane、含固定版本 DNS 模块的 Caddy、overlay 客户端），而出
口镜像仍是桩。目标设计中，只有在首次引导之后才支持直接 `docker compose up`。绝不要添加
`ports:` 映射、桥接网络、Docker 套接字挂载或 `:latest` 标签。

## 6. 出口（目标流程）

- **单主机：** 出口使用控制节点的单一覆盖身份；启用 `egress` Compose 配置档案。干净的控制节点
  以 `egress.phase=pending` 启动；配置省略出口端点并携带 `egress_available:false`。只有
  `egress-ctl` 用一次性加入 token + 服务 token 完成认证注册（`POST /internal/v1/egress/register`：
  已采纳覆盖地址、指标 SPKI 固定值与证书、指标端口、节点 ID、传输 `both|hy2|socks5`）后，出口
  才变为 `active`，同时递增 `subscription_rev` 并重渲染配置。
- **分离：** 控制节点以 `--profile control` 启动。出口节点按设计使用
  `meshctl bootstrap --profile egress --join <token>`；当前 CLI 骨架的 `bootstrap` 没有 `--join`
  参数，`meshctl egress join` 是占位命令（退出码 4）。
- **目前确实可用的命令：** `meshctl egress join-token` 使用 `ops.token` bearer 调用回环 ops
  监听的 `POST /ops/v1/egress/join-tokens`，并只打印一次一次性 token（按密钥对待）：

  ```sh
  meshctl egress join-token --ops-url http://127.0.0.1:8003 \
    --token-file /srv/ownmesh/secrets/ops.token
  ```

  `meshctl egress register|status` 是占位命令（注册由 `egress-ctl` UID 10003 执行，而不是 CLI）。
  出口节点的 TLS/固定值续期由 `egress-ctl` 负责；`meshctl keys rotate egress-tls` 只写计划并以
  退出码 4 结束。完整目标行为与失败处理：
  [设计 10 §1.4、§4.3](../design/10-deployment-and-operations.md) 与
  [services/egress-agent/README.md](../../../services/egress-agent/README.md)。

## 7. 验证

```sh
meshctl doctor --config /srv/ownmesh/deployment.toml --state-root /srv/ownmesh \
  --security --ops-url http://127.0.0.1:8003 --json
```

`doctor` 在 `RUN`、`CFG`、`SEC`、`TLS`、`NET` 族中执行检查：Python ≥ 3.12、Docker 是否存在
（警告）、严格配置校验、密钥扫描、`ops.token` 不在 auth-secrets 中、token 相互独立、运行时目录
模式（G4-01）、出口固定值到期时间，以及可选的 ops `/healthz` 探测。退出码：0 正常、3 有问题。
它会明确列出**没有**验证的内容：真实监听、DNS、容器与实际运行时集成。真实健康检查
（`/healthz`、就绪、`/readyz`、Headscale `/health`、出口 `/healthz`）是目标设计步骤，需要服务栈
真正运行。

## 干净主机验收清单（目标，C-01）

[设计 10 §2.4](../design/10-deployment-and-operations.md) 定义了干净 Linux 虚拟机在快速开始被
视为已验证之前必须通过的清单：发布密钥指纹与校验和验证；不依赖预置仓库状态的
`config init`/`validate --strict`/`bootstrap`；所有服务使用 host 网络且无桥接、无发布端口；仅回环
的控制监听；Caddy `admin off` 且仅 `h1 h2`；控制面启动前完成控制节点覆盖加入与地址采纳；按服务
的所有权与模式；公开引导查询允许列表与脱敏；首个设备 join → final；主机侧备份与隔离恢复演练；
`meshctl doctor --security`。**本仓库尚未记录任何一行通过**；证据门禁见
[设计 14 §2](../design/14-delivery-roadmap.md)，状态见
[开发里程碑与证据](../development/milestones-and-evidence.md)。
