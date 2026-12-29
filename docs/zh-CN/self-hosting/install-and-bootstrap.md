# 安装与首次引导

[单机部署](../../../deploy/SERVER.md) · [接入电脑和手机](../user-guide/connect-devices.md)

[English](../../self-hosting/install-and-bootstrap.md) · 简体中文

本页用今天实际存在的命令，从空的 Linux 主机走到准备好的状态树，然后描述
[设计 10 §2.4](../design/10-deployment-and-operations.md) 中尚未完整实现的目标启动流程。

> **开发中。** `meshctl bootstrap --apply` 只准备本地状态和配置。首台设备签发可用，安装版入网仍待[验收](../development/milestones-and-evidence.md)。

## 0. 获取 `meshctl`

尚无签名正式版（见[安装与验证](../user-guide/install-and-verify.md)）。目前请用 Python 3.12 从
仓库运行 `meshctl`：

```sh
py -3.12 -m venv .venv                                   # Windows；Linux: python3 -m venv .venv
.venv/bin/python -m pip install -r tools/meshctl/requirements.txt
PYTHONPATH=tools/meshctl .venv/bin/python -m meshctl --help
# 或安装控制台脚本：.venv/bin/pip install -e tools/meshctl
```

Windows 命令见 [meshctl](../../../tools/meshctl/README.md)。正式发布后按[发布清单](../../reviews/release-readiness-v1.0.md)核对可信公钥指纹、签名清单和文件摘要。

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
# 在状态树之外的私有目录操作，先放入同一构建的 images.lock.toml。
meshctl config init --out ./deployment.toml
# 编辑 instance.domain、主机名、acme_email、覆盖 CIDR、路径、tls、features、traffic...
meshctl config validate --strict --config ./deployment.toml --image-lock ./images.lock.toml --profile single-host
```

正式渲染或引导前，请使用带发布摘要固定的真实镜像锁替换 `deploy/images.lock.example.toml`。
每个字段与约束见[配置](configuration.md)。

## 3. 首次引导演练（建议先做）

`bootstrap` **默认是 dry-run**。它打印计划并不写入任何内容：

```sh
meshctl bootstrap --config ./deployment.toml --image-lock ./images.lock.toml \
  --state-root /srv/ownmesh --profile single-host --with-egress --json
```

审阅计划。若希望引导生成 TOTP 种子并打印一次性 `otpauth://` 配置 URI，可加 `--with-totp`。

## 4. 应用首次引导

```sh
# 密码从环境变量（或 --admin-password-stdin）读取；生产环境绝不要通过命令行参数传递。
read -rs -p "Admin password: " MESHCTL_ADMIN_PASSWORD && echo
export MESHCTL_ADMIN_PASSWORD
meshctl bootstrap --apply --config ./deployment.toml --image-lock ./images.lock.toml \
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

**执行边界。** 启动服务、加入覆盖网络、采纳地址、注册出口与首包交付需要额外步骤。`first-boot` 与 `egress join` 见 [meshctl 文档](../../../tools/meshctl/README.md)。首台设备引导还没有通过安装版验收。

## 5. 启动服务栈

控制主机完成密钥、DNS 和镜像准备后，先用下面的命令检查计划，再执行。分离部署在两条命令中都加 `--profile control`。旧版 Caddy 镜像不含控制台，须同步更新镜像和渲染配置。

```sh
# 使用 ACME 时先导入 DNS 凭据。手工安装须预先拉取固定摘要的镜像。
meshctl secret set acme-dns --state-root /srv/ownmesh --stdin < /root/ownmesh-dns.env
meshctl first-boot --config /srv/ownmesh/config/deployment.toml
meshctl first-boot --config /srv/ownmesh/config/deployment.toml --apply
```

首次部署给控制面签发的 Headscale 管理凭据有效期为 90 天，沿用 [Headscale 的常规期限](https://headscale.net/stable/ref/remote-cli/)。记录签发日期，在到期前安排维护。现有有效凭据保留原到期日。首台设备的短期入网授权独立计时。

分离模式使用 `compose.split-control.yml` 和 `compose.split-egress.yml`。单机与隔离分离部署均有[阶段验证](../../reviews/m0.5-evidence-index.md)。完成引导并准备镜像后才直接启动 Compose。不要添加端口映射、桥接网络、Docker 套接字挂载或浮动标签。

### 交付首台设备的引导包

在控制机上使用同一版本的 `meshctl` 和控制面。确认 `dev_control` 已采纳地址。准备好接收设备后再签发，分离部署加 `--profile control`。

```sh
meshctl device add --config /srv/ownmesh/config/deployment.toml \
  --name work-pc --platform windows --bundle-out /root/first.json
```

输出文件包含凭据，须经私密通道传递并单独比对指纹，导入后删除。不要发送到聊天、邮件或日志。文件必须是新文件。尚未使用的有效引导包可用相同名称和平台重新取回，换一个输出文件即可。有效期为 15 分钟。若已使用，先检查加入状态，避免重复注册。

客户端消费首包后，控制面自动核对 Headscale 的设备归属、预授权标识和地址。收到 `final` 后再从覆盖网络打开管理网址，用管理员密码和已启用的验证码登录。其余设备从控制台添加。生成文件并不代表桌面安装版已经能导入和接管网络。

## 6. 出口（目标流程）

- **单主机：** 出口使用控制节点的单一覆盖身份；启用 `egress` Compose 配置档案。干净的控制节点
  以 `egress.phase=pending` 启动；配置省略出口端点并携带 `egress_available:false`。只有
  `egress-ctl` 用一次性加入 token + 服务 token 完成认证注册（`POST /internal/v1/egress/register`：
  已采纳覆盖地址、指标 SPKI 固定值与证书、指标端口、节点 ID、传输 `both|hy2|socks5`）后，出口
  才变为 `active`，同时递增 `subscription_rev` 并重渲染配置。
- **分离：** 在控制节点用 `meshctl egress join-token --bundle-dir <dir>` 生成私有加入包。在出口节点执行 `meshctl egress join --bundle-dir <dir>`，控制节点确认地址和身份后，出口节点使用 `--identity-file` 完成加入。完整参数见 [meshctl](../../../tools/meshctl/README.md)。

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
meshctl doctor --config /srv/ownmesh/config/deployment.toml --state-root /srv/ownmesh \
  --security --ops-url http://127.0.0.1:8003 --json
```

`doctor` 检查运行环境、配置、文件权限、凭据与出口证书。指定 `--ops-url` 时会先检查 `/healthz`，再从 `/readyz` 读取运行中控制面的依赖状态。进程存活时，Headscale 也可能已经拒绝访问。`NET004` 会指出这类故障，详见[恢复服务凭据](../troubleshooting/server-and-maintenance.md#headscale-服务凭据)。有失败项时退出码为 3。只有警告时仍返回 0，请检查报告中的警告。还需单独验证公网监听、DNS 和设备入网。

## 干净主机验收清单（目标，C-01）

[设计 10 §2.4](../design/10-deployment-and-operations.md) 定义了干净 Linux 虚拟机在快速开始被
视为已验证之前必须通过的清单：发布密钥指纹与校验和验证；不依赖预置仓库状态的
`config init`/`validate --strict`/`bootstrap`；所有服务使用 host 网络且无桥接、无发布端口；仅回环
的控制监听；Caddy `admin off` 且仅 `h1 h2`；控制面启动前完成控制节点覆盖加入与地址采纳；按服务
的所有权与模式；公开引导查询允许列表与脱敏；首个设备 join → final；主机侧备份与隔离恢复演练；
`meshctl doctor --security`。已完成的阶段验证见[证据索引](../../reviews/m0.5-evidence-index.md)。安装版端到端进度见[产品验收表](../../reviews/release-readiness-v1.0.md)。
