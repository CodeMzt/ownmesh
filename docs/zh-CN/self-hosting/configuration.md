# 配置

[English](../../self-hosting/configuration.md) · 简体中文

OwnMesh 配置分为三层：运维者的 `deployment.toml`、生成的不含密钥的运行时文件加 `.env`，以及
每台主机的密钥树。本页覆盖前两层以及影响它们的 DNS/TLS 决策；密钥树在此概述，细节见
[设计 10 §2.2 与 §3.2](../design/10-deployment-and-operations.md)。

事实来源：[`deploy/deployment.example.toml`](../../../deploy/deployment.example.toml)、
[`deploy/control.example.toml`](../../../deploy/control.example.toml)、
[`contracts/config/README.md`](../../../contracts/config/README.md) 与
[`tools/meshctl/README.md`](../../../tools/meshctl/README.md)。当前 CLI 是骨架：下文中的命令与
参数确实存在；确切命令表面请查看 `meshctl <command> --help`。

## 文件

| 文件 | 角色 |
|---|---|
| `deployment.toml` | 运维者输入（`schema = 1`），按 `contracts/config/deployment.schema.json` 校验。绝不含密钥 |
| `<state_root>/config/` | `meshctl config render` 或 `meshctl bootstrap --apply` 渲染出的运行时文件 |
| `.env` | 生成且不含密钥的 Compose 插值文件（宿主机上 `0640` root:docker）；手工修改会被发现（`CFG095`）并丢弃 |
| `deploy/images.lock.example.toml` | 含**合成、未解析**摘要的示例镜像锁（`resolved = false`）——在替换为真实发布摘要前一直触发 `CFG092` |
| `deploy/compose/compose.{single-host,split-control,split-egress}.yml` | 生成的 Compose 项目；测试断言其与渲染器一致，因此请修改渲染器而不是 YAML |

## 创建与编辑 `deployment.toml`

```sh
sudo install -d -m 0750 /srv/ownmesh
meshctl config init --out /srv/ownmesh/deployment.toml
```

`config init` 写入带注释的示例（当 `--out` 是已存在目录时写入 `deployment.toml`）。除非指定
`--force`，它拒绝覆盖已存在文件。仓库中的示例使用 `example.test`；请把所有值替换为你自己的。

关键字段（完整 schema 与约束位于 `contracts/config/`）：

| 段 | 字段与约束 |
|---|---|
| `instance` | `domain`（apex；所有主机名必须是严格子域）、`portal_host`（`mesh.<domain>`）、`headscale_host`（`hs.<domain>`）、`admin_host`（`admin.<domain>`）、`internal_host`（`internal.<domain>`）、`egress_host`（`egress.<domain>`）、`timezone`（IANA，默认 `UTC`）、`acme_email` |
| `overlay` | `ipv4_cidr` 为 `100.64.0.0/10` 内的 `/16`–`/24`（默认 `100.64.0.0/16`）；`ipv6_cidr` 为 `fd7a:115c:a1e0::/48` 内的 `/48`–`/64`（默认且必需）；`magic_dns_suffix`（仅 `.internal`，默认 `mesh.internal`）；`derp_region_code` |
| `ports` | `http` 80、`https` 443、`hy2_udp` 443、`stun_udp` 3478（`0` 禁用）、`socks_tcp` 21080、`socks_udp_range` `21100-21199`、`egress_metrics` 9100 |
| `control` | `internal_url`（覆盖网络基址）、`egress_auth_url`（单主机回环 `http://127.0.0.1:8002/internal/v1/egress/auth`；分离模式必须使用 `https://internal.<domain>/internal/v1/egress/auth`）、`audit_retention_days`（默认 180） |
| `egress` | `tls_mode`（默认 `pinned-self-signed`；另一种文档化模式为 `acme`）、`allow_private_targets` **必须为 `false`**（否则拒绝）、`blocked_ports`（默认 `[25, 465, 587]`） |
| `traffic` | `sample_seconds`（默认 2）、`quota_bytes`（`0` 禁用）、`quota_cycle_day` 1–28、`quota_interface`、`collector_stale_after`（≥ 3 × `sample_seconds`，默认 `8s`）、`retention.raw`/`.minute`/`.hour`（`15m`/`25h`/`31d`） |
| `profiles` | `template_dir`（默认 `/etc/ownmesh/profiles`）、`refresh_interval` 15 分钟–24 小时（默认 `1h`） |
| `paths` | `state_root`（默认 `/srv/ownmesh`）、`backup_dir`（不在 `secrets_dir` 内）、`secrets_dir`——绝对路径、本地、无符号链接 |
| `tls` | `provider` 为 `acme`（默认）或 `internal-ca`；`[tls.acme] mode = "wildcard-dns-01"`（唯一支持的 ACME 模式）、`dns_provider`（必须编译进所选 Caddy 镜像；示例使用 `rfc2136`） |
| `features` | `egress`、`embedded_derp`、`clash_subscription` |

校验强制执行的规则：

- 拒绝未知键。已移除的键（`overlay.control_address`、`overlay.egress_address`、`server.bind`、
  `server.internal_bind`、`server.behind_proxy`、`server.trusted_proxies` 以及任何地址预分配键）
  报告 `CFG040`。没有覆盖地址配置键：地址由 Headscale 分配，OwnMesh 采纳。
- 主机名必须是 `instance.domain` 下互不相同的严格子域；四个源必须互不相同；`admin`/`internal`
  名称不得有公网记录（目标设计中由 `doctor` 检查）。
- TOTP **没有配置开关**：只要 auth-secrets 目录中存在 `admin.totp` 就必须使用 TOTP。删除种子
  文件是唯一的关闭方式。
- `egress_auth_url` 必须与配置档案匹配：单主机回环 URL 在分离配置档案中会被拒绝（`CFG034`）；
  分离配置档案要求 `https://internal.<domain>/internal/v1/egress/auth`。

## 校验与渲染

```sh
# 严格校验（schema、语义规则、渲染自检、Compose 不变量）
meshctl config validate --strict --config /srv/ownmesh/deployment.toml --profile single-host

# 渲染不含密钥的运行时文件
meshctl config render --config /srv/ownmesh/deployment.toml \
  --out-dir /srv/ownmesh/config --profile single-host \
  --http-gid <ownmesh-http-gid> --egress-gid <ownmesh-egress-gid> \
  --image-lock /path/to/images.lock.toml
```

`config validate` 检查 schema、未知/已移除键、主机名、覆盖前缀、源、端口、TTL/保留期、路径、
ACME 模式/提供者，并拒绝看起来像密钥的值。`--strict` 还会在内存中渲染，按
`contracts/config/control.schema.json` 校验渲染出的 `control.toml`，自检 Caddy（`admin off`、
`protocols h1 h2`、无 UDP/2019/8003、门户允许列表、`hs` 允许列表、覆盖来源匹配器），检查 Compose
不变量、镜像锁摘要（`sha256:<64hex>`、禁止 `:latest`）以及渲染出的出口计划（UID 拆分
10002/10003、HY2 公网通配 UDP、仅回环统计 21090/21091、ctl 允许列表、防火墙拒绝网段）。Docker
可用时还会运行 `docker compose config --quiet`，否则给出 `CFG090` 警告。`--json` 返回
`{code, path, message, hint, severity}`。

对仓库中的合成示例，严格校验**成功但有四条警告**：`CFG092`（镜像锁摘要是合成且未解析的）、两条
`CFG091`（未提供骨架 GID 21001/21002）以及 `CFG090`（Docker 不可用，跳过 Compose config）。

`config render` 在 `--out-dir` 中写入：`control.toml`、`caddy/caddy.json`、
`headscale/{config.yaml,allowlist.json}`、
`egress/{egress-proxy.toml,egress-ctl.toml,firewall-matrix.json,firewall.nft}`、
`overlay/join.template.json`、`.env`、`deployment.lock.json`、`render-report.json`，以及
`compose/` 下三个 Compose 文件的副本。它绝不生成、读取或嵌入密钥。GID 通过
`deployment.lock.json` 跨渲染保留。手工修改 `.env` 会被标记（`CFG095`）并丢弃。

`meshctl bootstrap --apply` 在生成密钥树后也会把配置渲染到 `<state_root>/config`；见
[安装与首次引导](install-and-bootstrap.md)。

## 镜像与镜像锁

- 部署必须引用已签名发布清单中的镜像摘要；绝不使用 `:latest`。
- `deploy/images.lock.example.toml` 是占位文件，带 `status = "synthetic-example-unresolved"` 与
  `resolved = false`。每次严格校验/渲染都会报 `CFG092`；部署前必须替换为真实发布的镜像锁。
- `.env` 记录镜像引用及非敏感值（配置档案、状态根、主机名、端口、组 GID、部署锁哈希）。绝不包含
  token、密钥、校验器或密码。

## DNS、ACME 与内部 CA

- **公网记录：** `mesh`、`hs`、`egress` 有 `A`/`AAAA`。`admin` 与 `internal` **没有**，只通过
  bundle 与订阅配置中下发的签名覆盖 DNS 规则解析。不要为它们创建公网记录，也不要使用公网通配
  `A`/`AAAA` 记录。
- **默认 TLS（`tls.provider = "acme"`）：** 通过 ACME DNS-01 申请一张通配符 `*.<domain>` 证书，
  覆盖 `mesh`、`hs`、`admin` 与 `internal`；这样仅覆盖网络的名称不会出现在证书透明度日志中。
  `tls.acme.mode = "wildcard-dns-01"` 是唯一支持的模式；不使用 HTTP-01，也不为仅覆盖名称单独
  DNS-01。续期在 Caddy 进程内完成（到期前 30 天开始），无需改配置或 admin API；续期失败时继续
  提供旧证书。
- **DNS 提供者凭据：** `meshctl bootstrap` 写入仅含注释的占位文件
  `secrets/caddy/acme-dns.env`（`20001:20001`）；运维者必须填入提供者变量。渲染出的 Caddy JSON
  目前对 `rfc2136` 提供者字段使用 `{env.*}` 占位，固定版本模块的确切字段名**尚未验证**。DNS
  提供者必须编译进所选 Caddy 镜像（见 `deploy/images/caddy/Dockerfile`）；更换它需要重建镜像。
- **内部 CA（`tls.provider = "internal-ca"`）：** 仅限实验/离线环境。Caddy 内部 CA 为所有名称
  签名；客户端与主机信任 bundle 中以 `control_ca`（base64url DER）下发的 CA。绝不要用于公网部署。
- **Caddy 管理：** Caddy 以 `admin off` 运行；没有 `127.0.0.1:2019` 监听，也没有 admin API。
  配置变更流程为校验 → 原子替换 → 重启（设计中的 `meshctl caddy apply-config`；当前 CLI 骨架
  未实现）。每个 server 都设置 `protocols h1 h2`；HTTP/3 与 QUIC 被禁用，Caddy 绝不打开 UDP 443
  （该套接字属于 `egress-proxy` HY2）。
- **Caddy vhost 路由（目标）：** 公网 `mesh.<domain>` 只提供 `/sub/*`、`/usage/*`、
  `GET /api/v1/well-known/mesh`、精确的 `GET /api/v1/bootstrap/<32 位小写十六进制>` 以及 ACME；
  其他路径全部 404。`hs.<domain>` 只代理渲染出的固定版本 Headscale 允许列表。`admin.<domain>`
  与 `internal.<domain>` 仅允许覆盖来源。

## 出口 TLS 与固定值

- 默认 `egress.tls_mode = "pinned-self-signed"`：HY2 与指标/健康检查使用 P-256 自签名证书
  （365 天），生成到可写 `egress-tls` 目录，并在配置中以 SPKI SHA-256 固定。HY2 密钥对通过组
  `ownmesh-egress` 对 `egress-proxy` 可读（`hy2/` 证书 `0644`、密钥 `0440`）；指标密钥对仅
  `egress-ctl` 可读（`metrics/` 目录 `0700`、密钥 `0400`）。
- 剩余 30 天时同密钥续期保持固定值不变。新密钥通过控制面暂存（`POST /internal/v1/egress/tls`，
  stage/retire），等待传播（至少 `profiles.refresh_interval`，默认 1 小时，或运维者确认），然后
  通过 `control.sock` 重载监听并退役旧固定值。`egress-ctl` 负责该流程；
  `meshctl keys rotate egress-tls` 只写入暂存固定计划并以退出码 4 结束。
- `meshctl bootstrap --with-egress` 生成初始 HY2/指标密钥对、SPKI `pins.json`、独立的代理统计
  密钥，以及本地加入 token 文件与集成计划，注明控制数据库 `egress_join_tokens` 表必须记录其
  哈希。
- 出口证书的 ACME 模式在设计中有描述，但出口模块未实现（`tls_mode = pinned-self-signed`）；
  指标密钥轮换需要用新加入 token 重新完成认证注册。

## 密钥（概述）

| 位置 | 内容 |
|---|---|
| `<state_root>/secrets/`（`0700`，文件 `0400`，按服务分属） | `master.key`、`signing/{host-policy,password-ticket,target-authority,audit-archive}-<kid>.key`、`ops.token`（`10001:10001`；绝不在 auth-secrets 中）、`headscale.api_key`、出口 token 副本（`secrets/control/`、`secrets/egress/`——只有 `egress-ctl` 获得出口副本）、`caddy/acme-dns.env`（`20001:20001`）、`overlay/control_url`（`20003:20003`）、`egress-proxy/stats.secret`（`10002`，`0440`） |
| `<state_root>/volumes/auth-secrets`（`0700`，文件 `0400`，`10001:10001`） | `admin.verifier`（Argon2id PHC）、可选 `admin.totp` |
| `/etc/ownmesh`（仅主机侧） | `backup-signing-<kid>.key` 与 `.pub.json`、`backup-encryption.key`；绝不挂载进容器 |
| `<state_root>/egress-tls` | 出口 P-256 证书/密钥对（仅 `egress-ctl` 可写） |

以 root 在 Linux 上运行 `meshctl bootstrap --apply` 会应用所有权/模式，并可通过 `groupadd` 创建
缺失的 `ownmesh-http`/`ownmesh-egress` 组；已有密钥绝不被覆盖。在 Windows/非 root 运行时，POSIX
模式与 chown 是尽力而为，并会在 `limitations` 中报告。备份加密密钥是主机本地 AES-256-GCM 密钥，
而不是设计示例中的 age 身份；见[备份、恢复与密钥](backup-restore-and-keys.md)。
