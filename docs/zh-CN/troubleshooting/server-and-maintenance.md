# 服务器与维护故障排查

[English](../../troubleshooting/server-and-maintenance.md) · 简体中文

覆盖 host-agent 策略/固定值/lease、Caddy/ACME/TLS、Headscale、Compose/Docker、维护冻结、SQLite、
恢复隔离对账、就绪与容量/时间问题。设计参考：
[设计 10 §5.1–§5.6、§6](../design/10-deployment-and-operations.md)、
[设计 04 §5–§6](../design/04-security-trust-model.md)、
[设计 12 §3.4–§3.5](../design/12-quality-testing-release.md)；验收编号 G2-02、G2-05、G2-08、G3-03、
G3-08、D-01..D-03、C-01。

> **当前状态。** `meshctl` 本地助手是真实实现并有测试；真实 Docker/Compose、Headscale、带固定 DNS
> 模块的 Caddy ACME、跨 UID Linux 运行时，以及针对真实控制 DB/Headscale 的恢复演练**未验证**。
> `meshctl status`、`meshctl caddy apply-config`、`meshctl upgrade`、`meshctl device ...`、
> `meshctl target ...` 等命令在当前 CLI 骨架中不存在（部分为退出码 4 的占位命令）。

## Host-agent 策略拉取失败 / 重启后 SSH 认证被拒

**工作方式：** 代理使用新的 CSPRNG nonce 轮询 `GET https://internal.<origin>/internal/v1/host-policy?nonce=<32
位小写十六进制>`（默认每 15 秒，最长 30 秒）。目标认证要求最右侧转发覆盖来源地址匹配已激活的
`targets` 记录。签名 lease 默认 120 秒（最长 300 秒）；主机用持久化的既有固定密钥验证至少一个签名
（忽略未知见证；重复 `kid`、固定 kid 签名无效、未知字段、无效固定值都失败即关闭）。授权、对端与
lease 只在内存中。任何重启后，必须用持久化固定值验证新的带 nonce lease 才能接受 SSH 认证。

**可能原因**

- 主机无法访问 `internal.<domain>`（覆盖网络断开、签名 DNS 规则缺失、Caddy internal vhost 未代理、
  控制面未运行）或 TLS/CA 不匹配（`control_ca`）。
- 目标设备未 `active`、无有效 `targets` 记录，或其覆盖来源地址不再与目标固定地址匹配（重置/重新
  注册后重新执行）。
- 校验失败：`signature_verification_failed`、`no_pinned_signature`、`key_not_eligible`（固定密钥
  在挂钟时间超出 `[not_before, not_after]`）、`key_resurrected`（已立墓碑的 kid 被重新公布）、重复
  `kid`；`issued_at`/到期时间偏差超过 ±5 分钟；lease/nonce 复用（409）。
- 主机离线超过密钥重叠窗口；或初始化后 `policy-keys.json` 缺失/损坏，代理失败即关闭，绝不回退到
  安装固定值。
- 控制面没有真实 Headscale 适配器，当前代码树也没有打包的代理服务；host-policy 端点仅在 API 层实现
  与测试。

**安全诊断**

1. Host-agent 日志（stderr 或 `audit_file` 上的 JSON 行）：`policy_fetch_failed`、
   `policy_verification_failed`、`auth_failure`、`lease_expired`、`clock_step_detected`、
   `policy_revision_changed`。审计事件携带主体/会话/通道/code/reason，不含密钥。
2. 检查主机上的覆盖连接与 `internal.<domain>` 的 DNS 解析、NTP，以及主机能否到达控制面 internal
   vhost；检查 host-agent 配置（`internal_origin` 必须是 `https`，回环 http 或显式测试标志除外；
   `poll_interval` ≤ 30 秒，`max_policy_ttl` ≤ 300 秒）。
3. 运维者：验证目标有有效 `targets` 记录且来源地址出现在签名清单中；检查控制面
   `/internal/v1/host-policy` 日志，确认重叠期内响应由活动 host-policy 密钥与所有退役密钥多重签名。
   设计中的 `meshctl target list`/`doctor overlay` 在当前 CLI 未实现。
4. 绝不通过启动 shell、重写 `authorized_keys` 或关闭策略检查来绕过；代理按设计不提供 shell/转发/
   direct-tcpip。

**修复**

- 恢复覆盖网络/DNS/NTP/控制面可达性，并重启代理以获取新的带 nonce lease；若主机离线超过重叠期，
  轮换/重新注册密钥。固定状态损坏时重新注册主机（见下一节）。lease 过期关闭通道是按设计的。参考：
  `services/host-agent/README.md` "Policy fetching, verification, and monotonic lease"、G2-04、
  G3-03、设计 10 §5.4。

## `policy-keys.json` 缺失、损坏或需要重新注册

**路径与规则：** Linux `/var/lib/ownmesh/host-agent/policy-keys.json`（文件 `0600`，目录 `0700`）；
Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json`（ACL 仅限服务身份/SYSTEM/管理员）。
内容：schema 版本 1、host-policy 与 password-ticket 密钥的不可变公钥绑定（`kid`、`purpose`、
`public_key`、`not_before`、`not_after`）、`status` `pinned|retired` 与墓碑，以及仅显示的
`last_policy_revision`。不含私钥、授权、对端或 lease 截止时间。写入使用临时文件 + fsync + 原子重命名
（+ 目录 fsync），POSIX 上 `0600`/`0700`。初始固定值只在真正的首次启动（无状态文件且无
`.initialized` 标记）适用；之后的缺失或损坏状态文件失败即关闭，绝不回退到安装固定值。

**症状：** `policy_verification_failed` 伴随 `key_not_eligible`/`no_pinned_signature`/状态损坏错误；
代理无法启动；任何重启后都无法验证 lease。

**安全诊断**

- 运行 `meshctl host-agent verify-pins <path>`（校验结构、公钥编码、时间戳、重复 kid，并禁止密钥/
  授权字段；失败退出码 3）。检查 Linux 文件所有权/模式（`0600`/`0700`，服务账户/root）或 Windows
  ProgramData ACL。将固定密钥对象与 `meshctl keys pins --purpose host-policy|password-ticket` 及
  `keys-manifest.json` 中的活动/退役密钥比较。
- 如无必要不要公开分享整个文件；它只含公钥固定值与墓碑，但仍是主机状态。

**修复**

- 修复所有权/ACL/模式；修复 NTP。若文件确实损坏（不只是权限错误）或密钥丢失，重新注册主机：删除
  损坏状态，用 `meshctl host-agent init-config --config <deployment.toml> --out <config> --pins-out
  <pins>` 生成新的首次启动固定值（拒绝覆盖已有固定值；绝不要手改 `policy-keys.json`），然后注册目标
  （Fresh `enroll-target`）并显式更新授权。绝不强制回退到过时安装固定值，也绝不重新公布已立墓碑的
  kid。参考：`services/host-agent/README.md` "Persisted pin state"、`tools/meshctl` 测试、G3-03。

## Host-agent 重启需要新 lease（预期）/ 通道被拒

- **重启：** 授权、对端与 lease 只在内存中；启动后代理必须先获取新的带 nonce 已校验策略 lease，才能
  接受任何 SSH。这是预期行为而非故障。若策略拉取失败，主机保持不可用直到连通性修复。
- **通道被拒 / `exec_denied` / `forwarding_denied` / `sftp_denied`：** 客户端请求了允许列表之外或缺少
  能力的内容：只存在 `sftp`（只读）、`ownmesh-transfer`、`ownmesh-rfb` 子系统与固定 exec 命令
  `ownmesh-fileop-v1`、`ownmesh-clipboard-v1`、`ownmesh-rotate-v1`；shell、PTY、env、任意 exec、
  X11/代理转发、远程/Unix 转发、`direct-tcpip`、SFTP 写/创建/截断/改名/删除/符号链接/readlink、隐藏
  或内部名称（`.ownmesh-part-*`、`.ownmesh-trash*`）以及原始 VNC 访问都会被拒绝。能力门控：sftp 需要
  文件读或写；传输/文件操作需要 `files=write`；rfb 需要远程 view/control；剪贴板需要控制 + 剪贴板；
  轮换需要控制。检查客户端版本/允许列表与授权；比较 host-agent 固定 exec 字面名称与客户端 crate
  常量（README 注明需要核对）。不要用 shell 测试主机。参考：`services/host-agent/README.md` "SSH
  server and channel policy"、UX-07/UX-08、G2-11/G2-12。

## Caddy 配置、ACME 或 TLS 问题

- **配置变更无效 / admin API 调用失败：** Caddy 以 `admin off` 运行；任何配置档案中都没有
  `127.0.0.1:2019` 监听或 admin 套接字。变更流程为校验 → 原子替换 → 重启（设计中的
  `meshctl caddy apply-config`，当前 CLI 未实现）。`ss -ltnp` 不得显示 2019 监听；每个 server 必须
  声明 `protocols h1 h2`，且 `ss -lunp` 不得显示 Caddy UDP 443（UDP 443 属于 `egress-proxy` HY2）。
  `meshctl config validate --strict` 中的自检覆盖 admin off、协议、无 UDP/2019/8003、门户与 `hs`
  允许列表以及覆盖来源匹配。
- **ACME 通配符签发失败：** DNS API/RFC 2136 拒绝了 `_acme-challenge.<domain>` TXT 记录、zone 错误、
  CAA 拒绝该 CA，或 `secrets/caddy/acme-dns.env` 从未填写（bootstrap 只写入仅注释占位）。检查
  `_acme-challenge.<domain>` TXT、CAA、提供者凭据与 Caddy 日志。渲染出的 Caddy JSON 对 `rfc2136`
  提供者字段使用 `{env.*}` 占位，固定版本模块的确切字段名**未验证**；验证模块以固定版本编译进镜像。
  续期在到期前 30 天开始；失败时继续提供旧证书。`meshctl doctor`（当前 CLI 没有 `tls` 子命令）只检查
  出口固定值到期与基本状态。仅实验/离线环境才切换到 `internal-ca`。不要为仅覆盖名称添加 HTTP-01 或
  单独 DNS-01。
- **TLS 不匹配 / 过期：** vhost 错误、Caddy 卷过期、DNS-01 token 过期，或客户端对覆盖名称走了公网
  DNS。比较实际提供与配置的证书；检查 NTP；重新渲染并重启 Caddy；移除任何公网 `admin`/`internal`
  DNS 记录。客户端不得绕过警告。参考：设计 10 §4.1–§4.2、§5.6，G2-02、G2-05、D-01。
- **门户/vhost 返回了错误内容：** 公开 `mesh.<domain>` 只提供 `/sub/*`、`/usage/*`、
  `GET /api/v1/well-known/mesh`、`GET /api/v1/bootstrap/<32 位小写十六进制>` 与 ACME；`/`、其他
  `/api/*`、格式错误的 bootstrap 路径与 `/healthz` 返回 404。`hs.<domain>` 只提供渲染出的 Headscale
  允许列表，对管理 gRPC/API/指标/调试/swagger/未知路径返回 404。`admin`/`internal` 只在共享 443 监听
  上对覆盖来源提供。引导查询不出现在 admin/internal/回环/出口。

## Headscale 不可达或返回错误

- **可能原因：** Headscale 容器未运行/不健康、`headscale-data` 卷缺失/损坏、回环 `127.0.0.1:8080`
  不可达、`headscale.api_key` 缺失/错误（`0400` `10001:10001`）、`hs.<domain>` 路由允许列表与固定
  Headscale 版本不匹配，或时钟/DB 问题。控制面目前**没有真实 Headscale 适配器**（测试使用
  `FakeHeadscale`）；outbox 节点删除/过期作业不会分发。
- **症状：** `503 headscale_unavailable`、`504 headscale_timeout`、`409 headscale_conflict`，注册/
  撤销保持待处理，join 配置从未采纳地址，`hs` 公开路由失败。
- **安全诊断：** Headscale 日志与回环 `127.0.0.1:8080` 上的 `/health`；控制面日志；验证
  `hs.<domain>` TLS 且仅有固定允许列表；确认 Headscale gRPC `50443` 为运维私有或禁用，绝不被代理；
  验证 `headscale.api_key` 权限。不要把 Headscale 管理 gRPC、`/api/v1`、`/metrics`、`/debug`、
  `/swagger` 暴露到公网。
- **修复：** 启动/修复 Headscale 及其卷，修复 API key 文件，对齐固定 Headscale 版本/允许列表。绝不
  手工配置覆盖地址（Headscale 顺序分配；OwnMesh 采纳）。若报告节点/地址冲突，修复分配前缀/状态并
  重新注册；不要编辑控制 DB。参考：设计 10 §4.1、§4.4、§5.6，G2-05、G2-07。

## Compose / Docker 问题

- **未验证：** 尚未构建任何镜像；Docker 不存在时跳过 `docker compose config --quiet` 并给出
  `CFG090`；出口镜像是桩（入口退出码 70，因为未随仓库提供 Hysteria 2/GOST 二进制）；控制面镜像入口在
  把应用复制/安装进去之前也是桩；Caddy 镜像需要 Docker 与固定 DNS 模块 build-arg；overlay-client 加入
  注入待完成。
- **镜像锁：** `deploy/images.lock.example.toml` 摘要是合成的（`resolved = false`，`CFG092`）；用已
  签名发布锁替换。GID 默认 21001/21002 触发 `CFG091`；请分配真实 `ownmesh-http`/`ownmesh-egress` 组并
  传入/记录 GID。
- **目标设计中的启动失败：** `${MESH_STATE_ROOT}/volumes/*` 与 `${MESH_STATE_ROOT}/egress-tls` 下的
  绑定支撑命名卷必须存在（host-prep 或 bootstrap）；运行时目录必须具有准确属主/模式；Compose 文件由
  `meshctl.compose_render` 生成，不得手改；每个服务使用 `network_mode: host`、无 `ports:`、无桥接网络；
  只读根文件系统；按服务 `user:`。
- **安全诊断：** 重新渲染（`meshctl config render`）、严格校验、在 Docker 主机上运行 Compose
  `config --quiet`、检查容器日志与 `ss -lunpt` 所有权。不要添加发布端口、桥接网络、Docker 套接字挂载、
  `:latest` 或额外 capability。绝不在生产运行抑制校验的配置。参考：
  [deploy/README.md](../../../deploy/README.md)、D-01、C-01、`tools/meshctl/README.md`。

## 维护冻结（`503 maintenance_in_progress`）或备份助手失败

- **备份期间的预期：** 助手用 `secrets/ops.token` 调用回环 `127.0.0.1:8003` 上的
  `POST /ops/v1/maintenance/freeze`；变更返回 `503 maintenance_in_progress` 并带 `Retry-After: 5`；
  读取、健康、出口认证、主机策略与 ops 保持；hub 发布暂停；续期/不匹配返回 409。冻结自动过期
  （TTL 60–600 秒，`backup create` 默认 600），控制面重启时清除并记审计，对匹配的 `freeze_id` 解冻
  幂等。`maintenance_freeze` 是设置名，绝不是 API 错误码。
- **冻结卡住 / 助手失败：** 助手被杀、Headscale 静默/启动失败、未调用解冻、磁盘已满，或助手无法读取
  `ops.token`。症状：变更持续返回 `503 maintenance_in_progress`，Headscale 停在停止状态，部分备份
  文件残留。诊断：助手日志；`settings.maintenance_freeze` 值/到期（只读检查）；Headscale 容器状态；
  `secrets/ops.token` 存在于只读根且为 `0400` `10001:10001`（绝不在 auth-secrets）。修复：重跑
  `meshctl backup create`（幂等），用 `meshctl backup thaw --freeze-id <hex> --state-root <root>` 释放
  旧冻结，确认 Headscale 重启，释放磁盘；失败时助手会删除部分输出。不要手动更新 `maintenance`/
  `settings` 表。参考：设计 10 §5.2、G3-08、`tools/meshctl/README.md`。

## `database is locked` / `database_busy` / `database_full`

- **可能原因：** 长时间备份/冻结、迁移、外部 SQLite 客户端、网络文件系统（不支持 NFS/SMB；状态根必须
  本地）、慢磁盘或磁盘已满。控制面使用 SQLite WAL、`synchronous=FULL`、`foreign_keys=ON`、
  `busy_timeout`、单写入者 `BEGIN IMMEDIATE` 与 `query_only` 读取者；就绪状态对锁/繁忙保持 200，但操作
  返回 `503 database_busy`/`database_full`。
- **安全诊断：** 控制面日志与 `/metrics`（`ownmesh_sqlite_lock_wait_seconds`）；确认本地文件系统；
  检查冻结到期与助手活动；检查磁盘空间。`meshctl doctor --config ... --state-root ...` 检查基本配置/
  状态（不检查 DB 锁）。
- **修复：** 停止外部 SQLite 客户端；让备份完成或用其 id 中止卡住的冻结；把状态移出网络文件系统；
  释放磁盘；绝不向线上 DB 运行 `sqlite3` 写入，也绝不手动删除 WAL 文件。若怀疑损坏，先做/校验备份，再
  走恢复隔离路径。参考：设计 10 §5.6、`test_db.py`。

## 恢复隔离卡住 / `restore --quarantine` 失败

- **恢复后的预期状态：** `restore_state.quarantined=1`（或 `OWNMESH_RESTORE_QUARANTINE=1`）；管理
  API 仅限 `GET /api/v1/restore/status`；变更 `503 restore_quarantined`；门户配置/查询被阻止；出口
  认证被拒绝；主机策略下发短时空授权；`/readyz` `503 not_ready` `mode:"quarantined"`；控制台横幅。
- **对账：** `meshctl restore --quarantine --target-dir <restored-root> --admin-password-env VAR
  [--confirm-node ID ...] [--headscale-url URL]` 轮换密钥（target-authority、host-policy、
  password-ticket、audit-archive、master、出口 token/统计、ops token），替换管理校验器与 TOTP，递增
  `master_key_epoch`，擦除恢复出的已签发 bundle，清除会话/挑战/票据/幂等/设备密钥/token/凭据/加入
  token/主机策略/清单文档，删除目标与目标证书，将未撤销设备重置为 `pending`（撤销保持撤销）并将出口
  重置为 `pending`，对账 Headscale 节点只保留 `--confirm-node` 指定的 ID，只有到这时才解除隔离。失败
  或 Headscale 不可达会保持隔离并退出码 4；续跑标记防止重复轮换/epoch 递增。组合恢复在 token 传播后
  更新出口标记，并明确注明出口 TLS 续期/重新注册需手动。
- **安全诊断：** 检查命令输出/JSON、失败步骤与日志；验证 Headscale 回环 API 与 API key 文件
  （`<control-root>/secrets/headscale.api_key`）；确认 `--headscale-url`（默认
  `http://127.0.0.1:8080`）与 `--confirm-node` ID。分离组合中先完成控制面对账，再手动完成出口步骤。
- **修复：** 修复失败的依赖后重新运行（幂等续跑）。绝不删除标记、清除隔离标志或手动编辑 DB 行。解除
  隔离后：用新 bundle 重新注册每台设备与主机，重新注册出口，验证审计链与已撤销主体，并确认恢复出的
  引导查询返回统一 404。参考：[备份与恢复](../self-hosting/backup-restore-and-keys.md)、
  `tools/meshctl` 测试、设计 10 §5.2、D-11/D-12/D-13/D-38/D-39。

## 就绪失败、磁盘压力、时钟或证书到期

- **`not_ready`（503）：** `/readyz` 只报告进程可服务性（配置已加载、DB 可打开/可写、模式为最新、
  写入者存活、签名密钥已加载）；依赖不可用（Headscale、出口 pending/active/degraded、流量采集器）报告在
  `dependencies` 下，绝不改变状态。若 `/readyz` 为 503，检查配置加载错误、DB 路径/权限/剩余空间、
  Alembic 模式是否为最新，以及签名密钥文件（`secrets/signing/*`、`master.key`、`0400`
  `10001:10001`）；查看控制面启动日志。
- **磁盘压力：** 空闲 < 15% 或预计 7 天内写满时告警。清理镜像/日志，把备份移到主机之外，检查保留期；
  状态根增长主要来自 SQLite、流量桶、审计、日志与镜像。
- **证书到期：** 通过 Caddy 续期（DNS-01 凭据/CAA/TXT）；出口证书在到期前由 `egress-ctl` 续期（同密钥
  保持固定值）；剩余不足 14 天属于告警条件。`meshctl doctor` 只检查出口固定值到期。
- **时钟偏差：** 所有主机使用 NTP：TOTP ±1 步（30 秒）、host-policy `issued_at`/到期 ±5 分钟、主机
  lease 使用单调时钟并在倒退/跳变异常时关闭；升级预检要求偏差 < 2 秒。在排查其他认证/策略错误前先修复
  NTP。
- **日志/指标/告警：** 结构化 JSON 且已脱敏；审计为哈希链，只有已签名归档存在时才清理（导出工具未
  实现）；Prometheus 告警规则（`deploy/alerts/ownmesh.rules.yml`）本仓库未包含；产品没有主动外呼通知
  或遥测。参考：设计 10 §5.5–§5.6、§6。
