# 运维

[English](../../self-hosting/operations.md) · 简体中文

本页覆盖日常运维：健康与日志、维护冻结、升级与回滚、带重叠期的密钥轮换、设备/主机生命周期手册，
以及安全检查清单。目标行为见[设计 10 §5–§6](../design/10-deployment-and-operations.md)；当前
`meshctl` 子集见 [tools/meshctl/README.md](../../../tools/meshctl/README.md)。

> 按[当前 CLI 命令表](../../../tools/meshctl/README.md)和本机 `meshctl --help` 操作。首台设备用 `meshctl device add`，后续设备在管理台添加和授权。

## 健康、日志与指标

| 检查 | 目标 | 今天 |
|---|---|---|
| 存活 | 回环 `127.0.0.1:8003` 上的 `GET /healthz` | 检查控制面进程存活 |
| 就绪 | `127.0.0.1:8003` 上的 `GET /readyz`；只有进程可服务性（配置、DB 可写、模式为最新、写入者存活、签名密钥已加载）才导致 503。Headscale/出口/流量依赖只报告，绝不改变状态 | 控制面已实现；恢复隔离期间返回 `503 not_ready` 且 `mode:"quarantined"` |
| 控制面指标 | 回环 `127.0.0.1:8003` 上的 `GET /metrics` | 已实现；绝不经 Caddy 暴露 |
| 出口健康/指标/流量 | `egress-ctl` 在已采纳覆盖地址的 `:9100/tcp` HTTPS（`/healthz`、`/metrics`、`/traffic`；Bearer 指标 token，P-256 固定） | 检查控制面采集状态和最近样本。无可用数据时 `/usage` 可返回 503 |
| Headscale 健康 | 回环 `127.0.0.1:8080/health` | 在控制节点本地检查 |
| Caddy 健康 | 从对应网络检查 HTTPS 虚拟主机 | 不开启管理 API |
| 本地环境检查 | `meshctl doctor [--security] [--ops-url URL]` | 已实现（`RUN`、`CFG`、`SEC`、`TLS`、`NET` 码；有问题退出码 3） |

日志为结构化 JSON，对 token、cookie、密码、订阅 URL 与消息体脱敏。审计事件是 SQLite 中的哈希链，
按 `control.audit_retention_days` 保留（默认 180 天）；清理前必须先有已签名归档（导出工具未实现）。
Caddy 与应用访问日志会脱敏 `/sub/<token>`、`/usage/<token>`、`/api/v1/bootstrap/<id>`；admin 与
internal 路由不记录查询串。设计引用的 `deploy/alerts/ownmesh.rules.yml` 在本仓库中**不存在**；
请自备 Prometheus/Alertmanager 或可用性监控。1.x 产品不发送主动外呼通知，也不收集遥测。

## 维护冻结与备份

备份助手在不停止服务的情况下暂停变更：

- 回环 `127.0.0.1:8003` 上的 `POST /ops/v1/maintenance/freeze` 与
  `POST /ops/v1/maintenance/thaw` 需要来自 `<state_root>/secrets/ops.token` 的 bearer token
  （`0400`、`10001:10001`、不可变根；绝不在 auth-secrets 中）。
- 冻结期间变更返回 `503 maintenance_in_progress`（唯一维护错误码）并带 `Retry-After`；读取、健康、
  出口认证、主机策略与 ops 保持可用。冻结带 `freeze_id` 与 `expires_at`（TTL 60–600 秒；
  `backup create` 默认 600 秒），会自动过期，控制面重启时清除并记审计事件。对匹配的 `freeze_id`，
  解冻是幂等的。
- 助手获取独占备份锁，并在 `finally` 中总是解冻；失败运行会删除部分输出并释放锁。
- 冻结卡住的恢复（运维者）：

```sh
# 释放确切的 freeze id（若已清除则幂等）
meshctl backup thaw --freeze-id <hex> --state-root /srv/ownmesh
```

创建备份与 `meshctl backup create --freeze-ttl 60..600` 见
[备份、恢复与密钥](backup-restore-and-keys.md)。

## 升级与回滚（目标设计；未实现）

`meshctl upgrade check|apply|status|rollback` 属于设计 10 §5.1，当前 CLI **没有** 这些命令。
发布件出现后的目标流程：

1. 用固定的发布密钥验证已签名发布清单，预检空闲磁盘（至少为当前数据量的三倍），检查 NTP 偏差
   （< 2 秒），并用 `meshctl backup create` 做升级前备份。
2. 按摘要拉取镜像，运行一次只向前扩展的迁移作业（幂等），然后按顺序重建：Headscale、控制面、
   `egress-ctl`/`egress-proxy`、Caddy（校验配置 → 原子替换 → 重启；没有 admin API）。
3. 运行 `doctor` 与快速验证；记录升级。
4. 自动回滚只限于迁移提交之前的失败。迁移提交后回滚会恢复升级前备份与旧摘要，并在磁盘上的模式
   比目标二进制更新时拒绝执行。
5. **任何恢复（包括升级回滚）都会进入隔离**，必须完成完整的 `meshctl restore --quarantine` 对账
   才能对外服务。不存在静默恢复路径。绝不手动降级二进制或编辑模式。

在发布工具落地前，不要把手工重启容器当作受支持的升级路径；镜像锁摘要是合成的，镜像也尚未构建。

## 带重叠期的密钥轮换

```sh
meshctl keys status --state-root /srv/ownmesh --backup-key-dir /etc/ownmesh
meshctl keys rotate <purpose> [--overlap 7d] [--plan-only] [--promote] --state-root /srv/ownmesh --backup-key-dir /etc/ownmesh
meshctl keys pins --purpose host-policy --state-root /srv/ownmesh
meshctl keys pins --purpose password-ticket --state-root /srv/ownmesh
```

用途（purpose）：`host-policy`、`password-ticket`、`target-authority`、`audit-archive`、
`backup-signing`、`instance-master`、`egress-tls`。助手实际做的事：

- **签名用途：** 写入新密钥文件并更新 `keys-manifest.json`；旧密钥变为 `retiring` 并带
  `overlap_until`。对于 `target-authority`，新密钥仅为 `next`，旧密钥保持 `active` 直到晋升/重新
  签发。轮换计划（`secrets/rotation-plans/rotation-*.json`）记录剩余的控制面 DB 与公告步骤，
  `status: awaiting_control_plane_integration`。**它绝不编辑 `control.db`。** 控制面
  `signing_keys` 公告与轮换后的多重签名尚未实现；这是明确的骨架限制。
- **`instance-master`：** 写入 `master.key.new` 与计划（epoch 提升与 bundle 擦除的 SQL）。只有显式
  `--promote` 才替换文件并归档旧密钥；DB epoch 事务不由助手执行。
- **`egress-tls`：** 助手**不**执行轮换。它写入暂存固定计划并以退出码 4 结束；实际续期/密钥变更
  由 `egress-ctl` 负责（暂存固定值 → 传播等待 → 原子替换 → 经 `control.sock` 重载 → 退役旧值）。
- 退出码：0 成功、2 配置/用法错误、4 需要人工跟进（`egress-tls`）。
- `keys status` 从私钥种子重新计算公钥/指纹，校验 `master.key` 与 token 文件，与
  `keys-manifest.json` 比较，并报告缺失/不匹配/权限过宽的密钥（有问题退出码 3）。绝不打印私有
  材料。
- 主机上的**新** `host-policy` / `password-ticket` 公钥通过已签名主机策略公告数组分发；主机先用
  持久化的既有固定密钥验证至少一个签名，原子地把新绑定/墓碑写入 `policy-keys.json` 后再应用，
  绝不回退到过时的安装固定值。离线超过重叠期的主机需要重新注册。`verify-pins` 只校验安装导出材料。运行态的 `policy-keys.json` 由代理独占维护。

- `keys rotate` 不打印也不复制密钥；已有密钥不被覆盖。

设计 10 §5.3 的重叠期要求（目标；控制面动作待实现）：

| 材料 | 影响 | 频率 |
|---|---|---|
| 实例主密钥 | 出口凭据与新 `bundle_key_epoch` 使用新 HKDF epoch；旧 epoch 的所有未决密封 bundle 被取代/擦除；订阅必须刷新；旧 epoch 立即被拒绝 | 12 个月或怀疑泄露时 |
| 管理密码 / TOTP | 原子写入 auth-secrets；修改密码撤销密码登录会话并保留可信设备；轮换 TOTP 立即使旧种子失效（管理 CLI 尚未实现；使用控制面运维命令 `ownmesh-control` 或设计流程） | 12 个月 / 怀疑泄露时 |
| Host-policy 密钥 | 重叠期内 host-policy 响应由活动密钥与所有退役密钥签名；主机学习并持久化新密钥；重叠期后只有活动密钥签名；离线超过重叠期的主机需重新注册 | 12 个月或泄露时 |
| Password-ticket 密钥 | 同样的多重签名/公告重叠，包含在 host-policy 响应中；票据 120 秒内过期；忽略未知见证签名 | 12 个月或泄露时 |
| Target authority | 清单信封在 30 天内由旧+新密钥双签；退役旧密钥前用新签发机构重新签发所有活动目标证书（更高 `revision`、新 `certificate_id`）；旧密钥保持仅验证直到其证书过期（最长 180 天）。重叠期内无需重新导入 bundle | 24 个月或立即（泄露时） |
| 备份签名密钥 | 新密钥位于 `/etc/ownmesh/backup-signing-<kid>.key`；新清单用新 `kid`；旧公钥继续离线固定 | 12 个月或泄露时 |
| 审计归档密钥 | 清理前签名归档；旧公钥继续固定以验证已有归档 | 12 个月或泄露时 |
| 出口 TLS 密钥 | 通过控制面暂存 SPKI 固定值，等待 ≥ `profiles.refresh_interval` 或运维者确认，原子替换并经由 `control.sock` 重载代理，然后退役旧固定值；失败时旧密钥对保持活动 | 12 个月或怀疑泄露时 |
| 出口服务 token | 重叠期内控制面同时接受旧+新 token；只写入控制面验证副本与 `egress-ctl` 持有副本；`egress-proxy` 从不持有 token。轮换命令尚未实现（`meshctl egress rotate-token` 仅见于设计） | 6 个月或人员变动时 |

每次轮换必须有审计，旧私有材料只能在重叠期结束且有一次已验证备份后销毁。

## 设备撤销与 host-agent 生命周期手册

### 配置受管主机

主机需要本实例的**系统组网地址**。已有地址可跳过入网。主机程序无法监听仅在应用内可用的地址，详见[首次使用](../user-guide/first-run.md)。

优先用管理台的**设备 → 开启远程访问**。选好平台和共享目录，下载 `host-agent.json`，按[主机包安装指南](../../../services/host-agent/INSTALL.md)安装，再回向导第二步核对本机生成的指纹。向导会请求控制节点的组网地址（`internal_address`）供主机程序使用。

**命令行备选。** `meshctl` 只写入 `internal_origin`，不附带 `internal_address`。主机须能通过内部 DNS 将该域名解析到控制节点的组网地址。桌面入网使用 `--accept-dns=false`。在控制主机上填入管理台中的设备 ID、固定名称与已采纳的系统组网地址。Windows 使用 `--platform windows` 和 Windows 绝对路径。

```sh
meshctl host-agent init-config --config /srv/ownmesh/config/deployment.toml \
  --target-id "$DEVICE_ID" --target-name "$DEVICE_NAME" --listen-address "$OVERLAY_IP" \
  --platform linux --files-root /srv/ownmesh-share --out host-agent.json
```

私下传送配置并按上述指南安装。配置内含首次启动用的 `initial_pins`，使用组网端口 22380 和回环 VNC 端口 5900。Linux 安装后可运行
`/usr/local/bin/ownmesh-host-agent -config /etc/ownmesh/host-agent.json -check-config`。
这只检查本地配置。核对指纹后用桌面用户启动主机程序，确认首次启动和重启后都出现 `policy_applied`。

### 撤销设备

在控制台操作。敏感操作要求 **Fresh** 会话，收到 `403 fresh_login_required` 后重新验证。

1. 在审计日志中确认设备身份与原因。
2. **撤销**设备（输入精确名称确认）。单个事务会禁用设备、删除会话与可信密钥、撤销 token 与目标
   证书、递增凭据 epoch 使派生出口凭据失效，并排入 Headscale 节点删除、出口踢除、证书撤销与主机
   策略撤销。覆盖清理会幂等重试；若 Headscale 不可达，撤销保持待处理，必须持续复查直到解决。
3. 受管主机：策略修订变化或已签名空授权策略会在下一次 host-policy 响应中移除授权；代理立即关闭
   受影响通道，最迟在 lease 过期时关闭（≤ 300 秒，默认 120 秒）。怀疑泄露时轮换 VNC 密码并重新
   签发目标证书。没有需要重写的 `authorized_keys`。
4. 出口：epoch 递增后新认证会失败；终止该设备的活动代理会话（若无法按设备终止，则重启出口监听）。
5. 确认设备显示为 `revoked`、会话已清除、主机会话最迟在 lease 过期时关闭。
6. 怀疑泄露时还要轮换实例主密钥、管理密码、host-policy 密钥与 target authority，并检查受管主机
   是否存在持久化。通过 [`SECURITY.md`](../../../SECURITY.md) 的私密渠道报告。

禁用 / 启用 / 重置注册的处置：

- `proxy_only` 或节点有效的覆盖设备：**启用** → active → 创建重新授权 bundle（轮换 token），让
  客户端恢复。
- 节点缺失/无效的禁用覆盖设备：启用返回 `409 device_state_invalid` 且 `recovery:"reset-enrollment"`
  → **重置注册**（Fresh）→ 同设备/名称进入 `pending` → **注册** 获得新的一次性 bundle。绝不要在
  禁用状态下注册；绝不重置 `revoked` 设备（终态）。
- 中断的重置或撤销会排入后台队列。控制面会重试 Headscale 清理，出口会话终止情况需单独核对。不要手工编辑数据库。

Host-agent 生命周期说明：

- 重启后手动运行包内的主机程序。升级时保留主机私有状态目录。更换密钥前，须在主机上独立核对新的 `SHA256:...` 指纹。
- 代理重启后，必须用持久化固定值验证新的带 nonce 主机策略 lease，才能接受 SSH；授权与 lease 只在
  内存中。
- 首次启动后 `policy-keys.json` 损坏或缺失会失败即关闭，需要重新注册主机；绝不手动编辑固定值。

## 安全检查清单

在实例暴露前以及每次升级后使用。设计参考：
[设计 10 §4.5–§4.6、§6](../design/10-deployment-and-operations.md)。

- [ ] `admin.<domain>` 与 `internal.<domain>` 没有公网 DNS；公网名称仅 `mesh`、`hs`、`egress`；
      无通配符公网 `A`/`AAAA`；`egress.<domain>` 匹配 HY2 证书 SAN。
- [ ] 公网入站端口只有 `80/tcp`、`443/tcp`、`443/udp`（启用出口时）与可选 `3478/udp`。云厂商
      防火墙丢弃其他所有端口，包括 `8002`、`8003`、`8080`、`50443`、`2019`、`9100`、`21090`、
      `21091`、`5900`。
- [ ] `127.0.0.1:8002`、`8003`、`8080` 仅监听回环；`50443` 禁用或运维私有；不存在
      `127.0.0.1:2019` Caddy admin 监听。
- [ ] Caddy 每个 server 设置 `protocols h1 h2`，无 HTTP/3/QUIC，不打开 UDP 443 套接字（用
      `ss -lunp` 确认）；UDP 443 只由 `egress-proxy` 拥有。
- [ ] 所有服务使用 `network_mode: host`；无 Compose `ports:`、无桥接网络、无 Docker 套接字挂载、
      无 `:latest` 镜像；镜像摘要来自已签名发布。
- [ ] 按服务的 UID/GID 与挂载符合矩阵：控制面 `10001`、Caddy `20001` + `ownmesh-http`、Headscale
      `20002`、`egress-proxy` `10002`、`egress-ctl` `10003`、overlay 客户端 `20003`；只读根文件
      系统；`cap_drop: [ALL]`；只保留必要 capability。
- [ ] 密钥模式/所有权成立：不可变根 `0700`/`0400` 且归属使用者；`ops.token` 为 `0400`
      `10001:10001` 位于密钥根且**不在** auth-secrets 中；auth-secrets 卷 `10001:10001`
      `0700`/`0400`；`egress-proxy` 不挂载 token 或可写状态；备份密钥仅在主机侧 `/etc/ownmesh`。
- [ ] 运行时目录：`/run/ownmesh/control` `0750` `10001:ownmesh-http`；`/run/ownmesh/egress` `0750`
      `10003:ownmesh-egress`；`/run/ownmesh/egress/proxy` `0750` `10002:ownmesh-egress`；套接字
      `0660` 且有对端 UID 检查（ctl 只接受 10002；proxy 只接受 10003）。
- [ ] 按 UID 10002/10003 的出口防火墙规则已安装并符合矩阵；`egress-proxy` 没有回环/私有/覆盖
      网络/元数据例外；`allow_private_targets` 为 `false`；除非有意修改，被阻止的 SMTP 端口保持
      `[25, 465, 587]`。
- [ ] Caddy DNS 凭据（`secrets/caddy/acme-dns.env`）已填写且仅 Caddy 可读（`20001:20001`、
      `0400`）；Caddy 镜像包含固定版本 DNS 提供者模块。
- [ ] TLS 证书剩余超过 14 天；ACME 续期正常；HY2/指标固定值与已安装 `egress-tls` 密钥对一致；
      `meshctl doctor --security` 通过。
- [ ] 主机 SSH 仅密钥登录、禁用密码/root 登录、限制来源；NTP 健康（TOTP ±30 秒、主机策略
      ±5 分钟、升级预检 < 2 秒）。
- [ ] 备份存在、可在不解密的情况下校验、复制到主机之外，加密密钥离线保存；已完成一次恢复到隔离
      并对账的演练。
- [ ] `meshctl doctor`、`meshctl keys status`、控制台安全页（登录会话、可信设备、权限）与审计
      复查没有异常；没有设备停留在节点无效的 `disabled` 状态却无重置/注册计划。
- [ ] 没有任何"修复"是通过关闭 TLS 校验、固定值验证、引导指纹确认或主机 RFB/策略守卫完成的。
