# 备份、恢复与密钥

[English](../../self-hosting/backup-restore-and-keys.md) · 简体中文

本页涵盖主机侧备份助手、加密备份格式、校验、隔离恢复、离线对账以及密钥助手。规范设计：
[设计 10 §5.2–§5.3](../design/10-deployment-and-operations.md)。已实现的命令与参数见
[`tools/meshctl/README.md`](../../../tools/meshctl/README.md) 与 `meshctl backup --help`；本页与
这些命令保持一致。

> **状态与有意的偏差。** 助手已实现，并针对伪 HTTP/SQLite/Headscale 测试夹具测试，**没有**针对
> 真实控制面数据库、真实 Headscale 或运行中的 Compose 栈测试。设计示例使用带离线身份的 age；
> 本 M0.5 助手改用主机本地 **AES-256-GCM** 密钥文件（`backup-encryption.key`）。丢失该密钥会使
> 备份无法恢复，任何同时持有服务器与该密钥的人都能解密备份；请立即离线复制密钥。替换为 age 是
> M2 之前计划中的生产步骤。`backup verify` 从不需要加密密钥。

## 主机上的密钥

- **备份加密密钥：** `meshctl backup init-key --backup-key-dir /etc/ownmesh` 在缺失时创建
  `backup-encryption.key`（32 随机字节，43 字符 base64url，`0400`）。请离线复制到另一位置；绝不
  挂载进容器。
- **备份签名密钥：** 由 `meshctl bootstrap --apply` 生成，位于
  `/etc/ownmesh/backup-signing-<kid>.key`（`0400`），并带 `.pub.json` 固定值。它只在主机侧（绝不
  进入控制面 API，绝不在 `secrets_dir` 中）。新清单用活动 `kid` 签名；已有归档继续离线固定旧公钥。
- **`ops.token`：** `<state_root>/secrets/ops.token`（`0400`、`10001:10001`、不可变密钥根，绝不
  在 auth-secrets 中）。助手读取它来调用回环 ops API。需要时用 `--ops-token-file` 覆盖路径；绝不
  把它移入 auth-secrets。

## 创建备份

```sh
# 单主机（冻结 → 快照 → 解冻 → 加密 → 哈希 → 签名）
meshctl backup create --state-root /srv/ownmesh --node single-host \
  --backup-dir /srv/ownmesh/backups \
  --headscale-quiesce-cmd 'docker compose -f /srv/ownmesh/config/compose/compose.single-host.yml stop headscale' \
  --headscale-start-cmd 'docker compose -f /srv/ownmesh/config/compose/compose.single-host.yml start headscale'
```

行为（据 README；参数来自 `--help`）：

1. 获取独占备份锁（并发备份会快速失败）。
2. 读取 ops token，并用 `--freeze-ttl` 60–600 秒（默认 600）调用 `--ops-url`（默认
   `http://127.0.0.1:8003`）上的 `POST /ops/v1/maintenance/freeze`。API 记录
   `settings.maintenance_freeze` 并返回 `inventory_rev`、高水位与到期时间；变更返回
   `503 maintenance_in_progress`。
3. 在静默钩子之后用 SQLite 在线备份 API 快照 `control.db`。Headscale DB 通过运维者提供的
   `--headscale-quiesce-cmd` / `--headscale-start-cmd` 钩子快照，或在线快照并给出警告；
   `--skip-headscale` 可跳过。
4. 复制 `secrets/`、`config/`、`auth-secrets/`、`egress-tls/`、`egress-state/` 目录树（拒绝符号
   链接）。
5. 在 `finally` 中解冻。失败时删除部分输出、释放锁并解冻。
6. 先加密再哈希，写出 `backup-<id>-<node>.tar.gz.enc`（`0600`）、分离清单以及清单的 Ed25519
   签名。默认输出目录为 `<state-root>/backups`（`--backup-dir`）。

分离配置档案：两个节点使用**同一个** `--backup-id` 各做一次备份，出口节点跳过冻结（`--node
egress` 的必需默认行为）：

```sh
# 控制节点
meshctl backup create --state-root /srv/ownmesh --node control --backup-id <32-hex>
# 出口节点（不冻结；相同 backup id）
meshctl backup create --state-root /srv/ownmesh --node egress --backup-id <32-hex> --skip-freeze
```

### 归档格式 v1 与清单

```text
密文文件   : "OMBK1\0" || nonce(12) || AES-256-GCM(key, plaintext=tar.gz, aad)
aad        : UTF8("OwnMesh backup v1\n" + backup_id + "\n" + node)
key        : 32 字节，来自 <backup-key-dir>/backup-encryption.key
明文 tar   : metadata.json、control-data/control.db、headscale/state.sqlite、
             secrets/…、auth-secrets/…、config/…、egress-tls/…、egress-state/…
```

分离清单记录 `backup_id`、`node`、`created_at`、`format_version`、`schema_version`、
`inventory_rev`、主体与目标的高水位映射、Headscale 快照元数据、逻辑输入哈希、密文产物的名称/
大小/SHA-256、`crypto: "aes-256-gcm-v1"`、助手版本与签名 `kid`。密钥只列名称与大小；清单中不
出现密钥值或主机密钥路径。分离签名为 JSON 对象，含 `kid`、`algorithm:"ed25519"`、
`canonical_json:"rfc8785-style-v1"` 以及对清单规范 JSON 的签名。

### 包含与不包含的内容

| 项目 | 包含 | 说明 |
|---|---|---|
| 控制数据库（设备、授权、审计、流量、密封的已签发 bundle） | 是 | 冻结下的快照一致；包含密封的 `bundle_ciphertext`/`bundle_key_epoch` 行 |
| Headscale `state.sqlite` | 是（除非 `--skip-headscale`） | 干净切分需要静默钩子；必须与 Headscale 版本匹配 |
| 不可变根与签名密钥（`master.key`、`signing/*`）、`ops.token`、出口 token 副本、`headscale.api_key`、`admin.verifier`/`admin.totp`、配置/锁 | 是 | 恢复时还原按服务的所有权；丢失 `master.key` 或 target authority 无法恢复 |
| 出口 TLS 状态（`egress-tls`）与 `egress-state` | 是 | 分离模式下在出口节点以同一 `backup_id` 捕获 |
| 受管主机 `policy-keys.json` | **否** | 仅节点本地公钥固定值；丢失/损坏需重新注册主机。主机代理状态绝不在服务器备份中 |
| 主机侧备份签名密钥 | 不在 API 快照中 | 仅位于 `/etc/ownmesh`；由运维者按策略另行备份 |
| Caddy 证书缓存、日志、镜像 | 否 | 重新签发/轮换/清理；恢复后受 ACME 速率限制 |
| 审计归档 | 运维者把保留的归档复制到主机之外 | 归档导出/签名工具尚未实现 |

## 校验备份（不解密）

```sh
# 校验一个或多个清单（可重复 --manifest）；解析密文产物
meshctl backup verify --manifest /srv/ownmesh/backups/backup-<id>-single-host.manifest.json \
  --public-key-file /etc/ownmesh/backup-signing-<kid>.pub.json

# 或按归档路径校验（解析同级清单）
meshctl backup verify --archive /srv/ownmesh/backups/backup-<id>-single-host.tar.gz.enc \
  --backup-key-dir /etc/ownmesh
```

`verify` 用离线固定的备份签名公钥（`--public-key`、`--public-key-file`、`--backup-key-dir`，
或便利参数 `--signing-key`）验证分离清单签名，并验证每个密文产物的大小与 SHA-256，**无需解密**；
组合清单会递归校验（节点清单哈希、共享 `backup_id`、角色）。退出码 0 正常、3 校验失败。请安排
定期的异地校验并失败告警。分离备份可用 `backup combine` 把两个已校验节点清单合并到同一
`backup_id`：

```sh
meshctl backup combine --manifest control.manifest.json --manifest egress.manifest.json \
  --out-dir /srv/ownmesh/backups
```

它会校验两个节点清单/产物，并写出已签名组合清单。

## 恢复到隔离区

恢复是**离线**操作，在干净的目标目录执行（主机侧助手；不需要控制 API）。使用离线保存的密钥：

```sh
meshctl backup restore --file /path/to/backup-<id>-single-host.tar.gz.enc \
  --key-file /offline/backup-encryption.key \
  --target-dir /srv/ownmesh-restore \
  --public-key-file /etc/ownmesh/backup-signing-<kid>.pub.json
# 别名：meshctl restore --file <archive> ...
```

检查与效果：

- 在触碰密钥或密文**之前**先验证清单签名，检查 schema 版本 ≤ 支持版本，解密，安全解包（拒绝路径
  穿越、符号链接与设备成员），运行 SQLite `integrity_check`，并**拒绝高水位回滚**（设置
  `inventory_rev`、主体序列、目标证书修订低于清单）。
- 恢复文件，在表存在时设置 `restore_state.quarantined=1`，写入 `.ownmesh-restore.json` 标记元数据。
  它**绝不解除隔离**。组合恢复会把控制/出口节点解包到 `nodes/<node>/` 下。
- 在 Linux 上按服务矩阵还原所有权/模式；缺少或不匹配出口产物的组合恢复会失败即关闭。
- 退出码 0 成功、1 运行时失败、2 配置/用法错误。

## 对账并解除隔离

恢复后的实例以**隔离**状态启动（管理 API 仅限 `GET /api/v1/restore/status`，变更返回
`503 restore_quarantined`，门户配置/查询被阻止，出口认证被拒绝，主机策略只下发短时空授权，
`/readyz` 返回 `503 not_ready` 且 `mode:"quarantined"`）。运维者必须运行离线对账：

```sh
export OWNMESH_NEW_ADMIN_PASSWORD='new-strong-password'
meshctl restore --quarantine --target-dir /srv/ownmesh-restore \
  --admin-password-env OWNMESH_NEW_ADMIN_PASSWORD \
  --confirm-node <headscale-node-id> [--confirm-node <id> ...] \
  --headscale-url http://127.0.0.1:8080 \
  --with-totp
unset OWNMESH_NEW_ADMIN_PASSWORD
```

`--help` 中的参数：`--target-dir`、`--admin-password-env`（或
`--admin-password-stdin` / 仅测试用的 `--admin-password`）、`--control-db`（覆盖）、
`--headscale-url`（默认 `http://127.0.0.1:8080`）、`--headscale-api-key-file`、可重复的
`--confirm-node`（明确确认保留的 Headscale 节点 ID）、`--with-totp` 与 `--json`。

对账实际做的事（据 README，针对合成控制 DB 与伪 Headscale API 测试）：

1. 轮换 `target-authority`、`host-policy`、`password-ticket` 与 `audit-archive` 密钥；旧文件移到
   `quarantine/retired-secrets/`，当表存在时在 DB `signing_keys` 中退役并重新插入行。
2. 轮换 `master.key`；替换 `admin.verifier`（必须提供新密码）；当 `admin.totp` 原本存在或指定
   `--with-totp` 时重新注册 TOTP；轮换出口 token、统计密钥与 ops token。
3. 在单个 SQLite 事务中：递增 `settings.master_key_epoch`；擦除所有恢复出的已签发 bundle（设置
   `erased_at`，清空密文/nonce/membership key；`issued → superseded`）；清除会话、挑战、票据、
   幂等键、设备密钥、token、凭据、加入 token、主机策略与清单文档；删除目标与目标证书；将未撤销
   设备重置为 `pending` 并清空地址/预认证元数据（已撤销保持撤销）；将出口注册重置为 `pending`。
4. 通过回环 HTTP API 对账 Headscale 节点（`GET /api/v1/node`、`DELETE /api/v1/node/{id}`），只保留
   `--confirm-node` 指定的 ID。Headscale 不可达会使该步骤失败。
5. **只有到这时**才清除 `restore_state.quarantined` 与标记并写入 `restore-plan.json`。任何失败都会
   保持隔离并退出码 4；续跑标记确保重试不会重复轮换密钥或重复递增 epoch。
6. 组合恢复：执行控制面对账，并在 token 传播后更新出口标记，同时明确注明**出口 TLS 续期与重新
   注册仍需手动**。

解除隔离后：验证订阅、出口认证与重新注册（包括出口 TLS/固定值）、主机策略、审计链与已撤销主体。
每台设备与受管主机都需要**新 bundle / 重新授权**；恢复出的引导查询必须返回统一 404。运行验收
演练（设计 10 §5.2 及接受的验收行 D-11、D-12、D-13、D-38、D-39）并记录日期与结果。在新主机上恢复
需要相同域名、覆盖 CIDR 与密钥。不要通过编辑 `restore_state` 或删除标记来绕过隔离。

## 验证状态

- 助手测试已覆盖（据 README）：冻结/解冻 HTTP 客户端（成功、401、409、503
  `maintenance_in_progress`、连接错误）、静默/启动钩子、SQLite 快照与完整性检查、AES-256-GCM
  往返与 AAD 绑定、清单签名/篡改拒绝、恢复隔离标记/高水位回滚/新模式/不安全 tar、分离组合备份，
  以及针对合成控制 DB 与伪 Headscale API 的隔离对账（含失败/续跑幂等）。
- **未验证：** 真实控制面模式或真实 Headscale 进程上的恢复演练；隔离期间的审计日志追加（计划文件
  记录操作，不伪造审计行）；真实 Compose/卷所有权；组合出口的 TLS/固定值重建（需手动）；密钥轮换
  的 DB/公告集成（只有轮换计划）；age 加密（当前助手使用主机本地对称密钥）。更换加密密钥需要
  生成新归档；旧归档仍需要旧密钥。
