# ADR-0011 · 将已签名清单、目标证书和主机策略作为规范信任文档

状态：已采纳（2026-12）

## 背景

旧客户端将对端列表和目标授权密钥编译进二进制；新客户端接受运行时引导包。安全模型要求
客户端和主机依据固定的 Ed25519 授权密钥验证清单、授权、目标描述符和主机策略，并具备防回滚、
有效期和轮换机制。规范线上契约由 `02-control-plane-data-api.md` §4.6/§7.4/§7.5 和
`04-security-trust-model.md` §3.3/§4.1/§5.6/§5.7 维护；本 ADR 记录决策以及客户端、主机和
配置消费者必须共享的横切规则。

## 决策

- **规范编码与信封：** 所有已签名 JSON 使用 RFC 8785 规范 JSON，并拒绝未知字段和重复
  `kid`；`kid` 字符串为小写 `[a-z0-9_-]{1,32}`，密钥/签名为无填充 base64url。清单、主机
  策略和桌面密码票据的线上响应为 JSON 对象
  `{payload:<JSON object>, signatures:[{kid,signature}, ...]}`；`payload` 绝不是 base64
  字符串，签名列表顺序不具语义意义。每个签名均为 Ed25519，签名对象为
  `ASCII(prefix) || RFC8785(payload_object)`，无尾随换行，前缀分别为
  `OwnMesh inventory v1\n`、`OwnMesh host policy v1\n` 或 `OwnMesh desktop password v1\n`。
  主机策略和票据负载不含 `kid` 字段；`kid` 仅存在于信封签名中。目标证书使用 `04` §3.3 中
  的规范负载和前缀。`contracts/protocol/vectors/` 中的共享黄金向量冻结了以下场景的精确
  JSON+签名字节：初始签发、仅过期刷新、重叠（所有 active 和 retiring 授权密钥都必须签名）、
  `next` 提升、退役 → `verify_only`、附加的无效与附加的有效已退役签名（被忽略）、剥离合法
  签名、`verify_only → active`（被拒绝）、错过公告的追赶（仅知 K0 的客户端在 K1 为 active
  且 K0 为 retiring 时返回，接受 K1 及其重签发证书；由仅见证/不受信任负载引入或缺少预先
  存在合格签名者的 K1 被拒绝；复活已见过的 `verify_only`/`retired` kid 被拒绝）、主机策略
  双签/多签及见证/畸形/重复 kid 拒绝、票据和引导包；Python、Rust、Go、Kotlin、ArkTS 和
  TS 运行器使用相同向量。
- **授权密钥对象与状态：** 引导包、清单和 `/api/v1/well-known/mesh` 中的授权密钥是已签名
  的带状态对象 `{kid, purpose:"target-authority", public_key, not_before, not_after,
  status}`，其中 `status ∈ {active, next, retiring, verify_only, retired}` 被每个清单签名
  覆盖。`active` 是当前清单签名者；`retiring` 是 ≥30 天重叠期内的前任签名者（可签名/验证）；
  `next` 是已公告但尚未成为签名者的后继（仅在提升后可签名）；`verify_only` 仅用于证书
  验证，绝不作为清单签名者；`retired` 是终态，永不再接受。主机策略、密码票据和备份密钥
  对象保持 `{kid, purpose, public_key, not_before, not_after}`，不含签名者状态字段。密钥
  用途彼此独立：`target-authority`、`host-policy`、`password-ticket`、`backup`、
  `audit_archive` 和 `release`；迁移绝不在不同用途间复用旧密钥。
- **引导包信任初始化与生命周期：** 引导包携带 `02` §7.2/`04` §4.1 中的字段，其中
  `authority_keys` 使用相同的带状态模式；初始信任可播种 `active`/`retiring`（以及 `next`），
  引导包签名必须在已包含的 `active`/`retiring` 密钥下验证通过。`bootstrap_id` 在所有地方都
  恰好是 32 位小写十六进制字符（128 位）。`/api/v1/well-known/mesh` 为发现目的暴露相同的
  已签名密钥元数据，绝不改变信任。引导包为单次使用：待注册设备首次 `GET /sub/{token}`
  要求 `X-OwnMesh-Bootstrap: <bootstrap_id>` 并原子消费引导包（重放返回
  `409 bootstrap_consumed`）；消费后，阶段刷新仅凭持久化令牌授权。`purpose=enroll` 为
  Overlay 节点携带一次性 `membership_key`；`purpose=reauth` 不含 `membership_key`，在不
  重新注册的情况下替换令牌。`rotate-token` 返回 `reauth` 引导包；`rotate-credential` 仅
  返回元数据（`{credential_epoch, subscription_rev}`）；`disable` 使 `/sub` 返回 `404`
  （客户端停止轮询），同时保留 Headscale 节点/令牌/密钥。`enable` 对没有 Headscale 节点的
  `proxy_only` 设备以及节点/地址仍然有效的 Overlay 设备允许使用（两者都恢复 `active`；
  客户端仍需要运维人员签发的 `reauth` 引导包，因为它们在收到 `404` 后已停止轮询）。对于
  节点/地址缺失或无效的已禁用 Overlay 设备，`enable` 返回 `409 device_state_invalid` 及
  `recovery:"reset-enrollment"`；UI 绝不对已禁用设备提供注册。`reset-enrollment` 仅允许
  从节点无效/缺失的 `disabled` Overlay 设备执行（绝不 `proxy_only`，绝不从 `revoked`
  执行）：它在一个事务中撤销令牌/凭证/密钥/证书/授权/会话，排队
  `headscale_delete_node`/`egress_kick`/`host_revoke`，清除已固定地址，仅返回元数据，并将
  相同设备 id/名称置为 `pending`；随后运维人员/UI 从 `pending` 调用 `enroll` 获取新的一次性
  引导包（API 语义为重置 → pending → enroll，即使 CLI 将两者合并）。`revoked` 是终态；重新
  注册会创建新的设备 id。
- **密封不可变的已签发引导包存储（G3-01）：** `bootstrap_bundles` 在创建引导包行的同一个
  持久化 `BEGIN IMMEDIATE` 事务中，在引导包展示或其定位符返回之前，将精确的规范已签名引导
  包字节一次性密封并不可变存储：`bundle_ciphertext BLOB`（精确规范已签名引导包字节的
  AES-256-GCM 密文）、`bundle_nonce BLOB(12)`、`bundle_aead TEXT NOT NULL
  CHECK(bundle_aead = 'aes-256-gcm')`、`bundle_key_epoch INTEGER NOT NULL`（实例主密钥
  epoch）、`bundle_sha256 BLOB(32) NOT NULL`（明文规范签名字节的 SHA-256）、
  `bundle_bytes INTEGER NOT NULL`（≤8192）以及 `erased_at TEXT NULL`。存储密钥为
  `HKDF-SHA256(IKM = instance master key, salt = UTF8("OwnMesh bootstrap-store v1"),
  info = UTF8(instance_id || "\n" || bootstrap_id), L = 32)`，使用 96 位 CSPRNG nonce 和
  `AAD = UTF8("OwnMesh bootstrap-store v1\n" || instance_id || "\n" || bootstrap_id || "\n"
  || device_id || "\n" || purpose || "\n" || expires_at || "\n" || bundle_sha256_hex)`；
  密钥在内存中从只读 `master.key` 派生，不存在额外的密钥文件。签发顺序为创建引导包 → 签名 →
  密封 → 插入行 + 密封记录 → 持久提交 → 返回引导包/定位符；状态为 `issued` 的行必须始终
  有有效的密封 blob（`erased_at IS NULL`）。已签名规范字节只存储一次，绝不重新生成；Ed25519
  签名是确定性的，因此字节和指纹在控制台关闭、服务重启和授权密钥轮换期间保持稳定。读取时
  使用当前主密钥 epoch 解密，验证 `bundle_sha256` 和字节长度，并原样返回已存储字节；仅在
  `status = 'issued'` ∧ `erased_at IS NULL` ∧ `expires_at > now` ∧
  `bundle_key_epoch = settings.master_key_epoch` ∧ 设备状态 ∈ `{pending, active}` 时返回
  `200` `no-store`，否则统一返回 `404 not_found`，且绝不消费或修改引导包（普通 `/sub`
  查找仍只使用摘要）。终态转换在首次 `/sub` 消费、替代（新引导包/令牌重置/注册重置）、过期
  清理任务、设备撤销、reset-enrollment 以及恢复隔离核对时，原子设置 `erased_at = now`、
  将密文置 NULL 并仅保留审计元数据；`disable` 不擦除 blob（设备状态不为 `pending`/`active`
  时拒绝读取；blob 可保留至过期）；擦除后读取统一返回 404。轮换实例主密钥会改变
  `bundle_key_epoch`；旧 epoch 的所有未结已签发引导包 blob 在同一轮换事务中被取代/擦除
  （已签发引导包存活 ≤15 分钟；设备会收到新引导包）。引导包已签发期间轮换授权密钥不会
  改变已存储字节或指纹；已存储的已签名引导包在其包含的授权密钥的有效期/重叠规则内保持有效，
  直到被消费/过期。备份包含密封 blob 和主密钥；恢复进入隔离，`meshctl restore --quarantine`
  擦除所有恢复出的已签发引导包 blob（新的主密钥 epoch），强制重新签发注册引导包；恢复隔离
  生效期间，查询统一返回 `503 restore_quarantined`，且绝不解密恢复出的 blob。
- **引导定位符、公开查询、指纹与限制：** 完整已签名引导包 JSON 在所有交付路径（粘贴、文件
  导入、公开查询响应、签发）中上限为 8 KiB（8192 字节）。二维码/深链仅编码紧凑定位符
  `ownmesh://join/v1?s=<percent-encoded canonical portal_origin>&b=<bootstrap_id>&f=<64-lowercase-hex fingerprint>`
  （ASCII ≤512 字节；scheme `ownmesh`，host `join`，路径 `/v1`，查询严格按顺序为 `s,b,f`，
  规范百分号编码，无重复/未知/重排参数，`b` 为 32 位小写十六进制，`f` 为 64 位小写十六进制；
  单个 Q/H 二维码；仅用于 `purpose=enroll`；绝不包含引导包/令牌/成员密钥）。`f` 是包含
  `signature` 的完整 `OwnMesh bootstrap v1` 指纹 =
  `SHA-256(UTF8("OwnMesh bootstrap v1\n") || RFC8785(complete signed bundle object))`
  （04 §3.3）；引导包签名本身覆盖排除 `signature` 的规范引导包。仅在公开门户虚拟主机
  `mesh.<domain>` 上的 `GET /api/v1/bootstrap/{bootstrap_id}`（Caddy 精确白名单；不存在于
  admin/internal/hs/ops/egress）无需认证、无 Cookie/CORS、no-store/无 ETag，仅在引导包已
  签发、未过期、未擦除且设备状态 ∈ `{pending, active}` 时返回已存储签名字节，绝不消费，
  对其他所有状态统一返回 404；路径/ID 在日志/problem details 中脱敏，并按来源 IP 限流。
  公开门户开放路径集合为 `/sub/*`、`/usage/*`、`GET /api/v1/well-known/mesh` 和
  `GET /api/v1/bootstrap/{32 lowercase hex}`；其他所有公开 API 路径返回 404。客户端在显示
  门户主机和指纹摘要后要求显式"获取引导包"确认，仅通过受保护的物理网络套接字获取
  `<s>/api/v1/bootstrap/<b>`，不带请求体/Cookie/令牌，禁用重定向/代理，验证模式/签名/
  `portal_origin == s`/`bootstrap_id == b`/重算指纹 == `f`/≤8 KiB，然后显示完整指纹/字段
  确认（04 §4.3）后才存储。手动粘贴/文件回退为完整引导包 JSON ≤8 KiB，不使用定位符/获取，
  需相同确认。任何不匹配/404/过期/超限都以稳定的 `bootstrap_invalid`/
  `bootstrap_fetch_failed` 失败且不存储任何信任；已注册设备重新引导具有破坏性，且仅在新
  状态完整存储后才擦除旧信任；定位符/二维码/引导包不放入历史记录、默认不放入剪贴板，也不
  记录到日志。
- **已签名清单：** `GET /api/v1/inventory` 返回一个不可变的按主体信封
  `{payload, signatures:[{kid,signature},...]}`，负载为 `{v:1, revision, sequence,
  issued_at, expires, subject_device_id, targets:[{target_id, name, addresses, transport,
  ssh_host_fingerprint, certificate:{document, signature, kid}, grant:{remote, files,
  clipboard}}], revoked_targets, authority_keys, host_policy_keys, password_ticket_keys}`；
  签名覆盖 `OwnMesh inventory v1\n || RFC8785(payload_object)`。`sequence` 是按主体签发
  计数器（每次签发/过期刷新时更新），`revision` 是内容修订号（仅在内容/密钥集合变化时递增），
  `inventory_documents` 以 `(subject_device_id, sequence)` 为键，ETag 为
  `"rev-<revision>-seq-<sequence>"`。对主体 A 的签发绝不会使主体 B 失效、重新签名或重新
  编号；`inventory_rev` 仅在内容变化时递增并触发 SSE `invalidate`；缓存文档在未过期且
  `revision == inventory_rev` 时复用。**内容摘要**为
  `content_digest = SHA-256(RFC8785(payload_object minus {sequence, issued_at, expires}))`
  （`02` §4.6/`04` §3.3）；它覆盖 `v`、`revision`、`subject_device_id`、`targets`、
  `revoked_targets`、`authority_keys`（包括已签名 `status`）、`host_policy_keys` 和
  `password_ticket_keys`，排除 `sequence`、时间戳和签名——不存在签名字节哈希变体。同一
  revision 下仅过期的刷新会保留摘要，绝不中断会话；相同 revision 但摘要不同则拒绝。客户端
  按主体持久化已接受的最高 `sequence`、`revision` 和内容摘要，拒绝更低的 sequence/revision、
  相同 sequence 但规范负载字节不同、相同 revision 但摘要不同，以及更高 revision 但 sequence
  未更高；仅当摘要匹配时才接受相同 revision 下更高的 sequence。仅当相关授权/目标/地址/
  证书/撤销/信任密钥内容变化时才更新会话/远程状态。
- **清单验证与密钥状态单调性（G2-01/G2-03/G3-02）：** 信封 `signatures` 仅是见证载体，
  绝不可用于推导或扩展信任：绝不将信任集合设置为 `signatures[].kid` 集合，附加的未知、
  `next`、`verify_only` 或 `retired` 签名（无论有效或无效）在认证中被忽略，绝不增加资格。
  在目标授权重叠期内，**每个** `active` 和**每个** `retiring` 授权密钥都必须签署清单信封
  （强制双签/多签，而非 SHOULD；重叠期内的新签发始终多签），因此仅固定旧 `retiring` 密钥
  的客户端也能验证并从已签名负载中学习 active 后继密钥。
  1. 拒绝重复 `kid`、未知字段、畸形密钥/签名编码，以及密钥绑定同时不存在于持久化信任状态
     和已验证负载中的任何签名。
  2. 要求至少一个有效签名来自客户端**预先存在**信任状态中有资格签署清单的密钥（`active`
     或 `retiring`）；仅以 `next` 见过的密钥尚不是清单签名者。未知、未授权或仅见证的签名
     绝不增加资格，而剥离合法签名后若不再有预先存在合格有效签名则按 fail closed 处理。
  3. 在应用已验证负载中公告的密钥转换之前，先依据 `02` §4.6 验证负载及其 `revision`/
     `sequence`。**经认证的追赶：** 由预先存在的合格签名者（持久化信任状态中的 `active`
     或 `retiring`）认证的负载，可以直接引入此前**未见过**的 `kid` 为 `active`、
     `retiring`、`verify_only` 或 `next`，或记录未见过的 `retired` 墓碑；客户端从已验证
     负载中存储该密钥绑定和状态。这可以恢复曾离线并错过 `next` 公告/提升的客户端；信任仅
     来自预先存在的合格签名者，绝不来自信封见证或不受信任的负载。对于任何已见过的 `kid`，
     仅允许向前转换：`next → active`、`active → retiring`、`active|retiring → verify_only`、
     任意 → `retired`；`verify_only|retired → active|next|retiring` 永远拒绝，
     `retired`/`verify_only` 永久保留为墓碑，包括其公钥绑定。新 `kid` 不得复用已墓碑化的
     `kid`，也不得更改既有密钥的材料、用途或有效期；拒绝任何此类尝试、非单调状态，或在没有
     已签名转换的情况下移除仍有效的 active 签名者，并按 fail closed 报告自相矛盾
     （equivocation）。
  4. `next` 密钥在激活前不能签署清单；`verify_only` 密钥仅可用于目标证书验证，直到其签署
     的证书过期。新学到的绑定/状态在用于任何授权之前持久化。
  按 `kid` 持久化：`public_key`（学习后不可变）、`status`/资格、`added_revision` 以及密钥
  状态单调性记录。仅由见证验证或缺少预先存在合格签名者的负载中引入的未知 kid 被拒绝；初始
  引导包播种（`active`/`retiring`/`next`）保持不变。
- **目标证书：** 规范负载 `{v:1, target_id, addresses, transport, ssh_host_fingerprint,
  not_before, not_after, revision:<positive integer ≤2^53-1>, certificate_id:"<32 lowercase
  hex>"}`，签名对象为 `OwnMesh target-certificate v1\n || RFC8785(payload_object)`。
  `certificate_id` 是随机 128 位标识符，编码为固定小写十六进制（绝不是 JSON 数字，也绝不是
  序列号/排序键）；`revision` 是按目标单调递增的计数器。使用未过期的 `active`、`retiring`
  或保留的 `verify_only` 授权密钥验证；`next`、`retired` 和未知密钥绝不验证证书。客户端仅
  接受严格高于该目标上次接受值的 `revision`（或完全相同的重放），绝不比较随机 ID 或大于
  2^53 的整数。在将旧授权从签名中退役之前，所有 active 目标证书都要在新授权下重签发；
  `verify_only` 密钥保留用于验证，直到其签署的每个证书过期（最长有效期 180 天）。显示名称
  不参与签名，绝不用于授权。
- **主机策略、持久化主机 pin 与单调租约（G2-04/G3-03）：** `GET
  /internal/v1/host-policy?nonce=<32 lowercase hex>` 返回统一信封
  `{payload:<object>, signatures:[{kid,signature},...]}`，其负载对象为 `{v, target_id,
  target, nonce, issued_at, expires_at, policy_revision, peers, grants, host_policy_keys,
  password_ticket_keys}`，不含 `kid` 字段；每个签名覆盖
  `OwnMesh host policy v1\n || RFC8785(payload_object)`。服务端签发不变量：active 主机策略
  密钥必须签署每个响应，在 ≥7 天（且 ≥2 个轮询间隔）的重叠期内 active 密钥和**每个**
  `retiring` 密钥都必须签名（双签/多签）。主机策略密钥对象不含签名者状态字段，主机也不在
  本地尝试区分 active 与旧密钥。单一主机接受规则：主机依据其**持久化、预先存在的固定**
  主机策略密钥集合（合格条件：密钥绑定已固定、验证时处于当前/未退役状态）验证至少一个
  有效签名；来自未知/未固定 `kid` 的见证签名被忽略（既不接受为认证，也不视为畸形信封）。
  签名编码畸形、重复 `kid`、未知的信封/负载字段、无效密钥对象、固定 `kid` 下签名不验证
  通过、未知 `kid` 但签名可解析却不验证通过、负载/pin 不匹配，或没有任何有效固定签名的
  信封，均按 fail closed 处理。代理仅从已验证负载中提取已签名的 `host_policy_keys`/
  `password_ticket_keys` 公告，并仅在验证后更新 pin。密钥集合变化不递增 `policy_revision`；
  `policy_revision` 覆盖授权；主机绝不写 `authorized_keys`。
  **持久化主机密钥固定：** 受管主机将受保护的密钥状态持久化在 `policy-keys.json`：Linux
  `/var/lib/ownmesh/host-agent/policy-keys.json`（属主 root/服务 UID，`0600`，目录
  `0700`）；Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json`（ACL 仅限
  host-agent 服务身份/SYSTEM 和管理员）。内容：模式版本、主机策略和密码票据密钥的不可变
  固定密钥绑定（`kid`、`purpose`、`public_key`、`not_before`、`not_after`）、状态/退役/
  墓碑记录（已移除/退役的 kid 保留为墓碑），以及最后验证的 `policy_revision`（仅展示）。
  该文件是受操作系统 ACL 保护的本地状态（并非私钥材料）；写入采用临时文件 + fsync + 原子
  重命名 + 目录 fsync。安装配置**仅在不存在持久化状态时**提供初始 pin；启动时加载持久化
  密钥状态，首次启动文件缺失时使用初始 pin，损坏按 fail closed 处理并要求重新注册，一旦
  存在持久化状态，重启绝不回退到陈旧的安装 pin。从已验证负载学习密钥/更新 pin 后，须先
  原子持久化状态，再应用新授权。授权、对端列表和租约截止时间仅存于内存；每次重启后，代理
  使用持久化 pin 获取携带新 nonce 的主机策略响应，并在验证到新租约前拒绝所有 SSH（不复用
  陈旧授权）。持久化 pin 在代理升级后保留；主机密钥指纹/目标固定相互独立且保持不变；备份
  辅助程序将主机 pin 状态视为节点本地配置（服务器备份不需要；若丢失可重新注册）。
  **单调授权租约：** 每次获取在发送请求前，在包含挂起时间的单调时钟上记录
  `fetch_start = monotonic_elapsed_clock()`（Linux `CLOCK_BOOTTIME`；Windows
  `GetTickCount64`，包含睡眠/休眠；不含睡眠的平台 API 不足以满足要求，必须使用恢复关闭/
  重试前刷新回退），要求
  `0 < expires_at - issued_at <= host_policy_ttl_s <= 300 s` 及 nonce 匹配，并设置
  **租约截止时间 = `fetch_start + (expires_at - issued_at)`**（已签名时长，默认 120 秒，
  最长 300 秒）。它绝不使用 `now_at_receipt + full TTL` 或墙上时钟 `expires_at`；±300 秒
  的时钟偏差或延迟响应不能延长授权。新的截止时间需要新的携带 nonce 的请求；墙上时钟跳变
  被忽略。检测到时钟跳变、从挂起恢复或刷新失败时，代理立即评估单调截止时间，若已过期则在
  任何后续 I/O 之前关闭所有 OwnMesh SSH 通道/中继；没有包含挂起时间的单调时钟的平台在恢复
  时关闭所有通道，并要求成功刷新后才接受 I/O。主机每 15 秒轮询一次（最长 30 秒）。被禁用/
  撤销的目标在有界排空窗口内收到已签名的空授权策略，否则租约自然过期。
- **桌面密码票据（G3-03）：** `POST /api/v1/desktop-password/authorize` 返回
  `{ticket:{payload:{v:1, source_id, target_id, challenge, expires, issued_at},
  signatures:[{kid,signature},...]}, expires_at}`。负载对象不含 `kid`；每个签名由 active
  密码票据密钥以及重叠期内**每个** `retiring` 密码票据密钥（MUST；双签/多签）对
  `OwnMesh desktop password v1\n || RFC8785(payload_object)` 签名。主机使用与主机策略相同
  的接受规则验证——至少一个有效签名来自持久化、预先存在的固定密码票据密钥；未知/未固定的
  见证签名被忽略；签名编码畸形、重复 `kid`、未知字段、无效密钥对象、固定密钥签名不验证
  通过、未知 `kid` 但签名可解析却不验证通过，以及负载/pin 不匹配均按 fail closed 处理——
  并在轮换 VNC 凭证前检查不可变的 `target_id`/`source_id`、challenge、有效期（默认 45 秒，
  最长 120 秒）、单次使用以及活动控制授权。固定的票据密钥从已验证的多签主机策略负载中学习，
  并按上述方式原子持久化。不存在 base64url 签名字节负载变体。
- **按阶段的配置、受支持前缀与出口 pending：** 加入配置（`phase=join`）使用无路由引导
  TUN 入站，其仅链路地址来自 `169.254.0.0/16`，无全局/Overlay/局域网/默认路由，且除该显式
  仅链路地址外，不与 Overlay/受管/出口/局域网网段发生地址/路由重叠；它们携带
  `control_url == headscale_url`、一次性 `auth_key` 和持久化 `state_directory`。最终配置
  （`phase=final`）必须使用位于已配置受支持 Overlay 前缀和允许范围内的 Headscale 采纳
  IPv4/IPv6 地址、完整 Overlay/出口路由、DNS 规则、TLS pin，以及相同的状态目录，不使用
  新的成员密钥或节点身份；最终地址不会因与 Overlay 重叠而被拒绝，且必须与清单/状态报告的
  采纳地址一致。IPv4 前缀必须包含于 `100.64.0.0/10`（默认 `100.64.0.0/16`，允许 /16–/24）；
  `overlay.ipv6_cidr` 必须是 `fd7a:115c:a1e0::/48` 内的 /48–/64（`fd00:64::/48` 等任意
  ULA 被拒绝）。join→final 的 IPv4 和 IPv6 情形以及不匹配/冲突拒绝针对固定二进制进行测试。
  出口生命周期为 `egress.phase ∈ {pending, active, degraded}`，持久化在控制数据库中：启用
  `features.egress=true` 的全新控制面启动以 `pending` 开始，不要求 `metrics_url`/pin/SOCKS；
  pending 配置省略出口出站/SOCKS 端点并携带 `egress_available:false`（仅 Overlay、ETag 稳定）；
  在 active 之前不进行任何采集器轮询。出口节点在两种部署配置中都运行两个进程：
  `egress-proxy`（UID/GID `10002:10002`；仅 HY2 和 GOST SOCKS5，通过来自 `egress-ctl` 的
  `/run/ownmesh/egress/auth.sock`（HY2 命令 helper `/auth/hy2`）或 gRPC 插件
  `gost-auth.sock`（GOST）认证代理客户端，以 proxy-owned `0400` 配置中的独立随机 secret
  绑定仅回环统计 API `127.0.0.1:21090/tcp`（HY2 trafficStats）和 `127.0.0.1:21091/tcp`
  （GOST API/metrics）供 ctl 轮询（绑定它们是入站监听，不对客户端流量给予任何出站回环
  例外），仅读取自身配置和 HY2 TLS 证书/密钥，并拥有由提供方创建的
  `/run/ownmesh/egress/proxy`（`0750` `10002:ownmesh-egress`），
  在其中创建/重绑 `control.sock` `0660`）
  以及 `egress-ctl`（UID/GID `10003:10003`；认证适配器、流量/指标/健康/TLS 管理器、注册/pin
  暂存、TLS 续期；拥有可写运行时/状态和 `egress-tls`）。监听器归属：HY2 绑定配置的公网/
  通配 UDP 监听器（默认 `0.0.0.0:443/udp`），GOST SOCKS5 绑定采纳 Overlay 地址上的
  `:21080/tcp` 加 UDP 中继 `:21100-21199/udp`（两者归 `egress-proxy` 所有）；采纳 Overlay
  地址上的 `:9100/tcp` HTTPS（归 `egress-ctl` 所有；P-256 pin，每个请求 Bearer
  `egress.metrics_token` 常量时间校验，`no-store`）提供 `GET /traffic` JSON
  `{at, generation, counters, clock, cycle, earlier[]}` 供控制采集器（`egress.metrics_url =
  https://<adopted-egress-overlay-address>:9100/traffic`）、`GET /metrics` Prometheus 文本供
  运维，以及 `GET /healthz` 存活检查。认证/指标 UDS 为 `/run/ownmesh/egress/auth.sock`
  （HY2 `/auth/hy2`）和 `/run/ownmesh/egress/gost-auth.sock`（GOST gRPC 插件，组
  `ownmesh-egress` 包含代理 UID 10002；无 IP 回环），加上可选 `proxy-stats.sock`（仅辅助/
  诊断，非唯一统计来源），由 `egress-ctl` 在其 `0750` `10003:ownmesh-egress` 父目录中创建
  （`egress-ctl` 仅接受 UID `10002`）；
  重载 UDS 为 `/run/ownmesh/egress/proxy/control.sock`，位于代理拥有的可写子目录
  `/run/ownmesh/egress/proxy`（`0750` `10002:ownmesh-egress`，`egress-proxy` 仅接受 UID `10003`，
  `egress-ctl` 通过组穿越连接）。`egress-tls` 归 `egress-ctl` 所有
  （`0750` `10003:ownmesh-egress`，组内包含代理 UID `10002`），`hy2/` 证书+密钥对代理组
  可读（密钥 `0440` root/`10003`），`metrics/` 仅 `egress-ctl` 可读（密钥 `0400`）。Caddy
  在所有部署配置的每个服务器上显式配置 `protocols h1 h2`（TLS 上的 HTTP/2，无 HTTP/3/QUIC）
  且绝不可开放 UDP 443；一个 Overlay 身份不等于一个监听地址。出口出站防火墙策略拒绝回环、
  私有、链路本地、CGNAT/Overlay、组播、元数据和主机本地目标（对 `egress-proxy` 仅允许公网
  Internet），对 `egress-ctl` 仅允许回环 `127.0.0.1:8002`（或 `[::1]:8002`）、用于携带各自
  secret 轮询本地代理统计 API 的回环 `127.0.0.1:21090`/`127.0.0.1:21091`、Overlay
  控制面 `internal.<domain>` TCP 443 以及配置的 DNS。其入站仅为采纳 Overlay 上的
  `:9100/tcp` HTTPS 和本地 UDS（`auth.sock`、`gost-auth.sock`、可选 `proxy-stats.sock`，
  以及连接 `/run/ownmesh/egress/proxy/control.sock`），无公网入站。`egress-ctl` 获得节点采纳地址并暂存
  其 TLS 密钥对后，通过 `POST /internal/v1/egress/register` 使用一次性加入令牌/服务身份、
  采纳地址、TLS SPKI pin/证书、指标端口和节点 id 注册；控制面验证该地址属于出口 Headscale
  节点及预期传输方式，原子存储端点/pin，设置阶段 `active`，递增 `subscription_rev`，失效
  已渲染配置，并启动采集；失败时保持 `pending` 并在不编造占位 URL/地址的情况下安全重试。
  因此桌面最终配置可能仅为 Overlay，在带 `egress_available:true` 的配置刷新后，桌面端验证
  并原子切换；配置获取/切换由订阅令牌/ETag 控制，而非主机策略租约。单机部署为服务器主机
  使用一个 Overlay 身份（出口同机部署）；拆分部署使用不同的控制/出口基础设施设备和地址。
- **备份编排、冻结与清单：** 备份由主机侧以 root/运维身份运行的 `meshctl backup` 辅助程序
  编排（或由具有文档化访问权限的专用备份服务账号），而非由进程内控制面 API 编排；API
  不持有 Headscale 数据库/私钥 TLS/范围外卷的访问权限。辅助程序对控制节点和出口节点具有
  显式本地卷访问权限；拆分部署配置在共享 `backup_id` 下生成复合备份。辅助程序通过
  `127.0.0.1:8003` 上的回环运维端点 `POST /ops/v1/maintenance/freeze`（root/主机授权）
  冻结，设置 `freeze_id` 和可续期的 `expires_at`（默认 10 分钟）；辅助程序使用从只读不可变
  密钥根 `secrets.dir/ops.token`（`0400`，属主 `10001:10001`）读取的 Bearer `ops.token`
  认证，绝不从可写 auth-secrets/验证器存储读取。冻结期间变更返回
  `503 maintenance_in_progress`（唯一的维护错误码；`maintenance_freeze` 仍仅是内部数据库
  设置名），SSE 暂停，后台写入器/采集器暂停，写入器排空；响应报告 `inventory_rev`、按主体
  高水位快照和冻结到期时间。随后辅助程序对 `control.db` 执行检查点/SQLite 备份，静默
  Headscale（短暂停止 + SQLite 备份 API/复制，无并发注册），快照 secrets/auth-secrets/
  不可变根，并在出口节点上快照出口 TLS，然后调用 `POST /ops/v1/maintenance/thaw` 并重启
  Headscale。冻结在 `expires_at` 或控制面重启时自动过期；辅助程序幂等地重试/中止，陈旧
  冻结在审计记录下清除。产物先加密，再对密文计算哈希；分离式清单包含 `backup_id`、
  `created_at`、`format_version`、`schema_version`、`inventory_rev`、按主体高水位映射、
  Headscale 快照元数据、按需的逻辑输入哈希，以及每个加密产物的名称、字节大小和密文
  SHA-256。清单由专用备份签名密钥签名，该密钥位于主机侧
  `/etc/ownmesh/backup-signing-<kid>.key`（`0400`，root 或备份 UID），绝不在控制面 API
  进程中；主机验证签名和密文哈希/大小，无需解密。恢复按 `10` 和 `04` 进入隔离。
- **服务身份、密钥所有权、出口 TLS 续期与审计归档：** `10` §1/§3 中的服务身份/挂载矩阵
  是规范性的：`control-plane` UID/GID `10001:10001`（rw control-data，仅验证器/TOTP 的
  auth-secrets，套接字目录；其使用的不可变根只读；无 Caddy/Headscale/出口 TLS 密钥）；
  `caddy` `20001:20001` 拥有自己的只读 `secrets/caddy/acme-dns.env` 且无管理 API；
  `headscale` `20002:20002`；`egress-proxy` `10002:10002`（仅 HY2 和 GOST SOCKS5；仅读取
  自身配置和 HY2 TLS 证书/密钥；无控制面/API/指标令牌或控制凭证）；`egress-ctl`
  `10003:10003`（认证适配器、流量/指标/健康/TLS 管理器、注册/pin 暂存、TLS 续期；拥有服务/
  指标令牌、可写运行时/状态和 `egress-tls` 目录 `0750` `10003:ownmesh-egress`，组内包含
  代理 UID `10002`，`hy2/` 证书+密钥对代理组可读且密钥 `0440` root/`10003`，`metrics/`
  仅 `egress-ctl` 可读且密钥 `0400`；拥有 `/run/ownmesh/egress`（创建 `auth.sock`、`gost-auth.sock`、可选 `proxy-stats.sock`）
  并穿越 `/run/ownmesh/egress/proxy`（`0750` `10002:ownmesh-egress`）连接 `control.sock`）；
  `overlay-client` `20003:20003`；备份辅助程序为主机
  root/运维（或专用备份 UID）；`app.sock` 目录 `0750` 属主 `10001:ownmesh-http`，套接字
  `0660`；笼统的"所有密钥都归 10001 所有"的说法已移除。不可变根永不变化；出口续期由
  `egress-ctl` 管理：生成新的密钥+证书，使用经认证服务令牌通过
  `POST /internal/v1/egress/tls` 暂存新的 HY2/指标 SPKI pin，等待 pin 集合/订阅传播（≥ 刷新
  间隔或运维确认），原子替换证书/密钥（临时文件+fsync+原子重命名）并通过 UDS 通知代理重载，
  然后退役旧 pin；任何失败都保留旧密钥对继续有效。审计归档签名密钥为控制面只读
  `signing/audit-archive-<kid>.key`，用途 `audit_archive`；备份签名和审计归档签名与其他
  所有用途保持独立。
- **主机自有传输子系统（无客户端临时路径）：** 主机代理在 `sftp` 和 `ownmesh-rfb` 之外
  暴露白名单中的 `ownmesh-transfer` 子系统，提供二进制/帧式 RPC `begin`/`resume`/`write`/
  `commit`/`abort`/`status`。客户端绝不发送 `.ownmesh-part-*` 或 `.ownmesh-trash*` 路径。
  `begin` 绑定到已认证 SSH 主体、当前文件授权、目标根、目的地（存在/不可覆盖）和源元数据；
  主机分配不透明 128 位 `transfer_id` 及目标目录中的随机 `.ownmesh-part-<uuid>` 临时文件名
  （`0600`/独占），并在受保护状态中持久化最小记录（transfer_id、主体/设备 id、账号、目标
  根哈希、适当保护的目的地、临时文件名、源大小/mtime、过期时间、状态），按策略过期/清理。
  `resume` 仅接受来自同一已认证主体/设备绑定及相同目的地/根的请求，并返回服务端观测到的
  已提交字节数/前缀摘要能力；其他主体或临时 id 按 fail closed 拒绝且不产生提示信息。
  `write` 流式写入有界分块；`commit` 让主机关闭、在主机侧回读/验证 SHA-256，并以原子无
  替换方式重命名到用户可见目的地；`abort` 删除临时文件；`status` 返回进度/前缀摘要。主机
  回读带宽会被记录；客户端有效载荷限速仍是客户端策略。原始 SFTP 和固定 `file-op` 拒绝
  隐藏/临时/内部名称，且无法读取、重命名或删除另一传输的临时/回收站元数据（固定 `file-op`
  保留用户可见的 mkdir/rename/move/copy/trash/restore）。下载在用户选择的根中使用客户端
  本地临时文件并采用加密定位符注册表；远程侧仅读取常规文件。客户端日志存储加密的主机
  `transfer_id`/续传能力和定位符；主机传输过期/不匹配会触发重新开始提示，跨主体/恶意访问
  按 fail closed 处理。测试覆盖真实上传/回读/续传/提交/中止、恶意跨主体/临时文件访问、
  过期/清理以及客户端崩溃/续传（`03` §7、`08` §9.3、`12`）。
- **签名与绑定规则：** 目标证书绑定不可变的 `target_id`、地址、传输方式和 SSH 主机指纹；
  清单绑定 `subject_device_id`、内容修订号、签发序列号和内容摘要；主机策略绑定 `target_id`、
  nonce 和 `policy_revision`；票据绑定不可变的 `source_id`、`target_id`、challenge 和有效期。
  未签名的显示名称、展示字段和编译进去的对端列表绝不用于授权。来源资格适用于任何处于活动
  状态且 `kind ∈ {client,target}` 的设备；目标资格要求存在活动 `targets` 行且
  `kind ∈ {client,target}`；`infrastructure` 和 `proxy_only` 永远不能作为来源或目标。安全
  决策（启动远程/文件、暴露主机访问）仅使用已验证文档。
- **恢复隔离与高水位标记：** 恢复绝不静默继续运行。恢复的实例进入隔离（拒绝出口认证、主机
  策略租约为空、管理 UI 显示恢复通知），直到运维人员运行 `meshctl restore --quarantine`，
  该命令轮换目标授权、主机策略和密码票据密钥，轮换实例主密钥，撤销会话和待处理挑战，依据
  活动列表核对 Headscale 节点，擦除所有恢复出的已签发引导包 blob（新的主密钥 epoch），并
  强制每个设备和主机使用新引导包重新注册/重新授权；客户端和主机对未知密钥、未授权的反向
  密钥状态转换、自相矛盾（equivocation）、更低的 `revision`/`sequence` 或见证签名尝试按
  fail closed 处理，且仅从预先存在合格信任下验证通过的负载中追赶未见过的后继。没有任何
  恢复模式会在未重新授权的情况下保留客户端/主机高水位标记。

## 后果

- `contracts/bootstrap`、`contracts/protocol` 和 OpenAPI 测试必须保持同步；任何字段变更都
  需要更新黄金向量，并在前缀变化时递增版本。所有客户端/主机实现从 `02`/`04` 导入相同的
  向量和字段定义；没有文档重新定义不同的信封、摘要或密钥对象形状。
- `/devices` 仍是展示/读模型；客户端在依据授权行动之前必须获取 `/api/v1/inventory`（并在
  针对 `inventory_rev` 变化的 SSE `invalidate`/刷新间隔时重新验证），并在预先存在的带状态
  信任状态下验证它：忽略见证签名，对来自预先存在合格签名者的未见后继执行经认证追赶，对已见
  kid 强制执行仅向前转换/墓碑。
- 离线使用仅允许在缓存的已签名清单未过期时进行；过期后新的远程/文件启动按 fail closed
  处理。轮换连续性通过重叠期内所有 active 和 retiring 密钥的强制双签/多签、来自预先存在
  合格签名者的未见后继经认证追赶，以及支持窗口内的 `verify_only` 密钥保留来工作；超出这些
  窗口后需要引导包重新注册，恢复的实例需要隔离核对。
- 主机代理、客户端和配置消费者共享按阶段的配置与 `egress_available` 规则、单调租约截止
  时间、传输子系统边界和服务所有权矩阵；不一致的本地实现属于契约失败。主机代理在受保护的
  本地状态文件中持久化经认证的主机策略/密码票据 pin，重启后绝不回退到陈旧的安装 pin，并将
  授权/租约保存在内存中；出口以 `egress-proxy`/`egress-ctl` 运行并带狭窄的目标防火墙，
  Caddy 仅提供 h1/h2 且无 UDP 443，HY2 拥有公网 `443/udp`，SOCKS/流量/指标监听器保持仅 Overlay。
- 契约和客户端测试覆盖定位符规范化/512 字节边界/有序 `s`/`b`/`f`/重复-未知拒绝、不含引导
  包/令牌/成员密钥的单个 Q/H 二维码容量、包含 `signature` 的完整已签名包指纹、8 KiB 粘贴/
  文件/响应限制、获取/存储前的显式确认、公开查询的统一 404/no-store/日志脱敏、非消费性、
  破坏性重新引导的状态保留，以及已签发引导包跨 API 重启/授权轮换保持相同字节/指纹、主密钥
  轮换擦除、终态擦除返回统一 404、篡改 fail closed、真实 Caddy 路由和 8 KiB 边界；外加错过
  公告追赶与复活/见证拒绝向量；主机 pin 跨重启/升级持久化、状态缺失/损坏 fail closed、
  见证/畸形/重复 kid 拒绝、无陈旧授权的新租约，以及使用 `GetTickCount64` 的挂起超期与恢复
  关闭回退；`egress-proxy`/`egress-ctl` 身份/监听器/防火墙断言以及无 UDP 443 的 Caddy h1/h2。