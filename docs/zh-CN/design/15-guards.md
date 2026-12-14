# 15 · Guards：可选出口防火墙与签名恢复

状态：待评审草案 · 范围：可选的 1.x 安全护栏（packages/guards、WS9/M5）

Guards 限制所选应用（Windows）或用户（Linux）的出站连接，使隧道断开时流量不会静默绕过 OwnMesh 代理/覆盖网络。它们**默认不安装、不启用**，绝不修改路由/DNS，且必须在日常使用的机器上使用之前，先在隔离环境中完成原型验证。

## 1. 目标与非目标

- **目标：** 为已配置对象提供故障关闭的出站控制；保留回环、选定的覆盖网络接口，以及（Linux 上）仅限已跟踪连接的入站回复方向；由管理员显式安装/移除；签名、短期、一次性的恢复授权，是临时允许预设救援端点的唯一方式（该端点默认绝不允许）；提供清晰的验证命令与回滚路径。
- **非目标：** 取代 VPN/代理客户端内置的终止开关（kill switch）；控制 DNS 或系统服务；防御本地管理员或内核失陷；路由流量；掩盖以下事实——现有连接（Windows）或无关 UID 仍可能使用网络，除非被显式覆盖；1.0 不提供跨平台 GUI 管理。
- **威胁模型：** 代理/隧道不可用时的意外泄漏，以及非管理员用户滥用已安装的 Guards 策略。策略文件与二进制目录归管理员所有；编辑它们需要管理员权限。

## 2. 策略格式

单一 JSON 策略文件（依据 `contracts/config/guard-policy.schema.json` 校验）：

```json
{
  "version": 1,
  "platform": "linux",
  "device": "workstation-1",
  "subjects": [1000],
  "interfaces": ["ownmesh0", "tun0"],
  "allow_loopback": true,
  "rescue": { "subject": 1000, "ip": "100.64.0.10", "port": 22 },
  "recovery_key": "<64 lowercase hex: Ed25519 public key>",
  "mode": "block-except-allowed"
}
```

- **Windows：** `subjects` 是可执行文件的绝对路径；`interfaces` 是不带花括号的小写适配器 GUID。安装程序验证可执行文件路径归管理员所有且不可被用户替换；带重解析点/ADS 的路径会被拒绝。
- **Linux：** `subjects` 是普通用户的 UID/GID 整数；`interfaces` 是接口名；UID 0 被拒绝。Guards 保护整个 UID（包括其浏览器和后台任务）。
- **默认可放行列表：** 默认只允许回环和列出的覆盖网络接口。`rescue` 块指定一个预设目的地，**仅**可由有效的签名恢复授权（§4）临时允许；它不会在默认规则中呈现为允许的目的地，且 `plan` 在无生效授权时必须将其显示为已阻止。
- 校验：拒绝未知键；至少一个对象；救援对象须包含在 `subjects` 中；救援 IP 为单播字面地址，端口 ∈ {22, 443, 63333}；公钥恰好为 32 字节十六进制；回环/接口语法有效；策略指纹 = RFC 8785 规范化 JSON 的 SHA-256（UTF-8、键排序、无无关空白、无重复键），用于绑定恢复授权。

## 3. 平台实施

### 3.1 Windows（WFP）

- **持久 WFP 对象：** 使用 WFP 事务（`FwpmTransactionBegin`/提交）安装持久的提供程序/子层 `OwnMesh Guard`，以及限定到所配置可执行文件路径（通过应用 ID/文件路径条件）的 ALE_AUTH_CONNECT_V4/V6 筛选器。这些对象是**持久的**，不属于动态会话，因此在安装程序进程退出后、Guards 服务停止或崩溃后以及重启后仍然有效；安装时通过回查验证已持久化的对象。动态会话仅保留给恢复（§4）使用。
- 匹配对象的默认动作：阻止出站连接；仅允许回环和列出的接口 LUID/GUID。救援端点默认不允许。
- 事务性安装：在单个 WFP 事务中暂存提供程序/子层/筛选器并原子提交；任一步骤失败，事务即中止，之前的规则保持生效，命令以非零状态退出并报告失败步骤。
- 激活前已建立的现有连接不会被终止（有文档说明）；操作员在安装后重新连接受保护的应用。网络适配器重建后需重新检查适配器 GUID；`plan`/`status` 会报告不匹配。
- 移除只删除 OwnMesh 的提供程序/子层/筛选器，绝不清除其他提供程序的筛选器。
- **恢复实施是动态的：** `recover` 打开一个动态 WFP 会话，其中只包含针对已授权 subject→IP:port 的临时允许筛选器。会话句柄由过期监督进程持有；关闭句柄、进程退出或到期时，WFP 会自动移除动态对象。监督进程还按五元组跟踪窗口期间建立的 TCP 连接，并在 `expires_at` 使用 `SetTcpEntry`（IPv4）或等效的 IPv6 MIB/五元组清理强制关闭它们；UDP 没有连接状态，因此移除允许筛选器会阻止新流，任何残留的被跟踪 UDP 状态都受文档所述操作系统状态表超时约束并会被报告（不声称 UDP 可即时拆除）。

### 3.2 Linux（nftables）

- 专用表 `inet ownmesh_guard` 及输出链：
  - 接受回环（`oifname "lo"`）、列出的接口（例如 `ownmesh0`、`tun0`），以及**仅回复流量**——只接受 conntrack **回复**方向的包（`ct direction reply`；确切语法会在测试中针对固定版本的 nftables 验证，或使用经证明仅匹配回复方向的等效 `ct status` 表达式）。**不得**使用笼统的 `ct state established,related` 放行，因为它也会豁免已建立的出站流；
  - 匹配所配置 UID 的 `meta skuid`；对匹配的新连接默认丢弃，直到到达显式允许的目的地（默认为空；救援端点默认不允许）；
  - 其他 UID 照常运行：规则限定在已配置的 UID 匹配范围内，因此无关 UID 不受影响，测试会显式断言这一点。
- 安装会应用原子 nftables 规则集事务（先 `nft --check`，再 `nft -f`，且仅在 Guards 表内执行 `flush table`；绝不清空全局规则集）。除非操作员启用所提供的 systemd 单元，运行时表在重启后不持久；单元重载是幂等的，默认不启用任何 Guards。
- `plan` 输出会用 `nft --check --file -` 做快速验证；权限允许时测试在专用网络命名空间中运行，否则由单元测试验证渲染出的规则。
- **恢复到期：** `recover` 在 Guards 表中安装针对 subject→IP:port 的临时允许（在验证授权之后设置，不来自静态策略）。过期监督进程跟踪窗口期间打开的 TCP 连接并为其打标（`ct mark`/集合成员关系）；在 `expires_at` 移除允许规则并强制拆除已打标的连接（带 mark/过滤器的 `conntrack -D`，或丢弃已打标 conntrack 条目的 nft 规则），并轮询发现在授权生效期间建立的连接。UDP 无连接：移除允许规则会阻止新流；被跟踪的 UDP conntrack 条目**可**在短时间窗口内被打标并丢弃，同时记录并测量残留上界（conntrack 超时）——不声称 UDP 可即时关闭。
- 平台支持 IPv4 与 IPv6 的地方会对称处理；除非显式允许，DNS 流量有意不豁免，因此使用系统解析器的应用在隧道断开时会故障关闭。

## 4. 签名恢复授权

- 恢复很少发生，且有严格时限。管理员将 Ed25519 签名私钥离线保管（绝不放在受 Guards 保护的主机上）。其公钥嵌入 Guards 策略（`recovery_key`）。救援端点**默认绝不允许**；仅在有效的签名恢复授权生效期间临时允许。
- 授权载荷（RFC 8785 规范化 JSON，UTF-8、键排序、无无关空白、无重复键）：

```json
{
  "version": 1,
  "platform": "linux",
  "device": "workstation-1",
  "policy_sha256": "<hex fingerprint of installed policy>",
  "subject": 1000,
  "ip": "100.64.0.10",
  "port": 22,
  "issued_at": "2026-01-01T00:00:00Z",
  "expires_at": "2026-01-01T00:05:00Z",
  "nonce": "<32 lowercase hex random>",
  "signature": "<base64url Ed25519 signature over 'OwnMesh guard recovery v1\\n' + canonical payload without signature>"
}
```

- 限制：有效期 ≤ 300 秒；仅为已配置的一个对象使用预设救援 IP 和 {22, 443, 63333} 中的一个端口；授权中不得包含命令、路径或任意端点。授权必须与已安装策略的确切指纹、平台和设备名匹配。签名前缀为 `OwnMesh guard recovery v1`，注册于 `04-security-trust-model.md` §3.3/§3.4，黄金向量位于 `contracts/protocol/vectors/guard-recovery.json`。
- 应用：`recover` 验证签名/指纹/时间/nonce/设备，原子消费 nonce（Windows：ProgramData 下的命名互斥体/文件；Linux：带超时的内核集合元素或加锁文件），只安装针对 subject→IP:port 的临时允许规则，并启动过期监督进程。在 `expires_at`，监督进程移除允许、关闭窗口期间建立的 TCP 连接（Windows 关闭动态会话并通过 `SetTcpEntry`/等效机制拆除五元组；Linux 删除/丢弃 conntrack mark 并移除 nft 允许），并释放所有动态/集合状态。重放已消费的 nonce 会失败。在生效授权窗口之外，无法通过 Guards 访问授权端点。
- 操作员独立的带外控制台/SSH 路径位于 Guards 规则之外，可另行记录文档；它不是 Guards 的隐式允许。在 Guards 内，签名授权是允许救援目的地的唯一路径。

### 4.1 密钥保管、轮换与撤销

- Guards 恢复密钥是**离线管理员密钥**，区别于所有服务器密钥（注册于 `04-security-trust-model.md` §3.3/§3.4，前缀为 `OwnMesh guard recovery v1`，黄金向量位于 `contracts/protocol/vectors/guard-recovery.json`）。它通过 `python -m ownmesh_guards keygen --out recovery.key` 离线生成（PKCS#8 PEM，模式 0600），或使用现有的硬件支持的 Ed25519 密钥；策略文件中只出现 32 字节公钥。私钥**不得**存放在受 Guards 保护的主机、控制平面或 CI 中。
- **保管：** 在首次发布时，单一维护者使用硬件令牌或加密离线存储保管离线 Guards 恢复密钥；在出现第二位维护者之前，项目不声称双人保管。第二位维护者任命后，离线密钥适用双人保管，与 `13-open-source-governance.md` §6 和 ADR-0010 一致。每次授权签名与密钥指纹都记录在本地审计日志中。
- **轮换：** 离线生成新密钥对，更新策略文件中的 `recovery_key`，并在主机上重新安装策略（`remove` + `install --apply`，或已记录的事务性策略更新）；安装新策略指纹后，旧密钥即不再能授权授权。计划轮换为每年一次或角色变更时。
- **撤销/失陷：** 立即重新安装带有新 `recovery_key` 的策略（这也会改变 `policy_sha256`，使所有未完成授权失效），从离线存储中移除旧私钥，并轮换/限制独立救援控制台凭据。按设计不存在在线撤销通道。

## 5. CLI 与运维人员工作流

```
python -m ownmesh_guards plan policy.json            # 渲染 + 校验，不做系统变更；救援端点默认被阻止
python -m ownmesh_guards status policy.json          # 显示生效规则、恢复窗口、已跟踪连接、接口是否存在
python -m ownmesh_guards install policy.json --apply # 仅管理员；事务性持久安装
python -m ownmesh_guards remove --apply              # 仅管理员；只移除 OwnMesh Guards 对象/规则
python -m ownmesh_guards sign policy.json recovery.key grant.json --subject 1000 --ip 100.64.0.10 --port 22 --seconds 120
python -m ownmesh_guards recover grant.json --apply  # 仅管理员；一次性临时允许 + 过期监督进程
```

- 默认（不带 `--apply`）始终是 dry-run/plan。输出默认为人类可读格式，带 `--json` 时输出 JSON。`plan` 明确说明回环/接口被允许，并在应用签名授权之前救援端点被阻止。
- 安装/移除需要管理员/root；文件安装在管理员所有的目录下（Linux：`/usr/local/lib/ownmesh/guards`、`/etc/ownmesh/guard-policy.json`；Windows：`%ProgramFiles%\OwnMesh\guards`、`%ProgramData%\OwnMesh\guard-policy.json`）。
- 文档（`docs/user-guide/guards.md`，英文 + 简体中文）说明预检隔离测试、验证命令、已知限制（Windows 现有连接/DNS；Linux 整个 UID 范围）、恢复到期行为以及紧急恢复；UI 绝不隐式启用 Guards。

## 6. 失败行为与安全性

| 情况 | 行为 |
|---|---|
| 隧道/代理消失 | 匹配对象无法建立新的直连；在代理恢复或应用恢复授权之前，UI/应用会显示网络错误 |
| 接口缺失/重命名 | `status` 以 `interface_missing` 失败；安装被拒绝；现有规则保持，除非被移除；操作员重新检查 GUID/名称 |
| 策略无效或指纹不匹配 | 无系统变更；以非零状态退出并给出稳定错误码和提示 |
| 安装事务失败 | 先前规则保持（Windows 持久事务回滚；Linux 仅在检查成功后原子切换表） |
| 安装程序进程退出/崩溃或 Guards 服务重启 | Windows 持久提供程序/子层/筛选器保持生效，并由 `status` 验证；Linux 表按其单元/策略持久；恢复动态会话结束，其临时允许消失（故障关闭） |
| 授权过期/重放/设备不符 | 拒绝恢复；不添加规则；记录审计式本地日志条目（不含密钥） |
| 恢复窗口到期时仍有打开的连接 | 监督进程移除允许规则并强制关闭窗口期间建立的已跟踪 TCP 连接；新流被阻止；UDP conntrack 残留有界并有文档记录 |
| 无授权的救援端点 | 被阻止；静态策略从不允许它 |
| 恢复期间重新安装策略 | 已安装策略指纹改变；生效授权不再匹配，监督进程移除临时状态 |
| 重启 | Windows 持久筛选器保持安装（恢复动态会话消失，故障关闭）；Linux 运行时表被清空，除非启用 systemd 单元；文档明确说明这一点 |
| 卸载 | 只移除 OwnMesh Guards 表/子层/提供程序和已安装单元；不做系统级重置 |

## 7. 测试与验收

- **单元测试：** 策略 schema/规范化指纹（救援不在默认可放行列表中）；Windows WFP 筛选器布局/条件（以数据形式记录），区分持久对象与动态恢复对象；IPv4/IPv6/UID/接口场景的 nftables 规则渲染（包括仅回复的 `ct direction reply` 与不匹配 UID 的隔离）；授权签名/到期/nonce/指纹/设备不匹配；CLI 参数校验。
- **Windows 集成（自托管/CI）：** 使用夹具可执行文件进行事务性持久应用/回滚；验证安装程序进程退出、服务停止和重启后持久提供程序/子层/筛选器仍然存在；无接口时连接被阻止，通过测试隧道时被允许；无授权时救援端点被拒绝；恢复使用动态会话，在句柄关闭/进程退出/到期时拆除；恢复期间打开的 TCP 连接在到期时被强制关闭；UDP 残留如文档所述有界；移除后其他提供程序筛选器保留。
- **Linux 命名空间测试（特权自托管/夜间）：** 在用户+网络命名空间中，验证直连被阻止、经由测试接口/隧道的流量被允许、**仅通过回复方向接受入站回复，同时已建立的出站流不被豁免**、UID 隔离（其他 UID 不受影响）、恢复集合超时、恢复窗口结束后仍保持打开的 TCP 连接被过期监督进程关闭、到期后新流被阻止、UDP 残留有界、原子回滚，以及未启用 systemd 单元时不持久。
- **验收：** PR 上必须运行 Guards 单元测试；内核/命名空间/WFP 测试在夜间或手动发布检查清单中运行（`10-deployment-and-operations.md` D-26）；文档如实说明未经测试的环境。测试期间不在开发者日常机器上启用 Guards。

