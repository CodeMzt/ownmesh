# Self-review 02 · OwnMesh 设计文档第二轮严格自审

Status: Independent design review · 2026-12 · Scope: `docs/design/00–15`, `docs/adr/0001–0011`, `docs/reviews/self-review-01-decisions.md`（只读，未修改任何设计文档）

位置缩写：`NN:line` = `docs/design/NN-*.md`；`ADR-xxxx:line` = `docs/adr/000x-*.md`；`decisions:line` = `docs/reviews/self-review-01-decisions.md`。

## 总结

- Part A：44 项决策 **37 Resolved / 7 Partially / 0 Open**；A-01–A-06、A-10–A-19、B-01–B-06、B-08、B-11–B-15、C-01–C-06、C-08–C-10 已实质落地，7 项 Partial 见 Part A 与 Part B。
- 两个 Blocker：**R2-01** inventory 15 分钟过期后用同一 `sequence` 重签（新字节、同 `seq-<sequence>` ETag），与客户端“equal sequence with different signed bytes 即拒绝”直接冲突；**R2-05** Compose 中 control-plane 默认绑定 `127.0.0.1:8000/8001` 且 10 明确不渲染 bind 端口，Caddy/egress 的 `control-plane:8000/8001` 上游不可达。
- 安全/信任 Major：host-policy/password-ticket 新公钥没有可用的下发通道（R2-02）；target-authority 轮换的信任更新算法与 `authority-rotation v1` 投递未定义（R2-03）；password ticket 签的是 `source_name/target_name` 而非不可变 ID（R2-04）。
- 跨文档 Major：ADR-0004 仍写 HTTP-01 默认与 systemd 支持（R2-06/07）；控制台 target 注册缺 API（R2-08）；移动端 full-tunnel/per-app 与 09 禁止 split tunneling 冲突（R2-09）；文件校验限速、队列并发、恢复日志 schema 在 03/08/11 之间不一致（R2-10/11）；桌面 token 存储位置与 Web 重定向策略冲突（R2-12/13）。
- 05–08：设计系统与交互大多具体可执行，但质量档位菜单没有 RFB 协议支撑（R2-15），07 仍含未决问句和“if required”占位（R2-28），品牌方向大量借用 Apple/Claude 等外部表述（R2-30）。
- 范围与路线图：14 的任何里程碑都没有 `services/host-windows-exchange` / `services/host-linux` 的交付与退出标准（R2-16）；05–08 的自定义岛、命令面板、三端原生组件实现叠加四客户端 + guards 使 1.0 范围偏重（R2-18）；`docs/zh-CN` 镜像目录尚不存在（C-04 执行项）。
- 旧品牌扫描：00–15 与 ADR 未发现 `Personal Mesh`/`personal-mesh`；但 08:546 仍残留个人路径 `D:\MeshTools`（R2-17），15:36/101 使用 `192.0.2.10`（测试保留段，但与全库 `100.64.0.x` 约定不一致）。
- Part B 共 **31 项：2 Blocker、17 Major、12 Minor**；Top 17 见文末。

## Part A · 44 项决策落实核对

| ID | 状态 | 证据（file:line） | 若未解决说明 |
|---|---|---|---|
| A-01 | Resolved | `02:30,76,210; 04:111; 10:90,327-335; 01:300-306` | — |
| A-02 | Resolved | `04:173,193; 02:486,488; 03:216; 10:69; 01:176-180` | 唯一 HKDF 公式，未发现旧变体 |
| A-03 | Resolved | `04:194; 02:186,550; 01:191-198; 09:352; 12:192` | — |
| A-04 | Resolved | `02:206,213,237,487; 03:176; 04:172; 09:151` | — |
| A-05 | Resolved | `02:196-197; 03:323-325; 01:261-267` | — |
| A-06 | Resolved | `02:224-237,577` | — |
| A-07 | Partially | `04:195; 02:273,542; 03:144; 00:149` | 核心文档已用 `target_id`；00 术语表仍写 target certificate 绑定 “device id” |
| A-08 | Partially | `04:211-229; 02:533; 03:223; 09:135; 10:179; 13:349; 04:218-219` | 字段集合齐全；但 `host_policy_keys`/`password_ticket_keys` 的元素 schema 未定义，bootstrap 示例是无 `kid` 的裸公钥串，inventory 却是 `{kid,public_key,not_before,not_after}`（R2-02） |
| A-09 | Partially | `02:303,544; 04:226; 09:135; 10:179; 01:150; 00:153; ADR-0003:19` | `kind` 枚举与 targets-row 规则已落地；01 时序图仍写 `role`，00 术语表仍写 roles，ADR-0003 仍写 role names |
| A-10 | Resolved | `02:30,117-118; 03:114-132; 04:111; 10:187,369-381; 10:38,202-203` | — |
| A-11 | Resolved | `02:205,217,555,620; 04:329; 10:106; 12:63-67` | — |
| A-12 | Resolved | `02:97,175; 03:210; 04:380; 10:338; 11:105` | — |
| A-13 | Resolved | `02:85,126,128,137,159-160; 04:207; 03:212; 09:73,339` | — |
| A-14 | Resolved | `11:96,115-125,78-84; 02:584-596; 12:19-21` | 以 11 为准；02 §8.2 仍有数值漂移（R2-24） |
| A-15 | Resolved | `04:433; 10:397; 12:22-26,231-246; 13:212,259-263; ADR-0010` | — |
| A-16 | Resolved | `04:478; 13:283-297` | — |
| A-17 | Resolved | `00:190-193; 04:532; 12:297-301; 13:266; 14:291-295` | — |
| A-18 | Resolved | `00:93-95; 04:433-434; 12:238-241; 13:265` | — |
| A-19 | Resolved | `02:157-158,164; 03:140; 04:184-185; 10:253-254; 01:317-319` | — |
| B-01 | Resolved | `03:25,128; 04:113,393; 10:384; 08:503-509` | — |
| B-02 | Resolved | `04:325,332; 03:372; 02:555; 10:452-454` | — |
| B-03 | Resolved | `02:491,507,541; 10:455-456; 04:326` | — |
| B-04 | Resolved | `03:387-391; 04:260-288; 08:430-456; 12:107-113; 14:173-176,344-345; ADR-0009` | — |
| B-05 | Resolved | `02:609,617; 04:339,545-546; 10:523; 12:166-171` | — |
| B-06 | Resolved | `02:427-441,489,572; 04:357-358; 10:464` | — |
| B-07 | Partially | `02:252-276,461-471; 04:242; 09:137-147; 12:68-73; 14:74-77` | 端点/缓存/回滚规则已落地；但 02:274-275 的 same-sequence 重签与 02:276/04:242/09:143 的客户端拒绝规则冲突（R2-01）；authority 轮换信任更新见 R2-03 |
| B-08 | Resolved | `02:85,154; 04:174,201; 10:97,246` | — |
| B-09 | Partially | `02:497; 04:362; 10:427-430; 12:172-175; 14:127-130; 13:271` | 13 仍写“monthly restore drill”，多数文档为 quarterly（R2-21） |
| B-10 | Partially | `04:366; 10:343; 13:372; ADR-0004:24` | ADR-0004 仍写 HTTP-01 默认、DNS-01 可选（R2-06） |
| B-11 | Resolved | `03:212,278; 04:238,244; 09:151,291; 10:174-177` | — |
| B-12 | Resolved | `03:279,433; 09:302,372; 04:458; 12:137; 14:250-254` | — |
| B-13 | Resolved | `02:210,602; 04:114; 10:54,465,555` | — |
| B-14 | Resolved | `02:28,121,149; 04:205; 10:53,227,241; 12:158-161` | — |
| B-15 | Resolved | `03:25; 04:113,342,391; 10:384` | — |
| C-01 | Resolved | `10:82-88,133-168; 12:162-165; 13:263` | — |
| C-02 | Resolved | `12:178-181; 13:63,203,435; 14:23,237-279; 15:1-166` | — |
| C-03 | Resolved | `01:345-352,388-402; ADR-0008..0011` | ADR 文件与 contracts 路径条目均存在 |
| C-04 | Resolved | `00:56-58; 09:5; 13:138-149; 14:47-50; 12:216` | 政策已写入；仓库尚无 `docs/zh-CN` 镜像树，作为 1.0 执行项跟踪 |
| C-05 | Resolved | `03:278; 04:439; 09:284,412-414; 00:98-101; 12:134-136` | — |
| C-06 | Resolved | `10:38,202-203,319; 03:137; 01:304-306; 12:145-148` | — |
| C-07 | Partially | `02:605-609,613; 04:536; 10:126,514; 12:166-171; 03:218` | 03 仍写“Migration-only legacy verifier grace is owned by 02/10”，与已移除冲突（R2-23） |
| C-08 | Resolved | `04:538-551; 02:611-617; 10:516-527; 12:166-171` | — |
| C-09 | Resolved | `02:146; 10:235,275-279,315; 12:145-148` | — |
| C-10 | Resolved | `08:16-24; 07:26-28; 12:103-106; 14:161-168; 11:80` | — |

## Part B · 第二轮问题清单

| ID | 级别 | 位置 | 问题 | 修复建议 |
|---|---|---|---|---|
| R2-01 | Blocker | `02:274-276; 04:242; 09:143; 14:92-93` | 02:274 规定缓存文档 15 分钟过期后用**当前 sequence** 重新签名、可“refreshed expiry”；02:276/04:242/09:143/14:93 又要求客户端拒绝“equal sequence with different signed bytes”。新 `issued_at/expires` 必然产生不同签名，15 分钟后所有合规客户端都会拒绝刷新；同时 ETag 仍是 `"seq-<sequence>"`（强 ETag 下表示已变而验证器不变）。 | 每次重签都推进签名序列（或引入被签名的 `generation` 并定义 `(sequence, generation/issued_at)` 单调规则）；ETag 改为包含 generation/hash 或 `seq-<sequence>-<generation>`；把 authority/host-policy/password-ticket 密钥集变更列入 `inventory_sequence` 递增条件；同步 02/04/09/14 与向量测试。 |
| R2-02 | Major | `02:555,557; 04:178,218-219,243,339; 10:106; 09:137` | host-policy 文档 schema 没有 `host_policy_keys`/`password_ticket_keys`；受管主机走 Target auth，不访问 Session 鉴权的 signed inventory；bootstrap 是一次性的。于是“hosts accept both kids during overlap”（02:557）和迁移后“新 password-ticket key 通过 host-policy-signed config 分发”（04:339）没有可实现的线路；bundle 中 key 还是无 `kid` 的裸公钥串，与 inventory 的对象列表不一致。 | 在 host-policy 响应（或单独经当前 pinned key 签名的 key-announcement）中携带 `kid+public_key+not_before+not_after` 的 host-policy/password-ticket key set；主机只在签名验证通过后更新 pin 集；统一 bundle 与 inventory 的 key 对象 schema；增加 7-day overlap + 迁移后首次 ticket 的 E2E。 |
| R2-03 | Major | `04:177,196,242; 09:140; 02:180,192,274,557; ADR-0011:17-19` | target-authority 轮换的信任更新路径不统一：02/04 要求用 bundle 中单数 `authority_key` 验签；09:140 允许从已验证 inventory 的 `authority_keys` 追加信任；`OwnMesh authority-rotation v1` 只在 04 §3.3 定义，02 没有签发/投递端点；`inventory_sequence` 变更清单不含 authority key 集；ADR-0011 写 “authority keys” 复数而 bundle 是单数。 | 明确唯一算法（建议：仅信任当前 anchored key 签名的 inventory 中新增的下一个 authority key，持久化 key 集与 overlap 窗口；若保留 rotation 文档则定义投递端点与验证规则）；把 key 集变化纳入 sequence bump/cache 失效；对齐 bundle schema 与 ADR-0011。 |
| R2-04 | Major | `02:552; 04:198,336,242,342` | password ticket 的签名消息是 `OwnMesh desktop password v1\n{source_name}\n{target_name}\n{challenge}\n{expires}`，用展示名绑定 source/target；而 04:242/04:342 规定展示名不可信、target 证书用 `target_id`，主机无法验证不可变 target 身份，重命名/重复标题会产生歧义。 | 签入 `source_id`/`target_id`（展示名可作未签名/仅展示的附加字段），主机校验 ticket 的 `target_id` 等于其已注册 target；同步 pairing、authorize 流程、golden vectors 与 02/04/09。 |
| R2-05 | Blocker | `02:117-118; 10:48-51,69,297,334-335` | 02 默认 `server.bind=127.0.0.1:8000`、`internal_bind=127.0.0.1:8001`，且 `internal_bind` 校验禁止 `0.0.0.0`；10:297 明确 bind 端口不由 `deployment.toml` 渲染、保留默认；但 Caddy 上游是 `control-plane:8000`，egress 和 host-policy 通过 `control-plane:8001` 访问。按文档实现时两个受支持 Compose profile 的容器间上游都不可达。 | 在 10 §3.4 明确渲染 `server.bind`/`server.internal_bind`（允许私有网络内 `0.0.0.0` 或容器私网 IP，并设置 trusted_proxies），或改为显式容器地址；加入 `docker compose config` + 容器间 health 测试和 single-host/split 集成门禁。 |
| R2-06 | Major | `ADR-0004:24; 04:366; 10:343; 13:372` | ADR-0004 仍规定 “ACME (HTTP-01 default, DNS-01 optional)”，与 B-10/04/10/13 的默认通配符 DNS-01、overlay-only 名称不支持 per-name DNS-01、HTTP-01 不用于这些名称相反。ADR 是决策记录，不能与规范文档并存两套默认。 | 修订 ADR-0004（或加 superseding 注记）：默认 wildcard DNS-01；HTTP-01 仅作公网 vhost 可选方案且需说明 CT 暴露；同步 10/13 的引用与测试。 |
| R2-07 | Major | `ADR-0004:22-23; 00:90-92; 10:74-75; 13:363` | ADR-0004 说 systemd/non-container 部署仍作为高级路径支持；00 说 server 通过 containers 和 systemd；10 §1.3 明确 1.x 不支持 Headscale/control-plane/egress 的原生 systemd 部署、旧 server units 被移除；13 的支持平台只列 containers。 | 统一为 1.x containers-only（推荐），修订 ADR-0004 和 00；若保留 systemd，则在 10/13/14 增加交付物、加固要求和测试门禁。 |
| R2-08 | Major | `07:275-280,208-211; 02:189-193,536,542; 10:119` | 07 的控制台 “Enroll managed computer” 接收 target descriptor/SSH host fingerprint 并签发证书，但 02 没有端点/action 为已有设备创建或更新 `targets.ssh_host_fingerprint`：`PATCH /devices` 明确不改 pins，`issue-certificate` 要求已 pin 的 host key，只有 `meshctl target enroll` 提到该动作；07 的 Add device 表单也不收集 pin。主机密钥轮换（04:344）同样缺少 API。 | 增加受 Write/权限保护的 target pin 注册/轮换 action 与 audit/state 规则（或在 UI 明确降级为显示 `meshctl target enroll` 命令并移除“控制台接受”承诺），同步 07/02/10 与测试。 |
| R2-09 | Major | `03:263,267; 09:290-291` | 03 §4.2 以 full tunnel（0.0.0.0/0、::/0）为基线，并允许 Android `VpnService.Builder` per-app include/exclude 排除；09 §5.2 却从 profile 取 “routes (overlay prefixes and egress policy; never broader than the profile)”，并声明 per-app split tunneling 在 1.x out of scope、不得 `allowBypass()`。两套路由范围/泄漏边界直接冲突。 | 先定 1.x 移动端唯一路由模型（推荐：默认 full tunnel + 可选 per-app 排除），明确 envelope/路由字段、VpnService.Builder 行为、DNS/泄漏边界；同步 03/09/07/10 与测试。 |
| R2-10 | Major | `03:431-432; 08:465-469; 11:212-213` | 03:431 明确 “verification readback and hashing count as transfer work on the wire” 且受速率限制，03:432 允许 one active upload + one active download（可配 1–4）；08:465-469 和 11:212-213 却写 sequential per workspace、readback/hash 不限速。速率限制承诺、吞吐预算和测试无法同时成立。 | 选定唯一规则：若 readback 计入计费/限速则 08/11 改为一致；否则 03 改为区分 payload 与本地/服务端校验并更新 token-bucket 说明。统一队列并发模型与 07 的 “Sequential” 文案。 |
| R2-11 | Major | `03:425-426; 08:470-472; 09:107` | 恢复日志契约分叉：03:425 记录键是 peer/account/host-key pin/direction/local path/remote path 的 SHA-256，记录只含 `id,size,mtime,bytes,digest,schema`，不含文件名；08:470 的 `transfers-v1/<hash>.json` 却含 binding、direction、chunk bitmap/size、temp file id。字段集与哈希输入不同，跨端 journal/golden 无法一致。 | 在 `contracts/protocol` 定义唯一的 journal schema（字段、哈希输入、chunk 粒度、fsync 间隔 4 MiB），03/08/09 改为引用它；断点恢复向量和跨端互操作测试。 |
| R2-12 | Major | `08:397-401; 04:237,254-256` | 08 §9.2 一边说 trust state 含 `token` 存入 “integrity-protected app data file”，一边说 sensitive tokens/credentials 进入 OS vault；04 §4.3/§4.6 要求 subscription token 存在 platform keystore（Windows Credential Manager / Linux Secret Service）。实现者可能把 token 落入应用数据文件，降低 at-rest 保护。 | 明确 app-data 仅存非秘密 trust metadata（origin、authority key 集、device id、DNS rules、bundle digest）；subscription token/device key/VNC credential 只入 OS vault；启动/不可用时 fail closed 与迁移规则写入 08/04。 |
| R2-13 | Major | `08:157-160; 04:244; 03:177,212; 09:151` | 08 的 Web API 客户端允许同源重定向跟随；04:244、03:177/212、09:151 对 control/bootstrap/subscription 请求要求不跟随重定向，08:403-405 的 Rust 客户端也实现 no redirects。Web 与桌面行为分叉，且违背规范。 | Web 控制面/订阅请求使用 `redirect: "error"`（或仅对明确列出的无凭据 GET 记录例外并加测试）；同步 08 与 04/03/09 的客户端行为测试。 |
| R2-14 | Major | `07:159,194,197-198; 05:202; 02:189,193,201,536` | UI 与 API 字段/校验漂移：07:194 与 05:202 的改名规则是 2–32 字符，02:536 的 `display_title` 是 1–48；07:198 依赖 `can_change_egress`，02 的 device 投影/limits 未定义该字段；07:159 读取 `presentation.order`，02:189/193 只有 `presentation`（未展开）与 `display_order`。 | 以 02/OpenAPI 为准补齐字段和 schema，或修改 UI 文案/逻辑；把改名长度、`can_change_egress`、presentation 结构加入 OpenAPI 与共享 mock fixtures，加 contract/E2E 断言。 |
| R2-15 | Major | `07:309-313; 03:343,397` | 07 的远端桌面 HUD 提供 Auto/Clear/Balanced/Low bandwidth 质量档位与 hysteresis，但 03 §6.1 明确 1.x 不提供 Tight QualityLevel/CompressLevel、JPEG/PNG 有损子编码，03 §6.7 也把有损编码放到 P3。当前协议没有任何 1.0 可实现的档位调节手段。 | 在 contracts/03 定义 1.0 可用的档位机制（帧率上限、色彩深度、分辨率缩放或输入提示）并测试；否则从 06/07 删除或标为 1.x 后演进，不承诺现有菜单。 |
| R2-16 | Major | `14:18,118-135,153-204,237-263` | 路线图只在 WS4 所有权表提到 `services/host-windows-exchange` 与 `services/host-linux`；M1–M5 的交付物和出口标准均无 host agent/gate、host-policy 轮询器、30 秒会话终止、Windows Exchange 路径安全或 Windows CI 验收。M5 的 Android 远程桌面却以它们可用为前提。 | 把 host 服务拆为明确工作包加入 M1（协议/策略）、M2（打包/安装）、M3（桌面联调与安全验收），并加入 B-01/B-02/B-15、跨平台路径 corpus、30 秒吊销测试和 Windows CI 出口条件。 |
| R2-17 | Major | `08:546; 00:42-44; 13:5; 10:5` | 08:546 仍出现个人部署路径 `D:\MeshTools`；违反“no personal data/paths in source”与 13 personal-data guard 的零容忍目标，也是本设计集中唯一的旧本机路径泄漏。15:36/101 的 `192.0.2.10` 属保留文档地址，不构成个人数据，但与全库 `100.64.0.x` 示例约定不一致。 | 删除 `D:\MeshTools` 改为“绝对工具路径”的通用描述；把 `check_personal_data` 扫描范围显式包含 `docs/design` 与 ADR；15 示例统一到 `100.64.0.x`（或记录保留段约定）。 |
| R2-18 | Major | `06:265-267,333-361,400-408; 07:159-178,311-313; 08:303-335; 14:281-319` | 05–08 把 1.0 扩大到：三端各自实现的自定义组件库、双轨道设备岛（拖拽/吸附/持久化/分页/键盘微调/几何引擎与性能断言）、命令面板、质量档位与 hysteresis；同时 14 的 M3 还承载 Tauri 全量迁移、Rust VncAuth 硬门禁、signed inventory，M5 把 Android 与 guards 捆绑，M6 要求四客户端 + 双语镜像。路线图没有人力、日历或明确 cut-line，范围与一项发布的可交付性不匹配。 | 明确 1.0 cut-line：保留静态轨道/列表回退，拖拽持久化、分页、命令面板、质量档位延后到 1.x minor；为 14 增加粗略日期/owner/候选裁剪清单，并据此修订 00 §9 的 1.0 定义；把 05–08 中非 1.0 必需项标为后续。 |
| R2-19 | Major | `05:146; 10:201; 03:363` | Magic DNS 后缀规则互相矛盾：05 说 `.internal` “under the operator's domain; never the product name”，示例却是 `mesh.internal`；10 默认 `mesh.internal` 且明确 “`.internal` only, never under `instance.domain`”。两套域名策略无法同时配置，而且默认值直接用了旧产品前缀。 | 选定唯一后缀策略（推荐 operator 域下 `<suffix>.<domain>` 或独立 `.internal` TLD 且不使用产品名），同步 05/10/03 与配置校验/示例。 |
| R2-20 | Minor | `05:204-245; 13:165-178; 00:145; 10:219-221; 07:233` | 05 自称权威术语表，13 的 seed glossary 却冲突：Trusted device=可信设备 vs 受信任设备；Managed computer/受控电脑 vs Managed host/受管主机（00/04/09/10 用 managed host）；Grant/Permission=权限 vs Grant=授权；05 把 Quota cycle 标为 “Billing cycle/套餐周期”，而 00 明确 1.x 非目标含 billing，07 也沿用 Billing cycle。 | 把 `contracts/i18n/glossary.json` 作为唯一源，统一英文与中文术语（建议 Managed host=受管主机、Grant=权限、Trusted device=可信设备、Quota cycle=配额周期/用量周期），删除 “Billing cycle” 词条；加 glossary parity 检查。 |
| R2-21 | Minor | `13:271; 02:497; 04:362; 10:429; 12:174; 14:129` | 13 §5 写 “monthly restore drill”，而 B-09、02、04、10、12、14 均为 quarterly；运维/测试频率不一致。 | 统一为 quarterly（或全部改 monthly 并说明成本），同步 12/13/14 的 gate 描述。 |
| R2-22 | Minor | `10:119,429; 10:110; 02:542,497; 04:195` | CLI 与契约不一致：`meshctl target enroll --transport ssh\|exchange` 的 `ssh` 不是契约枚举 `linux-ssh`；`meshctl restore --from <archive>` 与 02:497 及 10:110 的 `--file` 别名不同。 | 统一 `--transport linux-ssh\|exchange` 与 `--file`（或兼容两者并在文档标明 alias）；更新 CLI 参考与迁移/恢复测试。 |
| R2-23 | Minor | `03:218; 02:609,613; 04:536; 10:525` | 03 仍写 “Migration-only legacy verifier grace is owned by 02/10”，但 C-07 已移除 `legacy_grace`/`--preserve-legacy-verifiers`，02/04/10 均明确无 grace。 | 删除该句，改为“无 legacy verifier grace”；在迁移测试中显式断言不存在该状态/flag。 |
| R2-24 | Minor | `02:584,588,593,596; 11:67,96,106,109` | 02 §8.2 声称镜像 11，但数值与阈值漂移：control-plane idle RSS 256 MiB vs 11 的 220 MiB；`GET /sub` 缓存 p95 50 ms vs 11 的 30 ms（未缓存 150/300 vs cache-miss 250）；回归阈值 02 写 20% fail，11 写 Track 回归 >10% 需说明。 | 以 11 为唯一来源，02 删除重复数字或逐项抄齐；统一 gate/track 与 waiver 规则。 |
| R2-25 | Minor | `13:181; 08:87-88,250-251; 05:74; 01:332-375; 13:415-437; 12:192,100; 06:515; 08:351` | 路径/清单漂移：13:181 写 `apps/web/src/i18n/en.json`，08 是 `src/i18n/catalogs/en.json`；05:74 的 `design/brand/brand-sheet.png` 不存在（只有 HTML）；01 仓库布局未列 `design/brand`、`design/demo`、`security/`、`TRADEMARK.md`、`SUPPORT.md`、`REUSE.toml`；12:192 的 `rfid-*` 应为 `rfb-*`；12:100 的 E2E 宽度（345/390/1240/1360）与 06:515/08:351（含 320/768/840/1440）不一致。 | 修正路径、补齐布局清单与资源（或在 05 删除 PNG 承诺）；统一 E2E 宽度矩阵并在 CI 校验路径/链接/资源存在性。 |
| R2-26 | Minor | `08:207-214; 02:197; 03:325` | Web 实时流方案用原生 `EventSource`，自定义重连却声称“preserving Last-Event-ID”：浏览器只在自身自动重试时保留该请求头，新建 EventSource 无法手动设置 `Last-Event-ID`；关闭后的自定义退避重连只能丢失该头（或依赖 reset 重取历史）。 | 改用基于 `fetch` 的 SSE 流解析器以手动发送 `Last-Event-ID` 和退避，或明确 custom reconnect 后接受 reset/重取并调整 08/02/03 语义；补充浏览器 E2E 验证重连恢复窗口。 |
| R2-27 | Minor | `15:50-51,89-107,110-119; 04:165,191-202,206-207` | 15 引入新的 Ed25519 恢复密钥与域分离前缀 `OwnMesh guard recovery v1`、策略指纹 canonical JSON，但 04 §3.3 的注册表/§3.4 key register 未登记该前缀与密钥用途，04:165 要求新前缀/密钥类型先注册到 registry 与 contracts/protocol；15 的 canonicalization 写“sorted keys, UTF-8, no whitespace”而非 RFC 8785；恢复密钥的离线保管/轮换/吊销也未纳入 04/13/10。 | 在 04 §3.3/§3.4、contracts/protocol、golden vectors 中登记 guard recovery 前缀与密钥用途；明确 RFC 8785 与策略 canonical 序列化；在 15/10/13 增加离线密钥保管、轮换与吊销流程。 |
| R2-28 | Minor | `07:384-385,422,106; 02:516-528` | 规范 UX 文档中保留未决问句/占位：copy diagnostics 是否包含 device addresses（“device addresses? ... only if user explicitly includes?”）；窗口关闭托盘行为（“only if ...? Simpler:”）；“Pending admin approval (if required)”，但 02 §7.1 状态机没有 admin approval 状态或 action。 | 把三项写成明确决定并删除问号；若需要 admin approval，则在 02 增加审批状态/action/API 与测试，否则删除该分支。 |
| R2-29 | Minor | `07:362-363; 03:401-420; 04:391` | 07 §3.7 提供 New folder、Rename、Move、Copy、Trash（配置的 recycle folder）与 Restore，但 03 的文件协议只规格化 upload/download/journal/no-overwrite；04:391 的 host gate 入口也只列 SFTP/direct-tcpip/clipboard/rotation，没有 Trash/回收站语义。 | 在 03/contracts 定义这些文件操作的范围、原子性、回收站命名/清理与权限，并加入 golden/host 测试；或明确 1.x 仅支持新建/改名/移动并移除 Trash/Restore 文案。 |
| R2-30 | Minor | `06:12; 09:240; ADR-0008:15-17; 05:225,66` | 品牌方向仍以第三方产品/商标作规范表述（“Apple clarity × Claude calm”“Claude-like”“iOS-like”；ADR-0008 用 Apple HIG、Linear-style、iOS blue、Claude-like），与 05 的 Owned/Calm/Precise/Native/Open 品牌支柱和品牌自有语调不一致；05:225 的 “丽萨” 无任何定义，疑为遗留专名。 | 用 OwnMesh 自有 token/design language 描述方向（如 warm alabaster、分层表面、原生结构），第三方名称只可放在非规范性历史背景；删除/解释“丽萨”。 |
| R2-31 | Minor | `04:227; 02:112,213; 03:575-579; 09:299; 04:183; 10:349-352` | 次要陈旧表述：04:227 的开发开关 `MESH_DEV_INSECURE=1` 未在 02 配置定义（02 用 `development.insecure_http`/`MESH__*` 且未知 MESH__ env 会失败）；02:213 说 Clash SPKI pin 来自 “signed bootstrap metadata”，但 pin 实际来自 subscription（03:226/04:183），bootstrap 无该字段；03 §10 仍将 HY2 证书模式、Android FGS 类型列为 open，而 04:183/10:349-352、09:299 已作决定。 | 统一为 02 定义的 config/env 名称；把 Clash pin 描述改为来自签名订阅/部署证书；关闭或更新 03 §10 的 open decisions 状态。 |

## 必须在 GPT-6-Astra 外部评审前修复的 Top 17

1. **R2-01**（Blocker）— signed inventory sequence/重签/ETag 矛盾；这是客户端信任链与 15 分钟刷新正确性问题。
2. **R2-05**（Blocker）— Compose bind 默认导致 Caddy/egress 无法访问 control-plane 8000/8001；受支持部署无法按文档工作。
3. **R2-02** — host-policy/password-ticket 密钥轮换无下发通道，且 bundle/inventory key schema 不一致。
4. **R2-03** — target-authority 轮换信任路径、`authority-rotation v1` 投递与 sequence 变更规则未闭合。
5. **R2-04** — password ticket 用展示名而非 `target_id` 绑定，违反“display names never authorize”。
6. **R2-06** — ADR-0004 的 TLS 默认与 B-10 相反（HTTP-01 vs wildcard DNS-01）。
7. **R2-07** — ADR-0004/00 与 10 §1.3 对 systemd/non-container server 支持相反。
8. **R2-08** — 07 的控制台 target 注册/密钥轮换没有对应 API，主机密钥轮换无路径。
9. **R2-09** — 03 与 09 对移动端 full tunnel/per-app 路由模型相反。
10. **R2-10** — 文件校验是否计入限速与队列并发模型在 03/08/11 冲突。
11. **R2-11** — 恢复日志 schema 在 03/08 不一致，跨端续传契约不成立。
12. **R2-12** — 桌面端 subscription token 存储位置（app data vs OS vault）未统一定义。
13. **R2-13** — Web 客户端允许同源重定向，违反 04/03/09 的 no-redirect 规则。
14. **R2-16** — 路线图缺 host-windows-exchange/host-linux 交付与验收，远程桌面与 30 秒吊销无里程碑。
15. **R2-17** — `docs/design/08:546` 残留个人路径 `D:\MeshTools`，违反个人数据门禁。
16. **R2-18** — 1.0 范围（05–08 自定义组件/交互 + 四客户端 + guards + 双语镜像）与路线图资源/裁剪线不匹配，需先确定 cut-line。
17. **R2-19** — Magic DNS 后缀在 05 与 10 之间相反（域下 vs `.internal` TLD，且默认使用 `mesh.internal`），会让 Headscale/profile 配置分叉。

## 可留待实现阶段处理的项

- **M3 前关闭的 UI/协议细节**：R2-14（UI/API 字段与改名长度对齐）、R2-15（质量档位改为可实现机制或移除）、R2-26（EventSource/Last-Event-ID 实现方式）、R2-28（07 未决问句与 admin approval 分支）、R2-29（Trash/Restore/文件操作协议）。
- **M2 / 配置冻结前**：R2-22（CLI 枚举/flag）、R2-23（03 旧 legacy grace 句）、R2-24（02 预算数值镜像 11）、R2-31（开发 env 名、Clash pin 文案、03 open decisions）。
- **运维/治理文档**：R2-21（季度恢复演练统一）、R2-25（i18n 路径、brand-sheet.png、仓库布局清单、`rfb-*` typo、E2E 宽度矩阵）。
- **WS9 guards 开工前**：R2-27（注册 guard recovery 域分离前缀/密钥用途，补 RFC 8785 与离线密钥轮换流程）。
- **UI 文案与翻译冻结前**：R2-20（统一术语表，删除 Billing cycle/套餐周期）、R2-30（品牌方向去第三方商标表述、删除“丽萨”）。
- **额外未单列的小项**：target certificate 的 `not_before/not_after` 默认有效期、renewal 周期与 serial 生成策略未定义（02:542/04:342 只有字段）；C-04 的 `docs/zh-CN` 镜像树尚未创建，需在 1.0 前按 13 §4 设为 release blocker；05–08 的截图/规格需随实现保持同步。
- **回归建议**：在 `docs` CI 中增加上述路径/字段/默认值一致性检查，并让 personal-data 扫描覆盖 `docs/design` 与 `docs/adr`，避免下一轮再出现类似 08:546 的残留。
- **已抽查且未发现阻断问题的项**：a11y 关键约束具体可执行（06:470-489 的 44 px 触控/200% 缩放/减少动态；抽查 `ink.tertiary` #75726B 对 canvas 4.56:1、card 4.80:1，达到 06 §9 的 4.5:1 声明）；全部设计文档的 `NN §x` 章节引用、ADR/设计文件名引用和 TOC 锚点均可解析（历史 `self-review-01.md` 的旧编号按文件约定保留）；00–15/ADR 中未发现 `Personal Mesh`/`personal-mesh` 旧品牌（仅历史评审文件保留旧名）。
