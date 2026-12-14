# 14 · 交付路线图与工作分解

状态：待评审草案 · 依赖：全部设计文档（`00`–`15`）、`contracts/` 与 ADR 集

本路线图将设计转化为可验证的增量。每个里程碑都有可演示的结果、明确的退出标准，以及可在干净检出中运行的测试。工作按目录所有权互不重叠的工作线划分，使并行贡献者/子代理能够在没有合并冲突的情况下工作。

## 1. 工作线与所有权

| 工作线 | 负责目录 | 主要产出 |
|---|---|---|
| WS0 基础 | 根文件、`contracts/`、`.github/`、`tools/` | 仓库基线、许可证/治理、设计令牌、契约、CI 骨架、版本同步、发布签名交接工具 |
| WS1 控制面 | `services/control-plane/`、`packages/policy/` | FastAPI 服务、数据库 schema/迁移、认证、API、门户、流量、测试 |
| WS2 部署 | `deploy/`、`services/egress-proxy/`、`services/egress-ctl/`、镜像文件 | 单主机与拆分 Compose：管理端仅覆盖网络、仅公共门户路由、Caddy `admin off` 且显式配置 `protocols h1 h2` 与公共 `hs` 允许列表、覆盖网络地址采纳、按服务 UID/GID/挂载矩阵（`egress-proxy` 10002/`egress-ctl` 10003）、按 UID 防火墙的出口拆分、UDS 对端 UID 认证（`auth.sock`/`gost-auth.sock`，可选 `proxy-stats.sock` 仅辅助/诊断）与仅回环统计 API `127.0.0.1:21090`/`:21091`、公共 HY2 `0.0.0.0:443/udp` 与仅覆盖网络的 SOCKS/流量/指标、出口待定/注册与 TLS 签发/续期/固定值暂存（旧证书对回退/重载）、密封已签发引导包 blob 的备份/恢复隔离擦除、使用只读 `ops.token` 和主机路径备份签名密钥的主机侧备份 helper/冻结/Headscale 静默，以及备份/恢复/离线验证脚本、冒烟测试、快速开始 |
| WS3 Web/桌面 UI | `apps/web/` | 带路由、采用设计令牌的双语 React UI，远程/文件门控仅限 Tauri；性能修复；Vitest/Playwright |
| WS4 桌面核心/主机 | `apps/desktop/`、`services/host-agent/` | Rust 工作区/核心、运行时配置、Rust 主导的 VncAuth WebSocket 桥、`apps/desktop/third_party/novnc/` 下打包的固定上游 noVNC + 第一方小型补丁（含 MPL-2.0 声明/补丁/构建脚本与真实线路跟踪）、共享 Go 主机代理（Windows/Linux 适配器：进程内 SSH、RFB 防护（包括经验证的 SetPixelFormat/允许编码）、基于 `GetTickCount64`/恢复即关闭回退的单调策略租约、G3-03 主机策略验证与持久主机密钥固定值、主机主导的 `ownmesh-transfer` begin/resume/write/commit/abort 子系统、SFTP/文件操作）、打包 |
| WS5 共享 Go 引擎 | `packages/remote-go/` | 拆分内部包、C ABI/JNI 导出、跨语言黄金向量（Python/Rust/Go/Kotlin/ArkTS/TS）、G3-02 追赶/规范解码器格式向量、主机传输客户端流程、竞态/模糊测试 |
| WS6 HarmonyOS | `apps/harmony/` | 重构后的 ArkTS、双语资源、通用化引导、物理网络门户获取、构建脚本、HAP 检查；发布标签 HAP 构建必须在自托管 Windows 运行器/指定构建机器上执行，PR 仅运行静态/逻辑检查（`harmony-static`），可选的每夜冒烟构建与之区分且绝不作发布豁免 |
| WS7 Android | `apps/android/` | Compose 应用、固定源码的 libbox VpnService、JNI 引擎、i18n、测试、APK 构建 |
| WS8 保障与文档 | `docs/`、`tests/`、`CHANGELOG.md`、评审记录 | 翻译、验收、基准测试、评审门禁（G3 收口证据）、补丁版 noVNC 的 MPL 源码/声明审计、发布签名交接、发布说明 |
| WS9 Guards | `packages/guards/`、`docs/design/15-guards.md` | WFP/nftables 策略生成器、签名的短时恢复票据、单元测试、隔离命名空间/Windows 内核测试、文档 |

规则：

- 工作线可在其自有目录新增文件，并在 `contracts/` 中提出契约变更；契约变更需 WS0 评审并同步所有消费方。
- 跨领域重构由单一负责人执行；负责人在接口变更落地后，其他工作线再变基。
- 每个里程碑结束时，主机上所有可用工具链的 `tools/check.sh`（或等效 PowerShell 脚本）均须通过，并记录验证表。

### 1.1 1.0 范围边界与资源投入（R2-18）

1.0 范围固定为现有产品能力，加上本设计集中的安全、打包与双语基础；新的交互想法明确可分离，从而避免发布受打磨项牵制：

| 分组 | 条目 | 规则 |
|---|---|---|
| **1.0 必须项 — 现有能力对等** | 四类客户端及现有能力对等（Web/桌面管理端；桌面/HarmonyOS/Android 的远程桌面/文件；HarmonyOS VPN/远程/文件；09 §8 中的 Android M1–M3）；运行时引导，包括密封已签发引导包存储/查找/擦除 + 带已签名权威状态/content_digest 的按主体签名清单、G3-02 追赶和必须双签（304）+ Rust 主导的 VncAuth WebSocket 桥 + 固定并打补丁的 noVNC（含真实线路跟踪）+ 共享主机代理（含单调租约（`GetTickCount64`/恢复即关闭）、持久主机密钥固定值、RFB SetPixelFormat/允许编码防护，以及主机主导传输）；Fresh/step-up 与本地 403/429 错误、引导包/重置注册生命周期、双角色、验证器可写迁移、恢复隔离、`covered_ms`、具备现有能力的 Guards（G1-20 测试，默认禁用）；单主机与拆分 Compose，使用真实固定版本 Headscale、Caddy `admin off` 且配置 `protocols h1 h2`、公共 hs 允许列表、按服务 UID/挂载（`egress-proxy` 10002/`egress-ctl` 10003）、出口拆分/防火墙/UDS 认证、待定/注册/TLS 续期/旧证书对回退、公共 HY2 UDP 443 共存、主机侧备份 helper/冻结/静默（包括密封引导包）、只读 `ops.token` 与唯一 `maintenance_in_progress`、拆分干净启动；双语 UI 目录与完整 EN/zh-CN 文档；CI/测试/性能/安全门禁，包括 M0.5 G2 重点示例、六项 G3 收口证据，以及 1.0 前在自托管浸泡运行器上完成的连续 24 小时浸泡 + 账本 | 未验证 → 发布阻塞；移除或推迟现有能力或强制门禁，须由负责人记录范围缩减（若改变范围则需 ADR），绝不能静默通过 |
| **1.0 应做项 — 新增打磨（可在 1.0.x 发布）** | 旧版能力集中未包含的新增交互打磨：命令面板（`Ctrl/Cmd+K`）、额外的键盘/游戏化打磨、动画视觉快照、超出最低要求的已签名 Windows 构建、额外语言区域脚手架、shell 补全、选择/拖放之外的触觉反馈 | 无需 ADR 即可从 1.0 发布说明中删除；在 CHANGELOG/issue 中跟踪；不得成为推迟能力对等的理由 |
| **1.0 之后** | 有损/硬件 RFB 编解码器、按应用分流、原生 iOS/macOS、Android 主屏幕小组件、多用户/多租户、插件生态、en/zh-CN 之外的其他语言区域 | 不得阻塞 1.0；仅保留设计钩子 |

资源假设（G1-21）：一位创始维护者协调专业贡献者及各工作线的代理；每条工作线设单一负责人，并通过 WS0 评审契约变更。日期以里程碑门禁表示，而非日历承诺；在 M3 和 M5 入口评审时，维护者复查剩余的 **1.0 必须项**，并将任何未验证的**应做项**移至 1.0.x。未经 ADR 或在发布评审中记录负责人批准的范围缩减，任何条目不得从必须项移入应做项；缺少环境证据即 **BLOCKED**（§1.2），绝不得记为通过。

### 1.2 强制证据规则（G1-21）

不存在“在运行器/环境允许的情况下”的豁免。以下各项是 1.0 必需的证据，必须在指定的运行器/构建机器上产生：

- **M0.5 垂直切片**（§2，在并行客户端实现之前）：固定版本 Headscale + 单主机与拆分干净启动 Compose（主机网络 + Unix 套接字，Caddy `admin off` 与 `protocols h1 h2`，按服务 UID/挂载，出口代理/ctl 拆分与待定/注册，出口 TLS 续期/旧证书对回退），跨重启和权威/主密钥轮换的密封已签发引导包存储/查找/擦除，两个客户端按主体双签清单/304（含已签名状态/`content_digest`）与 G3-02 追赶，主机代理 SSH/RFB 防护/SetPixelFormat/单调租约（`GetTickCount64`/恢复即关闭）/主机主导传输及持久化主机密钥固定值，两套配置引导（IPv4/IPv6），实际打包补丁版 noVNC 的真实线路跟踪，Caddy+HY2 UDP 共存，主机侧备份 helper/冻结/Headscale 静默 + 组合清单与恢复隔离（包括密封引导包 blob），只读 `ops.token`/唯一 `maintenance_in_progress`，Fresh step-up 403/429，重置注册，G2 六个重点示例（退役权威附加签名、时钟偏移租约、清单刷新摘要/会话、相邻容器 Caddy 管理拒绝、停用生命周期 proxy_only/重置注册、SetPixelFormat + 主机传输上传/恢复），以及六个 G3 收口用例（引导定位符持久性、错过轮换、主机轮换重启、出口防火墙、真实桌面协商、UDP 共存）。
- **HarmonyOS HAP 构建**：作为强制发布标签门禁，在自托管 Windows 运行器或指定构建机器上执行；PR 仅运行静态检查（`harmony-static`）；可选的每夜冒烟构建与之区分，绝不作发布豁免。
- **Android 构建**、Windows 和 Linux 主机集成，以及真实固定版本 Headscale/Compose 单主机与拆分的验收。
- **Guards 内核测试**：每夜在特权自托管 Linux/Windows 运行器上运行；**1.0 前连续 24 小时浸泡**在自托管 `soak` 运行器/VM（或外部监督的 VM）上完成，并附**基准账本**，含持久指标/日志/校验和/时间戳与清理证据；**备份/恢复隔离**与 **Fresh** 证据；**G2-01..G2-15 重点验收证据**；**G3-01..G3-09 收口证据**，包括 GetTickCount64/恢复即关闭、维护 helper 实际路径与唯一 `maintenance_in_progress` 错误码、补丁版 noVNC 的 MPL/源码/补丁检查，以及发布检查中的 HAP 标签门禁措辞。

若缺少所需的 CI 运行器、设备、构建机器或浸泡运行器/VM，结果为 **BLOCKED**。负责人记录缺失环境，并在发布评审中提供该环境，或给出明确的范围缩减/推迟；绝不得写成通过、跳过或豁免。缺少 `soak` 运行器/证据时，绝不用多次全新的 6 小时 GitHub 托管运行替代（G2-14）。

### 1.3 发布启动治理与签名（G1-21）

首次开源发布只有一位人类维护者/创始人；在出现更多维护者之前，发布经理和安全官角色可由该人兼任。发布签名由维护者在离线环境使用硬件令牌完成（构建 → 离线签名 → 发布时验证产物未改动，ADR-0010）。任命第二位维护者后，强制实行双人保管；不要把双人控制描述为发布启动阶段的事实。维护者少于 3 人时的重大决策需要维护者批准 + 7 天懒共识；维护者达到 ≥3 人后需要两名批准（见 `13` §3）。发布检查表对每个产物和阶段仅采用一条分级/保管规则（`12` §6、`13` §5、ADR-0010；G2-15）；移动端签名引用同一规则，不单独定义保管规则。

### 1.4 G2 验收证据矩阵

| 发现项 | 要求的重点证据 | 门禁 / 里程碑 |
|---|---|---|
| G2-01 已退役权威 | 已退役密钥附加的无效签名和有效签名均被忽略；拒绝 `verify_only→active`；剥离签名；前向 `next→active→retiring→verify_only→retired`；引导包植入；仅过期刷新时摘要不变且会话保留；六种语言运行器 | M0.5 重点示例；M1 向量/测试 |
| G2-02 Caddy admin off | 从实际 Headscale/出口主机网络容器发起配置读取/写入/加载/停止均失败；无管理监听器；健康检查通过 HTTPS vhost/`meshctl status` | M0.5；M2 |
| G2-03 线路编码 | JSON 对象信封、主机策略载荷、票据、引导包、`bootstrap_id` 32 位小写十六进制、`content_digest` 精确字节向量在 Python/Rust/Go/Kotlin/ArkTS/TS 中通过 | M0.5；M1；契约 CI |
| G2-04 单调租约 | 主机时钟 ±300 s/回拨/延迟响应/网络分区 120/300 s/挂起超过过期时间且存在打开通道时强制关闭；截止时间 = `fetch_start + signed duration` | M0.5 重点示例；M1/M2 |
| G2-05 公共 hs 允许列表 | 公共 `hs` 对 gRPC 管理/api/指标/调试/swagger/未知路径返回 404；真实固定版本客户端加入并使用 DERP | M0.5；M2 |
| G2-06 前缀/阶段 | 加入阶段为无路由、仅链路本地的 `169.254.0.0/16`；最终采纳的 IPv4/IPv6 位于覆盖网络前缀内；IPv6 地址对位于 `fd7a:115c:a1e0::/48`；拒绝无效前缀（`fd00:64` 等） | M0.5；M2；M4/M5 |
| G2-07 待定出口/单一身份 | 拆分干净启动时控制面以待定状态启动且不含出口 URL；加入/采纳/注册设置 active/固定值/`subscription_rev`；失败/重启保留状态；单主机使用单一身份；`egress_available:false→true` | M0.5；M2 |
| G2-08 备份 helper | 主机侧 helper、冻结/解冻/Headscale 静默、并行加入/密钥轮换/超时/进程终止、清单密文哈希/大小、拆分组合备份、恢复隔离 | M0.5；M2；M6 |
| G2-09 按服务 UID/挂载/TLS | 只读根文件系统下的真实 UID/挂载矩阵；跨服务密钥隔离；Caddy 仅可读其 DNS 密钥；出口 TLS 签发/续期/固定值暂存/重载/失败时旧证书对保持有效；备份签名密钥不在 API 中 | M0.5；M2 |
| G2-10 生命周期 | 仅代理设备停用→启用；有效覆盖网络节点启用；无效节点 409→reset-enrollment→pending→enroll；已撤销为终态；UI 无死路 | M0.5 重点示例；M1；M3/M4/M5 |
| G2-11 主机传输 | 真实 begin/resume/write/commit/abort；恶意对端使用其他 transfer_id/temp 或原始 SFTP 临时路径被拒绝；崩溃/过期清理；客户端本地下载临时文件 | M0.5 重点示例；M2；M3/M4/M5 |
| G2-12 SetPixelFormat | 接受合法固定格式，拒绝恶意像素格式/编码；使用实际打包的补丁版 noVNC/移动端解码器完成 handshake→SetPixelFormat→SetEncodings→first-frame 完整跟踪 | M0.5 重点示例；M2；M3/M4/M5 |
| G2-13 step-up 局部性 | 错误密码/错误或重放的 TOTP/限流 → 403 `step_up_failed` 或 429，并保留会话/CSRF/草稿；成功后重试；仅 401 `session_invalid` 触发全局退出登录；Web/Tauri/移动端 | M1；M3/M4/M5 |
| G2-14 自托管浸泡 | 在自托管 Linux `soak` 运行器/VM 上运行 `soak-24h`，连续 24 小时，超时 1620 分钟，持久证据与清理/凭据轮换，缺少运行器 = BLOCKED | M6；1.0 RC 门禁 |
| G2-15 门禁/保管 | Lab LCP 单一分级；发布检查表采用一条分级/保管规则；移动端签名引用 13/ADR-0010 的发布启动/第二位维护者规则 | M6；发布检查表 |

### 1.5 G3 验收证据矩阵

| 发现项 | 要求的重点证据 | 门禁 / 里程碑 |
|---|---|---|
| G3-01 密封引导包/定位符 | `bootstrap_bundles` 密封列/密钥/AAD/epoch；签发 → 关闭控制台 → 查找 → 重启后返回相同字节/指纹；重新认证/仅代理（无成员密钥）；已签发状态下权威轮换不改变内容；主密钥轮换在同一事务中取代/擦除；消费/过期/取代/撤销/重置注册/恢复隔离触发擦除 → 统一 404；停用期间返回 404；AAD/密文被篡改时失败关闭；8 KiB 上限；真实 Caddy 路由；门户允许列表（`/api/v1/bootstrap` 在门户 `mesh` 可达，在 admin/internal/ops/hs `8003`/出口 `8002` 不可达）；备份包含密封 blob + 主密钥，恢复隔离擦除恢复出的 blob | M0.5 收口用例 1；M1；M2/M6 |
| G3-02 信任追赶/必须双签 | 仅已知 K0；跳过 K1 公告；在 K1 为 active、K0 为 retiring 的重叠期恢复；接受 K1 及重新签发的证书；之后仅含 K0 的响应被拒绝；verify_only/retired 墓碑不可复活；仅由见证签名引入 K1，或由没有既有合格签名者的载荷引入 K1，均被拒绝；重叠期所有 active+retiring 密钥必须双签的合规性（缺失签名规则见 02/04）；保留既有提升/墓碑向量；六种语言运行器 | M0.5 收口用例 2；M1；M3/M4/M5 |
| G3-03 主机验证/持久固定 | 仅持有旧密钥的主机在重叠期学习；旧签名者停止后完整进程/OS 重启，使用持久固定值、新租约、无新引导包、无陈旧权限；缺失状态与损坏状态；安装固定值绝不回滚已学状态；未知见证被忽略；格式错误的签名/重复 kid 被拒绝；退役后仍固定到旧密钥的载荷被拒绝；主机/票据验证规则；Windows/Linux 路径及 temp+fsync+原子写入测试 | M0.5 收口用例 3；M2；M3/M4/M5 |
| G3-04 出口拆分/防火墙 | 单主机与拆分中的真实生产 UID/防火墙：注册/TLS 固定值暂存与公共 HY2 认证成功；代理发往回环/私有/控制 8002/8003/覆盖网络/元数据/链路本地/CGNAT/组播的请求被拒绝；ctl 仅能访问狭窄允许列表（回环 8002、回环统计 21090/21091，或覆盖网络 443/DNS 53）；UDS 对端 UID 检查（`auth.sock`/`gost-auth.sock`，可选 `proxy-stats.sock`）；TLS 续期旧证书对回退/重载；通过 `ps`/`ss` 检查套接字归属；两个服务/UID 10002/10003 | M0.5 收口用例 4；M2；每夜 |
| G3-05 补丁版 noVNC/线路跟踪 | 实际打包的补丁版 noVNC 经 Rust 桥 + 真实主机防护 + 真实 TightVNC/TigerVNC：精确 SetPixelFormat 字节，移位 16/8/0；精确 SetEncodings 允许列表；无 Continuous Updates/`EnableContinuousUpdates`；着色首帧 RGB 正确；请求节奏按 60/30/15 请求；剪贴板门控；发布 WebView；相对固定上游的确定性补丁应用；MPL 声明/源码/源码包；移动端解码器共享格式/编码测试 | M0.5 收口用例 5；M3；M4/M5；每夜/发布 |
| G3-06 Caddy+HY2 共存 | Caddy 仅 `protocols h1 h2`/无 HTTP/3/UDP 443；通过 `ss`/进程检查 UDP 套接字归属；真实外部 HY2 连接经 UDS/ctl/控制面认证；Caddy HTTPS h1/h2 正常；单主机与拆分中 SOCKS/流量/指标仅覆盖网络；HY2 公共 `0.0.0.0:443/udp` | M0.5 收口用例 6；M2；每夜 |
| G3-07 单调时钟 | `GetTickCount64` 包含挂起的租约行为 + 恢复即关闭/刷新回退测试；打开通道在挂起后超过截止时间关闭；文档/代码/测试中不存在将 `QueryUnbiasedInterruptTime` 用于包含挂起时钟的残留 | M1/M2；PR/每夜 |
| G3-08 维护契约 | `ops.token` 仅位于只读不可变密钥根 `secrets.dir/ops.token`；主机 helper 实际路径读取主机密钥路径/卷；冻结/解冻响应码和契约快照使用唯一 `maintenance_in_progress`（503），不存在 `maintenance_freeze` API 错误；数据库设置名可保留 | M0.5/M1/M2；PR/每夜 |
| G3-09 Harmony 发布措辞 | 发布标签的未签名 HAP 构建必须在自托管 Windows 运行器/指定构建机器上执行；PR 仅运行静态/逻辑检查（`harmony-static`）；可选的每夜冒烟构建与之区分；发布检查表措辞保留规范门禁；不存在“自托管构建可选”的发布豁免 | 发布检查表/CI；M0.5/M6 |

## 2. 里程碑

### M0 · 基础与干净基线

交付物：

- **M0 可在 GPT-6-Astra xhigh 第 3 轮有条件批准下启动**（仓库、许可证、翻译脚手架与 CI 配置）。在相关 M0.5 实现开始前，相关契约冻结为 G3 决策：密封已签发引导包存储/密钥/AAD/擦除（`bootstrap_bundles`，02/04/13/14）、认证式信任追赶 + 重叠期必须双签、持久主机固定状态、`egress-proxy`/`egress-ctl` 拆分（UID 10002/10003/UDS/防火墙/监听器）、Caddy `protocols h1 h2`（无 HTTP/3/UDP 443）、`apps/desktop/third_party/novnc/` 下的固定上游 noVNC + 小型补丁、`GetTickCount64`/恢复即关闭租约时钟、只读 `ops.token`，以及唯一 `maintenance_in_progress`。旧 schema、旧单出口服务名、旧维护错误码、旧 `QueryUnbiasedInterruptTime` 用法和旧版未打补丁 noVNC 假设须在冻结前移除。
- 使用 GPL-3.0-or-later `LICENSE`、README 占位文件（EN/ZH）、`VERSION=1.0.0`、`.gitignore`、`.gitattributes`、`.editorconfig` 与治理文件初始化新的 Git 仓库。
- 按 `01-system-architecture.md` 的仓库布局；避免占位符——目录在工作线落地代码时才出现。
- `contracts/`：`contracts/design/tokens.json`（视觉方向选定后）、`contracts/bootstrap/`、`contracts/config/`、`contracts/protocol/` 及 `contracts/protocol/vectors/`（G3-02 追赶/必须双签、G3-03 主机验证、密封引导包存储密钥/AAD、补丁版 noVNC 线路夹具）、i18n 术语表、版本 schema，包括固定 noVNC 上游版本与服务名/UID 矩阵（`egress-proxy` 10002/`egress-ctl` 10003）；生成器/检查脚本。
- 双语脚手架：带 `translation_of`/`source_rev` front matter 的 `docs/zh-CN/` 镜像树、`contracts/i18n/glossary.json`、EN/zh-CN 目录骨架，以及一致性/陈旧检查；UI 字符串与面向用户文档的同 PR 双语策略，以及设计文档与 ADR 的 10 个工作日镜像策略记录在 `docs/README.md`。
- `tools/`：`sync_version`、`check_i18n`、`check_tokens`、`check_personal_data`、`check_licenses`（或文档记载的等效工具）、`meshctl` 骨架。
- CI 工作流骨架，含 contracts/python/web/desktop/remote-go/host-agent/android/harmony-static/novnc-patch/license-secret-scan/guards 作业（项目尚不存在时作业干净跳过，项目存在后成为必需；`novnc-patch` 验证固定 noVNC 版本/补丁/MPL 源码；guards 内核测试仍为每夜/自托管）。

退出标准：

- 干净克隆通过契约检查、双语脚手架检查和 i18n 一致性检查。
- 受跟踪文件或夹具中没有个人标识符。
- 两个 README 均链接许可证和治理文件；双语入口文档携带翻译元数据。
- G3-01..G3-08 决策已编码进 M0 契约/CI 骨架，且不残留旧 schema、旧单出口服务名、旧维护错误码、旧时钟 API 示例或旧版未打补丁 noVNC 假设；第 1–3 轮评审记录已链接。

### M0.5 · 垂直切片门禁（在并行客户端实现之前）

这是强制集成门禁，不是仅设计的演示；在分配任何并行客户端工作线（M3、M4、M5）之前必须通过（G1-21）。它使用共享契约、控制面、主机代理以及单主机与拆分干净启动部署的窄垂直切片，并且必须记录 G2 重点示例（G2-01..G2-15）和六个 G3 收口用例（G3-01..G3-09）。

交付物：

- 固定版本 Headscale + 单主机与拆分干净启动 Compose：使用 `network_mode: host`，Caddy 公共 vhost 配置 `admin off`、显式 `protocols h1 h2`（无 HTTP/3/QUIC，无 UDP 443）与固定版本公共 `hs` 允许列表；控制面位于 `/run/ownmesh/control/app.sock`；只读根文件系统下的按服务 UID/GID/挂载矩阵（control-plane `10001`、caddy `20001`、headscale `20002`、`egress-proxy` `10002`、`egress-ctl` `10003`、overlay-client `20003`）；共享 `/run/ownmesh/egress`（`0750` `10003:ownmesh-egress`，套接字 `0660`）；可写 `egress-tls`（代理可读 `hy2/` 密钥 `0440`，仅 ctl 可读 `metrics/` 密钥 `0400`）；`egress-proxy`/`egress-ctl` 拆分及生产 UID 防火墙（代理仅公网 Internet，并以 proxy-owned secret 提供仅回环统计 API 127.0.0.1:21090/21091（仅入站，非客户端出站例外）；ctl 仅允许回环 8002、回环统计 21090/21091，或覆盖网络 443/DNS 53 的狭窄允许列表）；公共 HY2 `0.0.0.0:443/udp` 与仅覆盖网络的 SOCKS/流量/指标；主机路径备份签名密钥 `/etc/ownmesh/backup-signing-<kid>.key`；以及运维 `/ops/v1/maintenance/freeze|thaw` bearer `secrets.dir/ops.token`（只读不可变密钥根，`0400`，`10001:10001`；唯一错误码 `maintenance_in_progress`）；记录固定 Headscale 版本与工具链/基础镜像摘要。
- 窄控制面切片：引导（`bootstrap_id` 32 位小写十六进制），包含密封的 `bootstrap_bundles` 存储/密钥/AAD/密钥 epoch 列；创建引导包 → 签名 → 密封 → 同一事务持久插入 → 返回定位符；公共门户查找（解密 + 哈希/长度校验、统一 404、`no-store`、真实 Caddy 路由与门户允许列表）；已签发期间权威轮换；主密钥轮换取代/擦除；生命周期/终态擦除及备份/恢复隔离擦除；按主体签名清单，含内容 `revision`、签发 `sequence`、已签名 `authority_keys.status`、`content_digest`、双签重叠信封及 G3-02 追赶（既有合格签名者引入未见 kid，墓碑永久，重叠期所有 active+retiring 必须签名），ETag `"rev-<revision>-seq-<sequence>"`/304 且无全局失效；主机策略/票据 JSON 对象信封（active 与所有 retiring 密钥必须签名），主机策略单调租约（轮询 15 s/最长 30 s，TTL 默认 120 s/最大 300 s，截止时间 `fetch_start + signed duration`，Windows 使用 `GetTickCount64`）；Fresh `fresh_until` + step-up 403/429 语义；引导包消费与 `reset-enrollment`；出口 `pending→active` 注册（`POST /internal/v1/egress/register`）及 `subscription_rev` 与 `egress_available`；出口 TLS 固定值暂存（`POST /internal/v1/egress/tls`）；备份元数据/恢复隔离路径，包括密封 blob 与主密钥。
- 窄共享 `services/host-agent` 切片（Windows 与 Linux 适配器）：覆盖网络 `:22380` 上的进程内 SSH，允许列表中的 `sftp`/`ownmesh-rfb`/`ownmesh-transfer`/固定 exec 通道；RFB 策略防护，包括合法固定 32-bpp SetPixelFormat/允许编码及拒绝恶意像素格式/编码；单调策略租约处理（Linux `CLOCK_BOOTTIME` 与 Windows `GetTickCount64` 上的包含挂起时钟，带恢复即关闭回退，过期时即使仍有打开通道也关闭所有通道）；G3-02 权威追赶；G3-03 基于既有固定值的主机策略/票据验证与持久主机固定状态（Linux `policy-keys.json` `0600`/`0700`；Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json` ACL；temp+fsync+原子重命名，不回退到陈旧安装固定值，权限仅内存保存，重启后获取新租约）；主机主导传输 begin/resume/write/commit/abort，含主机临时记录、过期清理和跨主体拒绝；原始 VNC 仅回环；无 `authorized_keys`/OpenSSH/direct-tcpip/shell/转发。
- 窄打包补丁版 noVNC 切片：`apps/desktop/third_party/novnc/` 下的固定上游 noVNC + 第一方小型补丁，含 MPL-2.0 声明、补丁文件、构建脚本，以及补丁源码/源码包清单，仅供打包应用使用；实际打包的 noVNC 通过 Rust 回环 WebSocket 桥和真实主机防护，对真实 TightVNC/TigerVNC 验证精确 SetPixelFormat 字节（移位 16/8/0）、精确 SetEncodings 允许列表、无 Continuous Updates/`EnableContinuousUpdates`、正确 RGB 首帧、按 60/30/15 请求的节奏、剪贴板门控，以及发布 WebView 集成；移动端解码器共享相同的格式/编码向量。
- 主机侧备份 helper 切片（`meshctl backup`）：使用 helper 实际只读 `secrets.dir/ops.token` 路径和唯一 `maintenance_in_progress` 响应码进行维护冻结/解冻；Headscale 静默；`control.db` 检查点；密钥/不可变根、出口 TLS 与密封已签发引导包 blob + 主密钥快照；用主机侧备份密钥签名的密文哈希/大小清单；共享 `backup_id` 的拆分组合备份；恢复隔离在新主密钥 epoch 下擦除恢复出的已签发 blob。
- 两个独立客户端测试装置（或两个最小客户端），通过受保护的公共门户获取加入配置（无路由、仅链路本地 169.254/16 TUN），注册到 Headscale，采纳配置的覆盖网络前缀内的 IPv4/IPv6 地址，轮询并切换到最终配置，处理 `egress_available:false→true`，并按主体验证/持久化已签名清单（不可变密钥绑定/状态/信任状态与 content_digest），包括仅认识 K0 时错过公告的追赶与墓碑行为。

退出标准（全部以脚本化证据记录在 `tests/e2e/` 或发布工单中）：

1. 在空主机上针对真实固定版本 Headscale 执行单主机引导，采纳实际覆盖网络地址，并让两个客户端通过加入 → 最终配置序列进入仅覆盖网络的管理源（轮询 ≤ 60 s，原子切换，无第二节点身份，IPv6 地址对位于 `fd7a:115c:a1e0::/48`，拒绝无效 `fd00:64::/48`）。拆分干净启动：控制面以 `egress.phase=pending` 启动，无出口指标 URL/固定值，渲染 `egress_available:false`/稳定 ETag 且不启动采集器；`egress-ctl` 通过 `POST /internal/v1/egress/register` 加入/采纳/注册，控制面存储地址/固定值，phase 变为 active，递增 `subscription_rev`，配置渲染 `egress_available:true`；注册失败和重启保留/重试；单主机使用一个覆盖网络身份；Caddy `protocols h1 h2` 与公共 HY2 `0.0.0.0:443/udp` 共存且无 UDP 443 冲突。
2. 两个客户端在超过 2 个 TTL 及一次相关内容变更期间轮询清单：按主体签发有界（无变更 60 分钟运行中每主体 ≤5 个 sequence）、304 稳定、无无关失效、无无关远程断开，且一个主体的刷新不会导致另一主体重新签名。G2-01/G2-03 重点示例：仅过期刷新（更高 sequence、相同 revision、改变的 issued_at/expires）保持 `content_digest` 不变且会话保留；已退役密钥附加的无效签名被忽略；已退役密钥附加的有效签名被忽略；`verify_only→active` 被拒绝；剥离合法签名被拒绝；前向 `next→active→retiring→verify_only→retired` 被接受；引导包植入被接受；精确字节向量在全部六个运行器中通过。
3. 恶意但已授权的原始 SSH/RFB 客户端无法将 `view` 提升为 `control`、使用被拒绝的剪贴板、打开 `direct-tcpip`/`shell`/转发、访问原始 VNC，或在单调租约过期后继续保留通道/中继；G2-04 重点示例：主机时钟 ±300 s、回拨、延迟响应、120/300 s 网络分区、挂起超过过期时间且存在打开通道时在进一步 I/O 前强制关闭；在线时撤销/停用会在 30 s 内关闭通道；在 7 天重叠期内重新上线的离线主机用旧密钥验证双签响应并学习新密钥；超过重叠期需要重新注册。G3-07：Windows `GetTickCount64` 包含挂起行为及恢复即关闭/刷新回退，且无 `QueryUnbiasedInterruptTime` 残留。G2-12 重点示例：合法固定 32-bpp SetPixelFormat/允许编码被接纳，无效像素格式/编码关闭中继；使用实际打包的补丁版 noVNC 通过 Rust 桥/主机防护对真实 TightVNC/TigerVNC 完成完整 handshake→SetPixelFormat→SetEncodings→first-frame 跟踪（精确提议、RGB、60/30/15 节奏、剪贴板门控），并覆盖移动端解码器。G2-11 重点示例：真实 begin/resume/write/commit/abort 上传和恢复，提交后读回 SHA-256；恶意对端无法访问其他主体的 transfer_id/temp 或原始 SFTP 临时路径。G3-03 重点：仅持有旧密钥的主机在重叠期学习新密钥；旧签名者停止后完整进程/OS 重启使用持久化固定值、新租约、无新引导包、无陈旧权限；缺失/损坏状态失败关闭；未知见证被忽略；格式错误/重复 kid 被拒绝；固定到已退役旧密钥的载荷被拒绝。
4. 主机侧备份 helper 配合冻结/解冻/Headscale 静默记录 `inventory_rev`、按主体高水位映射、密文清单哈希/大小和一致快照；测试冻结期间并行加入/密钥轮换、超时/进程终止，以及共享 `backup_id` 的拆分组合备份。测试 helper 实际 `ops.token` 文件路径和冻结/解冻响应契约（唯一 `maintenance_in_progress`，HTTP 503，无 `maintenance_freeze` API 错误）。密封已签发引导包 blob + 主密钥被备份；恢复撤销前备份会进入隔离，在新 epoch 下恢复密封 blob，并在 `meshctl restore --quarantine` 时全部擦除（强制生成新的注册引导包）：现有客户端和主机在未知密钥上失败关闭，已撤销访问保持拒绝，且需要重新授权/重新注册；断电测试保留已确认的撤销和已签发 sequence（`synchronous=FULL`）。
5. Fresh 门禁：每个敏感操作在仅可信密钥会话或 Fresh 过期会话中返回 `403 fresh_login_required`；使用密码 + TOTP 的 step-up 成功，保留会话 ID/cookie、CSRF 依据和 UI 草稿，并且重试的操作成功；错误密码/错误或重放的 TOTP 返回 `403 step_up_failed`，限流返回 `429 rate_limited`，两者都不会退出登录或丢弃草稿；只有 `401 session_invalid` 触发全局过期；普通操作无需 Fresh；Web/Tauri/移动端调度器测试这一点。
6. 权限/身份：只读根文件系统下的真实服务 UID/挂载矩阵（`egress-proxy` 10002/`egress-ctl` 10003，UDS 对端 UID 检查，通过 `ps`/`ss` 检查套接字归属）；每个服务无法读取其他服务的密钥；Caddy 只读取其 DNS 密钥；出口 TLS 签发/续期/固定值暂存（`POST /internal/v1/egress/tls`）/重载/旧证书对回退/失败时旧证书对保持有效；`ops.token` 仅位于只读不可变密钥根；备份签名密钥不在 API 进程中。G2-02 重点示例：从实际 Headscale 和 egress-proxy/egress-ctl 主机网络容器中读取/写入/加载/停止 Caddy 管理配置全部失败（无管理监听器）；健康检查不依赖管理 API。G2-05：公共 `hs` 对 gRPC 管理/api/指标/调试/swagger/未知路径返回 404，真实固定版本客户端成功加入并使用 DERP。G3-04/G3-06：单主机与拆分中的生产 UID/防火墙；注册/TLS 固定值暂存 + 公共 HY2 认证成功；代理向私有/回环/控制 8002/8003/覆盖网络/元数据/链路本地/CGNAT/组播发起的请求被拒绝；ctl 仅能到达狭窄目的地；Caddy+HY2 共存，含 `ss`/进程检查 UDP 443 归属、Caddy HTTPS h1/h2、真实外部 HY2 认证、仅覆盖网络的 SOCKS/流量/指标。
7. G2-10 重点示例：仅代理设备停用→启用；有效覆盖网络节点启用；无效节点启用返回 409，恢复路径为 reset-enrollment → pending → enroll；已撤销为终态；UI 提供恢复路径且无死路。
8. 六个 G3 收口用例（在 G2 重点示例之外）：(1) 引导定位符跨重启和权威轮换的持久性，含终态擦除与真实 Caddy 路由；(2) 仅认识 K0 的客户端错过公告后的追赶（接受 K1 及重新签发的证书，之后拒绝仅含 K0 的响应，墓碑不可复活，拒绝仅由见证引入）；(3) 带持久化固定值和新租约的主机轮换重启（无新引导包，无陈旧权限）；(4) 使用生产 UID/规则的出口防火墙、公共代理认证，以及拒绝私有/覆盖网络/元数据目的地；(5) 实际打包的补丁版 noVNC 通过 Rust 桥/主机防护，验证精确线路提议、正确颜色与基于请求的节奏；(6) Caddy+HY2 共存，含 UDP 套接字归属与公共 HY2 可达性，同时内部监听器保持仅覆盖网络。另外在发布检查中记录 GetTickCount64/恢复即关闭测试、维护 helper 路径/唯一错误码测试、补丁版 noVNC 可复现性/MPL 源码检查，以及 HAP 发布标签门禁/PR 静态/可选每夜措辞。
9. 证据（命令、环境、固定版本、结果、G2 重点输出、G3 收口输出）记录在 `docs/reviews/` 或发布工单中。缺少运行器/构建机器/环境会使该门禁为 BLOCKED；门禁通过前不分配客户端工作线。

### M1 · 控制面 MVP

交付物：

- FastAPI 应用，含配置加载器、SQLite 引擎（`journal_mode=WAL`、`synchronous=FULL`）、Alembic 初始 revision 与所有核心表、结构化日志、健康/就绪检查；可写 `/var/lib/ownmesh/secrets/` 卷中的 `admin.verifier`/`admin.totp`（`10001:10001`，`0700`/`0400`），支持原子 scrypt→Argon2id 迁移、验证器摘要对账/`verifier_rev`，以及写入失败时失败关闭的 `503 verifier_upgrade_failed`（根文件系统只读，以 UID 10001 测试）。
- 密码 + TOTP 登录、会话/CSRF/限流、可信设备配对/挑战（04/契约中的精确 `OwnMesh v1` 字节，包括 `register` 后缀）、会话管理、可信密钥管理。Fresh 授权：`fresh_until`（默认 300 s，范围 60–900 s）只能由密码 + TOTP 生成；仅可信密钥会话永不为 Fresh；`POST /api/v1/session/step-up` 保留会话 ID/cookie 并重新延长 Fresh 有效期；操作级认证表对所有敏感操作返回 `403 fresh_login_required`；step-up 与登录一样受限流，并拒绝 TOTP 重放。已有会话的 step-up 失败绝不返回 401：错误密码或错误/重放 TOTP → `403 step_up_failed`，限流 → `429 rate_limited`，会话/CSRF/草稿保留；只有无效/过期会话 → `401 session_invalid`（G2-13）。
- 密封已签发引导包存储（G3-01）：`bootstrap_bundles` 增加 `bundle_ciphertext`（对精确规范已签名字节做 AES-256-GCM，仅存储一次）、`bundle_nonce`（12）、`bundle_aead='aes-256-gcm'`、`bundle_key_epoch`、`bundle_sha256`（32）、`bundle_bytes`（≤8192）、`erased_at`；存储密钥 = HKDF-SHA256（实例主密钥，salt `OwnMesh bootstrap-store v1`，info `instance_id || "\n" || bootstrap_id`），96 位 CSPRNG nonce，AAD 绑定到 version/instance/bootstrap/device/purpose/expiry/SHA-256 十六进制值，在内存中从只读 `master.key` 派生。签发：创建引导包 → 签名 → 密封 → 在同一 `BEGIN IMMEDIATE` 事务中插入行与密封记录 → 持久提交 → 返回引导包/定位符；没有有效密封 blob 就不能存在 `issued` 行。公共门户查找 `GET /api/v1/bootstrap/{bootstrap_id}`（仅在 `mesh` 门户 vhost；完整门户允许列表为 `/sub/*`、`/usage/*`、`GET /api/v1/well-known/mesh` 与本路由）用当前 epoch 解密，校验 SHA-256/长度，原样返回存储字节，仅当状态为 issued、未擦除、未过期且设备状态属于 `{pending, active}` 时返回 200 `no-store`，否则统一 404；绝不消费/修改；普通 `/sub` 仍仅为摘要。终态擦除（首次 `/sub` 消费、取代、过期清理、撤销/重置注册、恢复隔离）原子设置 `erased_at`、将密文置 NULL、保留审计元数据，并变为统一 404；停用期间返回 404 且无需擦除。主密钥轮换在同一事务中擦除/取代所有旧 epoch 的已签发 blob；权威密钥轮换保持存储字节/指纹不变。备份包含密封 blob + 主密钥；恢复隔离擦除所有恢复出的已签发 blob。
- 概览/设备/操作端点、访问规则、目标证书（按目标单调递增的 `revision` + 32 位十六进制 `certificate_id`，重签发顺序）、带重叠期的主机策略签名（重叠期内 active 密钥及每个 retiring 密钥必须签名）与密钥公告（主机策略/密码票据）、已签名策略租约（TTL 默认 120 s，最大 300 s）、桌面密码授权、well-known 引导元数据、双角色资格（`kind ∈ {client,target}` + 有效 `targets` 行；允许在活动客户端/目标上执行 `enroll-target`/`rotate-host-key`，保留源资格），以及已签名清单端点 `GET /api/v1/inventory`（Session 认证、仅覆盖网络管理 vhost），包含按主体 `inventory_documents(subject_device_id, sequence)`、`revision`、双签目标权威重叠（每个 active+retiring 密钥必须签名，签发始终双签）、退役仅验证密钥保留至已签名证书过期（最长 180 天）、ETag `"rev-<revision>-seq-<sequence>"`/304，以及另一主体刷新时不产生全局失效；`/devices` 仍仅用于展示。信任文档使用统一 JSON 对象信封/精确字节（`payload` 对象 + `signatures`，RFC8785，前缀），包括主机策略载荷、桌面密码票据信封、已签名 `authority_keys[].status` schema/信任状态、G3-02 追赶（既有合格签名者可引入未见 kid，绑定不可变，墓碑永久）、引导包植入、排除 `{sequence, issued_at, expires}` 的 `content_digest`（仅过期刷新保持摘要/会话）、`bootstrap_id` 恰好 32 位小写十六进制，以及六种语言精确字节向量（G2-01/G2-03/G3-02/G3-03）。设备生命周期：从已停用的无效节点覆盖网络设备（非已撤销）执行显式 Fresh `reset-enrollment` → pending → enroll；对仅代理设备或有效节点覆盖网络设备执行 `enable` 会签发 `reauth`；无效节点返回 `409 device_state_invalid`，并附带 `recovery:"reset-enrollment"`（G2-10）。出口状态 `egress.phase ∈ {pending, active, degraded}`：干净启动的控制面以 pending 启动，`egress_available:false` 且无出口端点/轮询；经认证的 `POST /internal/v1/egress/register` 由 `egress-ctl` 调用（一次性加入令牌 + 服务令牌；加入令牌通过 `POST /ops/v1/egress/join-tokens` 签发，bearer 为只读不可变密钥根中的 `secrets.dir/ops.token`），存储地址/固定值、设置 active、递增 `subscription_rev`，并渲染 `egress_available:true`；失败时重试，重启保留状态（G2-07）。出口 TLS 固定值暂存/退役使用 `POST /internal/v1/egress/tls`（G2-09）。
- 订阅/用量门户，含派生凭据、缓存/ETag、假适配器与 HTTP 出口适配器；流量采集器/聚合/查询/SSE，使用种子夹具，包括按宽度的 `covered_ms`、`min_bucket_coverage`（默认 0.90，范围 0.50–1.00）、部分桶返回 null、精确观测字节总量，以及缺失区间、单一源失败、重启和保留期后查询的测试。配置阶段 `join`/`final`，待定首次获取时消费 `X-OwnMesh-Bootstrap`（原子，重放返回 `409 bootstrap_consumed`，缺少头部/过期被拒绝）、`reauth` 引导包、`rotate-credential` 仅返回元数据响应、`disable` 返回 404 / `enable` 为有条件操作（`409 device_state_invalid` 或 `reauth`）、从已停用的无效节点设备执行 `reset-enrollment` → pending → 新引导包、`bootstrap_id` 32 位小写十六进制，以及待定出口配置渲染（`egress_available:false`，ETag 稳定直到 active/固定值/`subscription_rev`）。
- 持久备份/恢复语义：安全变更和已签名清单/计数器更新在发送 ack/签名/SSE/outbox 之前提交；维护冻结/解冻控制端点（`POST /ops/v1/maintenance/freeze|thaw`，位于 `127.0.0.1:8003`，bearer `secrets.dir/ops.token` 来自只读不可变密钥根 `0400`/`10001:10001`，绝不在可写验证器存储中；冻结字段 `freeze_id`、`expires_at`、`inventory_rev`、按主体高水位快照；所有维护失败使用唯一错误码 `maintenance_in_progress`（HTTP 503；无 `maintenance_freeze` API 错误）；自动过期或重启时在审计下清除）；备份元数据（控制数据库检查点、Headscale 静默、密钥/秘密文件/outbox、出口 TLS、密封已签发引导包 blob + 主密钥），以及由主机侧备份密钥签名的清单密文哈希/大小 schema；恢复进入隔离，在新主密钥 epoch 下擦除恢复出的已签发引导包 blob，并要求在解除隔离前完成密钥轮换 + 重新注册/重新授权 + 会话/挑战撤销；测试撤销/签发后断电、恢复撤销前备份，以及密封 blob 擦除。
- 移植的单元/集成测试（使用合成数据），包括 A-04/A-05/A-12 覆盖：订阅统一 `404`、流量 API/SSE 契约、缓存/ETag/304 与 `no-store` 行为，以及按主体已签名清单的签发/回滚/双签测试；OpenAPI 快照；迁移测试。

退出标准：

- API 测试套件在临时数据库和假适配器下通过；没有处理程序同步调用外部命令。
- OpenAPI 快照已提交；TS 类型已生成；契约检查通过。
- 重放旧流量夹具保留间隙语义与设备归属。
- 安全测试覆盖登录/CSRF/配对/权限/令牌哈希/凭据派生，对每个敏感操作的 Fresh 负向测试（仅可信密钥/Fresh 过期 → 403），成功的 step-up + 重试保留会话/CSRF/草稿，错误密码/错误或重放 TOTP → 403 `step_up_failed`，限流 → 429 `rate_limited`，仅 401 `session_invalid` 触发全局过期（Web/Tauri/移动端调度器测试在 M3–M5），普通操作无需 Fresh；以 UID 10001 在只读根文件系统下测试验证器迁移及写入失败 503；双角色迁移/资格；重置注册状态转移与已撤销终态。
- 已签名清单测试覆盖规范签名、主体绑定、过期、按主体 `sequence`/`revision`，A 的刷新/TTL 过期不改变 B 的字节/ETag/SSE 且不发出全局失效，304 稳定，仅过期时以更高 sequence 重签，拒绝更低 sequence/相同 sequence 不同字节/相同 revision 不同签名内容，双签权威重叠，退役仅验证证书验证，撤销，以及不受信任的显示名称；ETag/304 行为已测试。G2-01/G2-03 向量通过：清单/主机策略/票据/引导包 JSON 对象信封，已签名状态转移（`next→active→retiring→verify_only→retired`），已退役密钥附加的无效/有效签名被忽略，`verify_only→active` 被拒绝，剥离签名，引导包植入，仅过期刷新摘要不变且会话保留，`content_digest` 公式，`bootstrap_id` 32 位小写十六进制，票据信封；全部六种语言运行器匹配精确字节。G3-02 追赶测试：仅认识 K0 的客户端接受 K1 active/K0 retiring 及重新签发的证书，之后拒绝仅含 K0 的响应，墓碑不可复活，拒绝仅见证/无既有签名者引入，重叠期签发携带全部 active+retiring 签名；G3-03 主机策略/密码票据重叠响应包含 active 及每个 retiring 签名者；G3-02/G3-03 唯一向量冻结在 `contracts/protocol/vectors/`。
- 密封引导包/定位符测试（G3-01）：签发 → 关闭控制台 → 查找 → 重启返回相同字节/指纹；重新认证/仅代理（无成员密钥）；已签发期间权威轮换保持不变；主密钥轮换取代/擦除旧 epoch；消费/过期/取代/撤销/重置注册/恢复隔离触发擦除 → 统一 404；停用期间返回 404（blob 可保留）；AAD/密文被篡改时失败关闭；8 KiB 上限；真实 Caddy 路由和门户允许列表（`/api/v1/bootstrap` 在门户 `mesh` 可达，在 admin/internal/ops/hs `8003`/出口 `8002` 不可达，其他所有公共 API 路径返回 404）；备份/恢复隔离擦除恢复出的已签发 blob。
- 维护契约测试（G3-08）：helper 仅从只读不可变密钥根（`0400`/`10001:10001`）读取 `secrets.dir/ops.token`；冻结/解冻响应及 `errors.json`/OpenAPI 契约快照断言唯一 `maintenance_in_progress`（503）且无 `maintenance_freeze` API 错误码。
- 订阅测试断言未知、已撤销、已停用和已过期令牌在 `/sub/*` 和 `/usage/*` 上统一返回 `404`（绝不为 401/403/410），轮换后旧令牌立即失效，日志中无令牌，普通响应用 `private, no-cache` + ETag/304，含密钥响应用 `no-store`，以及引导包生命周期（首次头部消费、重复 409、缺少头部、过期、重新认证、不带令牌的 rotate-credential、停用 404/启用条件/已撤销/重置注册、待定出口配置/`egress_available` 切换与 `subscription_rev` 递增）。
- 流量 API/SSE 测试断言规范查询名、`range=live` 形态、事件 `traffic`/`invalidate`/`reset`、心跳 15 s、`retry: 3000`、`traffic.max_streams=12`、队列深度 4、慢消费者断开并发送最终错误事件，以及 `covered_ms` 完整性：部分分钟/小时桶返回 `null`，跨源/设备的覆盖不共享，重启和保留期修剪保留间隙，总量保持精确。
- 恢复/隔离测试通过：恢复撤销前备份进入隔离后，现有客户端/主机在未知密钥上失败关闭，不恢复已撤销访问，在新主密钥 epoch 下恢复密封已签发引导包 blob，并在 `meshctl restore --quarantine` 期间全部擦除（强制生成新的注册引导包），且解除隔离前需要完成对账/重新注册；断电夹具在 `synchronous=FULL` 下保留已确认的安全变更和已签发 sequence。
- 对照决策验证默认值：清单刷新 15 s/过期 45 s；服务器实时快照 8 s 后过期；订阅刷新默认 1 h（最小 15 min，最大 24 h）；主机策略/密码票据密钥重叠 ≥7 天；目标权威重叠 30 天；已签名清单文档每个主体 TTL 15 min；主机策略租约 TTL 默认 120 s/最大 300 s，轮询 15 s（最长 30 s），单调截止时间为 `fetch_start + (expires_at - issued_at)`，而非墙钟过期时间。

### M2 · 部署与出口集成

交付物：

- 控制面与出口镜像的多阶段 Dockerfile，提供 `egress-proxy` 和 `egress-ctl` 两个服务；单主机与拆分 Compose 配置档案使用**主机网络 + Unix 套接字**（G1-07）：服务器容器以 `network_mode: host` 运行；Caddy 拥有公共 `:80/:443` 与 vhost 路由，并在每个 server 上显式配置 `protocols h1 h2`（TLS 上的 HTTP/2；无 HTTP/3/QUIC，无 UDP 443）；控制面没有面向 Caddy 的 TCP 端口，通过 `/run/ownmesh/control/app.sock` 代理（目录 `0750`，`10001:ownmesh-http`），并监听回环 `127.0.0.1:8002`（出口认证，仅 bearer）和 `127.0.0.1:8003`（运维 `/healthz`、`/readyz`、`/metrics`、`/ops/v1/maintenance/freeze|thaw`（唯一错误码 `maintenance_in_progress`）、`/ops/v1/egress/join-tokens`，bearer `secrets.dir/ops.token` 来自只读不可变密钥根 `0400`/`10001:10001`）；Headscale 绑定回环 `127.0.0.1:8080`/`:50443` 与 STUN `3478/udp`；Caddy 以 **`admin off`** 运行（无 `127.0.0.1:2019` 监听器/API；使用 `caddy validate` 校验配置、原子替换、然后重启 Caddy；健康检查使用公共/覆盖网络 HTTPS vhost 与 `meshctl status`）；Caddy 公共门户 `mesh.<domain>` 仅提供 `/sub/*`、`/usage/*`、`GET /api/v1/well-known/mesh`、精确的 `GET /api/v1/bootstrap/<32 lowercase hex>` 与 ACME（公共 `/` 及其他所有 `/api/*` 返回 404；引导路由在 admin/internal/hs `8003`/出口 `8002` 上不存在/返回 404）；公共 `hs.<domain>` 仅暴露固定版本 Headscale 的节点控制/Noise/DERP HTTP 允许列表，对管理 gRPC（`/headscale.v1.HeadscaleService/*`）、`/api/v1`、`/metrics`、`/debug`、`/swagger` 与未知路径返回 404；仅覆盖网络的 `admin`（管理 UI + 除 well-known 外的 `/api/v1/*`）和 `internal` vhost 没有公共 DNS 记录；`server.socket_path`、`server.egress_auth_bind` 和 `server.ops_bind` 取代已移除的 `bind`/`behind_proxy`/`trusted_proxies` 键。出口拆分：单主机和拆分各自定义 `egress-proxy`（UID/GID `10002:10002`，仅 HY2/GOST，无控制/指标令牌或控制凭据）与 `egress-ctl`（UID/GID `10003:10003`，组 `ownmesh-egress`；认证适配器、流量/指标/健康/TLS 管理器、注册/固定值暂存、TLS 续期），共享 `/run/ownmesh/egress`（`0750` `10003:ownmesh-egress`，`auth.sock`/`gost-auth.sock` 与可选 `proxy-stats.sock`（仅辅助/诊断，非唯一统计来源）`0660`；ctl 仅接受对端 UID 10002，代理绝不向客户端暴露这些套接字），代理以 proxy-owned secret 绑定仅回环统计 API `127.0.0.1:21090/tcp`/`127.0.0.1:21091/tcp`。防火墙/cgroup：`egress-proxy` 出站拒绝所有回环、RFC1918 私有、链路本地、CGNAT/覆盖网络、组播、元数据（`169.254.169.254`/`169.254.0.0/16`）和主机本地目的地，仅允许公网 Internet（无客户端出站回环例外）；`egress-ctl` 出站允许列表仅为回环 `127.0.0.1:8002`（或 `[::1]:8002`）、回环 `127.0.0.1:21090`/`127.0.0.1:21091`、覆盖网络内部 `:443` 和解析器 `:53`；ctl 入站仅已采纳覆盖网络 `:9100/tcp` + 本地 UDS，绝不对公网开放。监听器：HY2 公共/通配符 `0.0.0.0:443/udp` 默认由 `egress-proxy` 拥有（与已采纳覆盖网络身份无关），SOCKS `:21080/tcp` 和中继 `:21100-21199/udp` 位于已采纳覆盖网络地址并由代理拥有，流量/指标/健康 HTTPS `:9100/tcp` 位于已采纳覆盖网络地址（`/traffic` JSON 采集器、`/metrics` Prometheus 文本、`/healthz`；每个请求 Bearer `egress.metrics_token` 常量时间校验，`no-store`），使用固定 SPKI 和 `egress.metrics_token`，由 ctl 拥有。`egress-tls` 由 `egress-ctl` 拥有（`0750` `10003:ownmesh-egress`，组包含代理 UID 10002；`hy2/` 证书+密钥可被代理组读取，密钥 `0440`、属主 `root/10003`；`metrics/` 仅 ctl 可读，密钥 `0400`）；续期通过 `POST /internal/v1/egress/tls` 暂存新固定值，等待固定值/订阅传播，原子替换证书/密钥，通过 UDS 通知代理重载，退役旧固定值，失败时旧证书对保持有效。按服务 UID/GID/挂载矩阵（control-plane `10001:10001`、caddy `20001:20001` 仅可读自身 DNS 密钥、headscale `20002:20002`、`egress-proxy` `10002:10002`、`egress-ctl` `10003:10003` 可写 `egress-tls`/`egress-state`、overlay-client `20003:20003`）；健康检查。
- **以 Headscale 为权威的地址分配与两阶段配置（G1-05/G1-06）：** 移除 `overlay.control_address`、`overlay.egress_address` 与设备 `address_index`；在节点注册后采纳固定版本 Headscale 分配的精确 IPv4/IPv6，校验前缀/范围与唯一性，隔离冲突，并根据发现的基础设施地址渲染 DNS 规则/端点。IPv4 前缀保持在 `100.64.0.0/10` 内（默认 `100.64.0.0/16`，/16–/24）；IPv6 前缀为 `fd7a:115c:a1e0::/48` 内的 /48–/64；无效前缀（如 `fd00:64::/48`）在配置校验时被拒绝（G2-06）。单主机使用一个覆盖网络身份：出口与控制主机同址部署，并在控制主机的已采纳地址上绑定 SOCKS/中继和流量/指标（HY2 仍为 `egress-proxy` 拥有的公网通配符 `0.0.0.0:443/udp`），不加入第二个覆盖网络身份；拆分使用不同的控制/出口身份。订阅渲染为两阶段：通过受保护的公共门户获取最小 `phase=join` 配置（Tailscale 端点使用 `bundle.headscale_url`、一次性认证密钥、持久状态目录、无路由的引导 TUN、`169.254.0.0/16` 中的仅链路本地地址，且无覆盖网络/受管/出口/LAN/默认路由）以注册节点；节点激活后，客户端带退避轮询订阅端点直到 `phase=final`（≤60 s），校验最终配置（已分配的覆盖网络地址、完整路由/TLS 固定值、相同状态目录、无新节点身份），并原子切换；现有节点直接获取最终配置，仅代理设备收到单阶段最终配置。校验按阶段区分：最终采纳地址必须在覆盖网络前缀内，且不会作为重叠被拒绝；冲突/不匹配会被拒绝。
- 出口拆分服务（G3-04/G3-06）：`egress-proxy` 仅运行固定版本的 Hysteria 2 + GOST（无认证适配器、指标导出器、控制令牌或凭据）；`egress-ctl` 运行认证适配器，使用 bearer 服务令牌通过回环 `:8002`（单主机）或仅覆盖网络的 `internal.<domain>` `:443`（拆分）调用控制面（忽略转发头）；在已采纳覆盖网络地址上运行采用固定 SPKI TLS 的流量/指标/健康导出器（`egress.metrics_token`；供控制采集器的 `GET /traffic` JSON `{at, generation, counters, clock, cycle, earlier[]}`、供运维的 `GET /metrics` Prometheus 文本、`GET /healthz`；每个请求 Bearer 常量时间校验，`no-store`；`egress.metrics_url = https://<adopted-egress-overlay-address>:9100/traffic`）、以 proxy-owned secret 轮询仅回环代理统计 API `127.0.0.1:21090`/`:21091`、接口统计（vnStat 或等效工具）、注册/固定值暂存，以及在可写 `egress-tls` 目录中生成 TLS 密钥/证书（temp+fsync+原子重命名，目录 0750/HY2 密钥 0440/指标密钥 0400，不可变根不变）。干净启动的控制面以 `egress.phase=pending` 启动且 `features.egress=true`，无需指标 URL/固定值/SOCKS，配置省略出口端点并携带 `egress_available:false` 与稳定 ETag，且不启动采集器轮询；出口节点加入并采纳地址后，`egress-ctl` 调用 `POST /internal/v1/egress/register`（一次性加入令牌 + 服务身份），携带地址、TLS SPKI/证书、指标端口、节点 id；控制面验证地址属于出口 Headscale 节点，原子存储端点/固定值，设置 `phase=active`，递增 `subscription_rev`，渲染 `egress_available:true`，并启动采集；失败时保持 pending 并安全重试，不编造占位值。加入令牌由 `POST /ops/v1/egress/join-tokens` 签发（bearer 为只读根中的 `secrets.dir/ops.token`）。TLS 续期（由 `egress-ctl` 负责）通过 `POST /internal/v1/egress/tls` 暂存新的 HY2/指标 SPKI 固定值；控制面添加固定值、递增 `subscription_rev`、渲染配置；在固定值集合/订阅传播后（`≥ refresh interval or operator confirmation`），ctl 原子替换证书/密钥并通过 UDS 通知 `egress-proxy` 重载，然后退役旧固定值；待定/失败的暂存保留旧证书对有效。`egress-proxy` 通过 UDS `/run/ownmesh/egress/auth.sock`（`/auth/hy2` 命令 helper）认证 HY2 客户端、通过 `/run/ownmesh/egress/gost-auth.sock`（GOST gRPC 插件）认证 GOST 客户端（对端 UID 检查），并以 proxy-owned secret 绑定仅回环统计 API `127.0.0.1:21090`/`:21091`（可选 `proxy-stats.sock` 仅辅助/诊断，非唯一统计来源）；公共 HY2 `0.0.0.0:443/udp` 与 Caddy `protocols h1 h2`（无 HTTP/3/UDP 443）共存。
- 按 `10-deployment-and-operations.md` §2.3 打包 `meshctl`：自包含 Python 3.12 zipapp/wheel，外加 `meshctl.pyz`、`SHA256SUMS` 与分离发布签名；前提条件为 Python 3.12、curl、OpenSSL、Docker Engine 27+/Compose v2.29+；`meshctl bootstrap` 按逐服务 UID/GID 矩阵从 `deployment.toml` 生成配置/密钥/env（不是统一 `10001:10001`；Caddy DNS 密钥属 `20001`，`egress-proxy` `10002`，`egress-ctl` `10003` 拥有 `egress-state`/`egress-tls`，其中 `hy2/` 密钥 `0440` 可由代理组读取，`metrics/` 密钥 `0400` 仅 ctl 可读，共享 `/run/ownmesh/egress` `0750` `10003:ownmesh-egress` 套接字 `0660`，控制认证 `10001`；`ops.token` 仅位于只读不可变密钥根 `secrets.dir/ops.token`，`0400` `10001:10001`）；主机侧备份 helper（不是控制 API）以 root/运维身份运行并具有显式本地卷访问权限：通过回环 `127.0.0.1:8003` 调用 `POST /ops/v1/maintenance/freeze|thaw`，bearer `secrets.dir/ops.token` 从主机密钥路径/卷读取，使用/断言唯一 `maintenance_in_progress`（503）错误码（无 `maintenance_freeze` API 错误），快照 `control.db`（检查点/SQLite 备份），静默 Headscale（停止/复制或文档记载的 SQLite 备份），快照密钥/认证密钥/不可变根/outbox、出口 TLS 状态，以及密封已签发引导包 blob + 主密钥，记录 `inventory_rev` 与按主体高水位映射；产物先加密再哈希；分离清单包含 `backup_id`、`created_at`、`format_version`、`schema_version`、`inventory_rev`、高水位映射、Headscale 快照元数据、产物名/大小/密文 SHA-256，由主机侧备份密钥 `/etc/ownmesh/backup-signing-<kid>.key` 签名（`0400`，root/backup UID；绝不在 API 进程中；公钥半离线固定）；拆分配置生成共享 `backup_id` 的组合备份；审计归档密钥为控制面只读 `signing/audit-archive-<kid>.key`（用途 `audit_archive`）；恢复、`meshctl restore --quarantine` 对账（轮换目标权威/主机策略/密码票据密钥，强制重新注册/重新授权，按预期活动列表对账 Headscale 节点，轮换实例主密钥，在新 epoch 下擦除所有恢复出的已签发引导包 blob，解除隔离前撤销会话/挑战）、doctor、升级/回滚命令；幂等测试；密钥按服务划分所有权（`0700` 目录中的 `0400` 文件，app.sock 目录 `0750` `10001:ownmesh-http`，套接字 `0660`）。
- 离线备份验证与恢复演练脚本：每夜验证检查已签名备份清单及加密 blob 的 SHA-256/大小，无需解密；季度恢复演练仅在持有 age 身份的离线工作站上解密（绝不在服务器上）。
- 开发用 Compose 配置档案，使用假 Headscale/出口和种子演示数据，仅用于单元/开发便利；干净主机快速开始/试运行清单见 `10-deployment-and-operations.md` §2.1/§2.4，并须通过**真实固定版本 Headscale** 验收：下载 `meshctl.pyz` + `SHA256SUMS` + 分离签名 + `release-key.pub`，从文档记载的独立渠道核对发布密钥 SHA-256 指纹，使用 OpenSSL/minisign 验证已签名校验和，然后引导并让干净客户端完成 加入 → 最终配置，进入仅覆盖网络的管理源。
- **统一主机代理（G1-02/G1-03/G1-04）：** 将 `services/host-agent/` 实现为单一共享 Go 代码库，带 Windows 与 Linux 平台适配器（无个人姓名/路径）。它监听主机的已采纳覆盖网络地址 `:22380`，提供进程内 SSH 服务器（仅公钥认证，主机密钥由主机代理生成），仅暴露允许列表中的 `sftp`（路径受限）、`ownmesh-rfb`、`ownmesh-transfer`（二进制/成帧 begin/resume/write/commit/abort/status；主机分配的不透明 `transfer_id` 与临时记录，按主体/目的地绑定的记录，主机读回 SHA-256，原子不覆盖提交，过期清理；G2-11），以及固定的 `file-op`/剪贴板/密码轮换 exec 通道；按已认证主体执行 RFB 策略防护（认证后允许列表包括规范固定 32-bpp SetPixelFormat、SetEncodings 限于 Raw/CopyRect/Hextile/Tight 过滤器 0–4/DesktopSize/ExtendedDesktopSize/Fence 以及受门控的 text，另包括 FramebufferUpdateRequest、Fence 和受门控输入；恶意像素格式或非允许列表编码导致关闭连接；无 Continuous Updates/`EnableContinuousUpdates`；G2-12/G3-05），以及已签名策略租约（每 15 s 轮询，最长 30 s；TTL 默认 120 s/最大 300 s；在包含挂起的单调时钟上截止时间为 `fetch_start + signed duration`（Linux `CLOCK_BOOTTIME`，Windows `GetTickCount64`；没有包含挂起时钟时使用恢复即关闭/刷新回退；不使用 `QueryUnbiasedInterruptTime`）；时钟跳变/挂起/延迟响应/刷新失败在过期时立即关闭所有通道/中继；G2-04/G3-07）。它按 G3-03 规则验证清单权威追赶（G3-02：既有合格签名者可引入未见 kid；墓碑永久；重叠必须双签）和主机策略/密码票据响应（在持久化的既有固定密钥下至少有一个有效签名；未知/未固定的见证签名被忽略；格式错误签名/重复 kid/未知字段/无效密钥/载荷固定不匹配失败关闭；重叠期服务器包含 active + 每个 retiring 密钥）。持久固定状态（`policy-keys.json`，不可变绑定，状态/退役/墓碑记录）使用 Linux `/var/lib/ownmesh/host-agent/policy-keys.json`（`0600`，目录 `0700`，服务 UID）和 Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json`（ACL 限制为 host-agent 服务身份/SYSTEM/administrators），以 temp+fsync+原子重命名+目录 fsync 写入；仅当不存在持久状态时，安装固定值才在首次启动应用；缺失状态但存在陈旧安装固定值，以及损坏状态，均失败关闭（需要重新注册）；升级保留固定值，重启绝不回滚到安装固定值；权限/对端/租约仅保存在内存中，重启后在任何 SSH 授权前获取新租约（不复用陈旧权限）。不使用 `authorized_keys`、系统 OpenSSH、`shell`/任意 exec/`direct-tcpip`/agent/X11/远程/Unix 转发；原始 VNC（参数化的 UltraVNC 或 X0tigervnc）保持仅回环，且只有主机代理服务身份可访问；密码主机使用回环管道与独立的密码票据密钥；安装/卸载文档与回滚。

退出标准：

- `docker compose config` 与生成配置测试在 CI 中通过，Linux 主机网络/Unix 套接字 Compose 矩阵通过实际监听器的集成测试：Caddy 公共 `mesh`/`hs` 路由（`mesh` 门户服务集为 `/sub/*`、`/usage/*`、`/api/v1/well-known/mesh`、精确的 `GET /api/v1/bootstrap/<32 hex>`；引导路由在 admin/internal/hs `8003`/出口 `8002` 上不存在/返回 404），Caddy `protocols h1 h2`（无 HTTP/3/QUIC，无 Caddy UDP 443），控制面仅通过 `app.sock`，仅回环的 `8002`/`8003` 且 Caddy `admin off`（无 `2019` 监听器），公共 `hs` 对 gRPC 管理/api/指标/调试/swagger/未知路径返回 404 且真实固定版本客户端加入/DERP 成功，Headscale 回环且仅运维可用，`admin`/`internal` 仅覆盖网络；egress-proxy/egress-ctl 为两个 UID 10002/10003 的进程服务，通过 `ss`/`ps` 检查套接字归属（HY2 公共 `0.0.0.0:443/udp` + 覆盖网络 `:21080/tcp`/`:21100-21199/udp` 由代理拥有；覆盖网络 `:9100/tcp` 由 ctl 拥有），UDS 对端 UID 限制，且无公共路径可访问 `/internal/*`、原始 VNC、Headscale 指标/管理/调试或控制回环端口。
- 真实固定版本 Headscale + Compose 验收（单主机与拆分干净启动）在干净主机上通过：引导 → 地址采纳/冲突隔离 → 首个引导包 → 两阶段加入/最终配置（≤60 s，原子切换，相同节点身份；IPv4/IPv6 地址位于受支持前缀内，包括 `fd7a:115c:a1e0::/48`；拒绝无效 `fd00:64::/48`）→ 仅覆盖网络管理登录；冒烟测试验证仅公共门户路由（`/sub/*`、`/usage/*`、`/api/v1/well-known/mesh`、精确引导查找；公共 `/` 和其他 `/api/*` 以及 `/healthz` 返回 404）、订阅获取/304 与统一 404、按主体清单/304 及双签/状态/`content_digest`/G3-02 追赶验证、通过回环 `:8002` 的出口认证允许/拒绝、带 `covered_ms` 的流量采样摄入/查询，以及 SSE。拆分干净启动：控制面以 `egress.phase=pending` 启动，无出口 URL/固定值，渲染 `egress_available:false`；`egress-ctl` 加入/采纳/`POST /internal/v1/egress/register` 设置 active/固定值/subscription_rev 与 `egress_available:true`；注册失败/重启保留/重试；单主机使用一个身份。公共 `hs` 的 gRPC/未知路径负向 404 与真实客户端加入/DERP 均通过（G2-05）。从实际 Headscale 和 egress-proxy/egress-ctl 主机网络容器中，Caddy 管理配置读取/写入/加载/停止均失败（无管理监听器），健康检查不依赖管理 API（G2-02）。G3-04/G3-06：在单主机和拆分中使用生产 UID/防火墙，注册/TLS 暂存及公共 HY2 认证成功；`egress-proxy` 公共出口可用，同时发往回环/私有/控制 `8002`/`8003`/覆盖网络内部/管理/元数据/链路本地/CGNAT/组播的请求被拒绝；`egress-ctl` 仅能到达回环 8002、回环统计 21090/21091，或覆盖网络 443/DNS 53；强制执行 UDS 对端 UID（`auth.sock`/`gost-auth.sock`，可选 `proxy-stats.sock` 仅辅助/诊断）；Caddy+HY2 共存，真实外部 HY2 认证通过 UDS/ctl/控制面完成，Caddy HTTPS h1/h2 成功，SOCKS/流量/指标仅覆盖网络；TLS 续期测试旧证书对回退与重载。
- 备份/恢复/迁移演练在隔离临时目录中通过：主机侧 helper 冻结/解冻（`POST /ops/v1/maintenance/freeze|thaw`，bearer `secrets.dir/ops.token` 来自只读不可变根，helper 实际路径，唯一 `maintenance_in_progress` 503 错误码），Headscale 静默，拆分组合备份共享 `backup_id`，清单密文哈希/大小，冻结自动过期/重启及超时/进程终止/并行加入/密钥轮换测试通过；备份包含密封已签发引导包 blob + 主密钥，恢复进入隔离，在新 epoch 下擦除恢复出的已签发 blob，现有客户端/主机失败关闭，且在提供服务前必须完成 `meshctl restore --quarantine` 对账（密钥轮换、重新注册/重新授权、Headscale 节点对账、主密钥轮换、会话/挑战撤销）。按服务身份测试在只读根文件系统和真实 UID 下通过：每个服务无法读取其他服务的密钥，Caddy 仅读取其 DNS 密钥，出口 TLS 签发/续期/固定值暂存（`POST /internal/v1/egress/tls`）/重载/旧证书对回退/失败时旧证书对保持有效，`egress-proxy` 无控制/指标令牌，`egress-ctl` 拥有可写 `egress-tls`（`hy2/` 密钥 0440 可被代理组读取，`metrics/` 密钥 0400 仅 ctl 可读），`ops.token` 仅存于只读不可变根，备份签名密钥 `/etc/ownmesh/backup-signing-<kid>.key` 位于主机侧/不在 API 中；文件为 `0700` 目录中的 `0400`，绝不打印；备份签名密钥公钥半离线固定，离线验证与恢复演练脚本通过且不在服务器上解密。
- 干净主机快速开始验证在独立核对发布密钥指纹并验证已签名 `SHA256SUMS` 后，达到已登录的管理控制台；快速开始试运行清单通过。
- 主机代理套件在 ubuntu 和 windows-latest 上通过（共享 Go 测试带 `-race`、Windows 路径语料、Linux 单元测试）：恶意原始 SSH/RFB 客户端无法将 view 提升为 control、使用被拒绝的剪贴板、打开 `direct-tcpip`/`shell`/转发，或访问原始 VNC；脚本化策略轮询 + 权限降级/撤销/停用会在 30 s 内关闭活动通道，单调租约过期会关闭所有通道并拒绝新认证（时钟 ±300 s、回拨、延迟响应、挂起超过过期时间且存在打开通道、Windows `GetTickCount64` + 恢复即关闭回退、无 `QueryUnbiasedInterruptTime` 残留）；1 小时未变更权限在续约后保持且不重写状态；G3-03：仅持有旧密钥的主机在重叠期返回并学习新密钥；旧签名者停止后完整进程/OS 重启使用持久化固定值、新租约、无新引导包、无陈旧权限；缺失状态但存在陈旧安装固定值及损坏状态失败关闭；安装固定值绝不回滚；未知见证被忽略；格式错误签名/重复 kid 被拒绝；退役后旧密钥载荷被拒绝；测试 Windows/Linux 固定路径与原子写入；G3-02 追赶向量通过；接纳合法 SetPixelFormat 与允许列表编码，恶意像素格式/编码关闭中继，并完成完整实际打包补丁版 noVNC/真实 TightVNC/TigerVNC 与移动端首帧跟踪（精确线路提议、RGB、节奏、剪贴板、发布 WebView；M3 退出条件）；主机主导传输 begin/resume/write/commit/abort 通过，且跨主体临时路径/transfer_id 被拒绝；不存在密码认证路径、`authorized_keys` 或 OpenSSH 依赖。

### M3 · Web 与桌面 UI MVP

交付物：

- `apps/web` 按 `08-web-and-desktop-architecture.md` 重构为 app/pages/features/components/platform/i18n/styles；设计令牌生成到 CSS；在适用处使用 Radix/React Aria 原语；i18next en + zh-CN，UI 更新在同一 PR 双语进行，并保持逻辑键/占位符复数一致性（G1-24：英文 `_one`/`_other`，中文 `_other`，zero/one/many 夹具）。
- Web 构建包含概览/设备/流量/安全路由；远程/文件路由仅在 Tauri 构建/能力配置中注册，绝不在 Web 注册，也不包含在其入口图/分块中。查询层、实时流量存储、带退避的 SSE、桌面轮询适配器；静态资源缓存/压缩在服务端完成。Fresh/step-up 对话框保留草稿，并在 step-up 后重试失败的敏感操作一次；step-up 错误按端点/稳定错误码分派：`403 step_up_failed` 和 `429 rate_limited` 内联显示并保留会话/CSRF/草稿，只有 `401 session_invalid` 触发全局过期；已停用设备 UI 提供仅代理启用或有效覆盖网络启用，无效节点的覆盖网络设备显示“重置注册” → pending → enroll（无死路；已撤销为终态；G2-10/G2-13）。源/目标选择器包含双角色设备（桌面可同时作为源和受管目标），权限保持有方向且默认拒绝。
- 应用来自 `05-brand-identity-and-voice.md`、`06-design-system.md` 和 `07-ux-and-interaction.md` 的视觉方向，覆盖明/暗主题与响应式布局。
- Vitest + Playwright 离线套件，包括构建图断言和 E2E 检查：Web 直接访问远程/文件路径不可用；体积预算；axe 扫描；视觉快照可选。
- 将 `apps/desktop` 移植为运行时配置的控制源/目标权威；无编译期个人对端；Rust 核心拆分（`mesh-core`、`mesh-platform`），命令接入新 UI；单实例、日志与打包脚本已清理。
- 桌面凭据路径由 Rust 主导（硬性交付物）：原生提示、凭据派生与 OS 保管库均在 Rust 中，VncAuth 在 Rust 中终止，面向 noVNC 的仅回环 **WebSocket** RFB 桥使用一次性 256 位令牌（30 s 兑换，日志中脱敏），针对 Tauri 应用源严格校验 `Host`/`Origin`，单客户端，断开/策略变更时立即关闭，发布 CSP `connect-src` 仅允许 `'self' ipc: http://ipc.localhost ws://127.0.0.1:*`；凭据绝不出现在 IPC schema/日志/崩溃数据中，并有清零测试（04 §4.7，ADR-0009，G1-16）。桌面 SSH 使用进程内 `russh`，其 `Signer` 由 OS 保管库/CNG 不可导出 P-256 密钥支持（无系统 OpenSSH，无临时密钥文件，G1-15）。RFB 认证后使用规范固定 32-bpp SetPixelFormat 与真实解码器跟踪（G2-12）。打包应用仅发布固定上游 noVNC 版本加上 `apps/desktop/third_party/novnc/` 下的第一方小型补丁（确切版本在 `contracts/version.json`，MPL-2.0 声明、补丁文件、构建脚本、补丁源码/源码包清单；不发布未修改的上游 noVNC）。补丁发出精确规范 SetPixelFormat 字节（移位 16/8/0），仅提供防护允许的 SetEncodings（Raw/CopyRect/Hextile/Tight 过滤器 0–4/DesktopSize/ExtendedDesktopSize/Fence；仅在授予剪贴板时提供 text），绝不提供/启用 Continuous Updates/`EnableContinuousUpdates`，保留请求的 60/30/15 节奏，并修正 RGB 解码；VncAuth 仍在 Rust 中终止，凭据不跨越 IPC（G3-05）。
- 文件工作区使用主机主导的 `ownmesh-transfer` 子系统客户端（begin/resume/write/commit/abort/status；主机不透明 `transfer_id`，绝不使用客户端发送的 `.ownmesh-part-*`/`.ownmesh-trash*` 路径；仅客户端本地下载临时文件），journal 使用加密定位符与根注册表（G1-17/G2-11）：重启时解析根，校验大小/mtime/绑定/前缀哈希，并在文件夹/URI 授权缺失或过期时呈现重新选择流程（`needs_reselect`）；孤儿清理仅触碰 journal 引用根中的客户端本地临时名称。
- 客户端在远程/文件或其他受权限门控操作之前验证已签名清单（`GET /api/v1/inventory`：签名、主体绑定、过期、按主体最高 `sequence` 与 `revision`，回滚/相同 sequence 不同字节/相同 revision 不同内容被拒绝，已签名 `authority_keys[].status` 前向转移及 G3-02 追赶（见证签名绝不派生信任），引导包植入，仅过期刷新时 `content_digest` 稳定且会话保留，退役仅验证密钥，撤销，具有严格更高 `revision` 和 `certificate_id` 的目标证书；显示名称不可信）；`/devices` 仅用于展示；G3-03 主机策略/票据验证使用任意已持久化的既有固定签名者。

退出标准：

- Web 首次加载 JS ≤ 110 KiB gzip，入口不含 `@tauri-apps` 字符串；体积门禁通过；离线 E2E 覆盖两种宽度与主题，并断言 Web 直接远程/文件路由不可用、不加载远程/文件分块，且 Web 未注册远程/文件路由。
- 桌面构建与测试在 Windows 和 Linux 上通过（两者都必需；缺少运行器 = BLOCKED）；`cargo test --locked` 在不含私有文件的情况下通过。
- Rust 主导的 VncAuth 桥测试在 Windows 和 Linux 的发布 Tauri WebView 中、使用生产 CSP 通过：原生提示/派生/保管库，VncAuth 在 Rust 中终止，仅回环 WebSocket 桥使用一次性 256 位令牌，30 s 兑换，错误源/Host/令牌和第二客户端被拒绝，导航尝试被拒绝，断开/策略变更时立即关闭，凭据不跨越 IPC/日志/崩溃数据，IPC schema 无凭据回读，清零测试通过；进程内 `russh` 配保管库/CNG `Signer`，使用不可导出 P-256 密钥连接，且无临时密钥文件/OpenSSH。
- 补丁版 noVNC 验收（G3-05）：实际打包的补丁版 noVNC 通过 Rust 回环 WebSocket 桥和真实主机代理防护，对真实 TightVNC 与 TigerVNC 运行，断言精确 SetPixelFormat 字节（移位 16/8/0）、精确 SetEncodings 允许列表、无 Continuous Updates/`EnableContinuousUpdates`、着色首帧 RGB 正确、按 60/30/15 请求更新/秒的请求节奏、剪贴板门控，以及发布 WebView 集成（Windows WebView2 与 Linux WebKitGTK，生产 CSP）；相对固定上游标签的补丁应用/比较是确定性的；验证 MPL-2.0 声明、补丁/构建脚本、补丁源码和发布源码包包含；移动端解码器通过共享格式/编码测试。
- 远程/文件回环夹具与 Rust/Go 协议测试通过。
- step-up 与生命周期测试在 Web（Playwright）和 Tauri 适配器上通过：错误密码/TOTP/限流 → 403 `step_up_failed`/429，并保留会话、CSRF 和草稿；成功后重试；只有 401 `session_invalid` 退出登录；重置注册 UI 恢复路径可用且无死路。
- Windows 与 Linux 上的桌面↔主机集成通过共享主机代理覆盖网络端点 `:22380` 到达远程桌面和文件工作区（无 `:22`/OpenSSH 路径），通过 RFB 查看/控制/剪贴板防护（规范 SetPixelFormat 与完整 handshake→SetPixelFormat→SetEncodings→first-frame 跟踪，使用实际打包补丁版 noVNC 和移动端解码器对真实 TightVNC/TigerVNC；精确线路提议/颜色/节奏；拒绝恶意像素格式/编码）和单调策略租约（fetch_start 截止时间、挂起/时钟跳变行为、持久固定值），完成主机传输 begin/resume/write/commit/abort 与读回验证及客户端本地下载临时文件，轮换主机密钥/撤销权限，并观察会话在 30 s 内终止及独立的密码票据密钥流程；非活动/过期租约拒绝新会话。
- 已签名清单验证测试通过（篡改签名、错误主体、过期、A 刷新隔离、304 稳定、回滚、相同 sequence/相同 revision 违规、sequence 过期重签、已签名状态转移（其中已退役密钥附加的有效/无效签名被忽略，且拒绝 `verify_only→active`）、剥离签名、引导包植入、仅过期刷新时 `content_digest` 不变且会话保留、所有 active+retiring 签名的双签权威重叠、G3-02 仅 K0 追赶/墓碑不可复活/仅见证引入拒绝向量、退役仅验证证书验证、撤销、不可信显示名称）；安全决策使用已验证清单，而非 `/devices`；Fresh/step-up 重试保留草稿；双角色选择器暴露两个方向；journal 定位符/needs_reselect 与错误文件重选测试通过。
- 桌面预算为 `11-performance-engineering.md` §4.1/§4.3 数值（冷启动到可用登录/概览 ≤2.0 s（暖缓存）；传输可用后远程会话内恢复 ≤2 s；Web JS/CSS 门禁）；UI 目录在同一 PR 中双语，逻辑键复数一致。
- 客户端节奏与缓存符合决策：已签名清单刷新 15 s（过期 45 s），订阅/配置刷新默认 1 h（最小 15 min，最大 24 h），实时状态超过 10 s 绝不视为新鲜，以及条件 GET/304，含密钥响应使用 `no-store`。

### M4 · 共享 Go 引擎与 HarmonyOS

交付物：

- `packages/remote-go` 从旧模块提取，拆分内部包，移除个人常量，用运行时/引导数据替换生成的 peer 文件，实现/验证 VncAuth 握手，为 HarmonyOS 提供 C ABI 导出；冻结 fd ABI：引擎借用并复制（`dup`/`F_DUPFD_CLOEXEC`）调用方 fd，绝不关闭它们；journal schema 含加密定位符/根注册表/前缀哈希/`needs_reselect` 与有界孤儿清理；主机主导 `ownmesh-transfer` 客户端流程（begin/resume/write/commit/abort，主机不透明 transfer_id，客户端本地下载临时文件，无客户端提供的隐藏临时路径）；双签 JSON 对象信封及已签名 `authority_keys.status`/信任状态验证，G3-02 认证式追赶（既有合格签名者可引入未见 kid；绑定不可变/墓碑永久；拒绝仅凭见证或无既有签名者引入；重叠必须双签 active+retiring），`content_digest` 仅过期刷新稳定性，`bootstrap_id` 32 位小写十六进制，以及目标证书 `revision`/`certificate_id` 验证；规范固定 32-bpp SetPixelFormat（移位 16/8/0）与允许编码列表由移动端原生解码器共享（Raw、CopyRect、Hextile、Tight 过滤器 0–4、DesktopSize、ExtendedDesktopSize、Fence；无 Continuous Updates、Tight JPEG/PNG、QualityLevel/CompressLevel、ZRLE、TRLE），并有跨语言格式/编码测试；1.x 请求节奏（请求 60/30/15 更新/秒），不协商 Continuous Updates（G1-23/G2-12/G3-05）。
- `apps/harmony` 重构为逻辑分层、双语资源、运行时引导校验（04/`contracts/bootstrap` 规范 schema）、无固定域名/IP/节点名，在 VPN 连接或更新前通过物理网络获取门户/配置：两阶段加入配置（无路由、仅链路本地 169.254/16 TUN）→ Headscale 注册 → 采纳 IPv4/IPv6（位于 `100.64.0.0/10` 与 `fd7a:115c:a1e0::/48` 前缀内）→ 轮询最终配置（≤60 s）→ 带持久 Tailscale 状态目录的原子切换；引导包生命周期（`X-OwnMesh-Bootstrap` 首次消费、停用→启用/404 后重新认证、从已停用无效节点设备重置注册恢复）与 Fresh/step-up 保留草稿及本地 403 `step_up_failed`/429 错误（只有 401 `session_invalid` 退出登录）；按主体已签名清单验证（revision/sequence、已签名状态转移、content_digest、引导包植入、双签重叠、G3-02 追赶/墓碑、退役仅验证密钥、证书 revision）、统一 404 处理、状态新鲜度 ≤10 s、重连 ≤3 次/5 min、待定出口配置 `egress_available:false→true`；journal 定位符/`needs_reselect`，NAPI 边界的 fd 借用/复制 ABI，主机主导传输上传/恢复/下载及客户端本地临时文件，规范 SetPixelFormat 与允许编码解码器（共享格式/编码向量），无 Continuous Updates；Canvas/状态/轮询性能修复。
- 环境驱动构建脚本（无硬编码主机绝对路径）；arm64 发布 / x86_64 调试拆分；内容检查器已更新；许可证 rawfile 覆盖所有直接依赖；CI 生成带 SHA-256 哈希、CycloneDX SBOM、声明和对应源码清单的未签名 HAP；PR 仅运行 `harmony-static`，而强制发布标签 `harmony-build` 作业在自托管 Windows/指定构建机器上运行（缺失 = BLOCKED）；可选的每夜冒烟构建与之区分且绝不作发布豁免（G3-09）；官方签名使用离线/HSM 交接，绝不在 CI 中。
- 节点逻辑测试，Go 单元/竞态测试（包括已签名清单负向用例和 G3-02 追赶向量，VPN 关闭或重建时通过物理网络获取门户，双签/状态/content_digest 验证，Fresh step-up 403/429 语义，引导包/重置注册生命周期，主机传输，SetPixelFormat/允许编码，fd 错误/取消/复用，journal 重选），HAP 内容检查，模拟器/设备验收运行，真实补丁版 noVNC/移动端解码器首帧跟踪。

退出标准：

- Go 引擎测试带 `-race` 通过；精确字节向量在 Python/Rust/Go/Kotlin/ArkTS/TS 中一致，包括 JSON 对象信封、已签名状态转移、G3-02 追赶/墓碑/必须双签、content_digest、证书排序、退役密钥验证，且不协商 Continuous Updates；fd 借用/复制/关闭测试在 NAPI/C ABI 边界通过；主机传输与 SetPixelFormat 测试通过，含共享移动端解码器格式/编码测试和真实补丁版 noVNC/移动端首帧跟踪。
- Harmony 静态检查从干净克隆通过；强制 `harmony-build` 标签作业在其自托管 Windows/指定构建机器上生成未签名 HAP，且 HAP 不含个人字符串；PR 静态检查与可选每夜冒烟构建与之区分且绝不作发布豁免（G3-09）；记录设备验收/冒烟证据（缺少运行器/设备 = BLOCKED）。
- 移动端预算为 `11-performance-engineering.md` §4.3 数值（HAP 大小、VPN 内存、冷启动、帧率、输入延迟、电池——硬件敏感行在具名设备上跟踪）；状态新鲜度 ≤10 s；重连 ≤3 次/5 min；已签名清单刷新 15 s（过期 45 s）；订阅刷新默认 1 h；两阶段加入/最终配置刷新在连接/更新前，以及隧道关闭/重建时通过物理网络成功；已签名清单负向测试、双签/状态重叠、G3-02 追赶、移动端解码器格式/编码测试、Fresh step-up 本地 403/429、引导包/重新认证/重置注册、journal 重选、主机传输、SetPixelFormat/允许编码，以及 HAP 内容检查（无签名密钥）均通过。

### M5 · 原生 Android 客户端与 Guards

交付物：

- Gradle 项目，含版本目录与模块（`app`、`core:*`、`feature:*`）；Compose 设计系统消费生成的令牌；自适应手机/平板导航；en + zh-CN，UI 更新在同一 PR 双语进行。
- 管理登录/可信设备（Keystore P-256）、设备/概览/流量/安全屏幕；按主体已签名清单验证（revision/sequence、已签名 `authority_keys` 状态前向转移、G3-02 追赶与墓碑不可复活（见证签名绝不扩展信任）、`content_digest` 仅过期刷新稳定性、引导包植入、每个 active+retiring 密钥必须签名的双签重叠、退役仅验证密钥、证书 revision）及负向测试；Fresh/step-up 对话框保留会话/CSRF/草稿及本地 403 `step_up_failed`/429 错误（只有 401 `session_invalid` 退出登录）并重试敏感操作；从已停用无效节点设备恢复重置注册的 UI（无死路）；能感知双角色的设备选择器。
- Android `libbox` 从固定 sing-box 源码标签构建，在可复现 CI 作业中使用固定的 Go/NDK/gomobile 工具链；记录源码标签、工具链版本/摘要、补丁、SHA-256、CycloneDX SBOM、校验和、声明和对应源码；不假定存在官方预构建 AAR。
- VpnService 生命周期，VPN `specialUse` 前台服务/通知是唯一的 FGS；引导/入门使用两阶段加入/最终配置（轮询 ≤60 s、原子切换、相同状态目录；加入配置为无路由、仅链路本地 169.254/16 TUN；最终采纳的 IPv4/IPv6 位于 `100.64.0.0/10` 与 `fd7a:115c:a1e0::/48`；待定出口配置 `egress_available:false→true`），引导包生命周期（`X-OwnMesh-Bootstrap` 首次消费、停用→启用/404 后重新认证、`rotate-credential` 元数据刷新、重置注册→pending→enroll），Fresh/step-up 本地语义，订阅刷新/回滚及统一 404 后重新引导，以及通过 `VpnService.protect()` 进行受保护的物理网络引导/订阅/配置获取；无 dataSync 服务或权限，后台传输在当前分块后暂停并在返回时恢复；无位置权限。
- JNI 桥接 `packages/remote-go`，实现借用/复制 fd ABI（shim 分离 `ParcelFileDescriptor`，引擎复制，shim 在 `finally` 中关闭分离出的原始对象；引擎错误/取消绝不关闭调用方 fd）；文件工作区（SAF，通过主机主导 `ownmesh-transfer` begin/resume/write/commit/abort 及客户端本地下载临时文件进行上传/下载/恢复；无客户端提供的隐藏临时路径），使用加密 journal 定位符、SAF 授权缺失/过期时 `needs_reselect`、前缀/绑定哈希校验、有界孤儿清理；远程桌面画面 + 输入 + 剪贴板（显式操作，64 KiB），使用规范固定 32-bpp SetPixelFormat（移位 16/8/0）与共享的允许编码解码器列表，仅使用请求节奏，且不协商 Continuous Updates（G1-23/G2-11/G2-12/G3-05）。
- WS9 Guards：`packages/guards/` 中的 WFP/nftables 策略生成器、绑定到策略哈希的签名短时恢复票据、单元测试、隔离 Linux 网络命名空间与 Windows WFP 内核测试，以及 `docs/design/15-guards.md`；CI `guards` 作业仍为必需（PR 运行单元测试；内核测试每夜/自托管）。G1-20 行为：WFP 对象在事务中持久化/安装，动态会话仅用于恢复；nft 入站回复豁免仅用于 `ct direction reply`；救援端点仅能通过签名授权允许；当授权/允许过期时，恢复创建的连接通过 TCP teardown/ct-mark drop 拆除；Guards 默认不启用。
- JUnit/Compose 测试、JNI 回环测试、模拟器冒烟说明、APK 内容/大小检查、CI 作业。

退出标准：

- `./gradlew testDebugUnitTest assembleDebug` 在 CI 中通过；发布构建脚本已文档化，所需标签构建生成未签名 APK 哈希/SBOM 以供离线签名交接；缺少 SDK/构建机器 = BLOCKED。
- 设备/模拟器验收记录覆盖 VPN 连接/断开、登录、概览、流量、权限、主机传输（恢复/重选）、远程查看、两阶段配置切换（IPv4/IPv6，待定出口）、Fresh step-up 本地重试、停用→启用后重新认证、重置注册；如实记录已知限制；缺少设备 = BLOCKED。
- 移动端预算为 `11-performance-engineering.md` §4.3 数值（APK 大小、冷启动、VPN 内存、帧率、输入延迟、电池——硬件敏感行在具名设备上跟踪）；状态新鲜度 ≤10 s；重连 ≤3 次/5 min；订阅刷新默认 1 h；已签名清单刷新 15 s（过期 45 s）；加入/最终配置刷新在隧道关闭/重建时通过受保护的物理套接字成功；manifest 仅声明 VPN `specialUse` FGS，且无 dataSync 服务/权限；统一 404 停止轮询并要求新/`reauth` 引导包；已签名清单负向测试、双签/状态/content_digest、G3-02 追赶、证书 revision 排序、主机传输、SetPixelFormat/允许编码解码器跟踪、JNI fd 错误/取消/复用测试，以及 journal 重选测试通过。
- Guards 退出（G1-20）：WFP/nftables 策略/生成器单元测试在 PR 上通过；Linux 命名空间与 Windows WFP 内核测试在每夜/自托管通过；持久对象事务、安装器退出/崩溃/重启/隧道丢失、恢复连接在授权过期后仍存续的测试、救援签名授权与 `ct direction reply` 测试通过；恢复票据签名、过期、单次使用和策略哈希绑定测试通过；Guards 默认禁用；`docs/design/15-guards.md` 完成；CI `guards` 作业必需。

### M6 · 保障、文档与发布候选

交付物：

- 为设计文档（`00`–`15`）、ADR、用户/自托管/开发文档、故障排查、SECURITY/CONTRIBUTING/COC/CHANGELOG、第三方声明和 SBOM 提供完整英文 + zh-CN 镜像；UI 目录仍在同一 PR 双语，CI 阻止缺失或陈旧镜像（设计/ADR 镜像遵循 10 个工作日策略）。创建并评审 `docs/zh-CN/` 镜像是明确的执行项，并在完成前一直是发布门禁（G1-24 / C-04）。
- 跨平台 CI 通过；密钥/个人数据/品牌/许可证扫描干净；性能账本包含相对 `11-performance-engineering.md` 的实测结果，包括移动端预算和一项 1.0 前完整的**连续 24 小时浸泡**结果，来自自托管 Linux `soak` 运行器/VM（或外部监督的 VM；`runs-on: [self-hosted, linux, soak]`，超时 1620 分钟），并上传持久指标/日志/SHA-256 校验和/时间戳及验证过的清理（栈/卷已销毁或回收、临时凭据已轮换、无残留容器/卷）。托管工作流仅派发/收集；缺少运行器/证据/清理为 BLOCKED，绝不用多次全新的 6 小时托管运行替代。
- 已记录发布门禁：自我评审、GPT-6-Astra xhigh 设计评审轮次、威胁模型验证、自动化安全测试，以及 **M0.5 垂直切片**均完成，且所有阻塞性发现已关闭；记录 G2-01..G2-15 重点验收证据（包括拆分干净启动、备份 helper/冻结/Headscale 静默、按服务 UID/TLS 续期、退役权威向量、单调租约、Caddy admin off、公共 hs 允许列表、生命周期恢复、SetPixelFormat、主机传输）和 G3-01..G3-09 收口证据（六个 G3 收口用例、GetTickCount64/恢复即关闭、维护 helper 实际路径/唯一 `maintenance_in_progress`、补丁版 noVNC 线路/MPL/源码/补丁检查、HarmonyOS HAP 标签门禁/PR 静态/可选每夜措辞）。建议在将实例暴露给不受信网络前进行独立第三方渗透测试；它不是 1.0 发布阻塞项，未进行会记录为残留风险。
- 发布签名交接（构建 → 离线签名 → 发布验证）：CI 生成带 SHA-256 哈希、SBOM、来源证明、声明和对应源码的未签名产物；离线发布签名环境或组织 HSM/硬件令牌对 Ed25519 发布清单以及 Windows Authenticode、APK 和 HAP 签名——**发布启动阶段由单一维护者操作离线硬件令牌**，**任命第二位维护者后强制实行双人保管**（G1-21，ADR-0010；不要在发布启动阶段声称双人控制）。发布检查表对每个产物和阶段使用一条分级/保管规则（`12` §6，`13` §5/§6，ADR-0010；G2-15）：移动端签名使用同一发布启动/第二位维护者保管分支，不另立规则；`11` §4.1 的 Lab LCP 预算是确定性 CI 门禁，而硬件敏感指标继续被跟踪（ADR-0007）。CI 发布作业在发布前验证签名、校验和、来源证明和已签名清单。容器镜像使用无密钥 Sigstore/OIDC 签名与来源证明。发布源码包包含固定上游 noVNC 标签、`apps/desktop/third_party/novnc/` 补丁/构建脚本/补丁文件，以及 MPL-2.0 声明；发布作业验证 `novnc-patch`、许可证检查和补丁源码/声明包含。
- 为**所有必需平台**构建发布候选产物（Windows、Linux、Android、HarmonyOS HAP（通过强制发布标签自托管构建——PR 静态检查与可选每夜冒烟构建与之区分，绝不作发布豁免）、服务器镜像、`meshctl`）以及发布源码包，附验证说明和可复现重建比较；缺少平台证据为 BLOCKED，而非跳过。

退出标准：

- `11-performance-engineering.md` 中所有预算通过，或有已批准且文档化的例外；记录 1.0 前在自托管 `soak` 运行器/VM 上的连续 24 小时浸泡 + 基准账本及持久证据/清理（G1-22/G2-14）。
- 干净克隆快速开始在**真实固定版本 Headscale** 上达到可用的单主机部署，拆分配置验收通过，包括独立发布密钥指纹核对、已签名 `SHA256SUMS` 验证和发布产物签名验证；缺少运行器/环境为 BLOCKED，绝不得记为通过。
- 无未关闭 S0/S1 缺陷；`12-quality-testing-release.md` 中的发布检查表完成。
- 自我评审、GPT-6-Astra xhigh 轮次、威胁模型验证和自动化安全测试均已记录，且所有阻塞性发现已关闭；记录第三方渗透测试状态（已执行或残留风险）。
- 所有 zh-CN 镜像完整，UI 同 PR 双语门禁通过，且无过期的面向用户翻译。
- 发布产物通过离线/HSM 交接签名并由发布作业验证；CI 中不存在签名材料；记录签名交接和备份/恢复隔离演练；记录 G2 重点验收、六个 G3 收口用例，以及六个运行器上的精确字节信任文档向量（包括 G3-02 追赶/G3-03 固定值）；验证补丁版 noVNC 的 MPL-2.0 声明/源码/补丁和发布源码包包含；记录 GetTickCount64/恢复即关闭及维护 helper 路径/唯一错误码检查；写明发布启动阶段维护者/保管人员配置及所需平台证据（HarmonyOS HAP 强制标签构建，且 PR 静态/可选每夜冒烟措辞与之区分，Android 构建，Windows/Linux 主机集成，真实固定 Headscale + Compose，guards 内核测试，自托管浸泡证据/清理），或将缺失项记录为 BLOCKED 并附负责人批准的范围缩减。

## 3. 顺序与依赖

```mermaid
flowchart LR
    M0["M0 Foundation"] --> M1["M1 Control plane"]
    M0 --> M2["M2 Deployment"]
    M1 --> M2
    M1 --> M05["M0.5 Vertical slice gate"]
    M2 --> M05
    M05 --> M3["M3 Web/Desktop UI"]
    M05 --> M4["M4 remote-go + Harmony"]
    M05 --> M5["M5 Android + Guards"]
    M2 --> M6["M6 Release candidate"]
    M3 --> M6
    M4 --> M5
    M5 --> M6
```

并行规则：

- M0 可在有条件批准下启动；相关 M0 契约在其 M0.5 实现开始前冻结为 G3 决策。M1/M2 首先构建共享的薄切片（固定版本 Headscale + 主机网络/Unix 套接字单主机与拆分干净启动 Compose，Caddy `admin off` 且 `protocols h1 h2`，按服务 UID/TLS，密封引导包存储/查找/擦除，信任追赶/必须双签，主机持久固定值，出口代理/ctl 拆分（含防火墙/UDS/公共 HY2 UDP 443），出口待定/注册，按主体双签清单/状态/content_digest/304，主机代理 SSH/RFB 防护/SetPixelFormat/单调租约/`GetTickCount64`/主机主导传输，补丁版 noVNC 线路跟踪，Fresh step-up 403/429，引导包/重置注册，只读 ops.token/唯一维护错误码，主机侧备份 helper/冻结和恢复隔离）。**M0.5 必须在分配 M3、M4 或 M5 客户端实现之前通过，并记录 G2 重点示例加六个 G3 收口用例及其证据**；该门禁之后，客户端针对冻结的 OpenAPI/契约/夹具并行推进。缺少运行器或构建机器会阻塞 M0.5。
- M4 必须在 M5 的 JNI 集成之前落地 `packages/remote-go`；M5 可在 M0.5 通过后构建 UI/VPN。
- M5 同时落地 WS9 Guards；Guards 单元测试可在 M0 后开始，而内核测试需要自托管 Linux/Windows 运行器（缺少运行器 = BLOCKED 证据，G1-20 测试仍为必需）。
- M3 的 Rust 主导 VncAuth 桥是硬性交付物，绝不推迟或标为可选；它使用回环 WebSocket 桥/CSP 契约（G1-16），且 M3 退出阻塞 M6。
- M2 出口集成依赖 M1 内部端点与凭据派生。
- M6 仅在满足所有平台发布标准时启动，包括 M0.5、强制 HarmonyOS HAP 标签构建、Android/Windows/Linux 主机集成、真实固定版本 Headscale/Compose、guards 内核测试，以及 1.0 前在自托管 `soak` 运行器/VM 上的连续 24 小时浸泡 + 账本/证据/清理；任何缺失环境均为 BLOCKED，任何范围缩减均由负责人记录。

## 4. 风险登记册

| 风险 | 可能性 | 影响 | 缓解措施 |
|---|---|---|---|
| 控制面重写破坏微妙的安全行为 | 中 | 高 | 先移植行为测试；增加新的负向测试；保留旧仓库作为参考/回滚；为假适配器设置功能开关 |
| 贡献者机器上 Android 构建环境不可用 | 中 | 中 | 为 libbox 提供带 SDK 与固定 Go/NDK/gomobile 工具链的 CI 作业；文档化本地设置；提交 Gradle wrapper；固定 JDK 17/21 工具链；要求标签构建证据，缺少运行器 = BLOCKED |
| HarmonyOS HAP 构建需要 Windows/DevEco 和外部 fork | 高 | 中 | 环境驱动脚本；PR 仅运行静态/逻辑检查（`harmony-static`）；在自托管 Windows/指定构建机器上执行强制发布标签构建；可选的每夜冒烟构建与之区分且绝不作发布豁免；记录外部检出/摘要；不虚假声称本地可构建；缺少构建机器 = BLOCKED |
| 门禁时缺少所需运行器/设备/构建机器/浸泡环境 | 中 | 高 | 强制证据规则（§1.2）：与负责人记录 BLOCKED；提供环境或在发布评审中给出负责人批准的范围缩减/推迟；绝不得将跳过/未测试报告为通过；缺少 `soak` 运行器/证据绝不用多次全新的 6 小时托管运行替代 |
| 补丁版 noVNC 偏离固定上游，或遗漏 MPL 源码/声明义务 | 中 | 高 | 在 `contracts/version.json` 固定确切上游版本；`novnc-patch` 在每个 PR 上确定性地应用/比较补丁与固定上游；针对 TightVNC/TigerVNC 进行实际打包 noVNC 线路跟踪；`license-secret-scan`/`release` 验证 MPL-2.0 声明/补丁/补丁源码/发布源码包；版本升级需要重新生成补丁 + 线路跟踪 |
| 个人数据或品牌/隶属关系通过复制的测试/夹具泄漏到新仓库 | 中 | 高 | `check_personal_data` + 带拒绝列表模式的品牌/名称扫描 CI 门禁；人工评审每个移植文件；仅使用合成夹具 |
| 四类客户端导致范围膨胀 | 高 | 高 | 带硬性退出标准的里程碑；并行客户端前完成 M0.5 垂直切片；现有能力对等 = 必须项，新增打磨 = 应做项（§1.1）；Android 分阶段 M5；推迟非目标；使用共享契约/引擎 |
| 设计文档与实现偏离 | 中 | 中 | 同一 PR 更新文档；可追溯性矩阵；每个里程碑设评审门禁 |
| 移动端产物存在 GPL 合规缺口 | 中 | 高 | 第三方声明 + SBOM + rawfile 许可证检查；对应源码清单；建议公开发布前进行法律审查 |
| 重构期间出现性能回归 | 中 | 中 | 从 M0 起设定预算；基准夹具；前后测量；跟踪账本 |
| 非专家用户的密钥管理可用性 | 中 | 中 | 引导流程生成密钥并显示指纹；备份/恢复命令；带复制粘贴示例的文档；不打印密钥 |
| 双语镜像落后于设计或 UI 变更 | 中 | 中 | M0 脚手架和 `docs` 作业陈旧标签；UI 同 PR 门禁；设计/ADR 10 个工作日 SLA；创建 `docs/zh-CN` 镜像是明确的 P1 执行项，并在完成前是 1.0 发布门禁；M6 阻塞不完整配对 |
| 发布签名交接停滞或签名材料处理不当 | 中 | 高 | 发布启动阶段单一维护者使用离线硬件令牌；出现第二位维护者后强制双人保管（发布启动阶段不声称双人控制）；专用的备份签名密钥，公钥半离线固定；在 M6 演练 构建 → 离线签名 → 发布验证 |
| 托管 CI 上无法运行 Guards 内核测试 | 中 | 中 | PR 上必需策略/生成器单元测试；nftables 命名空间与 WFP 测试在隔离自托管运行器上每夜运行；缺少运行器 = BLOCKED；不伪造通过 |
| 自托管浸泡运行器不可用，或证据/清理缺失 | 中 | 高 | 专用的可信 Linux 运行器/VM，标记 `soak`（或外部监督的 VM）；单栈连续 24 小时工作负载，上传持久指标/日志/校验和/时间戳，强制清理/凭据轮换；每周运行及早暴露缺口；缺少运行器/证据/清理 = BLOCKED，绝不用多次全新的 6 小时托管运行替代 |
| 1.0 前未进行第三方渗透测试 | 中 | 中 | 建议在暴露给不受信网络前进行；明确记录残留风险；自我评审、GPT-6-Astra xhigh、威胁模型验证和自动化安全测试仍为发布门禁 |

## 5. 变更控制

- 实现期间发现的设计变更记录为 ADR 修订或新 ADR，受影响文档在合并前更新。
- 阻塞性评审发现（自我评审或 GPT-6-Astra xhigh）必须解决，并在 `docs/reviews/` 中附链接的解决说明；未解决的非阻塞建议作为带里程碑标签的 issue 跟踪。
- 里程碑退出记录在 `CHANGELOG.md` 和简短验证说明中，包含命令、环境与结果。
