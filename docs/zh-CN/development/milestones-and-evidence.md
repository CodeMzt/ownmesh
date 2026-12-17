# 里程碑与证据状态

[English](../../development/milestones-and-evidence.md) · 简体中文

[设计 14 · 交付路线图](../design/14-delivery-roadmap.md) 规定顺序：M0（基础）、M0.5（并行客户端
工作前必须通过的纵向切片集成门禁）、M1（控制面 MVP）、M2（部署与出口集成）、M3–M5（客户端）、
M6（保障、文档与候选发布）。其证据规则（§1.2）很严格：缺少运行器、构建机或环境即门禁 **BLOCKED**；
绝不被豁免，也绝不记录为通过。本页记录 **2026-12-15** 观察到的状态。代码树变化后请重跑测试
并更新本页。

**结论：M0 contracts 已完成并通过校验；M0.5 门禁尚未通过；M1 仍以 M0.5 纵向切片形式部分实现
（未升级为 M1）；M2 仅有隔离环境真实栈证据；没有经过签名或验证的发布客户端、镜像或发布产物。**
设备写入幂等重试工作已推送至 `fa83d6a`；其时间点快照计数仅在
[发布就绪评估](../../reviews/release-readiness-m0.5.md)和
[客户端集成记录](../../reviews/client-integration.md)中各记录一次，补测仍在加入，不是最终计数。
证据记录在 [Linux 报告 3](../../reviews/linux-integration-report-3.md)、
[Linux 报告 4](../../reviews/linux-integration-report-4.md)、
[加密备份与恢复演练](../../reviews/restore-drill.md)、客户端记录和发布就绪评估中。
尚待提供的最终 CI、socket 级和清单实测结果不视为已通过。

## 里程碑摘要

| 里程碑 | 退出标准来源 | 状态 |
|---|---|---|
| M0 · 基础 | [设计 14 §2 M0](../design/14-delivery-roadmap.md) | **完成**：干净仓库、GPL-3.0-or-later、治理、品牌资产、v1.0 设计文档（EN + zh-CN）、11 篇 ADR（EN + zh-CN）、评审记录、contracts、向量、CI contract 与组件作业 |
| M0.5 · 纵向切片门禁 | [设计 14 §2 M0.5](../design/14-delivery-roadmap.md)（九条退出标准） | **未通过**：当前版本的隔离 Linux 运行覆盖真实 Headscale 0.27.0/Caddy、两台真实 Tailscale 1.88.1 TUN 客户端、Hysteria 2.14.0/GOST 3.3.3、nftables 服务端规则、流量/SSE、经 Caddy/overlay 的设备写入幂等、短时冒烟与同轮加密恢复；更早的长时浸泡属于幂等改造前的上一版。guards 隔离 Linux 内核测试在记录的内核/nft 版本通过（见发布就绪评估）。仍缺少：干净主机生成的单机/拆分 host 网络模板与 systemd socket 激活、公网 DNS/ACME、在线 TLS 轮换、IPv6 数据、完整 G2/G3 关闭证据、带基准台账的连续 24 小时自托管浸泡以及已安装打包客户端验收；guards 应用 socket 强制关闭、重启持久化与 Windows WFP 仍未验证 |
| M1 · 控制面 MVP | [设计 14 §2 M1](../design/14-delivery-roadmap.md) | **部分完成**（M0.5 纵向切片；未升级为 M1）：信任、密封 bundle/门户、Fresh/step-up、设备/授权/证书/清单、主机策略/票据、出口端点、ops/冻结、路由/隔离、真实 HTTP Headscale 适配器、流量采集/摄入/查询/SSE、后台回收器/调度器、Headscale 发件箱派发器、持久化设备写入 Idempotency-Key 回执（默认 24 h；`retention.idempotency_hours` 1–168 实际生效）、五份 OpenAPI 快照 + 生成 TS 类型 + 真实 HTTP wire 检查。剩余/未验证：完整浏览器/Playwright 端到端、生产干净主机部署、非 Headscale 发件箱通知（egress kick/证书/主机撤销仍排队）、审计归档导出/清理、模糊测试 |
| M2 · 部署与出口 | [设计 14 §2 M2](../design/14-delivery-roadmap.md) | **部分完成 / 仅隔离证据**：控制面、Caddy 与出口 core/dataplane/probe 镜像在 Linux 本地构建，并在隔离 Compose 中配合真实 Headscale、Tailscale、Hysteria、GOST、UID 10002/10003 隔离、nftables 检查、指标 TLS、流量/SSE 与恢复隔离运行。仍未验证：已签名的发布镜像摘要、干净主机 host 网络/systemd 模板、拆分拓扑、公网 ACME/DNS、在线证书轮换、IPv6 数据、故障切换与告警 |
| M3–M5 · 客户端 | [设计 14 §2 M3–M5](../design/14-delivery-roadmap.md) | **基础加部分客户端界面**：Web 控制台含真实控制面 fixture、API 类型/wire 检查与视觉自检；Rust 桌面核心 + Tauri 2 外壳含 Linux 真实 host-agent/TigerVNC CI 测试；修补版 noVNC；Go remote 引擎（Android JNI 与 libbox 链接两个 ABI，另有模拟器授权/TUN 探针）；未签名 Android APK；HarmonyOS 逻辑与未签名 HAP 构建（默认包不含原生库）。仍无已签名/验证的发布安装包、真实路由移动 VPN/真机验收或完整已安装 Tauri/OS 密钥库流程 |
| M6 · 保障与发布 | [设计 14 §2 M6](../design/14-delivery-roadmap.md) | **未完成 / 尚未开始发布**：已有隔离浸泡/恢复证据，但无连续 24 小时自托管浸泡运行器/台账、基准台账、发布清单、已公布发布密钥、SBOM/溯源或签名仪式 |

## 组件状态（据组件 README 与当前证据）

| 组件 | 已实现且有仓库内测试 | 未验证 / 仓库中不存在 | 主要限制 |
|---|---|---|---|
| `contracts/`、`tools/` 检查 | 版本台账、引导 schema/locator/示例、协议常量/错误/操作/状态机/传输帧/日志 schema、冻结向量、配置 schema、设计令牌、i18n 术语表/目录、五份生成的 OpenAPI 快照（admin/portal/internal/egress/ops）、检查脚本 | — | OpenAPI 快照生成并有漂移检查；`check_repo.py` 检查 git 候选集；向量消费方在 Python/Go/Rust/Node/Android 测试作业中运行；模糊测试缺失 |
| `services/control-plane` | 信任/向量校验、密封 bundle 存储 + 门户查询 + 两阶段配置、认证/CSRF/限流/Fresh/step-up、Argon2id/scrypt 升级、设备/操作/证书、签名清单、主机策略/票据（单调 nonce/lease）、出口认证/注册/TLS 固定、ops 冻结/解冻/加入 token、路由/隔离、真实 HTTP Headscale 适配器 + 发件箱派发器、流量采集/汇总/查询/SSE、后台回收器、持久化设备写入 Idempotency-Key 回执（默认 24 h，`retention.idempotency_hours` 1–168 实际生效，重放省略密钥，陈旧 pending 在保留期内返回冲突）、五份 OpenAPI 快照/TS wire 检查；时间点快照计数见发布就绪评估 | 生产干净主机部署、完整浏览器端到端、模糊测试；非 Headscale 发件箱通知（`egress_kick`/`cert_revoke`/`host_revoke`）仍排队；审计归档导出/清理未实现；IPv6 真实流量、公网 ACME、在线轮换和 24 小时浸泡仍未关闭 | Headscale I/O 使用真实 HTTP 适配器，并在隔离 Compose 中针对 Headscale 0.27.0 运行；单元测试使用离线伪适配器。成员密钥按设计只在引导包消费时交付一次，后续刷新省略。Linux 权限决定生产部署，Windows 测试无法建立 POSIX 所有权/模式保证 |
| `tools/meshctl` | 配置 init/validate/render；引导 dry-run/apply；`keys status`/`rotate`（文件级 + 计划）/`pins`；备份 init-key/create/verify/combine/restore/thaw；`restore --quarantine`；`egress join-token`；host-agent init-config/verify-pins；`doctor` | `egress join\|register\|status`、`device ...`、`target ...` 是退出码 4 的占位命令；无 `up/down/status/upgrade/audit/admin/migrate-legacy/support bundle`；无 `caddy apply-config` | 备份使用主机本地 AES-256-GCM 密钥而非 age；`keys rotate` 绝不编辑 `control.db`（轮换计划 `awaiting_control_plane_integration`）；`egress-tls` 轮换只写计划（退出码 4）；引导出的 bundle 必须手动记录到控制 DB；干净主机生产运行时未验证 |
| `deploy/` | 三个 Compose 项目由渲染器生成并有断言测试；示例 deployment/control/env/镜像锁；主机准备与 tmpfiles 模板；Dockerfile 在 Linux 本地构建并在隔离 Compose 中运行，含真实 nftables/UID 隔离 | 无已签名/发布镜像；未在干净主机上运行生成的 host 网络/systemd socket 激活；拆分拓扑、公网 ACME/DNS、在线轮换、IPv6 数据、故障切换与告警缺失；`host-prep.sh` 未执行 | 镜像锁摘要为合成（`CFG092`）；GID 默认值（`CFG091`）；本地镜像 ID/产物不是发布摘要/签名；干净主机清单 C-01 未通过 |
| `services/host-agent` | 覆盖 `:22380` 上的进程内 SSH、仅公钥认证、允许列表 `sftp`（只读、路径受限、`os.Root` + Lstat）、`ownmesh-transfer` 帧、`ownmesh-rfb` 守卫、固定 exec、带持久化固定值/墓碑的主机策略校验、单调 lease、JSON-lines 审计；Linux 运行时路径由 CI 真实 host-agent/TigerVNC 测试检验 | Windows 服务/ACL 安装；真实 TightVNC；真实 OS 剪贴板/轮换助手二进制；真实挂起/恢复测试；打包 noVNC 桥端到端 | 传输记录在 OS 模式保护下为明文；无负载速率限制/配额；审计无轮换；Tight 过滤器 3–4 按设计拒绝 |
| `services/egress-agent` | `egress-ctl` 与 `egress-proxy`；真实 Hysteria 2.14.0/GOST 3.3.3-ownmesh.1 二进制/配置、UDS 认证、按 UID 的 nftables 隔离、指标 TLS 与流量归属在隔离 Linux Compose 中检验 | 公网 DNS/ACME、端到端证书轮换、IPv6 数据转发、真实故障切换、干净主机 host 网络/systemd 部署与 24 小时浸泡；Windows 开发主机无 Docker | Windows 单元/集成测试使用真实 Unix socket、伪子进程与 mock 控制面；真实二进制/防火墙证据来自隔离 Linux；G4-01 代理拥有的 `proxy/` 目录需要首次引导 |
| `packages/remote-go` | 信任/bundle/locator/清单/主机策略/票据/lease/固定状态、VncAuth/DES + 凭据派生、RFB 3.8 客户端核心、`ownmesh-transfer` 客户端 + 续传、AES-GCM 日志 + `needs_reselect`、固定主机密钥 SSH 客户端、C ABI/JNI 传输核心；Android JNI 已为两个 ABI 构建/链接；Windows 主机 C ABI 信任测试与 HarmonyOS 验签 HAP 已构建 | HarmonyOS VPN/原生桥链接（今天失败即关闭）；真机移动 VPN/路由/交接与平台密钥库验收；本模块中的 SFTP 浏览客户端；`go test -race` 与模糊测试未运行 | Windows 上所有 Go 包通过；`GOOS=linux CGO_ENABLED=0 go build` 通过；Android JNI/c-shared 构建与模拟器 ART 测试通过；真实移动网络仍未验证 |
| `apps/desktop` | Rust crate `ownmesh-trust`、`ownmesh-rfb`、`ownmesh-ssh`、`ownmesh-journal`；修补版 noVNC 1.7.0；Tauri 2 外壳 `ownmesh-desktop`；CI `6623868` 通过，含真实 Go host-agent 回环文件/RFB/撤权与 TigerVNC 测试；快照计数见客户端记录 | 经过验证的打包安装包/针对已安装应用与真实 host-agent、TightVNC 的 Tauri WebView 端到端；原生选择对话框；真实 OS 密钥库后端（失败即关闭）；更新器/打包与 Windows 签名 | 实际安装流程仍待验收；桌面前端/生产 WebView 检查在快照中通过；实际安装应用与原生平台密钥库仍开放 |
| `apps/web` | 路由 `/login`、`/overview`、`/devices`、`/permissions`、`/traffic`、`/security`、`/settings`、`/onboarding`；设备生命周期、bundle/locator QR、step-up、权限、流量缺口/表格、安全与设置；真实控制面 fixture、OpenAPI 类型/wire 检查、视觉自检；快照计数见客户端记录 | 完整浏览器 + Caddy/TLS 端到端；Playwright 套件；生产部署包；Tauri WebView 宿主；真实外部出口指标传输 | fixture 运行在 jsdom 中；快照计数为时间点；本快照未重跑 lint/typecheck/build/视觉 |
| `apps/android` | Kotlin/Compose 应用 + 领域逻辑、配置校验、传输队列、设备写入意图账本；API 客户端/模型、安全存储、Keystore Binder 交接、AIDL VPN 边界；full 构建链接 libbox 1.14.3 + remote-go JNI（arm64-v8a/x86_64）；显式 gVisor TUN 策略；未签名 debug/release APK；模拟器授权/TUN 探针与 ART 测试；快照计数见客户端记录 | 真机上的真实路由 VPN/join→final/网络切换/功耗/16 KiB 内核；生产签名/设备上 R8 验证；真机验收 | full 构建已链接原生引擎但真实移动集成仍未验证；未签名 release APK 仍接近 65 MiB 上限且超过 50 MiB 目标；计数为时间点 |
| `apps/harmony` | ArkTS/ArkUI 页面/功能、上手/登录、i18n、HTTP 传输、信任服务、设备写入意图键/重放抑制、Node 逻辑测试、项目检查、生成器；未签名 HAP 构建（默认包不含 `.so`；可选验签/配置检查包）；快照计数见客户端记录 | HarmonyOS 设备/模拟器运行时、NAPI 调用、HUKS、VPN 生命周期、平台签名、真实控制面请求/端到端；默认 HAP 不链接原生 Go 引擎/sing-box VPN 扩展；可选原生验证构建仅为主机侧检查 | 可选包均未签名；尚无 HarmonyOS 设备或模拟器运行；计数为时间点 |
| `packages/guards` | WFP/nftables 计划生成器、策略/授权、审计、规范 JSON、nonce 存储、已签名恢复票据、过期监督器、CLI；单元测试；隔离 Linux Docker 内核测试与 `9bbb381` CI `scripts/Dockerfile.nft` 在记录内核/nft 版本上的构建/测试通过（见发布就绪评估） | 应用 socket 强制关闭、重启持久化与 Windows WFP 仍未验证；Windows WFP 原生后端未提供；systemd 启动持久化未执行 | guards 可选且默认禁用；证据来自记录内核/nft 版本的隔离 Docker，而非生产主机 |

### 设备写入重试边界

`POST /api/v1/devices`、`POST /api/v1/devices/{device}/actions` 和
`DELETE /api/v1/devices/{device}` 必须携带一个 `Idempotency-Key`（8–128 个 URL 安全字符）。
回执按调用方来源管理设备的范围保存，可跨登录刷新；保留期由 `retention.idempotency_hours`
决定（默认 24 h，范围 1–168 h）。同一方法/路径/`If-Match`/规范化正文重放已存结果并带
`Idempotent-Replayed: true`；内容改变或外部签发结果不确定返回 `409 idempotency_conflict`；
并发请求返回 `409 idempotency_in_progress`；陈旧 pending 预留在保留期内返回
`409 idempotency_conflict` 且不会自动重新签发。`enroll`/`rotate-token` 的一次性密钥在重放时
省略（`replay_secret_omitted: true`）；若原响应丢失，需核对设备状态后用新键显式请求替换。

客户端只在内存保存未决键，作用域为已认证会话/设备身份、操作、目标和已确认请求字段。
同一已确认意图在重试时复用同一键；修改草稿或请求字段会产生新的意图键，不会清空其他已保存键。
清理行为因端而异：Web 在关闭对话框/离开作用域、导航、切换目标、切换账号或退出登录时清空
未决键并丢弃迟到响应；桌面共用 Web 渲染层生命周期，Rust 不保存键也不自行重试 HTTP；
HarmonyOS 在会话/设备身份切换、退出登录、401 过期或 Preview 切换时清空全部意图，而关闭/重开
面板或切换设备只使进行中的尝试失效；Android 在重新登录、401 过期、退出登录或忘记本地数据时
清空全部键，关闭对话框不会清空全部键。重放时客户端丢弃一次性 bundle/locator 内容，并要求
用新键显式请求替换。当前隔离 Caddy/双 TUN/Headscale 运行验证了创建同键重放与异请求冲突、
`enroll` 重放非秘密回执、DELETE 重放返回原响应并恢复创建前活动设备列表，以及同轮加密恢复；
见 [Linux 报告 4](../../reviews/linux-integration-report-4.md)与
[客户端记录](../../reviews/client-integration.md)。

## 阻塞项（环境与输入）

1. **M0.5 干净主机门禁**——已有隔离 Linux Compose 与恢复证据，但干净主机生成的单机/拆分
   host 网络模板、真实 systemd socket 激活/启动顺序、公网 DNS/ACME、在线 TLS 轮换、IPv6
   数据转发、连续 24 小时自托管浸泡与基准台账尚未验证。最终 CI、guards socket 级和清单
   实测结果仍待提供。
2. **已打包真实客户端验收 / 关闭证据**——已有隔离真实 Headscale/Caddy/TUN 与恢复证据，
   以及真实 host-agent/TigerVNC CI 测试；仍缺已安装 Tauri 中打包修补版 noVNC 经真实主机守卫
   对抗真实 TightVNC/TigerVNC 的完整 wire trace、完整 G2/G3 关闭矩阵、已安装 Windows/Linux
   桌面流程与移动真机验收。
3. **打包工具链**——Tauri 安装包构建与 Windows 签名、已安装 WebView2/GTK 端到端；Android
   生产签名/真机验收与 16 KiB 内核；DevEco Studio 与用于强制发布标签 HAP 门禁的受保护
   自托管 Windows 运行器（已有本地未签名 HAP；默认 HAP 不含原生库）。
4. **发布签名与供应链**——离线密钥仪式、`release-key.pub`、已签名清单、SBOM/溯源、生产镜像
   摘要；`security/release-keys.json` 的 `keys` 按设计为空，镜像锁为合成值。
5. **Go race/模糊测试/原生运行时**——`go test -race` 与模糊测试未记录；Android JNI/libbox
   构建与 HarmonyOS 验签 HAP 已存在，但跨进程密钥库/交接与真机运行时验收仍开放。
6. **guards 运行时边界**——隔离 Linux Docker/CI 内核测试在记录的内核/nft 版本通过，但应用
   socket 强制关闭、重启持久化与 Windows WFP 尚未验证；完整 guards 证据仍需夜间特权运行器。

## M0.5 门禁"完成"的样子

[设计 14 §2 M0.5](../design/14-delivery-roadmap.md) 的九条退出标准必须执行，并作为脚本化证据
（命令、环境、固定版本、结果、G2 重点示例与 G3 关闭用例）记录在 `tests/e2e/` 或发布工单中：
使用真实 Headscale 的干净主机单主机与拆分首次引导；跨 TTL 的按主体清单；受主机守卫与单调
lease 约束的恶意 SSH/RFB 客户端；备份助手冻结/静默与隔离恢复；Fresh 门禁语义；只读根文件系统
下的 UID/挂载/套接字/防火墙矩阵；设备生命周期恢复路径；六个 G3 关闭用例；以及记录的证据。
在此之前，请在发布说明与文档中保持状态为**进行中 / BLOCKED**。

## 需要注意的已知文档偏差

- 组件 README 可能保留较旧的时间点测试计数；已推送设备重试批次的快照计数仅在
  [发布就绪评估](../../reviews/release-readiness-m0.5.md)和
  [客户端集成记录](../../reviews/client-integration.md)中记录，补测仍在加入，不是最终计数。
- `tools/meshctl/README.md` 与已采用的 `meshctl --help` 输出是 CLI 命令面的权威说明；
  `tools/README.md` 与之保持一致。本地辅助命令可用，而 `device`/`target` 与
  `egress join|register|status` 是明确的退出码 4 占位命令，其余编排/计划项属于联调中或
  未交付；不要把整个 CLI 描述为仅有占位命令。
- 设计文档描述完整目标；设计 10 包含当前 CLI 未交付的命令（`meshctl upgrade`、
  `meshctl caddy apply-config`、`meshctl admin`、`meshctl egress rotate-token`、
  `up|down|status|audit|migrate-legacy|support bundle`）。`meshctl device|target` 与
  `meshctl egress join|register|status` 仅作为显式退出码 4 占位命令存在。面向用户的文本
  必须按此标注。`docs/development/testing.md` 仍保留较早快照，应在相关套件下次重跑时刷新。
