# 11 · 性能工程

状态：评审草案 · 依赖：`01-system-architecture.md`、`03-network-tunnels-traffic.md`、`09-mobile-harmony-android.md`

性能是产品需求，不是收尾阶段。本文定义参考负载、预算、测量方法、旧实现中的已知基线，以及优化待办事项。每项预算都有负责层和验证方式；没有可复现测量的声明视为假设。本文是性能预算的唯一来源；部署与配置默认值由 `10-deployment-and-operations.md` 负责，测试门禁与可追溯性由 `12-quality-testing-release.md` 负责，CI/发布执行由 `13-open-source-governance.md` 负责，交付里程碑由 `14-delivery-roadmap.md` 负责。

**单一账本（G1-22）。** 其他设计文档不得定义相互竞争的数字性能预算或门禁/跟踪分类。`02` §9、`03` §10、`09` §8.4、`10` §6、`12` §7 和 `13` §5 引用本文；任何数字或分类先在此更改。确定性预算门禁 CI 与发布验收（包括 §4.1 的实验室 LCP 预算）；硬件敏感预算在具名参考设备/主机上跟踪并按版本报告，超过 10% 的回退需要负责人说明（ADR-0007），而 CI 门禁失败会阻塞合并/发布。1.0 发布要求完整的基准账本，以及在 1.0 之前按 §6.1 要求的自托管/外部浸泡环境产生的连续 24 小时浸泡结果（G1-22、G2-14）。

## 1. 原则

1. **测量用户可见路径。** 帧率、输入到线路、首个有用界面和 VPN 进程内存比合成微基准更重要。
2. **先消除工作，再加速。** 停止未使用的轮询，避免重复拷贝，防止不必要的渲染和进程派生；然后优化剩余的热循环。
3. **预算是回退门禁。** 包体大小、API 延迟和内存限制在环境确定的地方于 CI 运行。设备特定基准记录在具名参考设备上，绝不跨设备混合。
4. **优雅降级。** 在 CPU/内存/网络压力下：先丢弃动画，降低轮询/SSE 节奏，限制视频质量，保持输入和安全决策响应。
5. **没有虚假效率。** 绝不发送 keep-alive 流量来维持后台执行，绝不压缩已编码视频，绝不用零替换缺失采样。
6. **安全控制也要被测量，而非豁免。** 主机代理 RFB 守卫、策略租约、双签名验证、已认证追赶、密封已签发包存储、egress-proxy/egress-ctl 拆分、已修补 noVNC 的线上/解码/节奏、Caddy h1/h2 + 公共 HY2 `:443/udp` 共存、join/final 配置切换、`covered_ms` 聚合以及 Fresh/恢复路径都有显式场景（§4.5）；当某控制不增加直接用户延迟预算（Fresh 存在性检查、恢复隔离）时，会明确说明而不是假设。正确性和持久性门禁绝不与延迟数字交换。
7. **账本是封闭的。** 新的指标、变更的阈值、百分位、负载或门禁/跟踪状态，在 CI 或其他文档使用之前，先在此文档中添加或更改（语义变更需 ADR-0007）。豁免记录在发布 issue 中，含负责人、理由和到期时间；CI 门禁绝不通过编辑文档豁免。

## 2. 参考负载

| 负载 | 参数 | 测量内容 |
|---|---|---|
| W1 Web 冷/热加载 | 空缓存；移动配置 4× CPU 节流；1240×810 和 390×844 | 传输字节（原始/gzip）、FCP、LCP、TBT/INP、CLS |
| W2 Web 概览实时 | 8 台设备（1 枢纽 + 7 对等端）、1 个代理源、2 秒采样持续 60 秒 | 主线程长任务、React 提交、SVG 布局写入、内存 |
| W3 Web 流量范围 | 150 / 1,440 / 168 / 720 个点，范围切换 | 渲染/提交时间、切换状态延迟 |
| W4 控制 API | 20 台设备、2 秒采样、12 个并发 SSE 流、10 RPS 管理读取 | p50/p95/p99、CPU、RSS、SQLite 写入时间 |
| W5 流量采集器 | 20 台设备、2 个源、2 秒间隔、30 天保留 | 写放大、DB 大小、采样年龄/过期 |
| W6 桌面端空闲/启动 | 在参考 Windows 和 Ubuntu 机器上冷启动 | 到可交互时间、空闲 RSS/CPU、安装包大小 |
| W7 远程桌面 | 1080p 和 1440p 文本/生产力负载，LAN 与 40 ms RTT | 首帧、持续 fps、输入到线路 p95、每流 CPU |
| W8 文件传输 | 1 GiB 上传/下载，10 ms 和 80 ms RTT，10 MiB/s 限制；主机归属的 `ownmesh-transfer` begin/resume/write/commit/abort 和客户端本地下载临时文件 | 吞吐、续传完整性、主机回读/提交成本、CPU、内存、临时/日志清理 |
| W9 HarmonyOS VPN | 冷连接、10 分钟空闲、息屏、网络切换 | VPN 进程 RSS 峰值、电量代用指标、重连时间、帧卡顿 |
| W10 Android VPN/UI | 冷启动、VPN 连接、Compose 概览、远程会话 | 启动、PSS、卡顿、VPN 重连、APK 大小 |
| W11 订阅与清单签发 | 50 个主体每 15 秒轮询清单持续 60 分钟，缓存/304/未命中 `/sub` 混合，另一主体的一个无关内容变更，未变更修订号下的仅过期刷新，出口 pending→active 转换 | 每主体序列/签发计数、仅过期刷新时 `content_digest` 稳定性、304 比率、p95 延迟、字节数、缓存命中率、跨主体失效计数（必须为 0）、会话抖动（必须为 0）、出口渲染/ETag 抖动 |
| W12 主机代理 RFB 与传输 | Windows 11 和 Ubuntu 24.04 受管主机，1080p 查看与控制 RFB 流程 30 fps，含规范 SetPixelFormat、15 秒策略轮询带单调租约、双签名信封、10 个并发通道、主机归属上传/续传 | 守卫增加的输入到线路延迟、中继吞吐对比回环 VNC 基线、SetPixelFormat 校验成本、租约刷新 CPU/RSS 与单调截止处理、上传/回读成本、撤销/租约过期后的通道关闭时间 |
| W13 join/final 配置切换 | 干净主机：公共 join 配置 → Headscale 注册 → 轮询 final 配置 → 原子切换；20 次运行，LAN 与 80 ms RTT | join→final 耗时 p95、本地校验/切换时间、请求数、失败切换 |
| W14 浸泡 | 每夜在托管 runner 上 ≤180 分钟短浸泡；每周在标记 `soak` 的专用自托管 Linux runner/VM（或外部监管 VM）上连续 24 小时浸泡，单机与分离 Compose，20 台设备，2 个源，每 5 分钟合成性能探针 | RSS/WAL/磁盘增长、队列/fd/goroutine 泄漏、延迟漂移、持久化指标/日志/校验和/时间戳、与账本的最终对比 |
| W15 流量覆盖 | 20 台设备、2 个源，在分钟/小时内注入缺口，重启、保留修剪、24 小时/30 天查询 | `covered_ms` 正确性、空缺口顶点、查询 p95（含覆盖聚合） |
| W16 出口拆分与共享公共 :443 | 单机和分离节点，`egress-proxy`（10002）和 `egress-ctl`（10003），Caddy `protocols h1 h2`（无 HTTP/3，无 UDP 443），公共 HY2 `0.0.0.0:443/udp`，经 UDS peer-UID 路径的 SOCKS 认证，TLS 续期/重载，并发 HTTPS h1/h2 | 每次认证 UDS p95、代理吞吐对比单进程基线、每进程 CPU/RSS/fd、socket 归属、TLS 重载连续性、无 HTTP/3 |
| W17 已签发包存储 | 签发 → 密封（AES-256-GCM）→ 持久提交 → 关闭控制台 → 公共查询 → 重启 → 查询 → 消耗/过期/主密钥轮换擦除，混合缓存/304 `/sub` 流量 | 密封 + 提交 p95、查询解密 + 校验 p95、WAL 增长、普通 `/sub` p95/304 不变、擦除行仅保留审计元数据 |

除非另有说明，测量为一次预热运行后 5 次运行的中位数，脚本和原始结果存储在 `tests/perf/results/<date>/` 下。

## 3. 旧实现基线（目标设定的依据）

这些数字来自 2026-12 旧实现，是起点，不保证新实现行为完全相同。

| 领域 | 旧实现观察 | 含义 |
|---|---|---|
| Web 首次加载 | 414.7 KiB 原始 / 127.7 KiB gzip；由于静态导入，`desktop` 块（29.2 KiB gzip JS + 4.4 KiB gzip CSS）在 Web 上加载；index 主包 84.5 KiB gzip | 修复块边界；即使在添加 router/query/i18n 后，Web 首次加载目标 ≤ 110 KiB gzip JS |
| 静态资产交付 | 控制面前端 `Cache-Control: no-store`、无压缩、HTTP/1.0 | 不可变哈希资产 + gzip/brotli + keep-alive 是 ROI 最高的后端变更 |
| 控制快照 | 20 秒缓存；每次未命中启动 Python 子进程、Headscale CLI、4 个 `systemctl`、2 个 curl 探针、2 个隧道统计调用；客户端 12 秒超时 vs 服务器 35 秒超时 | 单进程缓存服务；处理程序绝不同步依赖外部探针 |
| 订阅渲染 | 每次请求重新渲染整个模板 + 规则集，阻塞在统计获取最多 2 秒 | 版本化缓存 + ETag；配置响应中无阻塞统计 |
| 流量 DB | 2 秒采样扩展为每设备/源跨 3 种桶宽度的行；重写整个最新 JSON | 批量单事务；保留数值最新快照或内存缓存；有界写放大 |
| 主机定时器 | 每 30 秒运行 iptables 检查/恢复，并可选获取/重写 `authorized_keys` | 已签名主机策略租约在 15 秒（最多 30 秒）轮询时验证；续期绝不重写状态或抖动通道；只有授权/策略变化才触碰强制逻辑 |
| 清单签发 | 每次签发都推进全局序列并使缓存文档失效；过期刷新全局重新签名客户端 | 按主体内容修订号 + 签发序列；缓存字节/ETag 复用直到主体内容或过期变化；无全局重签或跨主体失效 |
| 桌面端 | `opt-level="s"`，无 LTO；WebView 中 noVNC JS 解码；输入使用逐事件 JSON 数组 IPC；64 KiB 传输块；64 KiB 重读校验 | 速度配置 + LTO；批量指针输入；研究原生解码路径；调整 SFTP 管道 |
| HarmonyOS | VPN 峰值约 205 MiB RSS（从约 310 MiB 下降）；选择/拖拽时 Canvas 全层重绘；Go 标量 RFB 解码带全帧拷贝；顺序 RCP 请求 | 保持内存预算；缓存 Canvas 层/动画 transform；脏矩形 blit + 批量输入；统一轮询 |
| Android | 无旧原生应用 | 与架构同步设定预算，而非实现之后 |

## 4. 预算（发布门禁）

预算适用于 §7 定义的参考硬件。"Gate" 表示 CI 失败；"Track" 表示每个版本报告，且 >10% 的回退需要说明。属于配置而非预算的默认值（清单刷新 15 秒、过期 45 秒，订阅刷新默认 1 小时、范围 15 分钟–24 小时，SSE 心跳 15 秒，`traffic.max_streams=12`，覆盖网络密钥重叠 ≥7 天）由 `10-deployment-and-operations.md` §3.1 和 `02-control-plane-data-api.md` §3.1（清单与 SSE 默认值）负责，此处仅引用作门禁上下文。

### 4.1 Web 与桌面端 UI

| 指标 | 预算 | Gate/Track |
|---|---|---|
| Web 首次加载 JS（gzip） | ≤ 110 KiB（不含惰性 noVNC/桌面块） | Gate（`size-limit`） |
| Web 首次加载 CSS（gzip） | ≤ 16 KiB | Gate |
| Web 入口不得包含 `@tauri-apps` 或 remote/files 路由或代码 | 入口图中 0 次出现且 0 个 remote/files 块 | Gate（构建断言 + E2E） |
| LCP，移动模拟 4× CPU | ≤ 2.0 s | Lighthouse CI 实验室 Gate（预算 ±10%） |
| CLS | ≤ 0.05 | Gate |
| 岛屿交互期间的 INP | ≤ 100 ms p75 实验室 | Track |
| 实时流量 tick（2 秒） | 无路由外壳的 React 提交；仅速率组件更新；参考笔记本上拖拽/聚焦动画期间 ≥ 55 fps | 通过 Playwright trace/profiler 断言 Gate |
| 稳态 SVG 几何写入 | 仅流量更新期间为 0 | Gate（保留现有断言） |
| 正常导航期间的长任务 | 每次过渡 ≤ 1 个 > 50 ms 的任务 | Track |
| 初始模拟数据包（如有）不进入生产 | 0 字节 | Gate |
| 桌面端冷启动到可用的登录/概览 | ≤ 2.0 s（OS 缓存热） | Track |
| 桌面端空闲 RSS（无活动会话） | ≤ 180 MiB WebView + 应用 | Track |
| 空闲 CPU | 60 秒平均 ≤ 1% | Track |

### 4.2 控制面与数据

| 指标 | 预算 | Gate/Track |
|---|---|---|
| 缓存读端点 p95/p99（`session`、`devices`、`overview`、`access`、`capabilities`） | p95 ≤ 50 ms，p99 ≤ 100 ms CI 门禁；参考 VPS 上 20 台设备的服务器侧目标 p95 ≤ 30 ms、p99 ≤ 80 ms | Gate（基准夹具） |
| 缓存读条件 304 | p95 ≤ 10 ms | Gate（基准夹具） |
| 未缓存聚合刷新 CPU 时间 | ≤ 150 ms；绝不阻塞请求超过 250 ms | Track |
| 流量查询 p95（`24h`、1,440 点、20 台设备；含 `covered_ms` 完整性） | ≤ 80 ms；30 天单设备 p95 ≤ 150 ms | Gate（夹具 DB） |
| SSE 端到端采样年龄/扇出 | 2 秒采样后采样年龄 p95 ≤ 3.5 s；已提交采样 → 客户端 p95 ≤ 500 ms；12 流 × 2 秒节奏下丢弃事件 ≤ 1% | Track |
| 每流/连接 SSE 内存 | 每流队列内存 ≤ 32 KiB；含缓冲每连接 ≤ 64 KiB | Track |
| SSE 并发与心跳 | `traffic.max_streams` 12；心跳 15 秒；队列深度 4；队列溢出的慢消费者被断开并发送最终 `event: error` | Gate（集成） |
| 清单刷新节奏 | 默认 15 秒，45 秒后过期（参考配置，`02-control-plane-data-api.md` §3.1） | Track（参考配置） |
| 订阅/节点刷新 | 默认 1 小时，范围 15 分钟–24 小时（参考配置，`10-deployment-and-operations.md` §3.1） | Track（参考配置） |
| 静态资产响应 | gzip/brotli；哈希资产 `immutable`；`index.html` `no-cache`；HTTP/1.1 或 HTTP/2 keep-alive；每个 Caddy 服务器配置 `protocols h1 h2` 且禁用 HTTP/3/QUIC（无 Caddy UDP 443） | Gate（集成测试） |
| 缓存头 | 已认证 API 和门户 GET `Cache-Control: private, no-cache` + 强 ETag/304；含秘密、SSE 和错误响应 `no-store`；well-known `public, max-age=300` | Gate（集成测试） |
| 公共引导包查询（`GET /api/v1/bootstrap/{id}`） | 解密密封 ≤8 KiB 引导包 + 校验 SHA-256/字节长度：服务器目标 p95 ≤ 20 ms；CI 基准夹具门禁 p95 ≤ 50 ms；响应 `no-store`；普通 `/sub` 仍仅摘要并保持现有缓存预算 | Gate（基准夹具） |
| 密封引导包签发 | 在返回引导包/定位器前，在同一持久事务中密封（AES-256-GCM）并提交行 + blob：服务器目标 p95 ≤ 50 ms；已服务行不能在其密封 blob 提交前存在 | Track（参考 VPS）；顺序 Gate（`12`） |
| 订阅缓存响应（`/sub`） | 服务器目标 p95 ≤ 30 ms；CI 门禁 p95 ≤ 50 ms（基准夹具）；条件 304 p95 ≤ 10 ms；缓存未命中 p95 ≤ 250 ms | Gate（基准夹具） |
| 已签名清单缓存响应 | 服务器目标 p95 ≤ 30 ms；CI 门禁 p95 ≤ 50 ms；条件 304 p95 ≤ 10 ms；签新文档（缺失/过期行或内容变更）p95 ≤ 100 ms | Gate（基准夹具） |
| 清单签发隔离与界限 | 60 分钟 15 秒轮询且无内容变更：每主体 ≤ 5 个序列（初始 + 四次 15 分钟 TTL 刷新），≥ 95% 条件请求返回 304，且一个主体的刷新对其他主体造成 0 次签发/失效；内容变更使每个主体每内容修订号最多重签一次；`content_digest` 排除 `{sequence, issued_at, expires}`，使同修订号仅过期刷新保持相同摘要且绝不关闭会话；签发绝不发出全局失效 | Gate（夹具） |
| 已签名清单文档寿命 | `expires = issued_at + 15 min`；过期/缺失行以严格更高的每主体序列重新签发（参考配置，`02` §4.6） | Track（参考配置） |
| 20 台设备、30 天保留的 DB 大小 | ≤ 250 MiB | Track |
| 采集器批写入 | 每 2 秒 tick ≤ 50 ms，WAL 检查点有界 | Track |
| 进程 RSS（控制面） | ≤ 220 MiB | Track |

### 4.3 移动应用

| 指标 | 预算 | Gate/Track |
|---|---|---|
| HarmonyOS VPN 进程 RSS 峰值（首次连接、10 分钟空闲） | 回退上限 ≤ 210 MiB；目标 ≤ 190 MiB | 具名设备 Track |
| HarmonyOS UI 进程卡顿（概览空闲 + 单次拖拽） | 60 Hz 参考设备上 > 16.7 ms 的帧 < 1%；拖拽 ≥ 55 fps | Track |
| Android VPN 进程峰值 PSS（相同负载） | 回退上限 ≤ 210 MiB；目标 ≤ 190 MiB | 具名设备 Track |
| Android 冷启动到可交互 | 中端参考设备 ≤ 2.0 s | Track |
| 移动岛屿/帧率 | 具名参考设备上 ≥ 55 fps P50 且卡顿帧 < 2%；后台/低功耗模式降至 30 fps | 具名设备 Track |
| 移动端远程 1080p 帧率 | Wi-Fi 下 ≥ 30 fps P50 | 具名设备 Track |
| 客户端增加的指针输入批处理 | p95 ≤ 16 ms，p99 ≤ 33 ms | 具名设备 Track |
| 玻璃到玻璃远程输入延迟（本地受管主机） | p95 ≤ 120 ms | 具名设备 Track |
| 后台电量 | 连接空闲息屏 8 小时 ≤ 2% 总电量（目标 ≤ 1%）；后台时 0 个控制面请求 | 具名设备 Track |
| 应用大小（发布，仅 arm64） | HarmonyOS HAP ≤ 80 MiB；Android APK ≤ 65 MiB，目标 ≤ 50 MiB（原生库占主导） | Gate（大小报告） |
| 远程输入到线路 p95（LAN） | 桌面和移动 ≤ 50 ms | Track |
| 远程首帧 | LAN ≤ 1.5 s，80 ms RTT ≤ 3 s | Track |
| 文件吞吐 | 在 ≥ 20 Mbps 链路上 ≥ 配置/无限路径的 70%；续传产生字节一致的 SHA-256 | Track |
| 覆盖网络热重绑 | 当底层网络变化而覆盖会话保持温热时，≤ 2 s 恢复新路径上的流量 | Track |
| 网络切换后的 VPN 重连 | 底层网络可用时 ≤ 5 s 达到 `connected` | Track |
| 远程会话内恢复 | 连接恢复后，从传输可用到远程会话恢复 ≤ 2 s | Track |

### 4.4 构建与工程

| 指标 | 预算 |
|---|---|
| `docs` 链接/markdown 检查 | ≤ 60 s |
| Web CI（`npm ci`、lint、单元、构建、size-limit） | 在 `ubuntu-24.04` 上 ≤ 5 分钟 |
| Python CI（ruff + pytest） | ≤ 4 分钟 |
| 每 OS Rust 桌面 CI | 带 cargo 缓存 ≤ 15 分钟 |
| Go 远程 + 主机代理 CI | 带模块缓存每 OS ≤ 5 分钟 |
| 每夜作业（短浸泡 + Compose + 合成性能） | 在 GitHub 托管 runner 上 180 分钟内完成 |
| 连续 24 小时浸泡作业（`soak-24h`） | 在标记 `soak` 的自托管 Linux runner/VM（或外部监管 VM）上连续运行 ≥ 24 小时；在 27 小时（1620 分钟）超时内完成，独立于每夜作业；GitHub 托管工作流只能调度/收集，绝不能承载 24 小时负载（托管作业上限 6 小时） |
| 浸泡证据与清理 | 上传持久证据（指标、日志、SHA-256 校验和、开始/结束时间戳）并验证清理（栈销毁/回收、临时凭据轮换、无残留容器/卷）；缺少 runner 或证据即为 BLOCKED，绝不用多个新的 6 小时栈替代 |
| 1.0 RC 浸泡证据 | 在 1.0 稳定标签之前，在浸泡环境上完成一次完整的连续 24 小时浸泡 + 基准账本记录，而不是在 1.0 之后 |
| 发布产物可复现性 | 相同提交 + 工具链 + 锁文件产生相同哈希，或记录不可复现输入并在发布证据中记录重建对比 |

### 4.5 主机代理、信任文档与生命周期场景

这些场景将账本扩展到 G1/G2/G3 决策（G1-02 至 G1-19、G2-01、G2-03、G2-04、G2-07、G2-11、G2-12、G3-01 至 G3-07）新增机制。硬件敏感行在具名参考主机/设备上跟踪；策略行为是 `12` 中的正确性门禁。恢复/隔离和 Fresh 没有直接性能预算。G3 在此账本之外不增加竞争预算。

| 场景 | 预算 | Gate/Track |
|---|---|---|
| 主机代理 RFB 守卫 | 参考受管主机上每客户端消息的守卫解析/决策 p99 ≤ 1 ms，守卫增加的输入到线路 p95 ≤ 5 ms；中继在 30 fps 下保持回环 VNC 吞吐基线的 ≥ 95%；规范固定 32-bpp SetPixelFormat 在查看/控制下被接纳，恶意像素格式关闭中继；仅查看 KeyEvent/PointerEvent/ClientCutText 在转发前被拒绝，无效消息关闭通道；打包的固定上游 + 一方补丁 noVNC 在这些预算内执行相同的真实 trace（确切线上提议、正确的 RGB 首帧、请求的 60/30/15 节奏、无 Continuous Updates） | 具名主机 Track；策略行为 Gate（回环原始客户端夹具 + 真实 TightVNC/TigerVNC trace） |
| 策略租约与通道关闭 | 每 15 秒轮询（最多 30 秒）；TTL 默认 120 秒 / 最大 300 秒；租约截止 = 在包含挂起的单调时钟上的 `fetch_start + (expires_at - issued_at)`（Linux `CLOCK_BOOTTIME`；Windows `GetTickCount64`，包含睡眠/休眠；`QueryUnbiasedInterruptTime` 排除睡眠，必须（MUST NOT）不使用）；绝不是接收时间或墙钟 `expires_at`；没有包含挂起时钟的平台/API 使用恢复时关闭/在 I/O 前刷新的回退；已校验的续期且授权未变时执行 0 次状态/文件写入和 0 次通道抖动，CPU 成本 p95 ≤ 5 ms；时钟跳变/挂起评估单调截止并在过期时立即关闭所有通道；撤销、禁用或租约过期在在线时 30 秒内关闭所有活动通道/中继，并在本地过期时立即关闭；新认证在过期时被拒绝 | 关闭截止与单调/挂起行为 Gate（夹具）；CPU Track |
| 信任文档验证 | 在参考硬件上，用 2 个 Ed25519 签名验证重叠的主机策略或清单信封，Rust 和 Go 中 p95 ≤ 2 ms；JSON 对象信封在 ASCII 前缀与 `RFC8785(payload_object)` 拼接后签名；已签名 `authority_keys.status` 解析/资格检查增加有界工作，退役/仅验证权威密钥验证未过期证书且无签名成本；见证者签名绝不扩大信任；G3-02 对先前未见 kid 的已认证追赶，来自经既有合格签名者验证的载荷，不增加验证往返（仅变化时持久化状态），重叠必须双签最多增加一次已由 2 签名预算覆盖的额外 Ed25519 验证，仅见证者/未签名引入以 O(1) 拒绝；G3-03 主机验证接受任何已持久化的既有固定签名者，无 active/retiring 分类工作，持久固定写入仅在固定值变化时发生，绝不每次轮询 | Track |
| 清单刷新摘要稳定性 | 仅过期刷新（更高 `sequence`、相同 `revision`、变化的 `issued_at`/`expires`）保持 `content_digest` 不变，服务每主体已签名缓存且无跨主体失效，绝不关闭活动客户端会话；签新仅过期文档保持在 §4.2 新签 p95 ≤ 100 ms 预算内 | Gate（夹具） |
| 出口待定/活动订阅渲染 | 当 `egress.phase=pending` 时，配置省略出口出站/SOCKS 端点，携带 `egress_available:false`，保持覆盖模板 ETag 稳定，且无采集器轮询出口指标；在已认证注册（存储地址/固定值、`phase=active`、`subscription_rev` 提升）时，仅受影响配置在 §4.2 `/sub` 缓存预算内重新渲染；绝不渲染占位 URL/地址 | Gate（夹具） |
| 主机归属文件传输 | 主机 `ownmesh-transfer` begin/resume/write/commit/abort 增加有界的每块成帧/状态成本，以及主机侧 SHA-256 回读，在 W8 文件预算内；原始 SFTP/file-op 路径策略拒绝隐藏临时名称且无数据路径回退；客户端本地下载临时文件不引起主机临时文件抖动 | 具名主机 Track；策略行为 Gate（回环原始客户端夹具） |
| join/final 配置切换 | 在参考网络上从开始 join 配置到应用 final 配置 p95 ≤ 60 s（注册 + 采纳 + 轮询）；本地校验和原子切换 ≤ 2 s；现有节点重连时直接一个请求获取最终配置 | 具名设备/网络 Track |
| 流量 `covered_ms` 聚合 | 保持在 §4.2 查询门禁内（24 小时 p95 ≤ 80 ms）和现有单采集器批次内（每 tick ≤ 50 ms）；部分覆盖的桶返回 `null`；总量保持精确观测字节；无额外公共载荷字段 | Gate（夹具） |
| 密封已签发包存储（G3-01） | 签发用 AES-256-GCM 密封 ≤8 KiB 规范签名字节，并在返回定位器前在同一持久事务中提交行 + blob，在 §4.2 签发预算内；公共查询在 §4.2 查询门禁内解密并校验 SHA-256/长度；普通 `/sub` 和服务启动绝不解密引导包 blob（`/sub` 仅摘要，从只读 `master.key` O(1) 加载主密钥，启动时不扫描 blob）；擦除将密文置空并保留审计元数据；主密钥轮换在同一事务中擦除旧 epoch blob；任何查询缓存以 `(bootstrap_id, master epoch)` 为键，在擦除/轮换时失效，绝不改变 `no-store` 头；无额外秘密文件 | Track；持久性/擦除/缓存无关性正确性 Gate（`12`） |
| egress-proxy/egress-ctl 拆分（G3-04） | 每次 HY2 认证通过 `/run/ownmesh/egress/auth.sock`（`/auth/hy2`）上的命令 helper、GOST 认证通过 `/run/ownmesh/egress/gost-auth.sock` 上的 gRPC 插件（检查 peer-UID）为认证增加 p95 ≤ 5 ms；`egress-ctl` 每 2 秒以 proxy-owned secret 轮询仅回环 `127.0.0.1:21090`/`127.0.0.1:21091` 在数据路径之外运行；参考出口主机上公共代理吞吐保持单进程基线的 ≥ 95%；注册/TLS 暂存/续期只在数据路径之外的 `egress-ctl` 运行；TLS 重载保持旧对直到固定值排空，测试中不中断任何已建立流；记录每进程 RSS/fd/UDS 积压和防火墙规则数量；`egress-proxy` 中不存在控制/指标令牌 | 具名出口主机 Track；隔离/归属/防火墙正确性 Gate（`12`） |
| Caddy h1/h2 + 公共 HY2 :443/udp（G3-06） | HTTPS 仅通过 `protocols h1 h2` 提供（HTTP/3/QUIC 禁用；Caddy 不打开 UDP 443）；W16 测量 h2 延迟/吞吐和同时的公共 HY2 认证；HY2 公共 `0.0.0.0:443/udp` 可达性独立于覆盖网络身份；SOCKS/流量/指标保持仅覆盖网络；不做 HTTP/3 性能声明或基准 | Track（参考出口主机）；协议/socket 归属共存 Gate（`12`） |
| Fresh、二次验证与恢复隔离 | 无直接延迟预算：恢复/隔离是运维者离线路径，不为正常请求增加成本；Fresh 存在性是 O(1) 会话时间戳检查，不是单独的请求路径 p95；二次验证复用登录 Argon2id 路径和限流，不增加单独性能门禁；失败的二次验证/限流响应留在对话框内（无全局会话拆除） | 正确性 Gate（`12`）；无单独性能门禁 |

## 5. 分层优化策略

### 5.1 控制面

- **单进程，无每请求子进程。** 清单刷新在定时器上运行（默认 15 秒，45 秒后过期，按 `02-control-plane-data-api.md` §3.1；测试中可注入），并缓存带 ETag 的规范化快照。外部探针（Headscale API、出口统计、TLS）是带显式超时和隔离的异步任务；失败会标记部分快照，而不是延迟读取。
- **按主体清单签发（G1-01）。** 已签名清单按 `(subject_device_id, sequence)` 缓存；内容 `revision` 驱动失效，每主体签发 `sequence` 标识不可变签名字节。`content_digest` 是 `SHA-256(RFC8785(payload_object minus {sequence, issued_at, expires}))`；相同修订号下的仅过期刷新只推进 `sequence`/时间戳，保持摘要不变，并保留活动会话。主体的 TTL 过期或刷新只签该主体；绝不重签或使其他主体失效，也不发出全局 `invalidate`。内容变更使修订号递增一次，每个主体在下次请求时每修订号最多重签一次。已签名 `authority_keys[].status` 属于载荷；校验检查资格，不为退役/仅验证密钥增加签名工作。存在已缓存未过期文档时，签名不在热读取路径上；ETag/304 使用 `"rev-<revision>-seq-<sequence>"`。
- **先持久化，再签名或发布（G1-08）。** 安全变更和已签名清单文档/计数器更新在任何响应、签名释放、SSE 事件或发件箱副作用之前，以 `journal_mode=WAL` 和 `synchronous=FULL` 提交。这是正确性默认值，不是可调的的性能取舍。
- **已签发引导包存储与查询（G3-01）。** 签发创建引导包，签名规范字节，用 AES-256-GCM 密封（key = HKDF-SHA256(实例主密钥, salt `OwnMesh bootstrap-store v1`, info `instance_id || "\n" || bootstrap_id`），96 位 CSPRNG nonce，AAD 绑定实例/引导/设备/用途/过期/SHA-256），在同一 `BEGIN IMMEDIATE` 事务中插入行和密封 blob，持久提交，然后才返回引导包/定位器。密封字节绝不重新生成。公共门户查询用当前主密钥 epoch 解密，校验 `bundle_sha256` 和字节长度，原样返回存储字节；它是 `no-store`，绝不消耗/修改，且仅提供设备为 `pending`/`active` 的已签发、未擦除、未过期引导包（否则统一 404）。普通 `/sub` 仍仅摘要且绝不解密引导包 blob，因此其缓存键、ETag/304 行为和 §4.2 预算不变；启动时加载主密钥一次（O(1)，不扫描 blob），不增加额外秘密文件。擦除（消耗/取代/过期/撤销/重置/恢复隔离）原子地将密文置空并保留审计元数据；主密钥轮换在同一事务中擦除所有旧 epoch blob。可选的进程内查询缓存如添加，以 `(bootstrap_id, bundle_key_epoch)` 为键，在擦除/轮换时失效；绝不改变响应头或语义。备份包含密封 blob 和主密钥；解除恢复隔离会擦除所有已恢复的已签发 blob（新 epoch）。
- **有界并发。** 一个后台采集器、一个刷新调度器，以及使用深度 4 的每连接队列的 SSE hub。队列溢出的慢消费者被断开并发送最终 `event: error`（绝不静默丢弃，也绝不阻塞采样器）。请求处理程序使用只读 DB 连接和内存快照。
- **SQLite 纪律。** WAL、采用 `synchronous=FULL`、`busy_timeout=5000`、流量批次单写入者、短事务、通过 SQLAlchemy 使用预编译语句。保留期删除以小的时间盒批次运行。汇总只写变化的桶，并在同一批次中携带 `covered_ms`（G1-19）。
- **缓存。** 聚合读取和订阅上的 ETag/If-None-Match。已认证 API 和门户 GET 使用 `Cache-Control: private, no-cache` 配强 ETag 和 304；含秘密的响应（注册引导包、令牌、承载会话/CSRF 的 `/session`、SSE、错误、内部端点）使用 `no-store`；`/api/v1/well-known/mesh` 使用 `public, max-age=300`。订阅缓存键是 `(device_id, profile_kind, platform, template_version, policy_version, egress_pref, credential_epoch, pin_set, subscription_rev)`；已签名清单缓存键按主体和序列，绝不被其他主体的签发驱逐；在相关处使用 `Vary`；绝不在共享代理中缓存已认证响应（`public, immutable` 仅用于哈希静态资产）。
- **静态交付。** 构建时预压缩 `.br`/`.gz`（外加即时回退）、强 ETag、keep-alive、哈希资产不可变缓存、`index.html` `no-cache`、非资产路由的 SPA 回退。
- **订阅渲染。** 模板编译一次；按设备从预编译策略片段渲染；使用内容哈希跳过未变输出；按默认 1 小时节奏刷新（`10-deployment-and-operations.md` §3.1）。两阶段配置从公共元数据渲染最小 join 配置，仅在 Headscale 采纳后渲染 final 配置；final 渲染在节点激活后缓存复用。除非显式请求，否则配置中不包含实时统计。当 `egress.phase=pending` 时，配置省略出口出站/SOCKS 端点，携带 `egress_available:false`，保持 ETag 稳定，且无采集器轮询出口指标；已认证出口注册原子地存储地址/固定值，设置 `phase=active`，提升 `subscription_rev`，并仅重新渲染受影响的配置（`03` 配置集，G2-07）。
- **主机策略租约（G2-04）。** 响应是已签名租约（`0 < expires_at - issued_at <= host_policy_ttl_s <= 300 s`，默认 120 秒），不是可缓存的 ETag 文档。每次带 nonce 的获取在包含挂起的单调时钟上以 `fetch_start + (expires_at - issued_at)` 锚定截止（Linux `CLOCK_BOOTTIME`；Windows `GetTickCount64`，而非 `QueryUnbiasedInterruptTime`）；接收时间和墙钟 `expires_at` 绝不延长租约。每次轮询在已持久化的既有固定主机策略密钥下验证签名，并在授权和固定值未变时刷新截止而不重写主机状态；固定值更新仅在密钥变化时原子持久化，绝不每次轮询。主机按 15 秒（最多 30 秒）节奏获取；时钟跳变或恢复时评估单调截止，过期即关闭所有通道。没有包含挂起时钟的平台/API 在恢复时关闭所有通道，并要求成功刷新后才接受 I/O（G3-07）。

### 5.2 Web UI

- **只加载路由需要的内容。** 入口包含外壳、认证和核心 query/router。流量图表、安全、岛屿重视觉和 noVNC 均代码分割。Remote/files 路由和 `@tauri-apps/api` 仅在 Tauri 目标构建中通过动态导入注册；Web 构建（`VITE_TARGET=web`）不包含这些路由或代码块。
- **状态粒度。** TanStack Query 拥有服务器状态；带选择器订阅的实时流量外部存储（`useSyncExternalStore`）只供给消费速率的组件。路由外壳绝不在 2 秒 tick 上重渲染。设备列表行按稳定 ID 记忆化；清单轮询在替换数据前比较每主体序列/修订号，无关主体的签发绝不触发重新获取或会话抖动。
- **网络纪律。** Web 上 SSE 为主，带指数退避重连 + 轮询回退；桌面端通过 Tauri 适配器轮询，可见性暂停；所有 query hook 在隐藏时暂停，恢复时重新校验；操作合并本地结果，而不是重新获取每个聚合。`invalidate` 事件过滤到调用者相关资源；仅续期序列的清单刷新不是 UI 失效。
- **图表。** 使用 Canvas 或 SVG 与预计算路径；记忆化比例尺；仅在超过 2,000 个可见点时抽稀（参考范围保持在 1,440 以下）；键盘/触控工具提示不重渲染整个子树。所有范围保持为可在 Node 中测试的纯函数。
- **CSS 与渲染。** 令牌生成 CSS 变量；无运行时 CSS-in-JS。背景模糊限于导航和浮层（目标 ≤ 6 个并发模糊表面）。长离屏列表上使用 `content-visibility: auto`；文件列表超过 300 条目时窗口化/虚拟化。避免永久 `will-change`；仅在主动动画期间应用。
- **岛屿几何。** 布局由纯函数（`space.ts`）计算，并在动画期间通过直接 DOM/引用更新写入；React 只渲染静态结构。按主题复用 SVG `<defs>`，而非按节点。保留 "流量 tick 期间无几何写入" 测试。

### 5.3 桌面核心（Rust/Tauri）

- 以 `opt-level = 3`、`lto = "thin"`（构建时间可接受时用 `fat`）、`codegen-units = 1`、`strip = "symbols"` 构建发布版；变更后测量启动和二进制大小。
- 消除 RFB 成帧中的冗余拷贝；保持有界缓冲。Rust 必须（MUST）终止 VncAuth：原生提示/派生/保管库和 Rust 中的 VncAuth 握手，然后为 noVNC 暴露仅回环 WebSocket RFB 桥，使用一次性 256 位令牌（30 秒兑换，日志脱敏）、针对 Tauri 应用源的严格 `Host`/`Origin` 校验、单客户端，并在断开/策略变更时立即关闭；CSP `connect-src` 仅允许 `'self' ipc: http://ipc.localhost ws://127.0.0.1:*`（G1-16、ADR-0009）。凭据绝不跨 IPC、日志或 WebView。这是硬性的 1.0/M3 交付物，不是可选后续步骤。桌面 SSH 使用进程内 `russh` 和保管库/CNG `Signer`，而非系统 OpenSSH（G1-15），因此输入路径中没有临时密钥文件或 agent 桥接。每帧批量指针输入（合并移动），并在 Tauri 通道允许处发送原始二进制 IPC 数组而非 JSON 整数数组。
- **自有 noVNC 集成（G3-05）。** 打包应用必须（MUST）仅使用 `apps/desktop/third_party/novnc/` 下固定 noVNC 发布版的一方窄补丁（确切上游版本固定在 `contracts/version.json`；MPL-2.0 声明、补丁文件、构建脚本和已修补源码随仓库/发布源码包发布；不发布上游未修改 noVNC）。补丁仅（a）发出守卫的规范像素格式（32 bpp、深度 24、小端、真彩、最大 255、红/绿/蓝位移 16/8/0、零填充）并匹配 RGB 解码，（b）仅提供守卫允许的编码/伪编码（Raw、CopyRect、Hextile、Tight 过滤类型 0–4、DesktopSize、ExtendedDesktopSize、Fence，以及仅在授予剪贴板时的文本；绝无 Continuous Updates、Tight JPEG/PNG 子编码、QualityLevel/CompressLevel、ZRLE/TRLE 或未知提议），（c）绝不发送 `EnableContinuousUpdates`，并为 Smooth/Balanced/Low 保持基于请求的 `FramebufferUpdateRequest` 节奏 60/30/15 次请求更新/秒。VncAuth 仍在 Rust 中先于桥接终止；凭据绝不跨 IPC。性能验收（W12）通过 Rust 回环 WebSocket 桥和真实主机守卫对真实 TightVNC/TigerVNC 运行实际打包的 noVNC：确切线上提议、彩色首帧 RGB 正确性、解码/首帧/持续 fps 在 §4.3/§4.5 预算内、剪贴板门控，以及发布 WebView 行为。补丁的解码/格式处理对比上游基线做基准，使颜色修复不增加实质解码回退；固定上游版本/补丁及任何后续版本提升都重新测量。
- 如果已修补的打包 noVNC 在参考设备上未达到 1080p 帧率预算，评估 Linux WebKitGTK 的原生 RFB 解码器 + 表面呈现；在 WebView2 达到预算处继续使用已修补 noVNC。决策由数据驱动，并记录为 ADR。
- 文件引擎（G2-11）：上传使用允许列表中的主机归属 `ownmesh-transfer` 子系统（`begin`/`resume`/`write`/`commit`/`abort`），带不透明的主机分配 `transfer_id` 和主机临时文件；客户端绝不发送 `.ownmesh-part-*`/`.ownmesh-trash*` 路径，原始 SFTP/file-op 拒绝隐藏或内部名称。下载在用户选择的根中使用客户端本地临时文件（加密定位器注册表）；远程读取仅限常规文件。有界通道、成帧 RPC、令牌桶限速器而非逐块休眠、日志 `fsync` 间隔随进度自适应（默认保持 4 MiB）、启动时清理陈旧的客户端本地 `.partial` 和 `transfers-v1` 条目。主机回读校验以原生磁盘速度进行（不受限速限制），因为它是完整性检查，不是传输。日志行存储加密定位器和根 id（G1-17）；续传在继续前校验一次大小/mtime、前缀和绑定哈希，缺失/过期授权将条目移入 `needs_reselect` 而不阻塞启动。孤儿清理仅触碰日志引用根内的客户端本地临时名称。
- 托盘/服务轮询：在平台 API 存在处事件驱动（Linux 的 D-Bus/systemd watch，Windows 的服务通知）；回退定时器 ≥ 30 秒，无 UI 时暂停。

### 5.4 移动内核与 UI

- **内存。** 保持 80 MiB Go 软限制覆盖层，在内存压力回调中显式 GC；单个解码工作缓冲 + 已发布快照；通过将脏矩形写入原生窗口缓冲（Harmony）避免全帧拷贝，Android 使用 `ANativeWindow`/Surface。用 `dumpsys meminfo`/HiDumper 和 Go 堆 profile 诊断。
- **UI。** 设备层离屏绘制或按节点缓存；选择/打开过渡使用 transform/opacity 动画而非重绘图层；流量层以类 vsync 节奏运行，上限 60 fps（低功耗或后台时 30 fps）；隐藏时无动画。`ForEach` 键排除几何坐标；拖拽更新使用偏移。
- **状态/轮询。** 每个应用一个轮询协调器，感知可见屏幕并带退避；聚合快照端点减少往返；替换状态前比较清单修订号；内容未变的每主体序列刷新不替换任何 UI 状态；ArkUI V2 / Compose 快照状态避免深拷贝数组。
- **两阶段配置。** 从公共门户以最小 join 配置开始（tailscale 端点、一次性认证密钥、持久状态目录、无路由 TUN），然后带退避轮询最终配置（≤ 60 秒），校验并原子切换而不创建新节点身份。现有节点直接获取最终配置。
- **输入路径。** 将指针移动合并到帧节奏；批量键序列；在 JSON 序列化占主导处对引擎通道采用二进制请求成帧。显式保持队列界限和丢弃/合并策略，避免差网络下的延迟累积。
- **Android VPN 核心。** `libbox` 从固定 sing-box 源码标签构建，在 CI/发布中固定 Go/NDK/gomobile 工具链，附带校验和、SBOM 和声明；不假设存在官方预构建 AAR。后台文件传输在当前块后暂停，返回时恢复；没有单独的 Android 数据同步前台服务。每次工具链或依赖升级后，按 §4.3 上限/目标测量 VPN PSS 和冷启动。

### 5.5 网络路径

- 优先直连覆盖网络连接，仅在 NAT 穿越失败时使用内嵌 DERP；记录 DERP 带宽成本和中继指引。
- 订阅刷新按默认 1 小时节奏使用条件请求；仅在渲染配置哈希变化时重启节点。交换前应用配置校验，并保留最后可用配置。
- 流量采样每 tick 保持 O(devices + sources)；避免扫描历史连接。计数源在一代内必须单调；重置产生缺口。
- 主机代理路由与策略：RFB 守卫在流内解析认证后的客户端消息，带容量有界缓冲和每通道状态；策略授权来自缓存的已验证租约，并按通道/消息类别检查，不逐消息重新获取。策略修订变化触发立即授权检查；租约续期只延长期限。原始 VNC 保持仅回环，且仅由代理服务身份访问。
- 出口进程拆分（G3-04）：`egress-proxy`（UID 10002）仅运行 HY2/GOST，出站防火墙/cgroup 策略仅限公共互联网，并以 proxy-owned `0400` 配置中的独立随机 secret 绑定仅回环统计 API `127.0.0.1:21090`/`:21091`（入站监听，非客户端出站回环例外），且不持有令牌；`egress-ctl`（UID 10003）运行认证适配器、流量/指标/健康（`/traffic`、`/metrics`、`/healthz`）、注册/固定值暂存和 TLS 续期，带窄允许列表（回环 `8002`、回环统计 `21090`/`21091`、覆盖网络内部 `:443`、解析器 `:53`）。代理认证通过 `/run/ownmesh/egress/auth.sock`（`/auth/hy2`）上的命令 helper 和 `/run/ownmesh/egress/gost-auth.sock` 上的 GOST gRPC 插件并检查 peer-UID，统计通过 `127.0.0.1:21090`/`:21091` 轮询（可选 `proxy-stats.sock` 仅辅助/诊断，非唯一统计来源）；在 §4.5/W16 中测量新增 UDS 认证 p95 和每进程 RSS/fd。TLS 续期通过 UDS 重载，任何暂存失败时保持旧对有效；代理中不存在控制/指标令牌。
- 公共 `:443/udp` 归属（G3-06）：每个 Caddy 服务器显式配置 `protocols h1 h2`（TLS 上的 HTTP/2，无 HTTP/3/QUIC，无 Caddy UDP 443）。HY2 在 `egress-proxy` 中绑定公共/通配配置的 UDP 监听器（默认 `0.0.0.0:443/udp`），独立于 SOCKS 使用的已采纳覆盖地址（`21080/tcp`）、中继范围（`21100-21199/udp`）和流量/指标/健康（`9100/tcp`，`egress-ctl`；`/traffic` 采集器 JSON 位于 `egress.metrics_url`、`/metrics` Prometheus、`/healthz`）。基准和基线仅使用 h1/h2；不做 HTTP/3 性能假设。
- 出口主机仅在部署文档建议时使用公平队列（CAKE）；默认保持简单且可测量。

### 5.6 远程质量节奏（G1-23）

1.x 既不协商 RFB Continuous Updates，也不协商有损编解码器。Smooth/Balanced/Low 预设通过调节连续的增量 `FramebufferUpdateRequest` 消息并以 60/30/15 次请求更新/秒合并指针移动，适用于所有支持的 VNC 服务器；Auto 使用延迟/队列滞回切换。实际 FPS 可能低于请求节奏，标签为请求节奏，不是保证。1.x 没有持续更新吞吐或流控性能假设；引擎可为安全解析服务器消息，持续模式流控是明确的 1.0 之后后续工作。已修补的 noVNC 消费者（G3-05）仅发出规范固定 32-bpp `SetPixelFormat` 和守卫允许的 `SetEncodings`/伪编码，绝不提供或启用 Continuous Updates，并遵循这一基于请求的节奏；其 RGB 解码修复在真实 TightVNC/TigerVNC 帧上验证。认证后客户端只能发送规范固定 32-bpp `SetPixelFormat`（校验长度/填充/格式）、`SetEncodings`、`FramebufferUpdateRequest`、`Fence` 和受门控的输入消息（G2-12）；恶意像素格式以恒定的每消息守卫成本关闭，且不影响节奏。

## 6. 分析与基准测试工具

| 层 | 工具 | 场景 | 存储输出 |
|---|---|---|---|
| Web | Vite 构建 `rollup-plugin-visualizer`、`size-limit`、Lighthouse CI、Playwright trace + `performance.measure`、React Profiler | W1–W3 | JSON 摘要 + 可选 trace，位于 `tests/perf/results`（CI 产物，git 忽略） |
| 控制面 | pytest-benchmark 或带种子 SQLite 夹具的自定义计时 harness；每主体签发计数器；调查时用 `py-spy` 快照 | W4–W5、W11、W14、W15 | JSON 摘要 |
| Rust 桌面端 | 协议/编解码/密码路径、Ed25519 双签名验证和 RFB 桥令牌/Origin 检查的 Criterion 基准；打包的已修补 noVNC 线上 trace（确切 SetPixelFormat/SetEncodings、RGB 首帧、60/30/15 节奏、无 Continuous Updates）经 Rust 桥和真实主机守卫对真实 TightVNC/TigerVNC；针对固定上游标签的补丁可复现性检查（每夜/M0.5）；手动冷启动/RSS 脚本 | W6–W8、W12–W13 | Markdown 表格 + 原始 JSON + 线上 trace |
| Go 引擎与主机代理 | `go test -bench`、`-race`、模糊测试语料；带原始/恶意客户端语料的回环 SSH/SFTP/RFB 夹具；策略租约与双签名验证基准 | W7–W8、W12–W13 | 基准输出 |
| HarmonyOS | DevEco profiler / HiDumper、HDC 内存采样、帧时序；具名参考手机 | W9 | CSV + 记录于 `docs/reviews/perf/` |
| Android | Macrobenchmark/Startup、Perfetto、`dumpsys meminfo`、Compose 编译器指标 | W10 | JSON/CSV |
| 网络 | 夹具环境中的 iperf3/curl 计时；SST/SSE 延迟探针；egress-proxy/egress-ctl UDS 认证延迟、按 UID 的防火墙规则评估、Caddy h1/h2 + 公共 HY2 :443/udp 共存 | W4、W7、W8、W16 | JSON |
| 浸泡 | 标记 `soak` 的自托管 Linux runner/VM（或外部监管 VM），运行 Compose 单机/分离 harness + 合成性能探针循环；内存/磁盘/WAL/fd 采样器；持久证据上传（指标、日志、校验和、时间戳） | W14 | JSON + 账本表格，位于 `tests/perf/results/<date>/soak/`（git 忽略），作为持久 CI 产物上传并从发布证据链接 |

规则：

- 基准必须足够确定以检测回退：种子数据、固定时区/时钟注入、固定工具链版本、记录机器规格。
- 环境敏感的易抖动基准仅以宽阈值（±20%）为门禁；更紧的预算放在确定性单元/大小测试中。
- 每个优化 PR 都包含同一参考环境上的前后数字。如果数字变差，PR 解释取舍，并在需要时通过 ADR 更新预算。
- 所需基准的 runner、参考设备或构建机不可用时，记录为 **BLOCKED 证据**，绝不记为通过或豁免（G1-21）；范围缩减是负责人记录的决定，按 `14-delivery-roadmap.md`。非参考机器可产生跟踪说明，但不能替代门禁。

### 6.1 浸泡计划与发布证据

- **每夜托管作业（≤ 180 分钟）：** `soak-short`，在 GitHub 托管 runner 上的短浸泡 + Compose 验收（单机和分离）+ 合成性能探针。作业包括设置在 180 分钟内完成；超时或无界增长使每夜门禁失败。
- **连续 24 小时作业（`soak-24h`，G2-14）：** 在标记 `soak` 的专用自托管 Linux runner/VM（或外部监管 VM）上运行，绝不在 GitHub 托管 runner 上：GitHub 托管作业无论请求超时如何均上限 6 小时。托管工作流只能调度浸泡并收集/验证上传产物。负载在一个栈（单机和分离）上连续运行 ≥ 24 小时，带合成性能探针，跟踪 RSS/WAL/磁盘增长、fd/goroutine/队列泄漏、延迟漂移、每主体清单 304 比率、仅过期刷新时摘要/会话稳定性，以及单调租约过期后的通道清理。持久证据——指标、日志、SHA-256 校验和、开始/结束时间戳——上传并随发布证据保留；作业超时 1620 分钟（27 小时）。runner 或外部 VM 是可信、专用的环境，绝不运行不可信 fork PR。每周失败在下个标签前调查。
- **清理（每次 24 小时运行后必需）：** 销毁或回收 Compose 栈和卷，轮换临时凭据/令牌，并验证无残留容器或卷；清理检查是上传证据的一部分。证据或清理缺失的运行记为失败，而不是通过。
- **缺少环境：** 缺少 `soak` runner/VM 或缺少持久证据即为 **BLOCKED**，绝不豁免，也绝不用 GitHub 托管基础设施上多个新的 6 小时运行替代（G2-14）。范围缩减按 `14-delivery-roadmap.md` 由负责人记录。
- **1.0 RC 门禁：** 在 1.0 稳定标签之前，需要在浸泡环境上完成一次完整的连续 24 小时浸泡，并将基准账本与 §4 对比。该证据在 1.0 之前产生，不推迟到 1.0 之后报告（G1-22）。缺少或失败的 24 小时浸泡阻塞 RC；经批准的范围缩减必须由负责人在发布评审中记录。

## 7. 参考硬件与环境

| 环境 | 预算验证最低要求 |
|---|---|
| Web 笔记本 | 4 核 x86_64、16 GiB RAM、基于 Chromium 120+；移动模拟 4× CPU 节流 |
| 控制 VPS | 2 vCPU、2 GiB RAM、SSD、Ubuntu 24.04、Docker Compose、20 设备夹具 |
| Windows 桌面端 | 4 核 x86_64、16 GiB RAM、Windows 11、WebView2 当前稳定版 |
| Linux 桌面端 | 4 核 x86_64、8 GiB RAM、Ubuntu 24.04、X11 会话、X0tigervnc |
| 受管主机 | Windows 桌面配置附 UltraVNC 回环 + 主机代理，或 Linux 桌面配置附 X0tigervnc 回环 + 主机代理；仅覆盖网络 `:22380` |
| HarmonyOS 手机 | 用于 VPN 后台验收的 API 24–26 设备；每次运行记录型号/版本 |
| Android 手机 | 中端 arm64 设备，Android 12+（模拟器仅用于功能测试） |
| 网络夹具 | 本地回环 + Linux `tc netem` 80 ms RTT，用于远程/文件测试 |
| 浸泡环境 | 标记 `soak` 的专用 Linux x86_64/arm64 VM（自托管 runner 或外部监管），≥ 4 vCPU、8 GiB RAM、SSD、Docker Engine 27+/Compose v2.29+，可信并连续可达 ≥ 27 小时；GitHub 托管 runner 不适用于 `soak-24h` |

当确切硬件不可用时，记录实际所用硬件并将结果标为"跟踪中"，绝不标为"通过"。如果发布门禁场景需要该硬件、runner 或构建机，结果即为 **BLOCKED 证据**，并阻塞发布直到提供环境或负责人记录范围缩减（G1-21、`14`）。

## 8. 实施顺序（回报最高优先）

1. 静态资产缓存/压缩和 Web 块边界（实测 Web 收益最大）。
2. 带缓存快照、按主体清单签发和 SSE hub 的单进程控制面（消除延迟尖峰和跨主体重签）。
3. 带 `covered_ms` 和保留缺口汇总的流量 schema/采集器批处理。
4. 路由级代码分割、Query/router 数据层、实时流量存储隔离。
5. 订阅缓存 + ETag + 条件请求；按主体清单 ETag/304 和内容变更失效；密封引导包存储/公共查询（G3-01）；可信追赶和带持久固定值的主机策略签名租约验证。
6. 主机代理 RFB 守卫、租约/通道跟踪和双签名验证；带真实线上 trace 的自有已修补 noVNC 集成（G3-05）；Tauri 输入批处理和发布配置调优；两种 WebView 上的 noVNC/已修补 noVNC 基线。
7. egress-proxy/egress-ctl 拆分，带按 UID 防火墙、UDS peer-UID 认证、TLS 续期重载、Caddy `protocols h1 h2` 和公共 HY2 `:443/udp` 归属（G3-04/G3-06）。
8. SFTP 管道/令牌桶/续传清理。
9. HarmonyOS Canvas/层和状态更新优化；订阅/网络轮询合并。
10. Android 在 MVP 运行后建立基线；在 UI 微优化之前应用相同的引擎收益。
11. 每夜短浸泡、自托管 24 小时浸泡 runner harness（连续负载、持久证据、清理），以及 1.0 前的 24 小时浸泡加账本。
12. CI 中的持续预算执行和每季度重新基线化。

## 9. 插桩与可观测性

- 控制面发出结构化日志，含 `request_id`、`route`、`status`、`duration_ms`（无秘密）。指标（Prometheus 格式）包括 HTTP 直方图、采集器批次时长、采样年龄、SSE 客户端、订阅缓存命中率、按主体清单签发计数/304 命中、流量覆盖率和 DB 大小；`/healthz`（存活）和 `/readyz`（仅进程可服务性：配置、DB 可写/schema head、写入者、签名密钥；Headscale/出口依赖会被报告但绝不改变 200/503）。
- 客户端和主机代理可显示本地诊断页面（版本、控制源、网络状态、最后同步、延迟、租约过期、守卫关闭、活动通道），带"复制诊断"且排除令牌和剪贴板内容。默认不向任何地方发送遥测；主机代理计数器保持在本地，除非运维者复制。
- 发行说明包含来自基准账本性能摘要表，包括自托管浸泡 runner 上 1.0 前的连续 24 小时浸泡结果；回退通过关联 issue 解释。
