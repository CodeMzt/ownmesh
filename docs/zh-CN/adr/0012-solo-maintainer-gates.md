---
translation_of: docs/adr/0012-solo-maintainer-gates.md
source_rev: 3891ad4
---

# ADR-0012 · 面向个人维护者的发布与治理门禁裁剪

状态：已采纳（2026-12-23）

## 背景

OwnMesh v1.0 的设计文档（`12-quality-testing-release.md`、`13-open-source-governance.md`、
`14-delivery-roadmap.md`）与早期评审闭环决议（`G1`/`G2`/`G3`）积累了一批面向多维护者
团队和专有 CI 机群的发布、基础设施与治理门禁：常驻自托管 soak 与特权内核 runner、常驻
自托管 Windows DevEco runner、第二台生产 VPS 与辅助 DNS 故障域、真实 7/30/180 天墙上
时钟等待、刚性分支覆盖率阈值、Sigstore/OIDC 与完整 CycloneDX SBOM 矩阵、独立的 3 年
归档基础设施、多人评审 SLA 以及 PR 行数上限。

OwnMesh 的实际开发与发布环境是**个人维护者**：

- 一台安装 DevEco Studio 的 Windows 11 工作站，用于桌面端、HarmonyOS 与本地签名工作。
- 一台运行 Docker 与 KVM/QEMU 的 Ubuntu Linux 测试主机，用于 Linux 构建、隔离拆分配置
  虚拟机与本地持久运行测试。
- 一台小型单机公网 VPS，用于真实公网 ACME DNS-01、公网 TLS 与外部 Hysteria 2 验收。
- GitHub Actions **公开托管 CI** runner（`ubuntu-24.04`、`windows-latest` 以及现有
  Android/桌面端/契约任务）。

不存在常驻专有自托管 CI runner、24 小时 soak VM、第二台生产 VPS、辅助 NS / 独立 DNS
故障域，也不存在多维护者团队。让无法执行的企业级门禁长期处于 `BLOCKED`，只会阻塞交付，
并不能提升真实的产品安全性。

## 决策

在保持全部核心密码学、隔离与诚实性不变量完整不变的前提下，将 OwnMesh v1.0（`M0.5`–`M6`）
的交付、测试与治理门禁裁剪至匹配个人维护者环境。凡本 ADR 对 `12`、`13`、`14` 或
`G2`/`G3` 评审文本中的门禁做了缩窄或延后，均以本 ADR 作为 v1.0 权威口径。

### 1. 不可妥协的安全不变量（原样保留）

以下九项不变量**不受**本 ADR 放宽或延后：

1. **已签名信任文档与六语言向量：** 规范化 Ed25519 JSON 信封（`inventory`、
   `target-certificate`、`bootstrap`、`host-policy`、`desktop-password` 票据）、
   Python/Rust/Go/Kotlin/ArkTS/TS 六端精确字节黄金向量，以及 G3-02 经认证追赶与重叠期
   强制双签/多签（`ADR-0011`）。
2. **密封已签发引导包存储与门户边界：** `bootstrap_bundles` 使用 AES-256-GCM 密封与
   HKDF/AAD/epoch 校验，终态擦除后统一返回 `404 not_found`，以及精确的仅 `mesh` 公开
   门户白名单（`G3-01`）。
3. **包含挂起的单调租约与持久化主机 pin：** Linux `CLOCK_BOOTTIME` / Windows
   `GetTickCount64` 及恢复关闭回退（禁用 `QueryUnbiasedInterruptTime`）、持久化
   `policy-keys.json` 状态与受限操作系统 ACL/DACL（`G2-04`、`G3-03`、`G3-07`）。
4. **进程内 SSH/RFB 守卫与主机自有传输：** 规范 32-bpp `SetPixelFormat`、白名单编码、
   禁用 Continuous Updates、拒绝 `shell`/`direct-tcpip`/转发，以及带不透明
   `transfer_id` 与跨主体隔离的主机自有 `ownmesh-transfer`（主机侧 `G2-11`、`G2-12`）。
5. **Rust 终结的 VncAuth WebSocket 桥与补丁版 noVNC：** 临时回环令牌绑定桥
   （`ADR-0009`）、固定上游 noVNC 加窄范围首方补丁，以及 MPL-2.0 声明/补丁/构建脚本/
   源码包合规（`G3-05`）。
6. **服务隔离、防火墙、Caddy 与备份边界：** 逐服务 UID/GID、只读 rootfs、UDS peer-UID
   校验、出口防火墙、Caddy `admin off` 且显式 `protocols h1 h2`、公开 `hs` 白名单、
   `ops.token` 仅位于只读不可变密钥根、唯一维护错误码 `maintenance_in_progress` (503)、
   备份签名密钥不进入控制面 API 进程以及恢复隔离（`ADR-0004`、`G2-02`、`G2-05`、
   `G2-08`、`G2-09`、`G3-04`、`G3-08`）。
7. **Fresh 增强验证、本地错误、脱敏与验证器迁移：** 敏感操作 Fresh 门禁、本地
   `403 step_up_failed`/`429 rate_limited`（仅 `401 session_invalid` 使会话失效）、
   日志/错误脱敏以及 UID `10001` 下 fail-closed 的 Argon2id 验证器迁移
   （`503 verifier_upgrade_failed`）（`G2-13`）。
8. **供应链卫生与许可证：** GitHub Actions 固定为完整 40 位 SHA、Dockerfile/BuildKit
   固定摘要、禁止提交密钥或个人数据，以及 GPL-3.0-or-later / MPL-2.0 合规
   （`ADR-0001`）。
9. **二元证据诚实性：** 环境缺失或未执行的检查必须如实记录为 `BLOCKED`、`OPEN`、
   `PARTIAL` 或通过 ADR 明确延后——绝不写成已通过、以跳过冒充通过或静默豁免。

### 2. 已裁剪与移除的门禁（v1.0）

| 领域 / 原门禁 | 原先要求 | v1.0 个人维护者门禁 |
|---|---|---|
| 真实墙上时钟轮换等待（`#3b`、`#3c`、`G3-03`） | 真实等待 7 / 30 / 180 个自然日；证明旧私钥物理销毁 | 逻辑时间边界自动化测试（7 d / 30 d / 180 d）加 KVM `±1 s` 时钟偏移测试；旧私钥销毁改为运维清单步骤 |
| 第二台 VPS、辅助 NS、拆分公网 ACME、60 天续期等待（`#1b`、`#6`、`#8.4`、`#8.6`、`G3-04`、`G3-06`） | 第二台生产 VPS、独立辅助 NS 故障域、拆分公网 ACME、60 天 Let's Encrypt 续期等待 | 单机公网 VPS ACME DNS-01 与 GHCR 冷启动（`R13`、`R14`）加双虚机 KVM 拆分验收（包含 `ed03975` drop-in、`eth1` Hysteria 2、Caddy `h1 h2`、Overlay SOCKS5、完整拆分拒绝矩阵与重启）；续期通过短 TTL / 内部 CA 生命周期测试验证 |
| M0.5 仪式化 guest initramfs 与移动端应用（`#1a`） | 在 M0.5 内做自定义 owned-guest initramfs 归一化与真实移动端配置应用 | `FB015`/`FB016` 预检与脚本化 smoke actor；真实移动端配置应用保留在 M4/M5 |
| 未实现的客户端下载流式管线（`#3a`、`G2-11`） | 用客户端本地下载流式管线阻塞 M0.5 | 从 M0.5 移至 M3/M4 与下载 UI 同步实现；主机代理上传/续传/中止/跨主体/清理已在 `def308d` 验证 |
| M0.5 移动端真机与模拟器连主机跟踪（`#8.5b`、`G2-12`、`G3-05`） | 在 M0.5 内要求物理 arm64 设备、真实目标 SSH 与移动端模拟器连主机代理端到端；PR CI 跑 Android 模拟器 | `TestRealHostGuard`（`a1b7303`，共享 Go 引擎 → 真实 `host-agent` → 真实 `Xtigervnc 1.13.1`）加 Android/HarmonyOS `rfbfixture` 模拟器跟踪覆盖 M0.5 范围；物理 arm64 硬件、真实目标 SSH（`ownmesh_no_ssh` / 65 MiB APK 上限不变）与移动端模拟器连主机代理 E2E 移至 M4/M5；不设置 Android 模拟器 PR CI 任务 |
| 常驻 24 h soak runner（`G2-14`、`soak-24h`） | 常驻 `[self-hosted, linux, soak]` CI runner、每周 24 h soak、1620 分钟任务 | 1.0 打标签前一次性手动运行：在 GitHub 托管 Linux 跑 4–6 h，或在本地 Ubuntu 主机跑 12–24 h，并保存指标、日志与 `SHA256SUMS`（两次 1 h 实时运行已通过） |
| 常驻 HarmonyOS CI runner（`G3-09`、`#8.7`、`harmony-build`） | 常驻 `[self-hosted, windows, harmony]` runner 与每夜 HAP smoke 构建 | 在 Windows 11 DevEco Studio 工作站通过 `apps/harmony/tools/build-hap.ps1` 本地构建未签名 HAP，发布标签记录 commit、DevEco 版本与 `SHA256SUMS`。`.github/workflows/harmony-hap.yml` 作为休眠参考工作流保留在仓库中，确保 `tools/check_repo.py` 检查持续通过 |
| M2 服务端架构、恢复频率、密钥频道 | 强制 `amd64` + `arm64` 服务端镜像；每季度恢复演练日历强制要求；双渠道指纹校验 | 仅要求 `amd64`（`arm64` 服务端镜像作为 1.0 后可选项）；1.0 前完成 1 次恢复演练（移除每季度日历强制）；单渠道公开密钥指纹即可 |
| M3 桌面端矩阵、LCP、Authenticode | 同时 4 机矩阵（2 Win + 2 Linux）、阻塞式 LCP CI 门禁、预期 Authenticode | 1 次手动 Win11 桌面端↔主机运行；1 台 Win + 1 台 Linux 配对即可（移除 4 机并发矩阵）；LCP 为非阻塞指标；Windows Authenticode 可选，未签名构建需明确标注 `unsigned` |
| M5 特权 Windows WFP runner | 常驻特权 Windows WFP 每夜自托管 runner | 移除；守卫默认保持禁用，Linux nftables 命名空间测试留在托管 CI，在将来默认启用 WFP 前须先完成手动提权 Win11 测试 |
| M6 供应链证明与覆盖率门禁（`12`、`13`、`G2-15`） | Sigstore/OIDC 无密钥签名、SLSA provenance、按产物完整 CycloneDX SBOM 矩阵、≥90%/≥80% 分支覆盖率 CI 门禁 | 1.0 必选 = `SHA256SUMS` + 离线 Ed25519 发布清单 + 可复现重建比对 + `THIRD_PARTY_NOTICES.md` + GPL/MPL 源码包。Sigstore/OIDC、SLSA provenance 与完整 CycloneDX SBOM 矩阵延后至 1.0.x/1.0 后。移除刚性 ≥90%/≥80% 分支覆盖率 CI 门禁 |
| 治理、SLA、归档与镜像（`13`） | 7 天懒共识、多角色审批、1 d/3 d/5 d 评审 SLA、400 行 PR 上限、多人见证仪式、90 天初始密钥预公告、契约式 `SECURITY.md` SLA、独立 3 年归档设施、强制 10 个工作日设计/ADR `zh-CN` 阻塞 | 个人维护者单把离线密钥（保留未来第二维护者双人托管的休眠条款）；创始人即时做出 ADR 决策；移除懒共识等待、多角色审批、评审/安全 SLA 承诺、400 行 PR 上限、多人见证仪式、90 天初始密钥预公告与独立 3 年归档设施（以 GitHub releases/tags/仓库作为源码分发载体）。设计/ADR 的 `docs/zh-CN/` 镜像改为里程碑尽力更新；面向用户的文档与 UI 目录仍保持双语 |

### 3. M1 范围澄清（`E10` 与 `E11`）

- **M1 `E10`（持久性 / 断电夹具）：** `services/control-plane/tests/test_power_loss.py`
  在 `synchronous=FULL` 下通过真实子进程 `os._exit` 崩溃并重开，验证已提交撤销与清单序列号
  持久化及未提交事务回滚。v1.0 中该进程崩溃/重开测试即满足 `E10`；不要求物理断电测试，
  也不得将其表述为物理断电测试。
- **M1 `E11`（重叠期默认值）：** 服务端对 ≥7 天主机策略/密码票据重叠期与 ≥30 天目标授权
  重叠期的强制与测试在逻辑时间下运行（辅以 §2 的 KVM `±1 s` 时钟偏移测试）；M1 签收不
  要求真实自然日等待。

### 4. R11 Hysteria 默认伪装 QUIC 404 说明

公网验收（`R11`）已确认 Hysteria v2.14.0 的默认伪装会对外部 UDP-443 HTTP/3 探测返回
自签名 QUIC `404 page not found`。该响应来自 Hysteria（`egress-proxy`，UID `10002`），
**并非**来自 Caddy（Caddy 显式设置 `protocols h1 h2`，不绑定 UDP 443）。在 Caddy+HY2
共存契约（`G3-06`）下，该默认伪装 QUIC 404 属于已接受事实，不是发布阻塞项；评估共存时
不得假定或声称“零 UDP-443 QUIC 响应”。

## 后果

- `docs/design/12-quality-testing-release.md`、`docs/design/13-open-source-governance.md`
  与 `docs/design/14-delivery-roadmap.md` 在文档顶部与相关门禁条款处增加简洁说明并指向本
  ADR。设计集合其他位置若仍提及已延后的企业级条目（Sigstore、24 h soak runner、辅助
  NS、3 年归档设施、真实 30/180 天等待），均视为 1.0 后或多维护者可选项，不阻塞 v1.0。
- `.github/workflows/harmony-hap.yml` 继续保留为休眠参考工作流，使现有 `tools/check_repo.py`
  工作流断言保持通过；实际发布标签的未签名 HAP 由 `apps/harmony/tools/build-hap.ps1` 在
  本地构建。
- 本 ADR 本身**不关闭** `docs/reviews/m0.5-exit.md` 或 `docs/reviews/m0.5-evidence-index.md`
  中的任何 M0.5 条目；这些条目须待实时复验（例如 `ed03975` 后的拆分验收与 KVM 时钟偏移
  检查）记录完成后再变更状态。
- 个人维护者可依据本 ADR 对 `E10` 与 `E11` 范围的澄清签收 M1 `E1`–`E11`，同时保持 `E3`
  合成夹具说明如实可见。
