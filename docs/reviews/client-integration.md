# OwnMesh 客户端集成记录

以下是 2026-12-15 UTC 的开发构建实测，对应设备写入幂等重试批次（推送至 `fa83d6a`）。
本页计数均为该批快照：补测仍在加入，不应作为新功能或最终发布的固定计数；APK 与 HAP 为
本地未签名阶段产物，包大小与摘要只对应各次构建，不代表发布签名。

## 当前补测（在 `fa83d6a` 快照之后）

* Android 最新合并后 Linux 本地结果：`testDebugUnitTest` 23 个 XML suites、162 项测试、
  0 failures（1 项 skipped 为预期的 `MobileProfileContractTest`），`assembleDebug` 通过。
  新增 `TrustEnvelopeVectorsTest` 覆盖冻结 host-policy 8 项与 desktop-password ticket 5 项
  精确字节/哈希、篡改与跨域签名拒绝；Android 仅按客户端角色校验，不声明移动端 host
  policy/pin 状态机。
* Rust 工作区：128 项通过、1 项忽略（`3ee9a08` 本地复验）。
* HarmonyOS 最新合并后本地结果：64 项 Node 测试通过、0 失败、14 项静态工程检查、i18n
  596 逻辑字符串（2 个复数族）与 tokens 检查通过；此前真实未签名 HAP 构建通过，仍只证明
  未签名打包，不等于发布签名，生产 ArkTS/TS 运行时信任接入尚未完成。新增
  `trustEnvelopeVectors.test.mjs` 覆盖 host-policy 8 项与 desktop-password ticket 5 项
  精确向量、篡改与跨域拒绝，按客户端角色核验，不声明移动端 host policy/pin 状态机。
* **移动端 RFB decoder/JNI/NAPI 与模拟器验收（8.5b/G2-12/G3-05）：** 分支
  `mobile-rfb` tip `62fc92b` 与 `mobile-rfb-harmony` tip `3e52726` 已合并
  （`b87b416`/`e9e32b9`），随后 `369f2f4` 将 W5 的 `.bin` 向量转为 `.hex` 并修正脚本
  卫生、`a7b8d92` 修复 remote-go vet/Android `ownmesh_no_ssh` 与 65 MiB 门禁处理、
  `1a774cc` 为 smoke_restore 清理。合并后共享 Go decoder
  `packages/remote-go/internal/rfb` 经 Android JNI 与 HarmonyOS NAPI 接入；Go
  `remoteops` 仅注册 `rfb.open`/`rfb.close`（input/clipboard/quality ops 仍未注册），
  统一 `open`；frame sink/presenter/XComponent/ViewModel 渲染；共享格式/编码向量位于
  `packages/remote-go/internal/rfb/testdata/vectors/`（`expected.json`、`first_frame_raw.hex`、
  `first_frame_tight.hex`、`set_encodings.hex`、`set_pixel_format.hex`，不是
  `contracts/protocol/vectors/`）。模拟器验收（外部只读证据，详见
  [mobile RFB emulator evidence](mobile-rfb-emulator-evidence.md)）：Android API 35
  x86_64 与 OpenHarmony 6.1.1 API 24 x86_64 模拟器用脚本化 `rfbfixture` 跑 Raw/Tight
  64x48 首帧，CRC `7e97d53d`、center `102030ff`、offer `[0,1,5,7,-223,-308,-312]`、pf
  `000000002018000100ff00ff00ff100800000000`，wire trace 精确匹配共享向量，clipboard
  type 6=0、Continuous Updates type 150=0，截图 center/corners 精确；Android
  `RfbFirstFrameTest`+`RfbViewModelUiTest` `OK (2 tests)`，Harmony close/reopen ×4 +
  XComponent destroy/rebuild（seq 38）通过；生产库 fixture marker 扫描 clean。
  边界：仅模拟器非真机；脚本化 fixture 非真实 TigerVNC/真实 host-agent RFB guard
  （TCP fixture 仅 `127.0.0.1` 且 tag-gated）；无真实设备/真实服务端集成；arm64 仅
  ELF/PT_LOAD 16 KiB 对齐与 ABI 检查；真实目标 SSH 未接入（UI 返回 `not_configured`；
  Android JNI 生产构建用 `ownmesh_no_ssh` 排除当前无平台 keystore 注入的 SSH 栈，未放宽
  65 MiB 门禁；本地完整 release APK 68,087,111 B，限值 68,157,440 B，余量 70,329 B，
  `native.py check --release --full` 通过）；input/clipboard ops 未实现；无 Android
  emulator CI job；无签名 release/HAP tag build；fixture 证据取自分支 tip（合并后新增
  卫生/构建修复与 no_ssh 固定）；8.5b/G2-12/G3-05 仍 PARTIAL（真实 host-guard/TightVNC
  trace 仍缺），#8.5 不能关闭，不得宣称真实设备/TigerVNC/真实 SSH/input-clipboard 通过。
* TypeScript trust-vector 入口（`tools/vectors/trust_vectors.test.mjs`，公网提交 `80901e8`）：
  7 tests / 4,029 assertions，覆盖 inventory 13、history 9 steps、host-policy 8、
  desktop-password 5、target-certificate 2、bootstrap 2 bundles / 25 locators。
* 主机密钥 7 天预公告/重叠期（G1-11/G3-03）：逻辑时间窗口验收在 clean `14a9d5c` 独立副本上
  完成（3/3 固定结果一致：旧主机在双签重叠期用 K0 验签并学习 K1、退役后 K1-only 重启、
  错过窗口 pin K0 主机返回 `no_pinned_signature` 且状态字节不变/SSH 拒绝、真实
  `rotate-token` reauth bundle/变造拒绝/新状态目录提取 pins、Go 落盘 ticket/挑战检查、
  Go+Windows 进程测试）；签发端旧实现只公告 active/retiring、可立即激活/退役且
  `meshctl` 可设 1s overlap 的缺口已在 `6092a8e` 修复（pending 公告 ≥7 天、retiring
  重叠 ≥7 天、迁移 `0003_host_key_overlap` 保守回填、meshctl KEY202 最小窗口），
  详见 [overlap window evidence](g3-03-overlap-window-evidence.md)。修复后主机侧 R7
  实测在 clean `e8430d4` 输入（与 `05e32e7` 无 diff）上完成：两库逻辑边界 pending
  公告、0/604799 拒绝与 604800 接受、Windows 9 进程首次策略前拒绝 SSH、2 处损坏状态
  拒绝启动、在线/回归主机末秒学习、错过者持久字节不变、5 次真实 SFTP 读回、17 nonce、
  3/3 SSH 标识稳定、Go 真实票据验签、inventory rev 2→4→6→8/`policy_rev=2` 不变、
  旧 ETag 200→新 304，以及 clean `7574d3c` `0002→0003` 两库迁移（4 旧行按迁移时刻
  起算、rev 4→5、seq 1→2、CLI 21/21），详见
  [host-key window R7 evidence](host-key-window-r7-evidence.md)。目标权威前置条件修复
 见 [authority overlap evidence](authority-overlap-evidence.md)。#8.3 聚焦重启保持
  关闭，完整 G3-03 与 #3 7 天重叠条款仍为 PARTIAL（逻辑时间推进非真实 7 天等待；
  该证据本身未证明 Windows ACL/真实密码修改，真实 Windows 挂起已由 R10 单独记录
  PASS，Windows OS 重启/服务 ACL 未声明；clean `fab61c2` 外部 authority
  复验已通过：6 场景 11 次预期拒绝且全表快照前后相等、14 次允许操作 `inventory_rev`
  恰 +1/`policy_rev` 不变、真实 `7574d3c→05e32e7→fab61c2` `0003→0004` 迁移链通过；
  真实 30/180 天墙钟等待与旧私钥运维销毁仍未做；KVM 拨钟 ±1s 证据待/进行中（未记录）；
  Windows pin-store DACL/write-through 代码已在 `6adaac2` 落地，Windows-latest CI
  `1cf9d67`/`b02005a` 已跑 store ACL/reparse/owner/workspace/final-path 测试，13/13
  全部成功）。
* 修补版 noVNC 的请求节奏修复已在 `7574d3c` 提交：`core/rfb.js` 跟踪 last-sent；
  pending timer 为唯一调度者（`_scheduleIncrementalUpdateRequest` 先检查 timer 存在直接
  返回，再处理 delay==0；timer 回调清空后按当前 anchor 重新评估）；`setRequestPacing`
  先 normalize（非法值不改状态），preset 变化取消 pending timer 并按 `lastSent + 新
  interval` 重算 nextAllowed，原本 pending timer 且 connected 时用新延迟重新调度；
  connect/disconnect/ServerInit 清理 timer 与 lastSent/nextAllowed；60/30/15、
  allowlist、Continuous Updates、clipboard 语义未改。patch/patched tree/dist 新哈希见
  [distribution checks](m0.5-distribution-checks.md)；本地 `node build.mjs --check` 通过，
  行为测试 **24/24**（原 18 + 3 Tight 颜色/renderQ + 3 pacing 回归）。公开 CI run
  `50108850756`（`7574d3c`）为 **13/13 全部成功**，含真实 Xvfb/WebKitGTK 桌面 GUI E2E
  （包装 patched noVNC → Rust bridge → Go host guard → Xtigervnc 通过）；先前公开 CI
  只验证先前版本。
* `dc435ce`：真实 HTTP Web + FastAPI 临时 SQLite + FakeHeadscale 的生命周期端到端 #7
  已验收；Web 156 项测试通过，新增 Fresh 草稿保留测试另计为 160 项。
* 公开 CI 记录：历史公开代码/文档基线 `bd83d34`，公开 CI run `50087291693` 为
  **13/13 全部成功**；此前 run `50075497044`（基线 `4bc7240`）与 `50071404176`
  （基线 `2342551`）均为 **13/13 全部成功**，历史 `50066592088` 的
  `driver_pacing_window` 与更早 `driver_frame` 均已解决，该 run 的 Linux desktop GUI
  E2E 通过（`PASS: desktop_gui_e2e first-frame RGB and wire trace assertions passed`），
  不改写已验收的客户端 #7 等通过项。`de6b63c` 的 run 因桌面 job 外部步骤卡住被取消，
  不宣称通过；后续 `bd83d34` run 全绿。`bd83d34` 含 live locator、host-network egress
  与安全矩阵/证据更新（含 doctor 配置影子修复与 tools 144 passed）。
  较新公开 CI：run `50096036906`（`37648b1`）与 `50097542676`（`7a4404d`）均为
  **13/13**；run `50100614277`（`84ff5ef`）为 **12/13**，唯一失败是 desktop GUI E2E
  `pacing_rate_exceeded`（Linux `TestOnlineTargetDrain` PASS，15002/15005 ms），已由
  `7574d3c` 的 noVNC pacing 修复解决，并由 run `50108850756`（`7574d3c`）**13/13 全部
  成功**验证；`14a9d5c` 的 run `50104012070` 为 **13/13**。`6092a8e` 的 run
  `50111738052` 因 desktop job 外部步骤卡住被取消，不宣称通过；其代码已包含在
  `1080dc4`，并由公开 CI run `50115584042` **13/13 全部成功**验证（含 G1-11 key
  预公告修复、`7574d3c` 的 noVNC pacing 修复代码以及真实 Xvfb/WebKitGTK 桌面 GUI E2E）。
  `e8430d4` 的 run `50119068907` 已完成 **13/13 全部成功**；`05e32e7` 的 run
  `50120661070` 与 `fab61c2` 的 run `50122989248` 均已 **13/13 全部成功**；
  `fab61c2` 的目标权威前置条件修复见
  [authority overlap evidence](authority-overlap-evidence.md)；`aaf19a2` run `50285940251` 为 **12/13**（唯一失败为 Linux desktop GUI E2E `pacing_rate_exceeded`，其余 12 job 成功；根因为测试到达抖动阈值过紧）；`a55e2b3` run `50288633860` 为 **13/13 全部成功**；`2117c8e` 桌面 GUI E2E validator 容忍抖动无独立 run id 记录（已被后续绿色运行替代）；`c67e78d` first-boot preflight `FB015`/`FB016` run `50291859652` 取消（本地 meshctl 全量及 `check_repo`/`check_contracts` 通过）；`6adaac2` run `50292067217` 取消，`e4e5675` run `50293399773` 与 `3199af7` run `50294325972` 取消，随后 Windows-latest CI `1cf9d67`/`b02005a` 已跑 store ACL/reparse/owner/workspace/final-path 测试（13/13 全部成功）；`db33b5a` run `50302083131` 取消；`854c37d` run `50305543620`、`2f4ca22` run `50307703396`、`d23d947` run `50353762287`、`c34ada3` run `50355956426`、`c4ccd4a` run `50360876457`、`7a99b90` run `50362963955`、`c2340fc` run `50370337461`、`de9e736` run `50380362030`（未签名 GHCR 镜像发布工作流，后续已在 [R14](r14-ghcr-cold-start-evidence.md) dispatch）、`359f54e` run `51262118351`、`release-images.yml` run `51266297476`（`359f54e02186`）与 `a1b7303` run `51273574828`（13/13，含 `TestRealHostGuard` 共享 Go 引擎 → 真实 host-agent RFB guard → `Xtigervnc 1.13.1` PASS 与 5 个真实 bug 修复；移动端模拟器真 host-guard trace 仍缺，`8.5b`/`G2-12`/`G3-05` 仍 PARTIAL）均 **success**（`ce79a32` run `50313103179`、`8ef0ad7` run `50369483259`、`4a655fc` run `51266375133`、`626b547` run `51269461662`、`36471ce` run `51270402279` 与 `be98caf` run `51272802303` 取消，`7170d84` run `50351396162` 失败且两处竞态已在 `d23d947` 修复）。
* 原生 systemd socket activation 与 Ubuntu Jammy nftables 1.0.2 firewall verifier
  聚焦补证（R6）：见
  [split systemd/nftables 1.0.2 verifier 证据](split-systemd-nft102-evidence.md)。
  证据为仓库外只读记录：clean `1080dc4` Git blobs 113/113（与 `e8430d4` 无 diff），
  Linux Go 1.24.5 编译原版 `egress-ctl` SHA-256
  `124befcdf3ee85911439de737d43a18a78dd724557752dc4c585958516a21b76`；非 root QEMU
  6.2.0 KVM Linux `6.8.0-149-generic` `-nic none`、仅 `lo`、无磁盘/宿主挂载；最小
  root 真实 PID1 systemd `249.11-0ubuntu3.23` 与 Ubuntu Jammy
  nftables/libnftables1 `1.0.2-1ubuntu3.1` 原生 `nftables.service`；使用仓库原版
  `ownmesh-firewall.socket`/`@.service` 与 README split drop-in、合成双栈地址/ID、
  `meshctl` builders 与 `_egress_firewall` 生成，未修改仓库。实跑结果：socket
  `root:21002` 0660 `Accept=yes`、`SO_PEERCRED` 1:0:0、namespace/两份原始配置摘要
  验证，`NAccepted` 0→19、journal 19 starts、4 次预期 exit 1（策略漂移 3、缺 split
  参数 1）；实际 `nft -s -n` listing SHA-256
  `f9254178c72838b5b2ef976f27ebf3f0ad112c1c463098099916e9cb271f0f2a` 与现行显式
  区间等价归一化通过；Python 3.12.11 + 7 direct pins `meshctl doctor --profile egress`
  `NET003` 7 ok rc0（冷启、socket start/restart、恢复规则/drop-in、`nftables.service`
  restart、计数）与 4 fail rc3（停 socket、客户端摘要漂移、多 1 条规则、缺 split
  参数）；Go `Require` UID 10002/10003 正 4 负 6；TCP loopback `21090`/`8002`
  实测 root 均通、UID 10002 均拒、UID 10003 仅 `21090` 通且拒绝均 drop+1；run1/guest1
  因 manager 日志导 console 无 journal starts 不计，run2 改日志采集+实例断言与包测试
  guest/VM exit 0；清理 `PRIVATE_RUN_REMOVED`/`RECHECK_ABSENT`；离线审计
  `python -I -B audit.py` 通过；`run2/boot.log` SHA-256
  `85901f53feebc81312fbe59025c22cbcc1d09a0d44830079f4f59aa856bc10da`，56 项
  `SHA256SUMS` 自身
  `edbd135363db94093b03020acb1ccf8096164f939c883a01472aafca03b5ad3e`。旧边界
  “root accept-loop 模拟 systemd socket activation / 默认 nftables 1.0.2 未重测”
  已在上述聚焦 verifier 范围被替代；完整两主机 clean split、Compose 排序、真实
  网络/服务/reboot、完整 systemd 全栈部署、split 公网 ACME、ACME 续期、DNS 冗余/
  独立故障域（单机公网 ACME DNS-01、公网 VPS 重启 fail-closed/persistent 与外部
  HY2 public TLS 已由 R13 记录）、split 公网 HY2、overlay
  SOCKS/UDP relay、split VPS 重启/boot ordering 与 digest-pinned 未签名 release/digest
  冷启动仍未覆盖（单机公网 HY2 验收已由 R11 记录；R12 另记录隔离 KVM 双 guest
  split active+firewall/reboot/outage bounded PASS，但非生产
  host-network/systemd、未测 split 外部 HY2/Caddy 共存与 outage 下全新注册，
  R12 §5 findings 1/2/4 已由 `d23d947`/`8ef0ad7` 修复、3 已由 `ed03975` 修复（split 实机复验待做）、6（`BOOT013`）已由 `d23d947`/`7a99b90` 文档化，finding 5 可选/未改），M0.5 仍 OPEN，M1 E1–E11 证据
  待维护者复核。最终
  CI 历史基线 `1080dc4`/`50115584042` 13/13 保留；`e8430d4` run `50119068907`
  已完成 **13/13**；`05e32e7` run `50120661070` 与 `fab61c2` run
  `50122989248` 均已完成 **13/13 全部成功**。
* R8 clean split 原版镜像证据：
  [m0.5-clean-split-original-images-evidence.md](m0.5-clean-split-original-images-evidence.md)。
  仓库外只读证据：clean `fab61c2` 源码，隔离 KVM `-nic none`、两套全新空 Docker
  29.1.3/Compose 5.8.1 引擎，经一次性 loopback registry 按 digest 拉取官方
  Headscale 0.27.0（amd64 `9e3d3057…1fe0`）与 R5 原版 Tailscale 1.88.4 overlay
  wrapper（manifest `1ea8638a…3834`，config `030ddf35…ce40`，10 层）；31 项
  `SHA256SUMS` 自身 `03912e9a…`。`run2` PASS：`meshctl bootstrap` 生成的
  split-control/split-egress Compose 与仓库逐字节一致（`f0a29e30…`/`a968a9a0…`）；
  first-boot Headscale healthy、UID 20002、API key 验证通过，随后 core-start 因缺少
  正式 control-plane/Caddy/egress 镜像停在 `FB010`；原版 containerboot 双节点
  Running、UID 20003、仅 `NET_ADMIN`、内部 CA TLS；egress join phase1
  `overlay_ready`；HMAC 篡改 `EGH037`、错地址 `EGJ020`；TSMP IPv4/IPv6；force-recreate
  后身份/IP 不变且无效 auth 文件未用；远端清理复查。`run1` 为夹具误设 Headscale
  0.27 CLI 空库 `nodes list -o json` 返回 `[]`（实际 `null`；产品走 HTTP API 返回空
  数组，不受影响），已隔离不计。**边界/R9：** 仓库此前无正式发布镜像流水线，
  `ci.yml` 只建测试镜像，三个 Dockerfile 基础镜像原为浮动 tag；`aaf19a2` 已固定
  python/caddy builder+caddy/golang/debian 官方 index digest，新增 control-plane
  `requirements.lock`（26 个 runtime 包精确版本 + PyPI SHA-256，按 bookworm/Python
  3.12 平台标签验证 26 个 wheel 哈希），Dockerfile 改用
  `pip install --no-cache-dir --require-hashes --no-deps -r requirements.lock`；
  `check_repo.py`/`check_contracts.py` 通过；`aaf19a2` run `50285940251` 为 **12/13**
  （唯一失败 Linux desktop GUI E2E `pacing_rate_exceeded`，其余 12 job 成功）；
  `a55e2b3` 使镜像输入可离线复现（6 个 Dockerfile syntax digest 固定、control/egress
  ARG 覆盖、仓库内固定 Caddy 模块构建替代 xcaddy；CI run `50288633860` **13/13
  全部成功**）；`c67e78d` 在 `_apply` 状态校验后、写入/Compose 前加入 first-boot preflight
  `FB015`/`FB016`（本地 meshctl 全量及 `check_repo`/`check_contracts` 通过，run `50291859652` 取消）。
  R9 已完成离线正式镜像构建与隔离 KVM/veth 完整 split first-boot PASS（见
  [R9 证据](r9-offline-images-firstboot-evidence.md)：四镜像按 digest 构建、真实
  `FB015`/`FB016` preflight 通过、`migrate` exit 0、control-plane UID 10001 与真实
  Caddy UID 20001 healthy、egress join phase1 `overlay_ready`；lock
  `status=isolated-r9-unsigned`、本地构建非 signed release；非生产
  host-network/systemd 验收、仅 phase-0 cold start、未合并 egress active/firewall
  proof（R12 后续记录隔离 KVM 双 guest split active+firewall/reboot/outage bounded
  PASS，仍非生产 host-network/systemd、未测 split 外部 HY2/Caddy 共存与 outage 下
  全新注册）；此前 Caddy xcaddy 预取/校验边界已被 `a55e2b3` 仓库内固定模块构建替代；
  preflight 已在 R9 显式前提通过，但 owned guest/systemd 完整首启仍缺（initramfs
  归一化不是代码豁免）；生产 host-network/systemd/Compose 顺序、split 公网 ACME、
  ACME 续期、DNS 冗余/独立故障域（单机公网 ACME DNS-01、公网 VPS 重启
  fail-closed/persistent 与外部 HY2 public TLS 已由 R13 记录）、
  split 公网 HY2、overlay SOCKS/UDP relay、split VPS 重启/boot ordering 与 digest-pinned
  未签名 release/digest 冷启动仍未覆盖（单机公网 HY2 已由 R11 记录，见下）。R10 记录真实 Windows suspend/
  resume run `suspend` PASS（用户手动 S0 Modern Standby，393.2 s 挂起间隙，跨租约
  截止关闭旧通道且恢复后 8 次 I/O 全部失败，新租约/新会话成功，离线重分析 8/8 PASS；
  见 [R10 真实证据](windows-suspend-r10-real-evidence.md)；G3-07 CLOSED，单台 Win11
  用户态 Modern Standby 边界；R10 selftest PASS 16/16 保留为非挂起对照，见
  [R10 selftest](windows-suspend-r10-selftest-evidence.md)）；#3b/#8.7 仍
  PARTIAL/BLOCKED（其余缺口保留）。#1a PARTIAL、#1b OPEN；G2-06/G2-07 保持
  PARTIAL/BLOCKED，M0.5 仍 OPEN，M1 E1–E11 证据待维护者复核。
* R11 单机公网 HY2 验收：
  [r11-public-hy2-evidence.md](r11-public-hy2-evidence.md)。公网云 VPS 上以固定 R9
  离线 digest 部署 single-host（lock `status=isolated-r9-unsigned-public-r11`，
  未签名公网验收变体、非 release）；**PASS（有边界与缺陷记录）**：真实设备经控制面
  UDS + Caddy HTTPS 订阅取得 HY2 凭据，两个外部公网 vantage 用真实凭据认证并经 VPS
  公网 IP 出站（control `POST /internal/v1/egress/auth` 200 与审计成对），错误口令/
  撤销后拒绝；外部 2019/8002/8003/8080/9090/9100/21080/21090/21091 timeout、80/443
  h1/h2 200、外部 admin/internal/hs Caddy 404；Caddy UID 20001 仅 TCP 80/443
  `protocols h1 h2`（无 UDP/2019），hysteria UID 10002 独占 `0.0.0.0:443/udp`；
  systemd `ownmesh-firewall.socket` + nft `table inet ownmesh_egress`；Caddy/
  egress-proxy 重启后复测通过。Hysteria v2.14.0 默认 masquerade 对外部 UDP 443
  HTTP/3 探测返回 Hysteria 自签证书下的 QUIC `404 page not found`（不是 Caddy）：
  按设计/G3-06 原文不违反，已作为设计层事实记录；严格“无 QUIC 应答”口径则不满足。
  边界：R11 本轮仅 internal CA、ACME 未验证（R13 后续记录单机公网 ACME DNS-01，
  见下）、镜像未签名/本地构建、R11 未做 VPS 重启/tmpfiles
  boot ordering（R13 后续记录公网 VPS 重启 #1 fail-closed/#2 persistent）、未从外部
  Tailscale/Headscale 客户端验证 join/DERP/STUN、通配 DNS
  导致 admin/internal 公网 A 记录未消除、公共数据面仅验证 HY2（overlay SOCKS/GOST
  未验证）、某一外部点 H3 由本地 Windows 外部点补充、仅 single-host 非 split；
  R11 缺陷 1/2/3/5 后由任务 F `c34ada3` 处理。**状态：** R11 完成 #6/#8.4/#8.6 与 G3-06 的外部
  公网 HY2/公网共存子项证据，但 #6/#8.4/#8.6 与 G3-06 主状态保持
  PARTIAL/BLOCKED（split 生产 host-network/systemd、overlay SOCKS、split 公网
  ACME、ACME 续期、DNS 冗余/独立故障域、split VPS 重启/boot ordering、签名 release 等仍 open）；G3-04 保持 PARTIAL/BLOCKED
  （R11 仅单主机 firewall 补证）；M0.5 OPEN，M1 待维护者复核。
* R12 隔离 KVM split 重启/故障验收：
  [r12-split-reboot-evidence.md](r12-split-reboot-evidence.md)。仓库外只读证据：
  隔离 KVM 双 guest（非 root QEMU、`-nic none`、L2 socket；control
  `192.0.2.1`、egress `192.0.2.2` + eth1 `198.51.100.2`；PID 1 systemd；每 guest
  持久化 8 GB ext4 盘），源码 `ce79a32d`；`RESULT.md` SHA-256 `ddd2d5b4…913b`
  （5,302 bytes）、`SHA256SUMS` `2cc72a45…4209`（2,080 bytes），24 项清单 +
  自哈希 = 25/25 文件身份，OCI tar 哈希见 `oci.sha256`。**PASS (bounded)**：
  egress join/registration active（node 2、`registered_at 1797613579`、HY2 pin
  `vmzxpqIi…` staged/active、nft `inet ownmesh_egress`、firewall socket active）；
  egress-only ~93 s、control-only ~93 s、双 guest +107 s reboot 后均 healthy、
  nodekey/IP/registered_at/pin 不变、nft 恢复、无新 join token 消耗；T1 停
  egress-ctl 后 control 40 s 内 degraded（`last_error=metrics_transport`）、重启
  后 40 s 内 active；T2 control-plane 停止并重启 egress-ctl 时后者保持
  persisted state 健康、无需重新注册，control 恢复后 registration active/health
  刷新；审计日志保持原始 8 条事件（adopt×2、join-token×3、register、tls-stage、
  verifier-reconciled），无 re-adoption/re-registration；`subscription_rev`
  4→6→10→12→13/14 来自 `services/traffic.py:_health` active↔degraded 转换
  （control reboot +4 为 boot-time collector flap = finding 5；语义未改）。
  R12 §5 findings 1/2/4 已由 `d23d947`/`8ef0ad7` 修复、3 已由 `ed03975` 修复（split 实机复验待做）、6（`BOOT013`）已由 `d23d947`/`7a99b90` 文档化（finding 5 可选/未改；实机复验待做；原文为 egress-ctl 不随新 join token 重启；split DNS/hosts
  快照未文档化；split drop-in 手工；boot 时 egress-ctl bind 崩溃循环；boot
  degraded flap；config 不得在 `/etc/ownmesh`/busybox `install -o` 限制）。边界：
  隔离 KVM 非生产硬件；私有 L2 无 NAT/互联网；仅 internal CA/无 ACME（单机公网
  ACME DNS-01 另由 R13 记录）；eth1
  外部 HY2 客户端未跑（公网 HY2 仅 R11 单机），split external HY2/SOCKS 路径
  open；硬断电仅偶然；T2 未走 pending→retry→active/outage 下全新注册；未覆盖
  生产 host-network/systemd、split Caddy h1 h2+公网 HY2 共存、split 外部
  HY2/full deny matrix、split overlay-only SOCKS/traffic/metrics。**状态：**
  #1b 保持 OPEN；#6/#8.4/#8.6 与 G3-04/G3-06、G2-06/G2-07 仍
  PARTIAL/BLOCKED；M0.5 仍 OPEN，M1 E1–E11 待维护者复核。
* R13 单机公网 ACME DNS-01 验收：
  [r13-public-acme-evidence.md](r13-public-acme-evidence.md)。仓库外只读证据：
  2026-12-18 UTC 单台公网 VPS，固定 R9 digest（control-plane `b8e1085b…f07e`、
  Caddy `44718e8c…5012`、egress-dataplane `caf27aec…5bf28`、Headscale
  `9e3d3057…1fe0`、overlay `1ea8638a…3834`；源码 `854c37d`/功能代码 `237fdcb`；
  R9 未签名本地镜像经一次性回环 registry，非 GHCR/signed release）。`RESULT.md`
  7,459 bytes，SHA-256
  `5631214c16b36979daa2b5ca3735a27495c76c7613cf0ed9350e3c0060321c87`；
  `SHA256SUMS` 2,059 bytes，SHA-256
  `f3554e50718d2244cc6630989321e4e78be8b56e207559cdb3b6d9633896b7eb`；22 项
  清单 `sha256sum -c` 全部 OK。**PASS (bounded)**：真实 Let's Encrypt production
  wildcard `*.om.maziteng.cn`（issuer YE1、serial
  `06A4EEE8B8898D7E333BCE10B747EFD50DAC`、notAfter 2027-03-18；staging+production，
  仅 wildcard 单订单、一次 production 签发）；同机 Knot DNS 3.3.4（TSIG 仅签名
  TXT 更新 `_acme-challenge`、递归 REFUSED、AXFR 失败、`admin`/`internal` 不发布）；
  默认系统信任公网 TLS/vhost、bootstrap/first-boot 4/4 core healthy、默认信任
  订阅 SPKI pin 匹配、外部 Linux hysteria 2.x 经公网 UDP 443（错误口令 404 且无
  SOCKS listener）、外部 TCP 仅 22/53/80/443 开放；公网 VPS 重启 #1
  fail-closed（`firewall: invalid verifier reply`、UDP 443 无监听、registration
  `degraded`）/#2 persistent（65 s、6/6 healthy、registration active、0 failed
  units、同一证书 serial、同 `registered_at`、审计 10 条；无 `flush ruleset`
  include + `nftables.service`）。**边界：** 仅 single-host；split profile +
  public ACME 未测；R9 未签名本地镜像经一次性回环 registry（非 GHCR/signed
  release）；一次签发/未测自动续期；DNS 与服务同机共享故障域、无 secondary NS；
  外部 HY2 客户端仅 Linux hysteria 2.x、未探 UDP 443 之外端口；部署仍运行；发现
  1–4 后续已由任务 H `7a99b90` 修复并由任务 I `8ef0ad7`/`c2340fc` 加固（实机复验待做），R11 缺陷 1/2/3/5 已由任务 F `c34ada3` 处理。
  **状态不变：** #1b OPEN；#6/#8.4/#8.6 与 G3-04/G3-06、G2-06/G2-07 仍
  PARTIAL/BLOCKED；G2-09 保持既有隔离单机 CLOSED scope；M0.5 OPEN，M1 E1–E11
  待维护者复核。

以下较早章节保留 `fa83d6a` 批次快照，最新结果以本节为准。

## Android

* 快照验收：137 项 JVM 测试通过、0 skipped，包含真实控制面 fixture；debug APK 构建通过。
  设备写入意图账本与测试已纳入，覆盖键格式/请求构造、Fresh 重试只触发一次、未知结果保留、
  终态释放、会话切换丢弃迟到响应与迟到的再次验证重试、重放不回显一次性 locator/bundle。
* full 构建链接 sing-box 1.14.3 libbox 与 remote-go JNI（arm64-v8a/x86_64，ELF 含
  `with_gvisor`，ZIP/ELF 16 KiB 对齐检查通过）。API 35 x86_64 模拟器离线 ART 覆盖 full、
  无原生库、真实 CommandServer 启停与无效描述符回滚；gVisor 下系统授权、TUN 建立及忘记 VPN
  后的撤销/描述符释放/服务销毁/接口消失均已观察，测试包与专用模拟器已清理。
* VPN 配置正文已移出 Binder，存入短期 Keystore 加密槽并绑定修订和一次性请求号，7 个入口
  检查调用 UID；跨进程密钥访问与进程死亡仍待设备验收。
* 双 ABI debug APK 为 150,472,103 字节；ARM64 R8 未签名 APK 为 67,882,151 字节，距 65 MiB
  上限余 275,289 字节、超过 50 MiB 目标，需最终签名后重测。真实入网、网络切换、功耗及
  16 KiB 内核仍待实机验证。

## HarmonyOS

[HarmonyOS](../../apps/harmony/README.md) 逻辑测试 34 项通过，项目检查 13 项通过，i18n
检查为 595 个逻辑字符串（2 个复数族、7 个文件最新）。未签名 HAP 构建有结果：默认 HAP
2,432,965 字节，不携带 `.so`，原生依赖不可用时保持关闭；独立验签包与配置检查包也仅为主机侧
未签名检查产物（见 README）。NAPI 调用、HUKS、VPN 生命周期、平台签名和真机联网尚未验证，
三个包均未在 HarmonyOS 设备或模拟器上运行。

## 桌面、主机和 Web

* [Rust 桌面](../../apps/desktop/README.md)：Windows 工作区 123 项通过、0 失败、1 项忽略
  （忽略的 Go 主机用例显式启用时通过）；TS 前端 13 项通过；生产 WebView 检查通过；修补版
  noVNC 18 项通过。CI `6623868` 的 13 个作业全部通过，含两条 Linux 桌面真实主机用例：真实
  Go host-agent 的 loopback SSH/SFTP/策略撤权/WebSocket RFB，以及独立 TigerVNC 显示经
  Go host-agent 的回环。实际 Tauri 安装后流程、原生选择对话框、真实 OS 密钥库、更新器与
  Windows 签名仍待验收；Linux TigerVNC 用例只覆盖 Go host-agent 显示路径。
* 原有 noVNC 窄补丁曾在握手完成前丢弃首帧请求；修复后校验了上游固定归档、补丁、生成树与
  分发包，浏览器逐像素测试覆盖了原先只用已连接对象无法发现的问题。
* [Web](../../apps/web/README.md)：152/152 项通过，包含通过 `OWNMESH_CONTROL_PYTHON` 启用的
  真实控制面 fixture；OpenAPI wire 检查以真实控制面 HTTP 样本验证 15 个请求体、29 个响应、
  5 个重放和 5 个负例类型检查，并覆盖 48 个 OpenAPI 操作。36 张视觉检查截图无页面错误、
  无横向溢出；首屏 JS 108.38 KiB gzip（预算 110 KiB）。完整浏览器/Caddy/TLS 与安装环境
  端到端 UI 回归仍待完成。
* 端点 guards 的隔离内核版本、CI 证据与未验证边界记录在
  [release readiness](release-readiness-m0.5.md)，本页不重复列相同快照。

## 设备写入重试边界

* 服务端在 `POST /api/v1/devices`、`POST /api/v1/devices/{device}/actions` 和
  `DELETE /api/v1/devices/{device}` 要求恰好一个 `Idempotency-Key`（8–128 个 URL 安全字符）。
  回执按调用方来源管理设备的范围保存，可跨登录刷新，不转到另一来源设备；保留期由
  `retention.idempotency_hours` 配置（默认 24 小时，范围 1–168，配置实际生效）。
* 同一键重试必须保持方法、解码后的路径、`If-Match` 与规范化 JSON 正文一致，才能带
  `Idempotent-Replayed: true` 取得原结果；正文改变或外部签发结果不确定返回
  `409 idempotency_conflict`，并发请求返回 `409 idempotency_in_progress`。外部 I/O 期间
  崩溃遗留的陈旧 `pending` 预留在保留期内返回 `409 idempotency_conflict`，不会自动重新签发；
  到期后该键不再有重放保护。重试仍需通过认证、CSRF 与适用的 Fresh 校验。
* `enroll` 与 `rotate-token` 的一次性引导包/令牌绝不写入幂等回执；重放返回
  `{ok, device, replay_secret_omitted: true}`（或由 `Idempotent-Replayed` 标识），客户端不得
  展示或复用旧的一次性内容。若原响应丢失，需先核对设备状态，再用新键显式请求替换，旧引导包
  会被取代。
* 客户端只在内存保存未决键，作用域为已认证会话/设备身份、操作、目标和已确认请求字段。同一
  已确认意图在重试时复用同一键；修改草稿或字段会产生新的意图键，不会清空其他已保存键。各端
  关闭、退登与清理行为不同：
  - Web 按当前对话框作用域、目标和请求内容标识意图；关闭对话框/离开页面、切换目标、切换
    账号或退出登录会清空该作用域未决键并丢弃迟到响应；成功、终态 4xx、重放或已验证的本地
    写失败释放该意图键，仍不确定的原生交付结果保留键。
  - 桌面共用 Web 渲染层生命周期；Rust 仅校验并转发精确键、保留 `Idempotent-Replayed`
    标记，不保存键也不自行重试 HTTP；`enroll`/`rotate-token` 重放会删除预留输出并只返回
    `replayed` 状态，下一次显式操作才使用新键请求替换。
  - HarmonyOS 按当前认证会话/设备身份、目标、操作与规范化请求体保存键；重试复用同一键，
    成功、终态 4xx 或重放只移除该意图；会话/设备身份切换、退出登录、401 过期或 Preview
    切换清空全部未决意图；关闭/重开面板或切换目标只使进行中的尝试失效，不清空全部已保存键。
  - Android 以会话作用域账本按操作、目标、动作与字段保存键；重试复用同一键，成功、终态 4xx
    或重放只释放该条目；重新登录、401 过期、退出登录或忘记本地数据会清空全部键并作废旧句柄；
    关闭确认对话框不会清空全部键，旧会话的迟到响应被丢弃。
* [Linux 集成复验 4](linux-integration-report-4.md) 在当前隔离真实 Caddy、双 TUN 和
  Headscale 环境验证了创建同键重放与异请求冲突、`enroll` 后同键仅返回非秘密回执、DELETE
  重放返回原响应并恢复创建前活动设备列表；同一轮启用 `OWNMESH_SMOKE_RESTORE=1` 的加密恢复
  也通过。真实控制面 fixture 覆盖 Web/Android 客户端 HTTP 路径，更多补测仍在加入；移动端
  RFB decoder/JNI/NAPI/fixture+emulator 证据已记录（8.5b 保持 PARTIAL，真实 host-guard
  trace 与真实设备验收仍需完成）。
