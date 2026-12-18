# R7 host-key window, dual-sign and migration evidence

**Scope and status:** this is repository-external, read-only host-side evidence for
the seven-day host-policy/password-ticket pre-announcement, dual-sign overlap,
retirement, failure handling and legacy migration behavior required by design 02
§7.5 and G1-11. The clean inputs are `e8430d4` (the input files have no diff
against `05e32e7`). This run exercises the issuer-side enforcement fixed in
`6092a8e` end to end from the host side, so the seven-day pre-announcement and
retirement dual-sign rules now have both issuer-side automated tests and
post-fix host-side evidence. It does not close full G3-03 or #3: the window is
advanced by logical time, not by a real seven-day wait. #8.3 focused restart
remains CLOSED, full G3-03 and #3 remain PARTIAL, M0.5 remains OPEN, and M1
E1–E11 evidence still awaits maintainer review.

The target-authority preconditions fixed later in `fab61c2` are recorded in
[authority overlap evidence](authority-overlap-evidence.md), together with the
clean external re-verification on clean `fab61c2` (passed with real
`7574d3c`→`05e32e7`→`fab61c2` migration evidence). The R7 inputs predate that fix
and are not that re-verification. The design 02
announcement-array wording has been unified in both languages: announced
`pending` keys (pre-announced, no status field, never signers) plus `active` and
`retiring` keys are announced; `pending` activates only after at least 7 days and
at least 2 host poll intervals; `retired` keys leave the announced arrays and
signing set. The specific rotation rule in §7.5 (English source line 821) governs.

## Inputs and recorded artifacts

- Clean `e8430d4` inputs (no diff against `05e32e7`).
- Full Windows `host-agent.exe` built with Linux Go 1.24.5, SHA-256
  `e81b0e9c7f079797388456affaf74a00f981484e4ce706b4aa1151ec5ddd8328`.
- `windows2/exercise.py.log` SHA-256
  `a205ac08ff2d2ad3e22acd618cf8c389cfdf5b54391e3fc119c615e7acbd5184`.
- 26-entry `SHA256SUMS` self-digest
  `a0ca7f44deffec031d7fee2b2aaa8f123f7ced715dd718671b4eb761663fac2c`.
- Offline audit passed; cleanup completed; no secret material remains.
- Environment: fake Headscale, real FastAPI/SQLite, Ed25519 inventory/host-policy
  signatures and P-256 proofs, with temporary host state and SFTP fixtures.

## Host-policy and password-ticket observations

- **Two-database logical-boundary runs:** at 0, 60 and 604,799 s, `pending` keys
  for both purposes appear together in the host-policy, inventory, discovery,
  signed-enroll and same-target reauth announcement arrays; those envelopes are
  signed only by K0, and the pending keys never sign. Both timed stages reject
  at 0 s and 604,799 s and accept at 604,800 s: activation of a pending key and
  retirement of a retiring key.
- **Windows processes and corrupt state:** all 9 service processes denied SSH
  before the first policy; 2 separate corrupted-state cases refused to start.
- **Online host at the end of pre-announcement:** the host learned both K1 kinds
  (host-policy and password-ticket) at the final second of pre-announcement;
  after activation and restart both K0 and K1 authentication paths succeeded.
- **K0-only host returning at the end of dual-sign:** at the final second of the
  dual-sign overlap it learned the new keys; at retirement +1 s a restart with
  only K1 verified both key tombstones.
- **Missed window / configuration-only change:** both were rejected and the
  persisted state bytes were unchanged.
- **Real SSH/SFTP and tickets:** 5 real SFTP readbacks succeeded, 17 nonces were
  consumed, 3/3 SSH host identifiers stayed stable, and real Go tickets passed
  signature verification.
- **Returning-host inventory behavior:** inventory revisions advanced
  2→4→6→8 with sequences 1..4 while `policy_rev=2` stayed unchanged; an old
  ETag received 200 and the new ETag received 304.
- **Isolated run not counted:** `windows1` aborted because a device action
  changed only policy while the harness mistakenly expected an inventory 200;
  it is isolated and contributes no result.

## Legacy schema migration (clean 7574d3c)

The clean `7574d3c` old-version migration upgraded two databases from
`0002_traffic` to `0003_host_key_overlap`:

- `migration1/upgrade.py.log` SHA-256
  `b0df47eaf0830834641c51328407159612066f5910e4aef7e3b5c379a7acb493`.
- Four legacy rows took their clocks from migration time; early rejection at 12
  and boundary acceptance at 4 were observed.
- Inventory advanced revision 4→5 and sequence 1→2; an old unexpired ETag
  received 200 and the new ETag received 304. The no-backfill control kept its
  revision unchanged and returned 304.
- CLI matrix log `9d4c920a…` passed 21/21. Cleanup completed with no secret
  material left.

## Boundaries and status

- Logical time advancement is not a real seven-day wait.
- Not proven: full system reboot, Windows ACL enforcement, in-place installer
  re-registration or real password change. Windows pin-store restricted-DACL/
  write-through code and tests landed in `6adaac2`; Windows-latest CI `1cf9d67`/
  `b02005a` ran store ACL/reparse/owner/workspace/final-path tests (13/13 all
  jobs successful). Real Windows suspend is separately recorded PASS in
  [R10 real evidence](windows-suspend-r10-real-evidence.md), closing G3-07 within
  the single-Windows-11 user-mode Modern Standby boundary (this R7 evidence does
  not cover suspend). KVM clock-skew ±1s follow-up evidence for the seven-day
  window is pending/in progress and not recorded; real 30/180-day waits and
  old-key destruction remain open.
- `retire_host_key` updates DB state only; operators must still destroy the old
  `secrets/signing/<purpose>-<kid>.key` private-key file.
- `meshctl keys rotate` still does not modify `control.db`.
- Full G3-03 and #3 remain PARTIAL; M0.5 remains OPEN; M1 E1–E11 evidence awaits
  maintainer review.

## CI facts

- `e8430d4` run `50119068907` completed **13/13 all jobs successful**.
- `05e32e7` run `50120661070` completed **13/13 all jobs successful**.
- `fab61c2` run `50122989248` completed **13/13 all jobs successful**.
- Historical `1080dc4` run `50115584042` and `7574d3c` run `50108850756` remain
  **13/13** and are preserved; `14a9d5c` run `50104012070` is **13/13**.
- `6092a8e` run `50111738052` was cancelled and is not claimed; `de6b63c` run is
  also cancelled and not claimed. Current CI: `aaf19a2` run `50285940251` is **12/13** (sole failure: Linux desktop GUI E2E `pacing_rate_exceeded`; 12 other jobs successful; the flake root cause is an overly tight test arrival-jitter threshold); `a55e2b3` run `50288633860` completed **13/13 all jobs successful**; `2117c8e` desktop GUI E2E validator tolerance CI is not judged; `c67e78d` first-boot preflight `FB015`/`FB016` local meshctl full tests and `check_repo`/`check_contracts` passed, CI not judged; `6adaac2` Windows pin-store restricted DACL/write-through code/tests landed; later Windows-latest CI `1cf9d67`/`b02005a` ran store ACL/reparse/owner/workspace/final-path tests (13/13 all jobs successful).

## 简短中文索引

- **范围与状态：** 仓库外只读 R7 主机侧实测；输入 clean `e8430d4`（输入与 `05e32e7`
  无 diff）；Linux Go 1.24.5 完整 Windows `host-agent.exe` SHA-256
  `e81b0e9c…d8328`；`windows2/exercise.py.log` SHA-256 `a205ac08…d5184`；26 项
  `SHA256SUMS` 自身 `a0ca7f44…2c`；离线 audit 通过，清理完成且无私密材料。
  该实测覆盖 `6092a8e` 签发端修复后的主机侧行为；完整 G3-03 与 #3 仍 PARTIAL，
  #8.3 聚焦重启保持 CLOSED，M0.5 仍 OPEN，M1 E1–E11 待维护者复核。
- **逻辑边界与 host 行为：** 两库逻辑边界中，pending 0/60/604799 两用途同时出现在
  host-policy/inventory/discovery/signed enroll 与同 target reauth 公告数组（仅 K0
  签名、pending 永不签名）；两阶段各 0、604799 拒绝、604800 接受。Windows 9 个服务
  进程均在首次策略前拒绝 SSH，另有 2 处损坏状态拒绝启动。在线主机在预告末秒学到
  两类 K1，激活重启后 K0+K1 均认证；仅 K0 回归主机在双签末秒学到新键，退役 +1 s
  重启后只 K1 验证两墓碑；错过者/仅改配置均拒绝且持久字节不变。5 次真实 SFTP
  读回、17 个 nonce、3/3 SSH 标识稳定、Go 真实票据验签；返回场景 inventory rev
  2→4→6→8、seq 1..4、`policy_rev=2` 不变、旧 ETag 200→新 304。`windows1` 因设备
  动作只变 policy、误以为 inventory 该 200 而中止，已隔离不计。
- **旧版迁移（clean `7574d3c`）：** `0002→0003` 两库迁移；`migration1/upgrade.py.log`
  SHA-256 `b0df47ea…b493`；4 旧行按迁移时刻起算，早拒 12、边界 4，inventory rev
  4→5、seq 1→2，旧未过期 ETag 200→304，无回填对照 rev 不变 304；CLI 矩阵日志
  `9d4c920a…` 21/21；清理完成。
- **设计文字：** 英文与中文设计 02 的公告数组表述已统一为 announced pending（无
  status、永不签名）+ active + retiring；pending 仅在满 7 天且 ≥2 host poll
  intervals 后激活；retired 移出公告与签名者，以 §7.5 特定轮换规则（英文源码
  line 821）为准。
- **边界：** 逻辑时间推进非真实等待 7 天；KVM 拨钟 ±1s 证据待/进行中（未记录）；Windows pin-store DACL/write-through 代码已在 `6adaac2` 落地，Windows-latest CI `1cf9d67`/`b02005a` 已跑 store ACL/reparse/owner/workspace/final-path 测试（13/13 全部成功）；本 R7 证据不覆盖真实挂起（真实 Windows 挂起已由 R10 另行记录 PASS 并关闭 G3-07，见 [R10 真实证据](windows-suspend-r10-real-evidence.md)，单台 Win11 用户态 Modern Standby 边界）；未证明系统重启/Windows ACL/原地安装/
  改密码；`retire_host_key` 不删除旧私钥文件（需运维销毁）；`meshctl keys rotate`
  不改 `control.db`。
- **CI：** `e8430d4` run `50119068907` 已完成 **13/13**；`05e32e7` run
  `50120661070` 与 `fab61c2` run `50122989248` 均已完成 **13/13 全部成功**；
  保留 `1080dc4`/`50115584042`、`7574d3c`/`50108850756`、`14a9d5c`/
  `50104012070` 13/13 与 `6092a8e`/`50111738052` 取消不宣称等历史事实。
