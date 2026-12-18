# G3-03 host-key rotation overlap window evidence

**Scope and status:** this record supplements the
[host rotation process/OS restart evidence](g3-03-reboot-evidence.md) with the
logical-time window host-side acceptance run and the issuer-side seven-day
pre-announcement/retirement-overlap fix required by design 02 §7.5 and G1-11.
The accepted pre-fix host-side run is repository-external read-only evidence produced on
a clean `14a9d5c71831d3f84453cea0afdf2f596e2839f5` independent copy; the
acceptance exposed an issuer-side design gap that is fixed in pushed
`6092a8ec40578a0bfaed8d24b1899abd8f29edcf`. A post-fix host-side run on clean
`e8430d4` inputs (no diff against `05e32e7`) with dual-sign, retirement and
legacy-migration evidence is recorded in
[host-key window R7 evidence](host-key-window-r7-evidence.md); it still advances
logical time rather than waiting seven real days. The `6092a8e` CI run
`50111738052` was cancelled because a desktop job external step was stuck and is
not claimed as passing; its code is included in `1080dc4`, whose public CI run
`50115584042` completed **13/13 all jobs successful** (including the seven-day
host-key pre-announcement/overlap fix and the desktop GUI E2E). Later CI facts:
`e8430d4` run `50119068907`, `05e32e7` run `50120661070` and `fab61c2` run
`50122989248` all completed **13/13 all jobs successful**. M0.5 remains
OPEN; the focused #8.3 restart case remains CLOSED and full G3-03 remains PARTIAL;
#3 remains PARTIAL. The target-authority precondition fix in `fab61c2` is recorded
in [authority overlap evidence](authority-overlap-evidence.md); its clean external
re-verification on clean `fab61c2` has passed (6 scenarios / 11 expected rejections
with unchanged full-table snapshots, 14 allowed transitions with `inventory_rev`
+1 and `policy_rev` unchanged, and the real `7574d3c`→`05e32e7`→`fab61c2`
`0003`→`0004` migration chain including `inventory_rev` 4→5 and old ETag
200→new ETag 304). Real 30-day/180-day elapsed waits and old authority private-key
destruction remain open boundaries; full G3-03/#3 stay PARTIAL.
The clean `14a9d5c` CI run `50104012070` completed **13/13**; the noVNC pacing
fix commit `7574d3c` CI run `50108850756` also completed **13/13**.

## Logical-time window acceptance (clean 14a9d5c independent copy)

The acceptance used a clean `14a9d5c` independent copy with the real control
plane Ed25519 dual-signature and P-256 proof flow, fake Headscale, and temporary
database/SFTP fixtures. Three fixed runs produced identical results (3/3).

Observed results:

- **Overlap learning and post-retirement restart:** after activation, at
  +604799 s an old host verified the dual-signed response with its pinned K0 and
  learned K1; manual retirement followed at +604800 s; at +604801 s a restart
  using only read-only K1 pins verified the signature successfully.
- **Missed window / stale installation pin:** a K0-persisted host whose
  installation configuration was changed to K1 only (missed the announcement
  window) returned `no_pinned_signature`, left persisted status bytes unchanged
  and rejected SSH.
- **Reauth bundle:** a real `rotate-token` same-target reauth bundle verified
  with consistent signature/fingerprint; a tampered bundle was rejected; a new
  state directory extracted the pins and then succeeded with K1.
- **Go persisted state and processes:** real tickets exercised dual-signed and
  post-retirement single-signed acceptance, the old key returned
  `key_key_not_eligible`, and a challenge mismatch was rejected. Go and Windows
  process tests passed.

Record digests available for this repository-external, read-only evidence:
`verification.log` `5954adbe…`, `build.log` `dfbe8733…`, manifest
`d6e67c26…`, and `host-agent.exe` SHA-256 `35a66425…`. No repository-external
paths are recorded here.

**Boundaries:** this is repository-external read-only evidence, not an installer
in-place re-registration. The run did not wait seven real days, and does not
prove Windows ACL enforcement or a real password change; real Windows suspend is
separately recorded PASS in [R10 real evidence](windows-suspend-r10-real-evidence.md)
(G3-07 CLOSED within the single-Windows-11 user-mode Modern Standby boundary;
this logical-time run does not cover suspend). The pre-fix `14a9d5c` window run discovered the issuer-side gap; the
post-fix R7 run on clean `e8430d4` now exercises the issuer-side seven-day
enforcement from the host side within the same logical-time boundary, while the
issuer-side automated tests in `6092a8e` remain. A real seven-day elapsed wait is
still not done. KVM clock-skew ±1s follow-up evidence is pending/in progress and not
  recorded; Windows pin-store DACL/write-through code landed in `6adaac2` and
  Windows-latest CI `1cf9d67`/`b02005a` ran store ACL/reparse/owner/workspace/
  final-path tests (13/13 all jobs successful). Later public CI: `aaf19a2` run `50285940251` is **12/13** (sole failure: Linux desktop GUI E2E `pacing_rate_exceeded`; 12 other jobs successful; the flake root cause is an overly tight test arrival-jitter threshold); `a55e2b3` run `50288633860` completed **13/13 all jobs successful**; `2117c8e` desktop GUI E2E validator tolerance CI is not judged; `c67e78d` first-boot preflight `FB015`/`FB016` local meshctl full tests and `check_repo`/`check_contracts` passed, CI not judged; `6adaac2` Windows pin-store restricted DACL/write-through code/tests landed; later Windows-latest CI `1cf9d67`/`b02005a` ran store ACL/reparse/owner/workspace/final-path tests (13/13 all jobs successful).

## Issuer-side gap found and fixed in 6092a8e

Design 02 §7.5 and G1-11 require a new pending host-policy/password-ticket key
to be announced for at least seven days and at least two host poll intervals
before activation, and a retiring key to remain in the overlap for at least
seven days. The old implementation:

- announced only active/retiring host-policy and password-ticket key objects;
- allowed immediate activation or retirement without an explicit announcement
  or overlap clock; and
- allowed `meshctl keys rotate` to accept very short overlaps (including 1 s)
  for host-policy/password-ticket.

Pushed `6092a8e` fixes the issuer side:

- `services/control-plane/app/services/keys.py`, `app/db/schema.py` and
  migration `0003_host_key_overlap.py`:
  - `host_policy_key_objects` and `password_ticket_key_objects` return pending,
    active and retiring canonical key objects (no signer-status field; pending
    keys never sign) for host-policy, inventory, enroll and reauth bundles.
  - `add_host_key` records `pending_announced_at=now` and bumps `inventory_rev`
    (never `policy_rev`).
  - `activate_host_key` requires `pending` and
    `now - pending_announced_at >= 7 days`; the previous active key becomes
    `retiring` with `retiring_since=now`.
  - `retire_host_key` requires `retiring` and `now - retiring_since >= 7 days`;
    pending and retired states are irreversible, and retired keys are removed
    from announcement and signing.
  - The migration conservatively backfills legacy pending/retiring rows at
    migration time (never from `created_at`), bumps `inventory_rev` when rows
    are backfilled, and requires upgraded legacy rows to wait a full seven days.
- `tools/meshctl/meshctl/keys.py`: `rotate_key` rejects overlaps below 7 days
  for host-policy/password-ticket and below 30 days for target-authority with
  `KEY202` exit code 2, covering underscore aliases and both apply and
  plan-only modes with zero side effects. Plan text clarifies that
  `overlap_until` is only a file-rotation reference time while DB
  `pending_announced_at`/`retiring_since` are authoritative.
- `tools/meshctl/meshctl/backup.py` maps revision 3 to
  `0003_host_key_overlap`; references to the old head `0002_traffic` were
  synchronized to `0003_host_key_overlap` (smoke_restore, split restore tests,
  READMEs, test_session_activity, etc.; historical migration tests keep the old
  revisions intentionally).

Verification for `6092a8e` (before this review update): control-plane Ruff and
full pytest passed (2 skipped); meshctl pytest passed; tools pytest **152
passed**; `tools/check_repo.py` reported **23477 checks OK**;
`tools/check_contracts.py` reported **5972 checks OK**;
`tools/vectors/build_vectors.py --check` was up to date (contracts/vectors
unchanged). After adding this review record, the final run reported
`check_repo` **23485 checks OK** and `check_contracts` **5972 checks OK**.
These counts are point-in-time verification records. The `6092a8e` CI run
`50111738052` was cancelled because a desktop job external step was stuck and
is not claimed as passing; its code is included in `1080dc4`, whose public CI
run `50115584042` completed **13/13 all jobs successful**.

## Remaining boundaries and status

- The control-plane private signing area is read-only to the service;
  `retire_host_key` updates DB state only and does not delete
  `secrets/signing/<purpose>-<kid>.key`. Operators must destroy the old
  private-key file after retirement.
- `meshctl keys rotate` still only manages files/manifest/plan and does not
  modify `control.db`.
- The pre-fix logical-time window acceptance ran on `14a9d5c`; the post-fix R7 host-side
  run on clean `e8430d4` covers the seven-day pre-announcement/dual-sign/
  retirement and `0002`→`0003` migration within logical-time boundaries. A real
  elapsed seven-day wait is still not done.
- Not proven: a real seven-day elapsed wait, installer in-place
  re-registration, Windows ACL/durability or a real password change; real Windows
  suspend is separately recorded PASS in
  [R10 real evidence](windows-suspend-r10-real-evidence.md) (G3-07 CLOSED within
  the single-Windows-11 user-mode Modern Standby boundary; this logical-time run
  does not cover suspend).
- #8.3 focused restart remains CLOSED; full G3-03 remains PARTIAL. For #3, the
  seven-day overlap old-key-learning clause now has combined host-side
  logical-time window evidence and issuer-side automated enforcement tests, but the
  remaining boundaries above keep #3 PARTIAL. M0.5 remains OPEN.

## 简短中文索引

- **状态：** M0.5 保持 OPEN；#8.3 聚焦重启保持 CLOSED，完整 G3-03 与 #3 保持
PARTIAL；G1-11 签发端设计缺口已在 `6092a8e` 修复，修复前逻辑时间窗口验收在 clean
  `14a9d5c` 独立副本上完成；修复后主机侧 R7 实测在 clean `e8430d4` 输入上记录
  （[host-key window R7 evidence](host-key-window-r7-evidence.md)），覆盖预公告/双签/
  退役与旧版迁移，但仍以逻辑时间推进而非真实等待 7 天；`6092a8e` 的 run `50111738052`
  因 desktop job 外部步骤卡住被取消，不宣称通过；其代码已包含在 `1080dc4`，公开 CI
  run `50115584042` 为 **13/13 全部成功**验证；`e8430d4` run `50119068907` 为
  **13/13**，`05e32e7` run `50120661070` 与 `fab61c2` run `50122989248` 均已完成
  **13/13 全部成功**。目标权威前置条件修复见
  [authority overlap evidence](authority-overlap-evidence.md)，其 clean `fab61c2` 外部复验
  已通过（6 场景 11 次预期拒绝且全表快照前后不变、14 次允许操作 `inventory_rev`
  恰 +1/`policy_rev` 不变、真实 `7574d3c→05e32e7→fab61c2` 的 `0003→0004` 迁移链
  通过且 `inventory_rev` 4→5、旧 ETag 200→新 304）；真实 30/180 天等待与旧私钥
  运维销毁仍是开放边界，完整 G3-03/#3 保持 PARTIAL。
- **逻辑时间窗口验收（clean `14a9d5c`）：** 仓库外只读证据；真实控制面 Ed25519 双签 +
  P-256 证明、fake Headscale、临时 DB/SFTP；3/3 固定结果一致。激活后 +604799 s
  旧主机用 K0 验双签并学习 K1；+604800 s 人工退役；+604801 s 重启用只读 K1 验签
  成功。错过窗口/仅改安装配置 K1 的 K0 持久主机 `no_pinned_signature`、状态字节不变、
  SSH 拒绝。真实 `rotate-token` 同 target reauth bundle 验签/指纹一致、变造被拒、
  新状态目录提取 pins 后 K1 成功；Go 落盘状态真实 ticket 双签/退役单签/旧
  `key_key_not_eligible`/挑战不符；Go+Windows 进程测试通过。摘要：verification.log
  `5954adbe…`、build.log `dfbe8733…`、清单 `d6e67c26…`、`host-agent.exe` SHA-256
  `35a66425…`。修复后 R7 主机侧证据：输入 clean `e8430d4`（与 `05e32e7` 无 diff），
  `host-agent.exe` SHA-256 `e81b0e9c…d8328`、`windows2/exercise.py.log`
  `a205ac08…d5184`、26 项 SHA256SUMS 自身 `a0ca7f44…2c`、离线 audit 通过；clean
  `7574d3c` `0002→0003` 两库迁移记录 `migration1/upgrade.py.log`
  `b0df47ea…b493` 与 CLI 矩阵 `9d4c920a…` 21/21。
  边界：非安装器就地重新注册、非真实 7 天等待、KVM 拨钟 ±1s 证据待/进行中（未记录）、
  Windows pin-store DACL/write-through 代码已在 `6adaac2` 落地，Windows-latest CI
  `1cf9d67`/`b02005a` 已跑 store ACL/reparse/owner/workspace/final-path 测试（13/13
  全部成功）、未证明 Windows ACL/真实密码修改；本逻辑时间证据不覆盖真实挂起（真实
  Windows 挂起已由 R10 另行记录 PASS 并关闭 G3-07，见
  [R10 真实证据](windows-suspend-r10-real-evidence.md)，单台 Win11 用户态 Modern
  Standby 边界）。
- **签发端缺口与修复（`6092a8e`）：** 设计 02 §7.5/G1-11 要求 pending 先公告 ≥7 天且
  ≥2 host poll intervals、retiring 重叠 ≥7 天；旧实现只公告 active/retiring、可立即
  激活/立即退役、meshctl 可设 1s overlap。修复：`host_policy_key_objects`/
  `password_ticket_key_objects` 返回 pending+active+retiring canonical key objects
  （无 status；pending 永不签名），用于 host-policy/inventory/enroll/reauth bundles；
  `add_host_key` 记 `pending_announced_at=now` 并 bump `inventory_rev`（不 bump
  `policy_rev`）；`activate_host_key` 要求 pending 且
  `now-pending_announced_at>=7d`，旧 active 变 retiring 并记 `retiring_since=now`；
  `retire_host_key` 要求 retiring 且 `now-retiring_since>=7d`，pending/retired
  不可逆，retired 从公告和签名者移除；迁移 `0003_host_key_overlap` 对旧 pending/
  retiring 行按迁移时刻保守回填（绝不用 `created_at`），有回填时 bump `inventory_rev`，
  升级后需重新等满 7 天。`meshctl.keys.rotate_key` 对 host-policy/password-ticket
  拒绝 <7d、target-authority 拒绝 <30d（KEY202 exit 2，覆盖下划线别名、
  apply/plan-only，零副作用）；plan 声明 `overlap_until` 仅为文件轮换参考，
  DB `pending_announced_at/retiring_since` 权威；`meshctl/backup.py` 加 revision 3
  映射；旧 head `0002_traffic` 引用同步为 `0003_host_key_overlap`（历史迁移测试保留
  旧 revision）。
- **验证：** control-plane ruff+pytest 全过（2 skipped）、meshctl pytest 全过、tools
  pytest **152 passed**、`check_repo.py` 23477 checks OK（最终文档更新后复跑为 23485
  checks OK）、`check_contracts.py` 5972 checks OK、
  `tools/vectors/build_vectors.py --check` up to date（contracts/vectors 未变）。
- **剩余边界：** 控制面私有签名区只读 root；`retire_host_key` 只做 DB 状态，不删除
  `secrets/signing/<purpose>-<kid>.key`，退役后仍需运维销毁旧私钥文件；
  `meshctl keys rotate` 只做文件/manifest/plan，不改 control.db；修复前窗口验收在
  `14a9d5c` 上完成，签发端新强制由自动化测试覆盖，修复后主机侧 R7 实测在 clean
  `e8430d4` 上记录了预公告/双签/退役与旧版迁移（逻辑时间边界），非真实 7 天等待；
  #3 7 天重叠条款结合主机侧修复前/后证据与签发端测试，但真实 7 天等待、Windows ACL/
  suspend 等仍未证明，故保持 PARTIAL。
