# Target-authority overlap and retirement evidence

**Scope and status:** this record covers the R7 counterproof of issuer-side
target-authority transition defects, the fix in `fab61c2`, and the clean
external authority re-verification on clean `fab61c2` (repository-external
read-only evidence). The R7 counterproof logs are not PASS evidence for the
defective behavior; they are the reproduction that motivated the fix. Local
automated verification of `fab61c2` passed. The clean external re-verification
passed with no product failure found: six scenarios produced 11 expected
rejections (exit 2, full-table DB snapshots unchanged before/after) and 14
allowed transitions advanced `inventory_rev` by exactly one while leaving
`policy_rev` unchanged; the real `7574d3c`→`05e32e7`→`fab61c2` migration chain
also passed. Real 30-day/180-day wall-clock waits were not performed and old
private-key files still require operator destruction. Full G3-03 and #3 remain
PARTIAL, #8.3 focused restart remains CLOSED, M0.5 remains OPEN and M1 E1–E11
evidence awaits maintainer review.

## Counterproof on the pre-fix code

The R7 counterproof confirmed six failure scenarios in the target-authority
lifecycle. `authority1/authority.py.log` SHA-256
`44b96459c35e0e209b660cec1acacb34f8a2f6be3b62bbfbfa42c23dd04dd600` records
these runs and is not counted as PASS:

1. With less than 60 s of overlap and an active K0 target certificate valid for
   more than 100 days, moving a retiring K0 to `verify_only` exited 0 and advanced
   inventory revision 4→5.
2. Inventory then carried only K1 signatures, so a K0-only client failed with
   `no_pre_existing_eligible_signer`.
3. Moving that key on to `retired` (revision 5→6) made a client that had already
   learned K1 fail with `certificate_invalid` / `certificate_unknown_signer`.
4. A direct `retiring`→`retired` transition exited 0.
5. At 2,591,999 s (one second below 30 days), even after certificate reissue, the
   transition still exited 0; the lower bound was not enforced.
6. At 2,592,000 s without reissuing the old certificate, `verify_only` was still
   allowed.
7. Separately, an `active` K1 → `verify_only` transition was already rejected.
8. The `meshctl` file rotation path already enforced the 30-day minimum, but the
   control-plane database had no equivalent restriction, so direct DB transitions
   could bypass it.

## Fix in fab61c2

- `services/control-plane/app/services/keys.py::transition_authority` accepts only
  `verify_only` or `retired`; `next`→`active` is allowed only through
  `promote_authority`, and an `active` key cannot be transitioned directly.
- `retiring`→`verify_only` requires a non-NULL `retiring_since` at least 30 days
  old and no row in `target_certificates` with `kid` equal to the retiring key
  and `revoked_at IS NULL`. Expired but unreplaced old certificates are
  conservatively refused because the key must sign no active certificate.
- `retiring`→`retired` direct transition is rejected.
- `verify_only`→`retired` requires no certificate issued by that key with
  `not_after > now`, including revoked certificates: every certificate it ever
  signed must have expired (maximum certificate validity 180 days).
- `next`→`retired` remains allowed.
- All checks execute before any write; a failed transition changes no
  `inventory_rev`, audit row or key status.
- The client verifier `domain/trust.py::FORWARD_TRANSITIONS` was intentionally not
  narrowed; tests were added for legal forward jumps (`retiring`→`verify_only`,
  `verify_only`→`retired`, and direct `retiring`→`retired` from the client's
  witness perspective).
- New migration `0004_authority_overlap` conservatively backfills
  `retiring_since` at migration time for `target_certificate` rows already
  `retiring` with NULL `retiring_since`; when any row is backfilled it bumps
  `inventory_rev` and never `policy_rev`.
- `services/control-plane/app/services/inventory.py` publishes only current active
  target certificates: `revoked_at IS NULL` and
  `not_before <= issued_at < not_after`.
- All hard-coded Alembic heads were synchronized to
  `0004_authority_overlap` (backup control revisions, `smoke_restore`, split
  restore tests, READMEs and tests).
- `meshctl` target-authority plan text now states the 30-day overlap, mandatory
  reissue/revocation, no direct `retiring`→`retired` jump and the `verify_only`
  expiry condition. `meshctl` still does not modify `control.db`.

## Local verification

At `fab61c2`:

- control-plane Ruff and full pytest passed (2 skipped);
- meshctl pytest passed;
- tools pytest **152 passed**;
- `tools/check_repo.py` **23514 checks OK**;
- `tools/check_contracts.py` **5972 checks OK**;
- `tools/vectors/build_vectors.py --check` up to date.

The post-fix clean external authority re-verification on clean `fab61c2` has
passed as recorded below. The R7 counterproof log above remains pre-fix
evidence, not re-run PASS evidence.

## Clean external re-verification (R8)

Repository-external read-only evidence exercised clean `fab61c2` with six
independently created temporary databases (real Alembic setup, real Ed25519
keys/certificates, real FastAPI inventory routes and real CLI subprocesses).
Every denied command compared a full database snapshot of all tables
(`signing_keys` including state/timestamps/public keys, `target_certificates`,
`audit_log`, `inventory_documents`, `inventory_rev`/`policy_rev`) before and
after:

- 6 scenarios produced **11 expected rejections**, all exit 2 with identical
  before/after database snapshots; **no product failure was found**.
- **14 allowed** announce/promote/transition operations each advanced
  `inventory_rev` by exactly **+1** and left `policy_rev` unchanged.
- Natural-clock and injected-logical-time boundaries verified: `<30d` rejected;
  30 days without certificate reissue rejected (`active target certificate`);
  after reissue, 30 days allowed `verify_only`; a revoked but unexpired
  certificate blocked `retired` at `not_after−1`; exact `not_after` allowed
  `retired`; direct `retiring`→`retired` was rejected.
- Real legacy chain `7574d3c`→`05e32e7`(0003, `retiring_since` NULL)→`fab61c2`
  (0004): migration `0004` backfilled `retiring_since` with migration time
  strictly greater than `created_at` (never `created_at`), advanced
  `inventory_rev` 4→5 and left `policy_rev` unchanged; a control database with
  no retiring target-authority row was unchanged; repeated upgrade was
  idempotent; the old inventory ETag changed from 200 to the new ETag 304.

Retained record: `om-authority-r8check/RESULT.md` SHA-256
`f8cc1883c5b156fd2485a407b46842f7cd52f8bdf8fbe638252720f5b626770c`; verified source
trees `4b84429eac162daffbb5ab9f73037ae2cb76c4f8` (target `fab61c2`),
`3122ccf686bdb9d90f803814c0c0622389d4677d` (legacy `7574d3c`) and
`196e532cf371d006eb0f1e6651d34c1434479676` (mid `05e32e7`).

Retained clean-run log hashes (distinct from the R7 counterproof log hash
above): `authority1/authority.py.log` SHA-256
`2639a928b102fa844ee7576e1ed1c17033221647768e67e67fa6521e004c8fac`,
`migration1/legacy.py.log` `7a94ac62eadc9a9f4bb9a9bd50356b71475652ddf9c5d0659802784338fe0518`,
`migration1/mid.py.log` `1e63da16ed08d8540836ad8d64a99f8967fe0eb355a6f9b0f81b7069805d9636`,
`migration1/upgrade.py.log` `f1cf6fd1ca1a616dafc597549a4170b150f7bef7b40848ab58323417ffbddb58`.

Boundaries of this clean re-verification: exact boundary cases used logical
time injected inside the child process while natural-clock cases were also
run; there was no system-clock change, network, SSH or external listener. It
did not repeat R7 host-agent Windows/SSH or `meshctl` file CLI scenarios, and
did not perform real 30-day/180-day waits, automatic scheduling, long-running
processes, network, installer, system reboot, backup/restore or ACL testing.
It does not claim a wider M0.5, G3-02 or G3-03 overall pass.

## Design consistency

The English and Chinese design 02 announcement-array text was unified to match the
§7.5 specific rotation rule (English source line 821): announced arrays contain
announced `pending` keys (pre-announced, no signer-status field, never signers),
`active` keys and `retiring` keys; `pending` activates only after at least 7 days
and at least 2 host poll intervals; `retired` keys are removed from announced
arrays and signers. This is a wording alignment only; no contract or other design
clause changed.

## Boundaries and status

- Real 30-day and 180-day elapsed waits were not performed; boundary behavior is
  covered by logical-time and natural-clock boundary tests plus DB/CLI checks.
- Old authority private-key files are not deleted by DB transitions; operators
  must destroy them.
- `meshctl` does not modify `control.db`. The clean external re-verification on
  clean `fab61c2` passed for the six scenarios, 14 allowed transitions and the
  real `0003`→`0004` migration chain recorded above.
- G3-02 client catch-up/MUST dual-sign behavior remains CLOSED; this fix adds
  server-side transition preconditions around that behavior. Full G3-03 and #3
  remain PARTIAL because Windows pin-store DACL/write-through code landed in
  `6adaac2` (Windows-latest CI `1cf9d67`/`b02005a` ran store
  ACL/reparse/owner/workspace/final-path tests, 13/13 all jobs successful),
  logical-time 7-day window evidence has KVM clock-skew ±1s follow-up evidence
  pending/in progress (not recorded), and real 30/180-day waits and old-key
  destruction remain open; real password change and Windows OS restart/service
  ACL are not declared. Real Windows suspend is separately recorded PASS in
  [R10 real evidence](windows-suspend-r10-real-evidence.md), closing G3-07 within
  the single-Windows-11 user-mode Modern Standby boundary.

## CI facts

- `e8430d4` run `50119068907` completed **13/13 all jobs successful**.
- `05e32e7` run `50120661070` completed **13/13 all jobs successful**.
- `fab61c2` run `50122989248` completed **13/13 all jobs successful**.
- `aaf19a2` run `50285940251` is **12/13** (sole failure: Linux desktop GUI E2E `pacing_rate_exceeded`; 12 other jobs successful; the flake root cause is an overly tight test arrival-jitter threshold); `a55e2b3` run `50288633860` completed **13/13 all jobs successful**; `2117c8e` desktop GUI E2E validator tolerance CI is not judged; `c67e78d` first-boot preflight `FB015`/`FB016` local meshctl full tests and `check_repo`/`check_contracts` passed, CI not judged; `6adaac2` Windows pin-store restricted DACL/write-through code/tests landed; later Windows-latest CI `1cf9d67`/`b02005a` ran store ACL/reparse/owner/workspace/final-path tests (13/13 all jobs successful).
- Historical `1080dc4` run `50115584042` and `7574d3c` run `50108850756` remain
  **13/13**; `6092a8e` run `50111738052` was cancelled and is not claimed.

## 简短中文索引

- **状态：** 记录 R7 对 target-authority 转换缺陷的反证、`fab61c2` 修复与 clean
  `fab61c2` 上的 clean 外部 authority 复验。反证日志
  `authority1/authority.py.log` SHA-256 `44b96459…d600` 不作为 PASS；修复后本地自动化
  通过，**clean 外部复验已通过**（仓库外只读证据）：6 场景 11 次预期拒绝均 exit 2 且
  全表快照前后相等，14 次允许操作 `inventory_rev` 恰 +1、`policy_rev` 不变；真实
  `7574d3c→05e32e7(0003, retiring_since NULL)→fab61c2(0004)` 迁移链通过。未发现产品
  失败；保留记录 `om-authority-r8check/RESULT.md` SHA-256 `f8cc1883…770c`，源码树
  `4b84429e…`/`3122ccf6…`/`196e532c…`；真实 30/180 天墙钟等待未做、旧私钥仍需运维销毁。
  完整 G3-03 与 #3（#3a/#3b/#3c）仍 PARTIAL，#8.3 聚焦重启保持 CLOSED，M0.5 仍
  OPEN，M1 E1–E11 待维护者复核。
- **反证 6 场景：** (1) <60 s 且存在 >100 天有效活跃 K0 证书时，retiring K0→verify_only
  退出 0（rev 4→5）；(2) 库存仅 K1 签名导致 K0-only 客户端
  `no_pre_existing_eligible_signer`；(3) 再 retired（rev 5→6）导致已学 K1 客户端
  `certificate_invalid`/`certificate_unknown_signer`；(4) retiring 直达 retired 退出 0；
  (5) 2591999 s 即使已换证仍 exit 0（下限未守）；(6) 2592000 s 未换证仍准 verify_only。
  另 active K1→verify_only 原本已拒绝；meshctl 文件路径 30 d 下限已生效但先前 DB 无限制。
- **修复（`fab61c2`）：** `transition_authority` 只接受 verify_only/retired；next→active
  仅走 `promote_authority`；active 不可直接转换；retiring→verify_only 要求
  `retiring_since` 非 NULL 且 ≥30 d，且无 `target_certificates.kid=旧键 AND
  revoked_at IS NULL`（含过期未替换旧证保守拒绝）；retiring→retired 直达拒绝；
  verify_only→retired 要求无 `not_after > now` 的该 key 签发证书（含已撤销，按每张签发
  证书都过期）；next→retired 保留；全部校验先于写入，失败无 `inventory_rev`/audit/
  状态变化。客户端 `FORWARD_TRANSITIONS` 未收窄，新增合法前向跳转测试。迁移
  `0004_authority_overlap` 对 retiring 且 `retiring_since` NULL 的 target_certificate
  按迁移时刻保守回填，有回填 bump `inventory_rev`、不动 `policy_rev`；`inventory.py`
  只发布 `revoked_at IS NULL` 且 `not_before<=issued_at<not_after` 的当前有效活跃证书；
  所有硬编码 head 同步至 0004；meshctl target-authority plan 文案补 30 d/重签/不可直达/
  verify_only 到期条件，meshctl 仍不改 DB。
- **验证：** control-plane ruff+pytest 全过（2 skipped）、meshctl pytest 通过、tools
  **152 passed**、`check_repo.py` **23514 checks OK**、`check_contracts.py` **5972
  checks OK**、vectors up to date。
- **clean 外部复验（R8，clean `fab61c2`）：** 6 个独立临时库（真实 Alembic/Ed25519/
  FastAPI/CLI）；11 次拒绝均 exit 2 且所有表快照前后相同，14 次允许操作
  `inventory_rev` 恰 +1、`policy_rev` 不变；`<30d` 拒、30d 未换证拒（active target
  certificate）、换证后 30d 允许 `verify_only`、revoked 未过期证在 `not_after-1` 阻止
  `retired`、精确 `not_after` 允许、`retiring→retired` 直达拒。真实旧链
  `7574d3c→05e32e7(0003, retiring_since NULL)→fab61c2(0004)`：回填取迁移时刻
  > `created_at`，`inventory_rev` 4→5、`policy_rev` 不变；无 retiring 对照库不变、
  幂等；旧 ETag 200→新 ETag 304。日志摘要：`authority1/authority.py.log`
  `2639a928…8fac`、`migration1/legacy.py.log` `7a94ac62…0518`、
  `migration1/mid.py.log` `1e63da16…9636`、`migration1/upgrade.py.log`
  `f1cf6fd1…db58`。边界：精确边界注入逻辑时间、自然时钟场景同跑；未改系统时钟、
  无网络/SSH；未重复 R7 主机侧/meshctl 文件场景；未做真实 30/180 天等待/长进程/
  安装器/重启/备份/ACL。
- **设计文字：** 英文/中文设计 02 公告数组已统一为 announced pending（无 status、
  永不签名）+ active + retiring；pending 满 7 d 且 ≥2 poll intervals 后激活；retired
  移出公告与签名者（以 §7.5 特定轮换规则为准）。
- **边界：** 未做真实 30 天/180 天等待，仅逻辑时间/测试边界覆盖；旧私钥文件仍需运维
  销毁；meshctl 不改 DB；clean 外部复验已在 clean `fab61c2` 通过（六场景/14 次允许
  操作/0003→0004 真实迁移链），但未覆盖真实 30/180 天等待、长进程/安装器/重启/ACL。
- **CI：** `05e32e7` run `50120661070` 与 `fab61c2` run `50122989248` 均 **13/13 全部
  成功**；`aaf19a2` run `50285940251` 为 **12/13**（唯一失败为 Linux desktop GUI E2E `pacing_rate_exceeded`，其余 12 job 成功；根因为测试到达抖动阈值过紧）；`a55e2b3` run `50288633860` 为 **13/13 全部成功**；`2117c8e` 桌面 GUI E2E validator 容忍抖动 CI 未判定；`c67e78d` first-boot preflight `FB015`/`FB016` 本地 meshctl 全量及 `check_repo`/`check_contracts` 通过，CI 未判定；`6adaac2` Windows pin-store 受限 DACL/write-through 代码/测试已落地，随后 Windows-latest CI `1cf9d67`/`b02005a` 已跑 store ACL/reparse/owner/workspace/final-path 测试（13/13 全部成功）。
