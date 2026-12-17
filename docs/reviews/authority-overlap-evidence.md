# Target-authority overlap and retirement evidence

**Scope and status:** this record covers the R7 counterproof of issuer-side
target-authority transition defects and the fix in `fab61c2`. The counterproof
logs are not PASS evidence for the defective behavior; they are the reproduction
that motivated the fix. Local automated verification of `fab61c2` passed. A clean
external authority re-verification has not been delivered yet and is pending;
this record does not claim that external re-verification passed. Full G3-03 and #3
remain PARTIAL, #8.3 focused restart remains CLOSED, M0.5 remains OPEN and M1
E1–E11 evidence awaits maintainer review.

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

The post-fix clean external authority re-verification is still in progress / not
delivered and is not claimed as passing. In particular, the counterproof log
above is pre-fix evidence, not re-run PASS evidence.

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
  covered by logical-time tests and DB/CLI checks only.
- Old authority private-key files are not deleted by DB transitions; operators
  must destroy them.
- `meshctl` does not modify `control.db`, and an external clean re-verification of
  the fixed control-plane code remains pending.
- G3-02 client catch-up/MUST dual-sign behavior remains CLOSED; this fix adds
  server-side transition preconditions around that behavior. Full G3-03 and #3
  remain PARTIAL because Windows ACL/durability, real suspend, real elapsed waits
  and the external authority re-verification are still open.

## CI facts

- `e8430d4` run `50119068907` completed **13/13 all jobs successful**.
- `05e32e7` run `50120661070` was `in_progress` and is not claimed as passing.
- `fab61c2` run `50122989248` was pending/not judged and is not claimed as passing.
- Historical `1080dc4` run `50115584042` and `7574d3c` run `50108850756` remain
  **13/13**; `6092a8e` run `50111738052` was cancelled and is not claimed.

## 简短中文索引

- **状态：** 记录 R7 对 target-authority 转换缺陷的反证与 `fab61c2` 修复。反证日志
  `authority1/authority.py.log` SHA-256 `44b96459…d600` 不作为 PASS；修复后本地自动化
  通过，**clean 外部 authority 复验尚在进行/未交付，不宣称通过**。完整 G3-03 与 #3
  仍 PARTIAL，#8.3 聚焦重启保持 CLOSED，M0.5 仍 OPEN，M1 E1–E11 待维护者复核。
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
- **设计文字：** 英文/中文设计 02 公告数组已统一为 announced pending（无 status、
  永不签名）+ active + retiring；pending 满 7 d 且 ≥2 poll intervals 后激活；retired
  移出公告与签名者（以 §7.5 特定轮换规则为准）。
- **边界：** 未做真实 30 天/180 天等待，仅逻辑时间/测试边界覆盖；旧私钥文件仍需运维
  销毁；meshctl 不改 DB；clean 外部复验 pending。
