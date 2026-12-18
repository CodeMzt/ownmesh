<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# R10: Windows suspend/resume probe selftest evidence (non-suspend control)

**Verdict: SELFTEST PASS (16/16 checks), not a real suspend test.** This is
repository-external, read-only R10 evidence for the Windows `GetTickCount64`
lease/suspend path (G3-07, M0.5 #3b/#8.7). The retained run used `selftest`
mode: it did **not** trigger system suspend. It verifies the timeline, a real
SSH/SFTP channel, natural lease expiry while running, channel closure and auth
denial without a lease, and a new lease/new session after restoring the policy
endpoint. **This selftest remains the non-suspend control only.** A separate
real Windows suspend run (`suspend`) subsequently completed PASS and is
recorded in
[windows-suspend-r10-real-evidence.md](windows-suspend-r10-real-evidence.md);
G3-07 is CLOSED on that real evidence (single Windows 11 user-mode Modern
Standby boundary). #3b and #8.7 remain PARTIAL/BLOCKED for their other
remaining items (KVM clock-skew ±1 s evidence, real 30/180-day waits/old-key
destruction, real password change, Windows OS restart/service ACL; HAP
release-tag runner/build and M6 non-M0.5 items).

No machine names, local paths or task/agent identifiers are recorded here.

## Retained evidence and build provenance

- Retained `RESULT.md` (25,529 bytes), SHA-256
  `ae0b080812245c689568c3408a5fcf848d957c30dfcec52c1a88e65a5e26a453`;
  retained `SHA256SUMS` SHA-256
  `4fc7538866e29330e7bf48328f75ebaa16aae48832798ded19146f3435bb1a79`.
- Clean source commit:
  `237fdcb25be63dfd0f9f7553ec203559d498352d` (detached worktree; clean before
  and after build).
- Built binaries:
  - `host-agent.exe` SHA-256
    `dac119f4635147ec01ebc0788ebb1d78bfe5ab30c8400018b54f3ba6fec9b5d0`;
  - `probe.exe` SHA-256
    `e8fb5df92e725bb0d21dcc4066d6513f0b8d0533aac1a5c30828b69beb8365bb`.
- Build: Go `go version go1.24.5 windows/amd64`; `GOOS=windows GOARCH=amd64
  CGO_ENABLED=0`; `GOPROXY=off`, `GOSUMDB=off`, `GOTOOLCHAIN=local`,
  `GOFLAGS=-mod=readonly`, `GOWORK=off`; `go build -buildvcs=true -trimpath -o
  host-agent.exe ./cmd/host-agent`. The probe was built with `go build
  -trimpath`.
- Provenance caveat: Go 1.24 only recognizes a `.git` directory for automatic
  VCS stamping; a linked worktree's `.git` is a file, so `go version -m` has no
  `vcs.*` metadata (`go_version_m_has_vcs=False`). The commit is established by
  the clean worktree HEAD and `origin/main` both being
  `237fdcb25be63dfd0f9f7553ec203559d498352d`.
- Run window: start UTC `2026-12-18T12:59:36.129Z`, end UTC
  `2026-12-18T13:02:38.560Z`; elapsed `180.0006 s`.

## Design and code basis

- G3-07 requires `GetTickCount64` suspend-inclusive lease behavior, the
  post-recovery close/refresh fallback, and closure of an open channel at expiry
  across a suspend.
- Lease: `docs/adr/0011-signed-trust-documents.md:266-281`;
  `services/host-agent/internal/policy/manager.go` uses
  `fetch_start + signed duration` as the deadline and calls
  `CloseAll('lease_expired')` at expiry.
- Windows clock: `services/host-agent/internal/policy/clock_windows.go` uses
  `GetTickCount64` (`SuspendInclusive()==true`) and explicitly does not use
  `QueryUnbiasedInterruptTime`.
- TTL: `services/control-plane/app/config.py:181` defines `host_policy_ttl_s` as
  `Field(default=120, ge=60, le=300)`; the minimum accepted by code is **60 s**.
  `services/control-plane/app/services/hostpolicy.py:137-147` signs
  `issued_at + ttl`; `services/host-agent/internal/policy/verify.go:242`
  requires `0 < duration <= max_ttl <= 300 s`. The probe set the control-plane
  `host_policy_ttl_s` to **60 s** (code minimum), host-agent
  `max_policy_ttl=120s`, `poll_interval=15s`; the signed/verified
  `signed_duration` was 60 s.
- Expected Windows post-suspend behavior: a suspend that crosses the lease
  deadline expires the lease on `GetTickCount64`; host-agent closes all open
  channels, later I/O on old channels fails, and the policy manager obtains a
  new nonce-bearing signed policy using persisted pins and installs the new
  lease. New SSH authentication/sessions succeed after the new lease; old
  SSH/SFTP channels are not restored. The non-suspend-inclusive
  `resume_detected` / `resume_requires_refresh` fallback is covered by Go unit
  tests and is not the active path on Windows.

## 16-check selftest summary

| Check | Result | Key values |
|---|---|---|
| `build_clean_commit_full_host_agent` | **PASS** | Go 1.24.5 windows/amd64; host-agent SHA-256 `dac119f4…b5d0`, probe SHA-256 `e8fb5df9…65bb`; clean worktree HEAD `237fdcb`; `worktree_status=''`; `go_version_m_has_vcs=False` |
| `timeline_1hz_valid` | **PASS** | 179 samples, span 179.39 s, clocks non-decreasing, max gap 1.02 s |
| `selftest_timeline_3min_no_suspend` | **PASS** | span 179.39 s, 179 samples, 0 suspend gaps >20 s |
| `lease_ttl_60s_minimum_from_code` | **PASS** | configured 60 s, signed 60 s; `host_policy_ttl_s` has `ge=60` |
| `selftest_channel_established_and_active` | **PASS** | connected; 60 pre-expiry successful I/Os; max I/O interval 1.026 s |
| `selftest_lease_expired_naturally_at_deadline` | **PASS** | observed TTL 60.0004 s; 4 blocked policy requests (503) before expiry |
| `selftest_channel_closed_no_io_after_close` | **PASS** | first failure `open: connection lost` at 13:00:39.696Z; 9 post-failure attempts, 0 successful; hold1 exit 0 |
| `selftest_auth_denied_without_lease` | **PASS** | SSH handshake failed; no supported authentication methods remained |
| `selftest_refresh_leads_to_new_session` | **PASS** | policy applied after unblock = 7; check ok |
| `selftest_new_channel_sustained_across_renewals` | **PASS** | connected; 102 successful / 0 failed I/Os; span 101.73 s; max I/O interval 1.065 s; 6 renewals during hold2 |
| `selftest_ran_full_3min` | **PASS** | elapsed 180.0006 s vs 180.0 s wanted |
| `analysis_completed` | **PASS** | all evidence parsed |
| `harness_completed_without_exception` | **PASS** | no harness exception |
| `temp_processes_and_runtime_cleaned` | **PASS** | host, holds, timeline, runtime and policy server stopped |
| `launcher_clean_exit` | **PASS** | exercise rc 0, not timed out, no launcher error |
| `worktree_removed_repo_clean` | **PASS** | selftest worktree removed; pre-existing repository working-tree modification outside the worktree unchanged before/after removal |

Observed runtime details:

- Timeline: `suspend: null`; 179 samples over 179.392 s; maximum adjacent wall
  delta 1.019 s; all clock fields non-decreasing; no suspend gap >20 s.
- Lease: last successful policy request at `2026-12-18T12:59:39.050Z` with
  `expires_at=2026-12-18T13:00:39Z` and `signed_duration_s=60`; observed expiry
  from the last request was 60.0004 s. The audit recorded `lease_expired`
  (`deadline evaluation: lease_expired`, revision 2) and
  `channel_close` (channel `ch-1`, detail `sftp`, reason `lease_expired`) at
  `2026-12-18T13:00:39.051Z`.
- Hold1 (before expiry): 70 records, 69 I/O attempts, 60 successes, last success
  at 13:00:38.695Z, first failure at 13:00:39.696Z; no post-failure I/O
  succeeded.
- Without a lease, a fresh SSH authentication check failed (`ok=false`).
- After the policy endpoint was restored (unblock at `13:00:47.848Z`), a new
  signed policy was applied at `13:00:54.093Z` (`duration=1m0s`, revision 2)
  and a new SSH/SFTP check succeeded at `13:00:54.149Z`.
- Hold2: 103 records, 102 successful / 0 failed I/Os over 101.73 s, max I/O
  interval 1.065 s, 6 renewals; policy server served 12 requests (8 successes,
  4 blocked 503), all successful policies had TTL 60 s; audit had 24 events.
- Cleanup completed and the temporary worktree was removed. A pre-existing
  repository working-tree modification outside the selftest worktree was
  unchanged before and after removal.

## Real suspend experiment plan (historical; completed run in R10 real evidence)

The real suspend experiment was subsequently executed and passed; the completed
run, offline re-analysis and evidence hashes are in
[windows-suspend-r10-real-evidence.md](windows-suspend-r10-real-evidence.md).
The procedure below is retained as the historical selftest-record plan and is
not part of that real PASS evidence. It required manual user action:

1. Start the retained harness in real-suspend mode and wait for
   `READY_TO_SUSPEND`; do not press the power button during build.
2. After `READY_TO_SUSPEND`, press the laptop power button to enter S0 Modern
   Standby.
3. Stay suspended for at least **120 s** (lease TTL 60 s, poll 15 s; 120 s
   comfortably crosses the lease deadline; do not use less than 90 s; 3–5
   minutes is safer).
4. Wake with the power button or keyboard; no other command is needed.
5. The harness detects recovery, asserts clocks/channels/refresh, keeps
   running unattended to at least 30 minutes from probe start, then writes
   `RESULT.md` and `SHA256SUMS` and cleans up temporary processes and the
   worktree.

Automatic real-suspend adjudication (all from persisted evidence):

- The timeline records `GetTickCount64`, `QueryUnbiasedInterruptTime` and UTC
  once per second; adjacent wall gaps >20 s identify a suspend interval and
  compute all three clock deltas.
- (a) `GetTickCount64` delta must be ≥ suspend wall duration − 2 s.
- (b) `QueryUnbiasedInterruptTime` delta must be clearly smaller than the
  suspend duration (threshold ≤10 s and ≤25% of wall duration), proving the
  system really suspended rather than only a clock anomaly.
- (c) The suspend must cross the lease deadline: compute the deadline upper
  bound from the last pre-suspend `policy_applied` + 60 s, and require
  `lease_expired` / `channel_close(sftp, lease_expired)` in host-agent audit
  after recovery; every post-recovery I/O on the old channel must fail (no
  later successful I/O).
- (d) After recovery, wait for a new `policy_applied` (`duration=1m0s`), then
  use the same device key to open a **brand-new TCP/SSH/SFTP session** and read
  `sentinel.txt`; success matches the Windows design expectation.

## Boundaries

- **Selftest only, not real suspend.** No system suspend/S0 transition occurred;
  `suspend` is `null` and there were no timeline gaps >20 s. The run cannot
  prove suspend-inclusive `GetTickCount64` behavior across a real S0 gap, nor
  the divergence from `QueryUnbiasedInterruptTime`.
- No Windows OS restart, service-specific ACL/WFP check, hardware test or
  formal release package is covered.
- The policy endpoint was a local synthetic fixture with a temporary
  control-plane SQLite database over loopback, not a production control-plane
  or host-network deployment. Target/device identity and keys are test
  material; all temporary credentials/state were removed.
- The pre-existing repository modification outside the selftest worktree was
  not caused by this run and was left unchanged.
- Status impact: this selftest record is the non-suspend control only. The
  separate [R10 real suspend run](windows-suspend-r10-real-evidence.md)
  completed PASS on a single Windows 11 user-mode Modern Standby machine,
  closing G3-07 within that boundary. #3b remains PARTIAL/BLOCKED for full
  G3-03 items (KVM clock-skew ±1 s evidence, real 30/180-day waits/old-key
  destruction, real password change, Windows OS restart/service ACL not
  declared); #8.7 remains PARTIAL/BLOCKED for the HAP release-tag runner/build
  environment and M6 non-M0.5 items; M0.5 remains OPEN and M1 E1–E11 keeps its
  recorded evidence with maintainer review pending.

## Evidence file hashes

| Evidence file | SHA-256 |
|---|---|
| `RESULT.md` | `ae0b080812245c689568c3408a5fcf848d957c30dfcec52c1a88e65a5e26a453` |
| top-level `SHA256SUMS` | `4fc7538866e29330e7bf48328f75ebaa16aae48832798ded19146f3435bb1a79` |
| `host-agent.exe` | `dac119f4635147ec01ebc0788ebb1d78bfe5ab30c8400018b54f3ba6fec9b5d0` |
| `probe.exe` | `e8fb5df92e725bb0d21dcc4066d6513f0b8d0533aac1a5c30828b69beb8365bb` |
| selftest `result.json` | `b11cc99a066a870272445510f66ca25220fc6dbf0080911dc7678db7cc3d6160` |
| selftest `timeline.jsonl` | `31348058757a50e7c05c9f35b1f508af55466b10c155e1289b2c579a45ad2837` |
| selftest `audit.jsonl` | `f2ec82dcc427add8d99fe5cdee9764a12b32f2c820f5e6978a02dc60c33f7e60` |
| `channel-hold1.jsonl` | `fbc183ef476ddb7634bebf74bb153ac85f2a589b2e5d081a614dd8e895b7841e` |
| `channel-hold2.jsonl` | `8e678b25d9f261ac179ae2dc1e9f8381ef5301ab666e842f61af995c6e5419db` |
| `checks.jsonl` | `5584b2700b9eede6d57a982b02db5f57fa222a03f25872ae8a4c37b27c2ddb6c` |
| `phases.jsonl` | `b31a697bc520a61bf962fe955b35bad943a6aaf2488983554ef84c3f597ea04e` |
| `policy_server.jsonl` | `20025cf8b568e024d9641b6722f6d18523e6eecbf831b3e5d9297b2618fe6d39` |

## 简短中文索引

- **判定：** R10 **SELFTEST PASS（16/16，非真实挂起）**。模式 `selftest`；运行窗口
  UTC `2026-12-18T12:59:36.129Z`–`13:02:38.560Z`；clean `237fdcb25be63dfd0f9f7553ec203559d498352d`；
  `host-agent.exe` SHA-256 `dac119f4…b5d0`、`probe.exe` `e8fb5df9…65bb`；
  证据 `RESULT.md` `ae0b0808…a453`、`SHA256SUMS` `4fc75388…1a79`。
- **配置与依据：** 控制面 `host_policy_ttl_s=60s`（代码允许最小值 `ge=60`），
  host-agent `max_policy_ttl=120s`、`poll_interval=15s`，实际签发/验证
  `signed_duration=60s`；Windows 时钟用 `GetTickCount64`
  （`SuspendInclusive()==true`，明确不用 `QueryUnbiasedInterruptTime`）；到期
  `CloseAll('lease_expired')`。
- **关键结果：** 179 samples / 179.39 s，时钟非降、无 >20 s 挂起间隙（`suspend: null`）；
  租约自然到期 60.0004 s（4 次 blocked 503），`lease_expired` + `channel_close`
  （`lease_expired`）；关闭前通道 60 次成功 I/O，关闭后首次失败
  `open: connection lost`，后续 9 次尝试 0 成功；无租约 SSH 认证被拒；恢复策略端点后
  新租约/新会话成功（policy_applied 7、102 次成功 I/O/0 失败、101.73 s、6 次续约）；
  180.0006 s 跑满；清理完成、worktree 移除、launcher exit 0。
- **真实挂起已完成（另见 R10 真实挂起证据）：** 本次 selftest 未触发真实挂起；
  后续真实挂起 run `suspend` 已由用户按电源键进入 S0 Modern Standby 完成并 PASS，
  详见 [windows-suspend-r10-real-evidence.md](windows-suspend-r10-real-evidence.md)
  （完整挂起间隙、租约跨挂起到期、旧通道关闭/无成功 I/O、恢复新租约/新会话与重分析结果
  见该文档）。本 selftest 仅作非挂起对照，不能替代真实挂起证据。
- **边界与状态：** 仅 selftest 对照（loopback 合成策略端点 + 临时 SQLite，不是生产
  control-plane/部署；无 OS 重启/服务 ACL/WFP/发布包）；src worktree 干净、`go version -m`
  无 `vcs.*`（linked worktree `.git` 为文件，Go 1.24 仅识别目录），commit 以 clean
  worktree HEAD 与 `origin/main` 为准。真实挂起 PASS 后 **G3-07 已 CLOSED**（单台
  Windows 11 用户态 Modern Standby 边界）；**#3b 与 #8.7 仍 PARTIAL/BLOCKED**
  （#3b 剩余 KVM 拨钟 ±1s、真实 30/180 天等待/旧密钥销毁、真实密码修改、Windows OS
  重启/服务 ACL；#8.7 剩余 HAP release-tag runner/build 与 M6 非阻塞项）；M0.5 仍
  OPEN，M1 E1–E11 待维护者复核。
