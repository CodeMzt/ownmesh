<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# R10: Windows suspend/resume real suspend evidence (user-triggered S0 Modern Standby)

**Verdict: PASS** (real suspend run `suspend`; offline re-analysis 8/8 checks PASS;
current merged `RESULT.md` verdict PASS). This is repository-external, read-only R10
evidence for the Windows `GetTickCount64` lease/suspend path (G3-07, M0.5 #3b/#8.7).
The non-suspend selftest run is recorded separately in
[windows-suspend-r10-selftest-evidence.md](windows-suspend-r10-selftest-evidence.md);
it remains the non-suspend control and does not replace this real suspend run.

No machine names, local paths or task/agent identifiers are recorded here.

## Run and build provenance

- Run mode: `suspend`. The user manually pressed the power button to enter S0
  Modern Standby; the harness itself did not call any sleep or suspend API.
- Run window: start UTC `2026-12-18T13:57:24.415Z`, end UTC
  `2026-12-18T14:27:25.441Z` (30-minute unattended probe window; elapsed
  `1800.0005 s`).
- Clean source commit: `2f4ca22f4dd124016edd4955068c5f06d767f8cf` (detached
  worktree; clean before and after build and before removal).
- Built binaries:
  - `host-agent.exe` SHA-256
    `dac119f4635147ec01ebc0788ebb1d78bfe5ab30c8400018b54f3ba6fec9b5d0`;
  - `probe.exe` SHA-256
    `e8fb5df92e725bb0d21dcc4066d6513f0b8d0533aac1a5c30828b69beb8365bb`.
- Build: Go `go version go1.24.5 windows/amd64`; `GOOS=windows GOARCH=amd64
  CGO_ENABLED=0`; `GOPROXY=off`, `GOSUMDB=off`, `GOTOOLCHAIN=local`,
  `GOFLAGS=-mod=readonly`, `GOWORK=off`; `go build -buildvcs=true -trimpath -o
  host-agent.exe ./cmd/host-agent`; the probe was built with `go build
  -trimpath`. Build log SHA-256
  `a7e200e48692de049072f9aa2f3c0be013d871255afb803ec2f7cec8de726cfa`.
  `go_version_m_has_vcs=False` because Go 1.24 only recognizes a `.git`
  directory and a linked worktree's `.git` is a file; the commit is established
  by the clean worktree HEAD and `origin/main` both being `2f4ca22...`.
- Lease and clock configuration: `host_policy_ttl_s=60s` (code minimum `ge=60`),
  host-agent `max_policy_ttl=120s`, `poll_interval=15s`; signed/verified
  `duration=1m0s`. Windows host-agent uses `GetTickCount64`
  (`SuspendInclusive()==true`), explicitly not `QueryUnbiasedInterruptTime`, and
  `CloseAll('lease_expired')` at deadline. Go/Rust source scans reject production
  AST `QueryUnbiasedInterruptTime` calls (comments excluded).

## Real suspend observations (offline re-analysis, 8/8 PASS)

| Check | Result | Key values |
|---|---|---|
| `suspend_detected` | **PASS** | 1393 timeline samples over 1799.10 s; suspend gap `2026-12-18T13:59:11.430Z`→`2026-12-18T14:05:44.632Z`; wall `393.2026 s`, `GetTickCount64` `+393.204 s`, `QueryUnbiasedInterruptTime` `+1.0119 s` |
| `a_gettickcount64_includes_suspend` | **PASS** | `GetTickCount64` delta `393.204 s` vs wall `393.2026 s` (margin 0.0014 s; threshold ≥ −2 s) |
| `b_unbiased_excludes_suspend` | **PASS** | `QueryUnbiasedInterruptTime` delta `1.0119 s` vs wall `393.2026 s` (threshold ≤10 s and ≤25% of wall), external probe measurement only |
| `c1_suspend_crossed_lease_deadline` | **PASS** | last policy before suspend `2026-12-18T13:59:11.2677Z`; TTL 60 s deadline upper bound `14:00:11.2677Z`; resume gap end `14:05:44.632Z` |
| `c2_old_channel_closed_no_io_after_resume` | **PASS** | `lease_expired` `14:05:43.9521Z`; `channel_close(sftp, lease_expired)` `14:05:43.9660Z`; post-resume I/O attempts `8`, successful `0` |
| `d1_new_lease_after_resume` | **PASS** | first fresh `policy_applied` `14:05:43.9943Z` (`duration=1m0s`, `pins_changed=false`); `lease_expired`→new lease `0.0422 s`, threshold `25 s` |
| `d2_new_session_after_new_lease` | **PASS** | new SSH/SFTP session `14:05:45.103Z`, `content_ok=true`; resume→session `0.4703 s`, new lease→session `1.1087 s` |
| `d3_no_further_expiry_after_refresh` | **PASS** | `renewals_after_resume=87`; last policy `14:27:11.2698Z`; later `lease_expired=0` |

Supporting observations:

- The suspend gap crossed the 60 s lease deadline by more than 5 minutes. Old
  pre-suspend channel I/O failed immediately after resume (`open: connection
  lost` first at `14:05:43.955Z`), and no post-resume I/O on the old channel
  succeeded.
- The signed resume→new-lease delta is `-0.6384 s` because host-agent logged
  the new lease before the first post-wake 1 Hz timeline sample; effective
  latency is clamped to `0`, and the host-audit `lease_expired`→new-lease
  latency is `0.0422 s` (well below the 25 s threshold).
- After the new lease, a brand-new SSH/SFTP session with the same device key
  read `sentinel.txt` (`content_ok=true`). Follow-up renewals continued through
  the 30-minute window without another expiry.
- Cleanup completed: all host/hold/timeline/policy-server processes and runtime
  stopped, temporary worktree removed, and the repository was clean before and
  after removal with no residual changes.

## Original FAIL retained and offline re-analysis

The original `RESULT.md` verdict was **FAIL**, with failures
`d_refresh_new_lease_and_new_session_accepted` and `launcher_clean_exit`.
Root cause: `exercise.py::analyze_suspend` compared `fresh_events[-1]` (the last
renewal at `14:27:11`) with the new session at `14:05:45`, misjudging the
post-resume refresh/new-session check; the non-zero launcher exit reflected that
analysis failure, not a build, launch or timeout failure.

The original FAIL artifacts are retained unchanged:

- `RESULT.run-original.md` (26,318 bytes), SHA-256
  `25073bf8a6c9ce609be9e3eb03e9ae1a38eb20dbd690344903fcf042c3ef435a`;
- `result.run-original.json`, SHA-256
  `aa63a084eb6069e34bccc161d06ed900804859467290ef600c1cf298059bdfef`;
- original `SHA256SUMS`, SHA-256
  `a7da1f30382f1406a4a8c3f2f01637e66d3743962f99a1b27ed5a7a0b50439ba`.

Offline `reanalyze.py` (6,682 bytes, SHA-256
`5461839691345f0a5937c7cd4bfdfc52b938ff88d5c9130397d95fbdfd7eab43`)
read only the raw evidence and wrote:

- `REANALYSIS.md`, SHA-256
  `df8a3f85306d60707c0c74e4e86715e3d1e7c6033de3c6a07d2981908f5c7274`;
- `reanalysis.json`, SHA-256
  `2323c018c21593f5e0ea09c7c4ad876d0093ef566e6ebf7f70ee4675129f5118`;
- `SHA256SUMS.reanalysis`, SHA-256
  `eb59a31eb35ee6c10b98d4aa23b87451882b25e1eb916c0e3af1d17211b32d0e`
  (covering `REANALYSIS.md` and `reanalysis.json`).

Current merged `RESULT.md` verdict **PASS**, SHA-256
`d78a9279c97d29a6a410c13f9ca7906c7ef86c5beb56866d9425eee28531e25b`;
`result.json`, SHA-256
`52b6180955fb920ab1e3b0be138c9f294adb4e8a6a93e968da09af8addc07f30`.
Raw evidence files were not modified; their input hashes recorded by
`reanalysis.json` are:

| Input file | SHA-256 |
|---|---|
| `audit.jsonl` | `9dee8d1001b93f45479e04c1b8862d8477018d130823259b7d029558f4fb0c22` |
| `build.log` | `a7e200e48692de049072f9aa2f3c0be013d871255afb803ec2f7cec8de726cfa` |
| `channel-hold1.jsonl` | `d83c0ab7c567e4063968912466f735e5e47c139df0a1ed0f2987274d36f55c90` |
| `checks.jsonl` | `4ab7af2fe68da6fa0f01f8411ea49cf8dc089f0e63bb8b8db0bec885e5e80e05` |
| `exercise.log` | `be49436a694127021ed2bd3d85424c54295f52adc7395af0178c4ba332dfd128` |
| `host-agent.json` | `5993a0c541f558464928716626604fc761a8804f460fe1393b5f6458a06f8b09` |
| `host-agent.stderr.log` | `7c737567d14e83c269db738165728319c65fc462083b4f8679514314fcc7af08` |
| `phases.jsonl` | `d251a4383febf0de11a6518e38f0520e495891dc51b2f86df43a038a5338ddd3` |
| `policy_server.jsonl` | `bb6268fd0209efa9f624857931821fb6e9a325e9778144391a1711a30fcd2b00` |
| `probe-hold1.stderr.log` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `result.json` | `52b6180955fb920ab1e3b0be138c9f294adb4e8a6a93e968da09af8addc07f30` |
| `RESULT.md` | `d78a9279c97d29a6a410c13f9ca7906c7ef86c5beb56866d9425eee28531e25b` |
| `result.run-original.json` | `aa63a084eb6069e34bccc161d06ed900804859467290ef600c1cf298059bdfef` |
| `RESULT.run-original.md` | `25073bf8a6c9ce609be9e3eb03e9ae1a38eb20dbd690344903fcf042c3ef435a` |
| `timeline.jsonl` | `4e53a30c40a401a351c5d2f90d3e9c3b38a34b08931b6adc223f220e85cb74cf` |

## First attempt (not counted as PASS)

The first real-suspend attempt (`suspend-run1-nogap`, 13:06–13:36 UTC) was
woken by mouse activity after 1–3 s and did not form a suspend gap. Its
re-analysis still returns FAIL (`suspend_detected` FAIL). It is retained only as
a troubleshooting record and is not counted as PASS.

## Boundaries

- Single Windows 11 laptop, user-mode non-service process, no administrator
  privileges, Modern Standby (S0) only.
- Not a Windows service or service ACL test, not a Windows OS restart, not WFP,
  not a real password change, and not a production control-plane/host-network
  deployment or release package.
- `QueryUnbiasedInterruptTime` is used only by the external probe as a
  measurement control; it does not enter production host-agent (Go/Rust source
  scans reject production AST calls; comments excluded).
- The policy endpoint was a local synthetic fixture with temporary SQLite, test
  keys and SFTP test material; all temporary processes, credentials/state and
  the worktree were removed after the run.

## G3-07 determination

G3-07 is **CLOSED** on the R10 real suspend evidence, with the single Windows 11
laptop/user-mode/Modern Standby boundary above:

- `GetTickCount64` includes the real suspend interval (`+393.204 s` over a
  `393.2026 s` wall gap) while the external probe's
  `QueryUnbiasedInterruptTime` advances only `+1.0119 s`.
- The suspend crossed the lease deadline; after resume the old lease expired,
  the open SFTP channel closed, and no further I/O on it succeeded.
- A new signed policy lease was installed after resume with persisted pins
  (`pins_changed=false`) and a new SSH/SFTP session succeeded; follow-up
  renewals continued with no later expiry.
- No production `QueryUnbiasedInterruptTime` residue exists (source scans), and
  the non-suspend-inclusive resume-close/refresh fallback unit tests are
  already recorded in the selftest evidence and code/test records.

M0.5 status after this evidence:

- **#3b remains PARTIAL/BLOCKED.** Real Windows suspend is no longer a BLOCKED
  item. Remaining gaps are full G3-03 items: KVM clock-skew ±1 s evidence,
  real 30/180-day waits and old-key destruction, real password change, and
  Windows OS restart/service ACL not declared. Windows pin-store
  restricted-DACL/write-through code landed in `6adaac2`; Windows-latest CI
  `1cf9d67` run `50294912224` and `b02005a` run `50297278757` both completed
  **13/13 all jobs successful**, including host-agent store
  ACL/reparse/owner/workspace/final-path tests.
- **#8.7 remains PARTIAL/BLOCKED.** The Windows suspend/resume-close subitem is
  PASS via this run and G3-07 is CLOSED; remaining items are the HAP release-tag
  runner/build environment (BLOCKED) and M6 non-M0.5 blockers (SBOM/provenance,
  optional nightly HAP/SBOM, release source-bundle/installer packaging). No HAP
  tag build or real password change is claimed.
- **M0.5 remains OPEN.** M1 E1–E11 evidence awaits maintainer review/sign-off.

## 简短中文索引

- **判定：** R10 真实 Windows 挂起-恢复 run `suspend` **PASS**（离线重分析 8/8
  项通过；当前合并版 `RESULT.md` 判定 PASS）。运行窗口 UTC
  `2026-12-18T13:57:24.415Z`–`14:27:25.441Z`；用户手动按电源键进入 S0 Modern
  Standby；clean `2f4ca22f4dd124016edd4955068c5f06d767f8cf`；
  `host-agent.exe` SHA-256 `dac119f4…b5d0`、`probe.exe` `e8fb5df9…65bb`。
- **关键结果：** 1393 个 timeline 采样 / 1799.10 s；挂起间隙
  `13:59:11.430Z`→`14:05:44.632Z`，wall `393.2026 s`、`GetTickCount64`
  `+393.204 s`、`QueryUnbiasedInterruptTime` `+1.0119 s`（仅外部 probe 测量
  对照）；挂起跨过租约截止（上次 policy `13:59:11.2677Z`，TTL 60 s，deadline
  上界 `14:00:11.2677Z`，resume `14:05:44.632Z`）；恢复后 `lease_expired`
  `14:05:43.9521Z`、`channel_close(sftp, lease_expired)` `14:05:43.9660Z`，
  post-resume I/O `8` 次、成功 `0`；首份新 policy `14:05:43.9943Z`
  （`lease_expired`→新租约 `0.0422 s`，阈值 `25 s`，`duration=1m0s`、
  `pins_changed=false`）；新 SSH/SFTP 会话 `14:05:45.103Z` `content_ok=true`
  （resume→会话 `0.4703 s`）；恢复后续约 `87` 次、last policy
  `14:27:11.2698Z`、later `lease_expired=0`；清理完成、worktree 移除、仓库干净。
- **原 FAIL 保留与重分析：** 原 `RESULT.md` 判定 FAIL（`exercise.py::analyze_suspend`
  误用 `fresh_events[-1]` 最后一次续租与 `14:05:45` 新会话比较），原
  `RESULT.run-original.md`（26,318 bytes，`25073bf8…435a`）与
  `result.run-original.json`（`aa63a084…dfef`）保留，原始证据未修改；离线
  `reanalyze.py`（`54618396…ab43`）只读原始证据生成 `REANALYSIS.md`
  （`df8a3f85…7274`）、`reanalysis.json`（`2323c018…5118`）与
  `SHA256SUMS.reanalysis`（`eb59a31e…2d0e`）；合并版 `RESULT.md` PASS
  （`d78a9279…1e25b`），`result.json`（`52b61809…7f30`）。
- **首次尝试：** `suspend-run1-nogap`（13:06–13:36 UTC）因鼠标 1–3 s 唤醒未形成
  挂起间隙，重分析仍 FAIL（`suspend_detected` FAIL），仅作为排查记录保留，不计
  PASS。
- **边界与判定：** 单台 Windows 11 笔记本、用户态非服务进程、无管理员权限、仅
  Modern Standby（S0）；非 Windows 服务/服务 ACL、非 OS 重启、非真实密码修改；
  `QueryUnbiasedInterruptTime` 仅由外部 probe 作测量对照，不进入 production
  host-agent。**G3-07 CLOSED**（以上边界内）；**#3b 仍 PARTIAL/BLOCKED**
  （剩余：KVM 拨钟 ±1s 证据、真实 30/180 天等待/旧密钥销毁、真实密码修改、
  Windows OS 重启/服务 ACL 未声明；Windows-latest CI `1cf9d67`/`b02005a` 已跑
  store ACL/reparse/owner/workspace/final-path 测试）；**#8.7 仍
  PARTIAL/BLOCKED**（Windows 挂起子项 PASS；剩余 HAP release-tag runner/build
  环境 BLOCKED、M6 非阻塞项）；M0.5 仍 OPEN，M1 E1–E11 待维护者复核。
