# G3-03 host rotation: process and OS restart evidence

**Scope:** the [full Linux two-boot run](#full-binary-linux-guest-restart),
the [clean 14a9d5c re-verification](#clean-14a9d5c-independent-kvm-re-verification)
and the Windows process test establish M0.5 #8.3's focused rotation and restart
case for the tested builds. The [host-key overlap window evidence](g3-03-overlap-window-evidence.md)
adds the pre-fix logical-time window host-side acceptance on a clean `14a9d5c` copy and the
issuer-side 7-day pre-announcement/retirement fix in `6092a8e`, while the
[host-key window R7 evidence](host-key-window-r7-evidence.md) records a post-fix
host-side run on clean `e8430d4` inputs (logical time, not a real seven-day wait).
The target-authority precondition fix in `fab61c2` is recorded in
[authority overlap evidence](authority-overlap-evidence.md), together with its
clean external re-verification on clean `fab61c2` (passed: 6 scenarios / 11
expected rejections with unchanged full-table snapshots, 14 allowed operations
with `inventory_rev` +1 / `policy_rev` unchanged, and the real
`7574d3c`→`05e32e7`→`fab61c2` `0003`→`0004` migration chain; real 30/180-day
elapsed waits remain open). Full G3-03 remains partial. Do not infer a Windows OS
restart, Windows service ACL enforcement or a real 7-day elapsed wait. The
separate [R10 real Windows suspend evidence](windows-suspend-r10-real-evidence.md)
records the real Windows suspend/resume run PASS (G3-07 CLOSED within the
single-Windows-11 user-mode Modern Standby boundary); the non-suspend
[R10 selftest](windows-suspend-r10-selftest-evidence.md) remains SELFTEST PASS
16/16 (lease expiry/channel close/auth denial/new lease/new session) as a control.
#3b/#8.7 remain PARTIAL/BLOCKED for their other remaining items.

## Authority standard

[design 14 §1.5 G3-03](../design/14-delivery-roadmap.md) requires old-only host
overlap learning; complete process/OS restart after the old signer stops using
persisted pins, a fresh lease, no new bundle and no stale grants; missing vs corrupt
state handling; installation pins never rolling back learned state; unknown witness
ignored; malformed signature/duplicate `kid` rejected; payload pinned to old key
after retirement rejected; host/ticket verification rules; and Windows/Linux pin
paths plus temp+fsync+atomic-write tests. Design 14 §2 M0.5 criterion 8(3) is the
same host-rotation restart closure case. Windows suspend/resume is a separate
G3-07 requirement. The full G3-03 storage requirements also include the Windows
ACL in [design 04 §5.6](../design/04-security-trust-model.md).

## Full binary: Windows process restart

From `services/host-agent` at `b4b7839`, Windows amd64, Go 1.24.5, `GOPROXY=off`:

```sh
go vet ./...
go test ./... -count=1
go test ./internal/policy -run '^TestHostBinaryRestart$' -count=5
```

All three commands passed. [TestHostBinaryRestart](../../services/host-agent/internal/policy/reboot_binary_test.go)
builds `./cmd/host-agent` and launches two independent processes on ephemeral loopback
ports. The test, not the service, provides a synthetic signed policy endpoint. The
processes share a private state directory, including the SSH host key and pin store.
Both installation configurations contain **K0 only**; no new bundle is supplied.

| Check | Learn | Resume |
|---|---|---|
| SSH before the first policy response is released | Both device keys refused | Both refused, including the previously authorized key |
| Signed response | K0 and K1, revision 1 | Only K1, revision 2; first signer no longer serving |
| SSH after refresh | Old device accepted, new refused | New device accepted, old refused; same SSH host key |
| Disk after process exit | Both host-policy and ticket keys pinned | K0 tombstoned and K1 pinned for both purposes |

An SSH transport failure does not count as an authentication refusal. The test also
checks that the pin directory contains only the production marker and state file,
without persisted grants or leases. These are real SSH authentication checks, not a
test of SFTP transfer across restart, Windows service installation or OS power events.

At `98bed28` the independent-phase entry point was also rerun on Windows with
separately built `go build -o <agent> ./cmd/host-agent` and `go test -c -o
<driver> ./internal/policy`. Two driver invocations with the phase variables
below passed, the SSH host key was byte-stable and only `policy-keys.json` and
`policy-keys.initialized` remained in the pin directory. The private temporary
directory was removed afterwards. This is still a process boundary only.

## Staged Linux binary pair and provenance

The full-binary guest test uses the following interface, once per boot with
`phase=learn` then `phase=resume` and the same private state disk:

```sh
OWNMESH_REBOOT_BINARY=/host-agent OWNMESH_REBOOT_PHASE="$phase" \
  OWNMESH_REBOOT_STATE=/run/om-reboot/state \
  /policy.test -test.run '^TestHostBinaryRestart$' -test.v
```

| Linux amd64, Go 1.24.5, `CGO_ENABLED=0` | SHA-256 of staged file |
|---|---|
| `host-agent` | `e3875d52871330fe369190688948b2b7c2ccf9c74634ca049b7777ae126a0486` |
| `policy.test` | `5b6051c8b57be9ff0e3ee936059c6dceb11642568238bd0788cbbf5944552bf1` |

`go version -m` on the service reports `37648b1` **with local modifications**,
not a clean build of `b4b7839`. In a disposable checkout at `37648b1` with
the `services/host-agent` tree from `b4b7839`, rebuilding both commands above
with `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOPROXY=off` reproduced the ELF
`.text`, `.rodata`, `.typelink` and `.itablink` sections byte for byte for
each file. Whole binaries were not byte-identical. This provenance check
alone is not a boot result, release artifact verification or a run of the
later `be16c69` watchdog change. The clean `14a9d5c` re-verification below
supplements/supersedes this `37648b1`+dirty provenance for the focused #8.3
case; this earlier record is retained as historical.

## Full binary: Linux guest restart

**Observed result: PASS for the focused #8.3 restart case.** On Linux amd64,
a non-root QEMU 6.2.0 (`1:6.2+dfsg-2ubuntu6.32`) runner used real KVM, guest
kernel `6.8.0-149-generic`, no guest NIC (`-nic none`), loopback up and a fresh
32 MiB ext4 state disk. The initramfs held both binaries above. The two separate
guest boots shared only that state disk for learned state, with sync and
unmount between boots. No physical host reboot or production installation.

The external harness passed its six offline self-check groups. The first boot
attempt timed out with missing QEMU firmware files and was discarded. After
combining SeaBIOS and QEMU data in the private firmware directory, running
`OM_REBOOT_KERNEL_RELEASE=6.8.0-149-generic python3 -B run_reboot.py` produced:

| Check | Learn | Resume |
|---|---|---|
| Gate, setup, disk, mount | All OK | All OK |
| `TestHostBinaryRestart` run count / exit | 1 / 0 | 1 / 0 |
| `GOTEST`, `TEST`, `RESULT` | PASS | PASS |
| `SYNC` / `EXIT_CODE` | OK / 0 | OK / 0 |

```text
OM_REBOOT BOOT_ID DIFFERENT
OM_REBOOT OVERALL PASS
OM_REBOOT HOST_CODE 0
REMOTE_EXIT=0
```

The driver launches the **shipping command** on each boot and performs the
same SSH checks as the Windows table. The guest counted the named test's
actual `RUN` and `PASS` records, rejected skips and required exit 0. The host
required one valid boot ID per phase and distinct IDs. In particular, on the
second boot K0 was no longer signing, both SSH identities were rejected until
the K1-only response, and only the new identity authenticated thereafter.
The server and credentials were synthetic. The temporary runner directory
was independently confirmed absent after cleanup.

External evidence SHA-256: sanitized run log
`4a0f825a5ee9e901914dfd3212cdd9884964406903f9a1035bed17df654cf261`,
manifest `abd270c43cb3e451037cec559c641fe22c6cec3cd94f4210d39aea29eb49f6ec`,
`guest-init.sh` `4551e38ae4850a34a057478ed8761f4b2fe4eb250f70b593a6f37ec9c3bd0dc3`,
`run_reboot.py` `1df79c419c58e8fc409199b3016514cce256b92c46da344a4546d42068a40332`.

## Clean 14a9d5c independent KVM re-verification

To replace the earlier `37648b1`+dirty provenance for the focused full-binary
restart case, two independent sparse checkouts of
`14a9d5c71831d3f84453cea0afdf2f596e2839f5` (including `be16c69` and `f30a512`)
were built and booted. `git status` was empty before and after both builds.
Both used Go 1.24.5 windows/amd64 with
`GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOPROXY=off GOWORK=off GOTOOLCHAIN=local`.
From `services/host-agent`:

```sh
go build -buildvcs=true -trimpath -o host-agent ./cmd/host-agent
go test -c -trimpath -o policy.test ./internal/policy
go test -c -trimpath -o store.test ./internal/store
go test -c -trimpath -o agent.test ./internal/agent
```

`go version -m` on the service reports `vcs.modified=false`. Two rebuilds
produced byte-identical output for all four artifacts (4/4). SHA-256:

| Artifact | SHA-256 |
|---|---|
| `host-agent` | `125b350eabe5000914b3649a58981d5d80a9e5cd84178bdab784482bd13a7138` |
| `policy.test` | `5169553d80cac5a13c4ee6012a96d80387c07103f7c7584f57189ecad5d87747` |
| `build.log` | `f7beb98ee67dfce97eae7d2048735c5df4765d8f4dbb8971e756463edced1213` |
| `boot.log` | `122bfc63f90cc44997ad7f8531c1c98a9d970efbb99acd8ef63c9d421f8e366b` |
| 16-file `SHA256SUMS` digest | `0c04b8cb4c17e92a5c071d852eb1404b6c055a06617908761dabe16a3fe63cdd` |

The runner was non-root QEMU 6.2.0 (`1:6.2+dfsg-2ubuntu6.32`) with real KVM,
host kernel `6.8.0-149-generic`, no guest NIC and the same 32 MiB ext4
file-backed state disk across the two boots. Inputs were verified
(17 DEBs + kernel) and `offline-selfcheck` printed `OK (6 groups)`. Each phase
emitted `OM_REBOOT GATE OK`, `SETUP OK`, `DISK OK`, `MOUNT OK`, `TEST_COUNT 1`,
`TEST_EXIT 0`, `GOTEST PASS`, `TEST PASS`, `SYNC OK`, `RESULT PASS`,
`EXIT_CODE 0`; the run finished with `BOOT_ID DIFFERENT`, `OVERALL PASS`,
`HOST_CODE 0` and `GUEST_TMP_EMPTY`.

In a host-private temporary directory, the separately built test binaries also
passed: `store.test -test.v -test.count=10` (two cases, 10/10 each) and
`agent.test -test.run '^TestManagerRun(DeadlineClosesOpenSSHChannel|ClosesIdleChannelDuringBlockedRefresh|FallbackResumeClosesOpenSSHChannelUntilRefresh)$' -test.count=5`
(three named cases, 5/5 each, no skips).

**Boundary:** this is a clean source build and two isolated Linux KVM boots of
the complete service, not a Windows service ACL/power-loss test, Windows
suspend/resume test or a formal release package. The earlier policy-only and
`37648b1`+dirty boot records remain historical; this clean re-verification
supplements/supersedes their provenance for the focused #8.3 restart case.
Full G3-03 remains PARTIAL.

## Host-key 7-day pre-announcement and overlap window

The [overlap window evidence](g3-03-overlap-window-evidence.md) records the
logical-time window host-side acceptance on a clean pre-fix `14a9d5c` independent copy
(3/3 fixed results) and the issuer-side gap fixed in `6092a8e`. Host-side checks
covered old-K0 verification/learning of K1 during dual-sign overlap, restart with
read-only K1 pins after manual retirement, missed-window rejection
(`no_pinned_signature`, unchanged state bytes, SSH denied), real `rotate-token`
reauth bundle verification/tamper rejection/new-state-dir pin extraction, Go
persisted-state ticket/challenge checks and Go+Windows process tests. The
issuer-side fix announces pending+active+retiring canonical key objects (pending
never signs), enforces 7-day `pending_announced_at` and `retiring_since`
windows, conservatively backfills legacy rows at migration time via
`0003_host_key_overlap`, and makes `meshctl keys rotate` reject overlaps below
7 days (host-policy/password-ticket) or 30 days (target-authority) with `KEY202`.
Post-fix host-side evidence: the [host-key window R7 evidence](host-key-window-r7-evidence.md)
runs on clean `e8430d4` inputs (no diff against `05e32e7`; full Windows
`host-agent.exe` SHA-256 `e81b0e9c…d8328`, `windows2/exercise.py.log` SHA-256
`a205ac08…d5184`, 26-entry `SHA256SUMS` self `a0ca7f44…2c`, offline audit passed)
and records pending/active/retiring announcement in host-policy/inventory/
discovery/signed-enroll/reauth arrays, logical boundary rejects at 0/604799 s and
accepts at 604800 s for both purposes, 9 Windows service processes denying SSH
before the first policy, 2 corrupt-state startup refusals, online and returning
K0-only host learning at the end of pre-announcement/dual-sign, missed-window
rejection with unchanged state bytes, 5 real SFTP readbacks, 17 nonces, 3/3 stable
SSH identifiers, Go ticket verification, inventory revisions 2→4→6→8 with
`policy_rev=2` unchanged, and the clean `7574d3c` `0002`→`0003` two-database
migration (`migration1/upgrade.py.log` SHA-256 `b0df47ea…b493`, CLI matrix
`9d4c920a…` 21/21). An isolated `windows1` run aborted on an incorrect
expectation and is not counted. Boundaries: the R7 window uses logical time, not
a real 7-day wait; it is not a system reboot, Windows ACL test, in-place installer
re-registration or real password change. The `6092a8e` CI run `50111738052` was
cancelled because a desktop job external step was stuck and is not claimed as
passing; `1080dc4` includes the fix and its CI run `50115584042` completed
**13/13 all jobs successful**. Later CI facts: `e8430d4` run `50119068907`
completed **13/13**; `05e32e7` run `50120661070` and `fab61c2` run `50122989248`
both completed **13/13 all jobs successful**.
`retire_host_key` updates DB state only and does not delete the old
`secrets/signing/<purpose>-<kid>.key` file; operators must destroy it after
retirement. #8.3 focused restart remains CLOSED; full G3-03 and #3 remain PARTIAL.

## Pin storage and verification checks

Windows amd64, Go 1.24.5; from `services/host-agent`:

```sh
go test ./internal/policy -count=1 -run '^Test(HostBinaryRestart|HostRebootProof|TicketRuntimeChecksAndExpiry|TicketVectors|PinStatePersistenceAndRestart|HostPolicyVectors)$' -v
go vet ./internal/store
go test -race -count=10 ./internal/store
```

- All six policy tests passed at `84ff5ef`, including eight host-policy and
  five ticket vectors (unknown witness ignored, duplicate `kid` and invalid
  pinned signatures refused), persisted K0 retirement, no installation rollback,
  missing initialized state, corrupt state and refusal of an unpinned first boot.
- `f30a512` adds [filesystem tests](../../services/host-agent/internal/store/pin_persistence_test.go).
  Vet and ten race-enabled repetitions passed on Windows. The default Windows
  path was checked using a **process-local** `ProgramData` override pointing
  to a temporary directory. After a real pin update, a hard link to the original
  still read revision 0 and the live path read 1. Forcing a same-directory
  rename failure left memory and the saved file at 1 and removed the temp file.
  No actual system state directory or permissions were changed.
- [WriteFileAtomic](../../services/host-agent/internal/store/store.go) calls
  `Sync` on the temporary file before replacement. Directory sync is implemented
  on Unix but [is a no-op on Windows](../../services/host-agent/internal/store/store_windows.go).
  These tests do not simulate storage power loss or verify service-specific ACLs.
  [The host-agent limitations](../../services/host-agent/README.md#known-limitations-and-unimplemented-items)
  explicitly document that POSIX modes do not restrict inherited Windows ACLs.
  **G3-03 remains partial for Windows pin protection** even if the restart case passes.

## Original Linux policy-layer run: environment and fixed versions

- Isolated Linux amd64 **QEMU/KVM** with real `/dev/kvm`; non-root execution in a
  private `0700` temporary directory; fresh 32 MiB disk; two independent boots
  `learn` then `resume`.
- Host kernel: `6.8.0-149-generic`. QEMU: 6.2-series `.deb` unpacked into a user
  directory; no system package installation or system modification.
- No network, no loop device, no host mount. The host-side harness is kept outside
  the repository in a repo-external `.cache` work area and is not committed.
- `OM_REBOOT_KERNEL_RELEASE` accepts only the allowlist
  `6.8.0-149-generic` / `6.8.0-155-generic`; the recorded run used the first.
- Test binary: `policy.test` from the host-agent policy package (Go policy tests),
  not the complete host-agent service binary. The original external harness was not
  included in the repository.

### Command outline

1. Run the offline selfcheck: OK (6 groups).
2. Boot a fresh isolated QEMU/KVM disk for the **learn** phase with the kernel
   allowlist set to `6.8.0-149-generic`; the policy test learns the new keys during
   overlap and persists only pin state.
3. Boot the same isolated disk independently for the **resume** phase; the old
   signer is stopped, the process/system starts fresh, persisted pins select the
   new lease, no new bundle is required, and stale grants/old peer access are
   rejected. Missing/corrupt state and retired-key payload checks are also
   exercised by the policy test binary.

The harness invocation is isolated and repo-external; no host network, loop device,
host filesystem mount, or system service is used. The exact shell paths are not
recorded here because they are local harness locations.

### Observed output markers

Both the **learn** and **resume** boots emitted:

```text
OM_REBOOT GATE OK
SETUP OK
DISK OK
MOUNT OK
TEST_COUNT 1
TEST_EXIT 0
TEST PASS
SYNC OK
RESULT PASS
EXIT_CODE 0
```

The run finished with:

```text
OM_REBOOT BOOT_ID DIFFERENT
OM_REBOOT OVERALL PASS
OM_REBOOT HOST_CODE 0
```

`BOOT_ID DIFFERENT` records that the two runs were distinct OS boots, not two
executions inside one boot.

### Interpretation and boundaries of the original run

**What this proves:** under a real isolated Linux QEMU/KVM boot boundary, the
host-agent policy test binary persisted pin state across two independent boots,
remained pinned to learned keys, obtained a fresh lease after the old signer
stopped, required no new bundle, did not retain stale grants, and rejected missing/
corrupt state and retired-key payloads. This is stronger than same-process tests
and closes the isolated Linux policy-layer OS-boot-boundary evidence gap for G3-03.

**What this does not prove / still open:**

- The test binary is the host-agent policy package's `policy.test`, not the
  complete host-agent binary with its SSH/SFTP service, transfer subsystem, and
  operational lifecycle. The separate full-binary run above supplies that
  Linux restart evidence.
- No Windows OS restart is recorded. R10 records the real Windows suspend/resume
  run PASS ([R10 real evidence](windows-suspend-r10-real-evidence.md):
  user-triggered S0 Modern Standby, 393.2 s suspend gap, lease expiry closed the
  old SFTP channel with 0 post-resume I/O successes, new lease/new session
  accepted, offline re-analysis 8/8 PASS; G3-07 CLOSED within the
  single-Windows-11 user-mode Modern Standby boundary). The non-suspend
  [R10 selftest](windows-suspend-r10-selftest-evidence.md) records SELFTEST PASS
  16/16 (3-minute control, natural lease expiry at 60.0004 s, channel closure,
  authentication denial without a lease, new lease/new session; `suspend` is
  `null` and no gap exceeds 20 s) and remains a control only.
- This is an isolated QEMU/KVM harness with no network/loop devices/host mounts,
  not a production host-network/systemd deployment.
- The original policy-only experiment cannot close the full binary restart
  case by itself. No physical power-loss claim is made.

## Supporting code/test evidence (separate from the QEMU run)

In the earlier `9dd049c` change set, local Windows checks passed for `go vet ./...` and
`go test ./... -count=1` in `services/host-agent`, and
`cargo test --locked -p ownmesh-trust` in `apps/desktop`. The change adds:

- `services/host-agent/internal/agent/lease_run_test.go` — real loopback SSH+SFTP
  channels auto-close at automatic `Manager.Run` deadline, 300 s partition, and
  fallback resume; refresh is required before further I/O.
- `services/host-agent/internal/policy/clock_contract_test.go` — ±300 s wall-clock
  skew does not extend the monotonic lease deadline.
- `services/host-agent/internal/policy/clock_source_test.go` and
  `apps/desktop/crates/trust/tests/source_scan.rs` — static scans reject production
  AST calls to `QueryUnbiasedInterruptTime` (comments excluded).
- `services/host-agent/internal/agent/channel.go` — `channel_close` audit carries
  `RevokeReason`; `lease.rs` `on_resume()` fails closed for non-suspend-inclusive
  clocks even before the deadline and has unit coverage.
- `services/host-agent/internal/policy/reboot_proof_test.go` — strengthened
  persisted-pin/fresh-lease/no-stale-grant checks across independent process boots.

These strengthen G2-04/G3-07/G3-03; the separate
[R10 real Windows suspend evidence](windows-suspend-r10-real-evidence.md) adds
the real Windows suspend/resume-close PASS (G3-07 CLOSED within the
single-Windows-11 user-mode Modern Standby boundary), and the
[R10 selftest](windows-suspend-r10-selftest-evidence.md) remains a non-suspend
runtime control (16/16 PASS). Full host-agent binary Windows OS-restart evidence
and Windows service ACL enforcement are still not recorded; G3-03/#3b remain
PARTIAL.

## 简短中文索引

- **权威标准：** design 14 §1.5 G3-03 / §2 M0.5 #8.3（旧 signer 停止后跨重启持久
  pin、新 lease、无新 bundle、无陈旧 grant；缺失/损坏状态 fail-closed）。
- **Windows 进程：** `b4b7839` 以完整 `host-agent` 两次独立启动验证新策略前两个
  SSH 身份均被拒绝、K1 单签后只允许新身份、主机密钥未变、K0 退役；重复 5 次通过。
- **完整 Linux 重启：** 两次独立 KVM 启动中，`policy.test` 分别调用完整 `host-agent`，
  各运行一次 `TestHostBinaryRestart`，均无跳过且退出码为 0，启动 ID 不同。第二次启动
  仅 K1 签名，刷新前拒绝两个身份，刷新后只接受新身份。#8.3 聚焦用例通过，非发布包验证。
  这是早期基于 `37648b1+dirty` 的记录；其构建来源由下方 clean `14a9d5c` 复验补齐/取代，
  原始记录保留为历史。
- **clean `14a9d5c` 独立 KVM 复验：** 两个独立稀疏 checkout
  `14a9d5c71831d3f84453cea0afdf2f596e2839f5`（含 `be16c69`/`f30a512`），构建前后
  `git status` 均为空；Go 1.24.5 windows/amd64 交叉编译
  `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOPROXY=off GOWORK=off GOTOOLCHAIN=local`；
  `services/host-agent` 执行 `go build -buildvcs=true -trimpath -o host-agent
  ./cmd/host-agent` 与 `go test -c -trimpath -o policy.test ./internal/policy`（另
  `store.test`/`agent.test`）；服务 `go version -m` 显示 `vcs.modified=false`，两次重建
  4/4 工件字节一致。哈希：`host-agent`
  `125b350eabe5000914b3649a58981d5d80a9e5cd84178bdab784482bd13a7138`、`policy.test`
  `5169553d80cac5a13c4ee6012a96d80387c07103f7c7584f57189ecad5d87747`、`build.log`
  `f7beb98ee67dfce97eae7d2048735c5df4765d8f4dbb8971e756463edced1213`、`boot.log`
  `122bfc63f90cc44997ad7f8531c1c98a9d970efbb99acd8ef63c9d421f8e366b`、16 件
  SHA256SUMS 摘要 `0c04b8cb4c17e92a5c071d852eb1404b6c055a06617908761dabe16a3fe63cdd`。
  非 root QEMU 6.2.0 (`1:6.2+dfsg-2ubuntu6.32`) KVM、Linux `6.8.0-149-generic`、无 NIC、
  同一 32 MiB ext4 文件盘；输入 17 DEB+kernel 校验；`offline-selfcheck OK (6 groups)`；
  learn/resume 每阶段 `OM_REBOOT GATE/SETUP/DISK/MOUNT OK`、`TEST_COUNT 1`、`TEST_EXIT 0`、
  `GOTEST PASS`、`TEST PASS`、`SYNC OK`、`RESULT PASS`、`EXIT_CODE 0`；最终
  `BOOT_ID DIFFERENT`、`OVERALL PASS`、`HOST_CODE 0`、`GUEST_TMP_EMPTY`。宿主私有临时
  目录 `store.test -test.v -test.count=10` 两用例各 10 PASS；`agent.test` 三项定向用例
  各 5 PASS 无 skip。边界：非 Windows ACL/断电/正式发布包；R10 真实 Windows 挂起
  PASS 另见 [R10 真实证据](windows-suspend-r10-real-evidence.md)（G3-07 CLOSED，单台
  Win11 用户态 Modern Standby 边界；本 KVM 证据不替代），selftest PASS 16/16 为
  非挂起对照（见 [R10 selftest](windows-suspend-r10-selftest-evidence.md)）；#8.3
  聚焦重启仍关闭，完整 G3-03 仍为 PARTIAL。
- **host-key 7 天预公告/重叠期（G1-11/G3-03）：** 逻辑时间窗口验收在 clean `14a9d5c`
  独立副本上（仓库外只读证据）3/3 固定结果一致：K0 主机在双签重叠期验签并学习 K1、
  退役后 K1-only 重启成功、错过窗口 pin K0 主机返回 `no_pinned_signature` 且状态字节
  不变/SSH 拒绝、真实 rotate-token reauth bundle/变造拒绝/新状态目录提取 pins、
  Go 持久状态 ticket/挑战检查及 Go+Windows 进程测试。摘要：verification.log
  `5954adbe…`、build.log `dfbe8733…`、清单 `d6e67c26…`、`host-agent.exe` SHA-256
  `35a66425…`。签发端旧实现只公告 active/retiring、可立即激活/退役、meshctl 可设 1s
  overlap 的缺口已在 `6092a8e` 修复（pending+active+retiring 公告无 status；pending
  永不签名；`pending_announced_at`/`retiring_since` 7 天强制；迁移
  `0003_host_key_overlap` 保守按迁移时刻回填；meshctl KEY202 最小 7d/30d；backup
  revision 3），自动化测试通过（control-plane ruff+pytest 2 skipped、meshctl pytest、
  tools 152 passed、repo 23477 checks、contracts 5972 checks、vectors up to date）。
  修复后主机侧 R7 实测在 clean `e8430d4` 输入（输入与 `05e32e7` 无 diff）上记录
  （[host-key window R7 evidence](host-key-window-r7-evidence.md)）：Windows 完整
  `host-agent.exe` SHA-256 `e81b0e9c…d8328`、`windows2/exercise.py.log`
  `a205ac08…d5184`、26 项 SHA256SUMS 自身 `a0ca7f44…2c`、离线 audit 通过；覆盖
  pending 公告、逻辑时间 0/604799 拒绝与 604800 接受（两用途/两阶段）、9 个 Windows
  服务进程首次策略前拒绝 SSH、2 处损坏状态拒绝启动、在线/回归主机末秒学习、错过者
  持久字节不变、5 次真实 SFTP 读回、17 nonce、3/3 SSH 标识稳定、Go 真实票据验签、
  inventory rev 2→4→6→8 且 `policy_rev=2` 不变，以及 clean `7574d3c` `0002→0003` 两库
  迁移（`migration1/upgrade.py.log` `b0df47ea…b493`、CLI 矩阵 `9d4c920a…` 21/21）；
  `windows1` 因设备动作仅变 policy 与错误期望不符而中止，已隔离不计。目标权威前置
  条件修复见 [authority overlap evidence](authority-overlap-evidence.md)，clean 外部复验
  已在 clean `fab61c2` 通过（6 场景 11 次预期拒绝/全表快照不变、14 次允许操作
  `inventory_rev` 恰 +1/`policy_rev` 不变、真实 `0003→0004` 迁移链），真实
  30/180 天等待仍未做；KVM 拨钟 ±1s 证据待/进行中（未记录）；Windows pin-store
  DACL/write-through 代码已在 `6adaac2` 落地，Windows-latest CI `1cf9d67`/`b02005a`
  已跑 store ACL/reparse/owner/workspace/final-path 测试（13/13 全部成功）。边界：
  逻辑时间推进非真实 7 天等待、非系统重启、非安装器就地重新
  注册、未证明 Windows ACL/真实密码修改（真实 Windows 挂起已由 R10 单独记录 PASS；
  Windows OS 重启/服务 ACL 未声明）；`retire_host_key`
  不删除旧私钥文件，`meshctl keys rotate` 不改 control.db；`6092a8e` 的 run
  `50111738052` 因 desktop job 外部步骤卡住被取消，不宣称通过；其代码已包含在
  `1080dc4`，公开 CI run `50115584042` 为 **13/13 全部成功**验证；`e8430d4` run
  `50119068907` 为 **13/13**，`05e32e7` run `50120661070` 与 `fab61c2` run
  `50122989248` 均已完成 **13/13 全部成功**；`aaf19a2` run `50285940251` 12/13
  （唯一失败 Linux desktop GUI E2E `pacing_rate_exceeded`，其余 12 job 成功），
  `a55e2b3` run `50288633860` 13/13 全部成功，`2117c8e` 无独立 run id 记录，`c67e78d` run `50291859652` 取消
  （`c67e78d` 本地 meshctl 全量及 check_repo/check_contracts 通过），`6adaac2` run `50292067217` 取消，随后 Windows-latest CI `1cf9d67`/`b02005a` 13/13 全部成功并运行 store
  ACL/reparse/owner/workspace/final-path 测试。#8.3 聚焦重启保持
  CLOSED，完整 G3-03 与 #3 保持 PARTIAL。
- **原策略层实证：** 隔离 Linux amd64 QEMU/KVM（真实 `/dev/kvm`、非 root、私有 0700 临时目录、
  全新 32 MiB 磁盘、两次独立启动 learn→resume；宿主内核 `6.8.0-149-generic`；QEMU 6.2
  系列 deb 解包到用户目录；无系统修改/网络/loop 设备/host mount；
  `OM_REBOOT_KERNEL_RELEASE` 仅允许 `6.8.0-149-generic` / `6.8.0-155-generic`）。
  离线 selfcheck OK（6 groups）；两阶段均输出 `OM_REBOOT GATE OK`、`SETUP OK`、
  `DISK OK`、`MOUNT OK`、`TEST_COUNT 1`、`TEST_EXIT 0`、`TEST PASS`、`SYNC OK`、
  `RESULT PASS`、`EXIT_CODE 0`；最终 `BOOT_ID DIFFERENT`、`OVERALL PASS`、
  `HOST_CODE 0`。
- **原策略层边界：** harness 位于仓库外 `.cache`；被测为 host-agent policy 包测试二进制
  `policy.test`，不是完整 host-agent 二进制；只证明 Linux 真实启停边界下的持久 pin/
  新 lease/无新 bundle/无陈旧 grant，**不等于**完整 host-agent SSH 进程重启或 Windows
  OS 重启，也不覆盖真实 Windows suspend/resume-close（G3-07）；R10 selftest PASS
  16/16 为非挂起对照（见 [R10 selftest](windows-suspend-r10-selftest-evidence.md)）；
  R10 真实 Windows 挂起 PASS 已另行关闭 G3-07（单台 Win11 用户态 Modern Standby 边界，
  见 [R10 真实证据](windows-suspend-r10-real-evidence.md)）。
- **存储：** `f30a512` 在 Windows 的临时目录验证默认路径、替换、失败回滚和清理，
  竞态检测 10 轮通过；不证明服务身份专属 ACL，G3-03 全项仍为 PARTIAL。
