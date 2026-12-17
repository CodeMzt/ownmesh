# G3-03 Real OS Reboot Evidence (Isolated Linux QEMU/KVM)

**Scope:** this records one real two-boot OS-boundary exercise for the host-agent
policy layer (G3-03 / M0.5 #8.3). It narrows the Linux policy-layer reboot gap; it
does **not** claim a complete host-agent binary restart or any Windows runtime test,
so M0.5 #8.3 / G3-03 remain PARTIAL with the remaining items recorded below.

## Authority standard

[design 14 §1.5 G3-03](../design/14-delivery-roadmap.md) requires old-only host
overlap learning; complete process/OS restart after the old signer stops using
persisted pins, a fresh lease, no new bundle and no stale grants; missing vs corrupt
state handling; installation pins never rolling back learned state; unknown witness
ignored; malformed signature/duplicate `kid` rejected; payload pinned to old key
after retirement rejected; host/ticket verification rules; and Windows/Linux pin
paths plus temp+fsync+atomic-write tests. Design 14 §2 M0.5 criterion 8(3) is the
same host-rotation restart closure case. The evidence below is the real OS-reboot
edge of that requirement only.

## Environment and fixed versions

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
  not the complete host-agent service binary. The isolated QEMU/KVM run is part of the
  current local uncommitted change set, not a committed repository revision.

## Command outline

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

## Observed output markers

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

## Interpretation and boundaries

**What this proves:** under a real isolated Linux QEMU/KVM boot boundary, the
host-agent policy test binary persisted pin state across two independent boots,
remained pinned to learned keys, obtained a fresh lease after the old signer
stopped, required no new bundle, did not retain stale grants, and rejected missing/
corrupt state and retired-key payloads. This is stronger than same-process tests
and closes the isolated Linux policy-layer OS-boot-boundary evidence gap for G3-03.

**What this does not prove / still open:**

- The test binary is the host-agent policy package's `policy.test`, not the
  complete host-agent binary with its SSH/SFTP service, transfer subsystem, and
  operational lifecycle. A complete host-agent binary process/OS restart test on
  Linux is still missing.
- No Windows OS restart, Windows suspend/resume-close, or Windows runtime evidence
  is recorded. The real Windows suspend/resume-close test remains **BLOCKED** on a
  suitable Windows suspend-capable environment.
- This is an isolated QEMU/KVM harness with no network/loop devices/host mounts,
  not a production host-network/systemd deployment.
- Therefore **M0.5 #8.3 and G3-03 remain PARTIAL**, with remaining work limited to
  the complete host-agent binary process/OS restart (Windows and Linux), real
  Windows suspend/resume-close, and the corresponding recorded evidence. No
  physical power-loss claim is made.

## Supporting code/test evidence (separate from the QEMU run)

In the current local change set, local Windows checks passed for `go vet ./...` and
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

These strengthen G2-04/G3-07/G3-03 but do not replace the real Windows
suspend/resume-close or full host-agent binary OS-restart evidence.

## 简短中文索引

- **权威标准：** design 14 §1.5 G3-03 / §2 M0.5 #8.3（旧 signer 停止后跨重启持久
  pin、新 lease、无新 bundle、无陈旧 grant；缺失/损坏状态 fail-closed）。
- **实证：** 隔离 Linux amd64 QEMU/KVM（真实 `/dev/kvm`、非 root、私有 0700 临时目录、
  全新 32 MiB 磁盘、两次独立启动 learn→resume；宿主内核 `6.8.0-149-generic`；QEMU 6.2
  系列 deb 解包到用户目录；无系统修改/网络/loop 设备/host mount；
  `OM_REBOOT_KERNEL_RELEASE` 仅允许 `6.8.0-149-generic` / `6.8.0-155-generic`）。
  离线 selfcheck OK（6 groups）；两阶段均输出 `OM_REBOOT GATE OK`、`SETUP OK`、
  `DISK OK`、`MOUNT OK`、`TEST_COUNT 1`、`TEST_EXIT 0`、`TEST PASS`、`SYNC OK`、
  `RESULT PASS`、`EXIT_CODE 0`；最终 `BOOT_ID DIFFERENT`、`OVERALL PASS`、
  `HOST_CODE 0`。
- **边界：** harness 位于仓库外 `.cache`；被测为 host-agent policy 包测试二进制
  `policy.test`，不是完整 host-agent 二进制；只证明 Linux 真实启停边界下的持久 pin/
  新 lease/无新 bundle/无陈旧 grant，**不等于**完整 host-agent SSH 进程重启或 Windows
  OS 重启，也不覆盖真实 Windows suspend/resume-close。因此 #8.3/G3-03 仍为
  **PARTIAL / BLOCKED**（完整二进制 OS 重启、Windows 环境待补）。
