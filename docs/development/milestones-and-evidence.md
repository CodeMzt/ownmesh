# OwnMesh v1.0 launch scope and evidence

[Deploy a server](../../deploy/SERVER.md) · [Connect devices](../user-guide/connect-devices.md) · [Full-stack field notes](../reviews/full-stack-iterations.md)

English · [上线前待办（简体中文）](../zh-CN/development/milestones-and-evidence.md)

## Current work

The [launch checklist](../zh-CN/development/milestones-and-evidence.md) holds the eight
remaining outcomes for v1.0. Record build evidence once in the
[product acceptance table](../reviews/release-readiness-v1.0.md).
M0.5 closed within its protocol and deployment scope. M1 E1–E11 are signed off.
Keep the existing network and exit service available throughout the trial.

Start with the computer the user wants to reach. Carry that selection into a full-screen
session or its folder. On a phone, the pointer and keyboard must be usable while the
remote target stays visible. A separate scrolling panel lost the target during the
phone trial. [Design 07 §3.6](../design/07-ux-and-interaction.md) defines the interaction.

Group feedback under the existing outcomes. Expand launch scope for a blocked task,
data loss, unauthorized access, inability to roll back or a release obligation.
Keep further refinements for after launch.

The [26 December integration trials](../reviews/release-readiness-v1.0.md#integration-trials--2026-12-26-utc)
covered a HarmonyOS phone controlling an isolated Linux desktop, changing
orientation without reconnecting, and returning a renamed file with identical
contents. A later connection timed out even though the controller had answered.
The same record covers browser key revocation, replacing one key on the desktop,
and recovery after the test server's service credential expired. The latest Linux
installer ran in an isolated desktop. We inspected the Windows installer offline.
Those builds predate the theme work.

[Lines and Focus](../../design/product/README.md) now use the existing light,
dark and system preferences in the apps. The [27 December checks](../reviews/release-readiness-v1.0.md#theme-integration--2026-12-27-utc)
separate installed clients, local fixtures and remaining device trials.
All eight outcomes remain open.

The [four connection and transfer checks](../reviews/release-readiness-v1.0.md#connection-and-transfer-checks--2026-12-28-utc)
cover desktop startup, isolated TigerVNC, reconnects and changes to target addresses.
Physical mobile handover and the intermittent Windows TLS wait are still open.

## Handover review · 2026-12-23

These observations describe the earlier build. See the release review for current results.

Directory-based work left interfaces untested across their boundaries. The desktop GUI
harness seeded identity. Harmony static tests required a diagnostic build without native
libraries. ADR-0012 moved hardware checks to the client milestones. The old distribution
checklist did not carry those requirements forward.

## Verification budget

Check the changed behavior with the smallest useful test or visual preview. Batch phone
and tablet work into integration sessions. Use hardware earlier only for an issue that
depends on it. Reuse the same target, files and session to cover several acceptance
criteria. Run the required CI and release checks on the proposed revision. Repeat the
affected paths when behavior or packaging changes. Redact credentials and device details.

See [control-plane design](../design/02-control-plane-data-api.md) for device-write retry semantics, and [client integration](../reviews/client-integration.md#设备写入重试边界) and [Linux integration](../reviews/linux-integration-report-4.md) for observed behavior.
