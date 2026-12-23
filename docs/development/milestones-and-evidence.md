# Milestones and evidence status

English · [简体中文](../zh-CN/development/milestones-and-evidence.md)

## Current work

M0.5 closed within its protocol and deployment scope. M1 E1–E11 are signed off.
M2 installation and M3–M5 clients still need work. M6 packaging and recovery rehearsals
can proceed independently. Keep existing networks in service.

Use the [product acceptance table](../reviews/release-readiness-v1.0.md) for the RC
decision and [design 14 §3](../design/14-delivery-roadmap.md) for execution order.
Designs describe intent. Historical reports cover their own builds and environments.

## Handover review · 2026-12-23

Directory-based work left interfaces untested across their boundaries. The desktop GUI
harness seeded identity. Harmony static tests required a diagnostic build without native
libraries. ADR-0012 moved hardware checks to the client milestones. The old distribution
checklist did not carry those requirements forward.

| Boundary | Reproduction at `9f76103` | Next demonstration |
|---|---|---|
| First operator | `first_boot.py` leaves first issuance separate. Reference session API 200, admin root and deep link 404 | An operator joins from the first local bundle, then enrolls another device through the console |
| Managed host | Both `host_agent_config` platform outputs fail on `schema` with the Windows agent. The example passes | Unedited output, valid policy on first boot and restart |
| Desktop | Setup offers retry only. `bundle_apply_trust` returns `network_profile_applied=false`. Linux lacks a system vault | Clean Windows install connects to Linux, then reverse roles without test keys |
| HarmonyOS | Default HAP has no .so, VPN startup is empty, target fingerprint is missing and file calls return unsupported | Tablet joins, routes and resumes, then controls a host and reads a file back. Verify phone next |
| Android | Measured APK disables real SSH | Remeasure with SSH enabled and exercise network, remote and files on arm64 |

**Progress since that reproduction.** Local first-device issuance and overlay-only
administration are deployed on the isolated server. The tablet fetched the signed
bundle, verified its independent fingerprint, registered and reconnected after an
in-place upgrade. The overlay session endpoint returned 200. With exit routing
selected, a public HTTPS read succeeded and HY2 recorded traffic in both directions
for the tablet. An authenticated operator then loaded overview, devices, permissions
and trusted devices. HUKS key registration and a subsequent device-key login succeeded.
Enrollment of a second device remains open. Windows and Linux accepted generated
agent configurations for IPv4 and IPv6. Desktop setup and Linux credential storage still need installed-client
verification. See [current gaps](../reviews/release-readiness-v1.0.md).

## Working agreement

- Deliver the smallest reproduction, fix and regression test across producer and consumer.
  Do not require a second CLI interface for actions already available through a working UI.
- Start with a separate deployment and test directory. Keep SSH, administration and the
  existing egress working. Begin with the tablet. Keep bound desktops online. Switch only proven
  functions. Roll back by disconnecting the trial, restoring the profile and verifying
  administration, DNS and ordinary sites.
- Record device, build, network, action, expected and observed outcomes. Restore access
  first on disruption. Redact accounts, private addresses and credentials. Reuse a
  valid observation across checks without asking the maintainer to repeat the run.

### Device write retry boundary

`POST /api/v1/devices`, `POST /api/v1/devices/{device}/actions` and
`DELETE /api/v1/devices/{device}` require one `Idempotency-Key` (8–128 URL-safe
characters). Receipts are scoped to the calling source admin device across login
refreshes; effective retention is `retention.idempotency_hours` (default 24 h, range
1–168 h). The same method/path/`If-Match`/canonical body replays the stored outcome with
`Idempotent-Replayed: true`; different input or uncertain external issuance returns
`409 idempotency_conflict`; concurrent work returns `409 idempotency_in_progress`; a
stale pending reservation returns `409 idempotency_conflict` for the remainder of
retention and is not automatically reissued. One-time `enroll`/`rotate-token` secrets are
omitted on replay (`replay_secret_omitted: true`); a replacement must be requested
explicitly with a fresh key after checking device state.

Clients keep unresolved keys in memory only, scoped to authenticated session/device
identity, operation, target and confirmed request fields. The same confirmed intent
reuses its key across retries; editing a draft or request field creates a new intent key
and does not clear all other saved keys. Cleanup differs by client: Web clears unresolved
dialog/scope keys on close, navigation, target change, account switch or sign-out and
drops late responses; Desktop shares the Web renderer lifecycle, Rust stores no keys and
never retries HTTP itself; HarmonyOS clears all intents on session/device identity switch,
sign-out, 401 expiry or Preview toggle, while closing/reopening the sheet or switching
devices only invalidates the in-flight attempt; Android clears all keys on new session
login, 401 expiry, logout or forget-local, while dismissing a dialog does not clear all
keys. On replay, clients discard one-time bundle/locator material and require explicit
fresh-key replacement. The current isolated Caddy/dual-TUN/Headscale run verified create
replay and altered-request conflict, `enroll` replay non-secret receipt, DELETE replay
returning the original response and the pre-test active-device list, and same-round
encrypted restore; see [Linux report 4](../reviews/linux-integration-report-4.md) and the
[client record](../reviews/client-integration.md).
