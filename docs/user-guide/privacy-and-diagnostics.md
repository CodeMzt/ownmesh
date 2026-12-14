# Privacy, logs, and sharing diagnostics safely

English · [简体中文](../zh-CN/user-guide/privacy-and-diagnostics.md)

OwnMesh is self-hosted: your devices talk to the instance you or your operator run. The product
sends no outbound notifications in 1.x and collects no telemetry. This page explains what is
stored where, what logs and diagnostics contain, and how to share a problem report without
leaking credentials. Design sources: [design 04](../design/04-security-trust-model.md),
[design 07 §3.8](../design/07-ux-and-interaction.md), [design 10 §5.5](../design/10-deployment-and-operations.md).

## What is stored where

| Data | Where it lives | Notes |
|---|---|---|
| Bootstrap bundles and locators | Your device plus the server's sealed bundle store (`bootstrap_bundles`) | Single-use, ≤ 15 min; the server stores the exact signed bytes encrypted with a key derived from the instance master key. Consumed, expired, superseded, revoked, reset, or restored bundles are erased |
| Subscription token, trust anchors, device keys | Device secure storage (platform keystore/HUKS/Android Keystore; web uses a non-extractable P-256 key in IndexedDB) | Tokens are stored as hashes on the server and never shown in device rows, logs, or diagnostics |
| Transfer journals | Device local app data | Paths and filenames are encrypted with a device-held key; the journal never stores plaintext paths, host temp names, or root folder paths |
| Remote desktop credentials | Native/trusted core only; optionally saved for one exact binding after a successful authentication | Never logged, never shown in diagnostics, zeroized after use |
| Clipboard contents | In memory only during an explicit copy/paste | Never read in the background, never logged, never included in diagnostics |
| Device inventory, permissions, audit log, traffic history | Server database (SQLite) | Audit is a hash chain retained per `control.audit_retention_days` (default 180); pruning requires a signed archive first (export tooling is not complete yet) |
| Host policy keys and host key | Managed host's OS-protected local files (`policy-keys.json`, host key) | Public pins/tombstones only; grants, peers, and leases are memory-only |
| Backups | Host-side helper output in the backup directory; encryption key kept offline | Exclude from chat/issue attachments; see [backup and restore](../self-hosting/backup-restore-and-keys.md) |

## Logs and redaction

- Server logs are structured JSON with timestamp, level, service, event, request id, and device
  identifiers where relevant. Tokens, cookies, passwords, full subscription URLs, and message
  bodies must be redacted.
- The public bootstrap lookup and portal access logs redact credentials: routes are recorded as
  `/api/v1/bootstrap/[redacted]`, `/sub/[redacted]`, and `/usage/[redacted]`; raw bootstrap IDs,
  locator queries, and subscription tokens are never logged. Query strings are not logged on
  admin or internal routes. Caddy and application logs must not log request/response bodies.
- Audit events are written transactionally with a hash chain. Events cover sign-in, step-up,
  device lifecycle, egress, backups, quarantine, and host-agent security decisions
  (`auth_success`, `rfb_violation`, `rfb_close`, `lease_expired`, `policy_downgraded`,
  `sftp_denied`, `channel_denied`, and similar). Clipboard text, credentials, ticket payloads,
  and file contents are never logged.
- Egress logs redact credential-like fields and inline bearer values; device IDs are never
  Prometheus labels.

## "Copy diagnostics"

The clients provide a **Copy diagnostics** action on boot/login errors, the Network screen, and
About. It includes only:

- app version and platform,
- control origin host,
- last sync time and VPN state,
- recent redacted error codes.

It **must exclude** tokens, cookies, clipboard contents, device/overlay addresses, device
names, remote desktop credentials, personal file paths, internal temp/trash paths, host
transfer ids, bootstrap locators/QR codes/bundle JSON/bootstrap IDs, and local root paths.
You can still choose to share an address or device name separately after reading it in the app.

> **Status.** The diagnostics content is specified and the web console has diagnostics UI and
> tests; native clients are not packaged yet, so check what your build actually includes before
> pasting a report. A server-side redacted `meshctl support bundle` is planned but not in the
> current CLI skeleton.

## Safe sharing checklist

When you ask for help (issues, forum, operator chat):

1. Start with **Copy diagnostics** from the app, or the redacted server diagnostics if you are
   the operator.
2. Include the exact error code text (for example `fresh_login_required`,
   `bootstrap_invalid`, `unsupported_pixel_format`), the screen or step, the approximate time in
   UTC, and whether it reproduces.
3. Include app version, platform, and server version if known.
4. Explain what changed recently (new bundle, key rotation, restore, device disabled, network
   switch).
5. Read the report once before sending: remove anything you did not intend to share.

**Never post or send:**

- a bootstrap locator, QR code, bundle JSON, subscription URL, or any token;
- the admin password, a verification code, the TOTP seed, or session cookies;
- private keys, `master.key`, `admin.verifier`, `admin.totp`, `backup-encryption.key`, backup
  signing keys, `ops.token`, device private keys, or VNC passwords;
- complete server logs or backups without reading them first (they may contain device names,
  addresses, or file names even when secrets are redacted);
- screenshots that show the one-time bundle screen, subscription URLs, or diagnostics with
  device names you do not want public.

If you suspect a device is lost or compromised, do not post details publicly: use the private
security channels in [`SECURITY.md`](../../SECURITY.md), and ask the operator to revoke the
device / rotate the admin password and keys from the console or server shell (see
[Devices and permissions](devices-and-access.md) and
[self-hosting operations](../self-hosting/operations.md)).
