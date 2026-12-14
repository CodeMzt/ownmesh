# Troubleshooting

English · [简体中文](../zh-CN/troubleshooting/README.md)

This guide is organised by **symptom**. Each section lists the likely causes, safe diagnostic
steps, and the fix. Design references are given for the governing behaviour and acceptance
test IDs; where the current repository cannot reproduce a step yet, the entry says so.

> **Current status.** OwnMesh is in active development and the M0.5 gate has not passed. Remote
> desktop/files E2E, real Headscale/Tailscale, real Hysteria 2/GOST, Docker Compose startup,
> and packaged clients are not verified. Some commands in the design (`meshctl doctor overlay
> <scope>`, `meshctl status`, `meshctl device ...`, `meshctl egress status`,
> `meshctl caddy apply-config`) do not exist in the current CLI skeleton; where an entry uses a
> current command it says so, and otherwise it describes what to inspect directly. See
> [milestones and evidence](../development/milestones-and-evidence.md).

## Pick a symptom group

| Page | Symptoms |
|---|---|
| [Overlay and onboarding](overlay-and-onboarding.md) | VPN will not connect; join profile stuck; final profile not arriving; profile validation errors; `bootstrap_invalid` / `bootstrap_fetch_failed` / 404 / `bootstrap_consumed`; fingerprint or trust-anchor mismatch; restored-instance fail-closed; mobile background/VPN permission |
| [Console, auth, and devices](console-auth-and-devices.md) | Admin console unreachable / 403 / 502; login fails; TOTP rejected; `verifier_upgrade_failed`; step-up/Fresh problems; 401 vs 403; permissions cannot be saved; clipboard grant unavailable; device disabled and Enable fails; reset enrollment; trusted devices/sessions; restore quarantine banner |
| [Remote desktop and files](remote-desktop-and-files.md) | Connect disabled; VncAuth/desktop password failure; RFB pixel-format/encoding/protocol errors; view-only cannot control; clipboard denied; session dropped or lease expired; file workspace read-only; upload/resume failures; host transfer expired; `needs_reselect`; rate limit/queue/background |
| [Egress](egress.md) | Egress pending / overlay-only; auth always denied; TLS pin failures; firewall blocks / private targets fail; metrics/health/traffic errors; split egress cannot reach `internal.<domain>`; UDP 443 conflicts |
| [Server and maintenance](server-and-maintenance.md) | Host-agent policy fetch fails; `policy-keys.json` missing/corrupt; host restart needs a new lease; channel denied; Caddy config/ACME/TLS problems; Headscale unreachable; Compose/Docker issues; maintenance freeze; SQLite busy/locked/full; restore quarantine reconciliation; readiness failures; disk/time |

## Safe diagnosis rules

- **Never disable security checks to get past an error:** no "trust anyway" for fingerprints,
  no skipping TLS or SPKI pin validation, no accepting `None` VNC security, no widening the
  egress firewall, no setting `allow_private_targets = true`, no editing `policy-keys.json`,
  no clearing `restore_state.quarantined` or editing `control.db` by hand.
- **Do not add public DNS records** for `admin.<domain>` or `internal.<domain>`, and do not
  bypass pin checks with hosts-file entries.
- **Collect diagnostics first:** client `Copy diagnostics` (redacted), exact error codes, UTC
  time, app/server versions, recent changes, audit/host-agent log lines with identifiers.
  Never share locators, QR codes, bundle JSON, tokens, passwords, verification codes, TOTP
  seeds, cookies, or private keys; see
  [privacy and diagnostics](../user-guide/privacy-and-diagnostics.md).
- **Operator changes:** take a verified backup before risky changes, use
  `meshctl backup create`/`restore --quarantine` rather than direct database edits, and check
  `meshctl doctor` / `meshctl keys status` first.
- **Suspected compromise:** stop using the device, revoke it from the console (Fresh), rotate
  the admin password/keys, and report privately via [`SECURITY.md`](../../SECURITY.md).

## Command status used in this section

`meshctl` commands that really exist today: `config init|validate|render`, `bootstrap`,
`keys status|rotate|pins`, `backup init-key|create|verify|combine|restore|thaw`,
`restore --quarantine`, `egress join-token`, `host-agent init-config|verify-pins`, `doctor`.
Placeholders that exit 4: `egress join|register|status`, `device ...`, `target ...`. Everything
else named in design 10 (for example `meshctl status`, `meshctl caddy apply-config`,
`meshctl upgrade`, `meshctl admin`, `meshctl support bundle`) is planned, not available.

Design-level diagnosis references: [design 10 §5.6](../design/10-deployment-and-operations.md),
[design 01 §8](../design/01-system-architecture.md),
[design 07 §2–§3](../design/07-ux-and-interaction.md), and the M0.5 evidence requirements in
[design 14 §2](../design/14-delivery-roadmap.md).
