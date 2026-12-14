# Security Policy

OwnMesh protects access to personal devices and files. We take reports seriously and ask
everyone to avoid disclosing vulnerabilities publicly before a fix is available.

## Supported versions

| Version | Security support |
|---|---|
| 1.x (current development line; releases starting at 1.0.0) | Supported once released; security fixes are shipped in the latest minor and, where practical, the previous minor |
| Pre-1.0 tags, development snapshots, and forks | Not supported |

## Reporting a vulnerability

- Preferred: GitHub **private vulnerability reporting** (Security → Report a vulnerability)
  on the `CodeMzt/ownmesh` repository.
- Alternative: email the maintainer address listed in `MAINTAINERS.md` (published at launch)
  with “OwnMesh security” in the subject. Encrypt sensitive details if possible.
- Do **not** open a public issue, discussion, or pull request that contains exploit details,
  tokens, keys, subscription URLs, or personal data.

Please include: affected version/commit, platform, component (control plane, host agent,
desktop, mobile, guards, release artifacts), severity and impact, prerequisites, minimal
reproduction, and any suggested fix. Redact real secrets and personal addresses.

## Response targets

| Phase | Target |
|---|---|
| Acknowledge report | ≤ 2 business days |
| Initial triage and severity | ≤ 5 business days |
| Critical fix or mitigation | ≤ 7 days |
| High fix | ≤ 30 days |
| Medium fix | ≤ 90 days |
| Low fix | Next scheduled release |
| Active exploitation | Containment begins ≤ 24 hours |

Timelines are best-effort targets; complex issues may need longer, with status updates at
least weekly. We will coordinate disclosure with reporters and credit them unless they
prefer anonymity.

## Scope

In scope:

- Authentication, session/CSRF/step-up and Fresh-verification bypasses, trusted-device key
  issues, credential derivation, token handling, bootstrap/signature verification.
- Authorization bypasses (direction grants, clipboard, view/control, host-policy leases),
  host-agent SSH channel escape, RFB policy guard bypass, raw VNC reachability, privilege
  escalation, path traversal, symlink/ADS/reparse issues in file operations.
- Egress-auth bypass, traffic accounting manipulation relevant to quota/security.
- SSRF, request smuggling, header/trust confusion, TLS/pin bypass, replay, rollback, or
  restore-quarantine bypass.
- Secret disclosure via logs, IPC, crash data, package contents, backups, or releases.
- Supply-chain issues in our build/release pipeline or dependencies we ship.

Out of scope (unless chained with an in-scope issue):

- Attacks requiring a compromised admin OS account, root/host kernel compromise, or physical
  access to an unlocked, already-authenticated device.
- The inherent 8-byte VncAuth limitation inside the authenticated SSH tunnel (documented
  design constraint; backend remains loopback-only and guarded).
- Self-XSS, missing hardening headers with no demonstrated impact, outdated dependency
  versions with no reachable vulnerability, and denial of service requiring unlimited
  resources against an already trusted admin session.
- Third-party projects (report to Headscale, sing-box, Hysteria, GOST, Caddy, VNC servers,
  operating systems, or app stores directly).
- Guards are optional safety rails, not a defense against local administrators or kernel
  compromise; bypasses through administrator rights are out of scope.

## Safe harbor

We will not pursue legal action against researchers who act in good faith, avoid privacy
violations and data destruction, test only on their own instances or explicit test
deployments, stop and report promptly after discovering a vulnerability, and do not exploit
findings beyond what is needed to demonstrate impact.

## Release security

- Build artifacts are unsigned in CI; releases are signed in an offline environment or
  organization HSM with published public anchors (`security/release-keys.json`), SBOM, and
  checksums. Verify downloads as described in the release notes.
- Reports touching release signing or custody are treated as critical; maintainers follow
  the key-rotation and incident-response runbooks in the design docs and release notes.
