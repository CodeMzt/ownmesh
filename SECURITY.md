# Security Policy

OwnMesh protects access to personal devices and files. We take reports seriously and ask
everyone to avoid disclosing vulnerabilities publicly before a fix is available.

## Supported versions

| Version | Security support |
|---|---|
| 1.x (current development line; releases starting at 1.0.0) | Supported once released; security fixes are shipped in the latest minor and, where practical, the previous minor |
| Pre-1.0 tags, development snapshots, and forks | Not supported |

## Reporting a vulnerability

- Preferred (and active channel during solo-maintainer launch): GitHub **private
  vulnerability reporting** (Security → Report a vulnerability) on the `CodeMzt/ownmesh`
  repository.
- No separate monitored security email address is configured yet at launch; do not send
  reports to placeholder addresses.
- Do **not** open a public issue, discussion, or pull request that contains exploit details,
  tokens, keys, subscription URLs, or personal data.

Please include: affected version/commit, platform, component (control plane, host agent,
desktop, mobile, guards, release artifacts), severity and impact, prerequisites, minimal
reproduction, and any suggested fix. Redact real secrets and personal addresses.

## Response expectations

OwnMesh is maintained by a solo maintainer ([ADR-0012](docs/adr/0012-solo-maintainer-gates.md)).
Security reports are reviewed and triaged on a **best-effort** basis with **no contractual
response or remediation SLA**. We prioritize actively exploited and high-impact issues,
communicate progress inside the private advisory as work moves forward, coordinate
disclosure with reporters, and credit them unless they prefer anonymity.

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

- Build artifacts are produced unsigned in CI (or locally for Windows 11 DevEco HarmonyOS
  unsigned HAP builds per [ADR-0012](docs/adr/0012-solo-maintainer-gates.md)). For v1.0,
  releases ship `SHA256SUMS`, an offline Ed25519-signed `release-manifest.v1.json` +
  `.sig`, reproducible rebuild comparison records, `THIRD_PARTY_NOTICES.md`, and a
  GPL/MPL corresponding-source bundle. Public key anchors live in
  [`security/release-keys.json`](security/release-keys.json).
- At launch, a single offline maintainer key signs the release manifest; two-person
  custody activates only once a second maintainer joins
  ([ADR-0010](docs/adr/0010-release-signing-custody.md)). Sigstore/OIDC keyless signing,
  SLSA provenance, and full CycloneDX SBOM matrices are deferred post-1.0.
- Verify downloads using `tools/release/verify_release.py` and the published release
  checklist in [`docs/reviews/release-readiness-v1.0.md`](docs/reviews/release-readiness-v1.0.md).
- Reports touching release signing or custody receive highest priority; compromised keys
  are revoked, rotated, and disclosed via GitHub Security Advisories.
