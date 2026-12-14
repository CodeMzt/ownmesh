# OwnMesh vulnerability disclosure and security response

This file holds the disclosure metadata referenced by [`../SECURITY.md`](../SECURITY.md) and
required by `docs/design/13-open-source-governance.md` §6 and
`docs/design/04-security-trust-model.md` §9.4.

> **Launch placeholders:** the reporting address `security@example.test`, the PGP key
> fingerprint, and `security/pgp-key.asc` are placeholders that MUST be replaced with real,
> monitored values before the first public release. No PGP key is fabricated in this
> repository. The canonical policy also appears in the root `SECURITY.md`; if this file and
> `SECURITY.md` diverge, resolve the difference before launch.

## Supported versions

- The latest minor and the previous minor in the 1.x line receive security fixes.
- Older minors and pre-1.0 snapshots are end-of-life and receive no security fixes; upgrade
  to a supported release. The release notes and `CHANGELOG.md` record fixed versions.

## Reporting channels

- **Preferred:** GitHub private vulnerability reporting on this repository (Security →
  Report a vulnerability). Reports stay in a private advisory until coordinated disclosure.
- **Alternative:** `security@example.test` (placeholder; replaced before launch). Encrypt
  sensitive details with the security PGP key published at `security/pgp-key.asc` (key and
  fingerprint to be published before launch).
- **Do not** open public issues, pull requests, or Discussions for undisclosed
  vulnerabilities. Never include live tokens, passwords, private keys, subscription URLs, or
  operator data in a report; redact logs and screenshots.

## What to include

- Affected version(s) and component (control plane, web/desktop app, mobile app, host
  agent, egress, guards, deploy tooling, contracts).
- Impact and the security property affected (for example trust-document verification,
  Fresh/step-up, host-policy lease, egress firewall, release chain).
- Reproduction steps or a minimal proof of concept, and any precondition.
- Redacted logs or evidence, contact information, and credit preference (public credit
  unless declined).
- Whether the issue is under active exploitation.

## Scope and safe harbor

**In scope:** this repository's source, contract definitions, generated artifacts, release
manifests and signing metadata, and the documented deployment surfaces (portal, overlay-only
admin/internal vhosts, public Headscale allowlist, egress listeners, host-agent SSH
subsystem, guards).

**Out of scope:** vulnerabilities requiring a compromised owner device or host root,
operator misconfiguration contradicting documented invariants (for example exposing admin
DNS publicly, disabling firewall rules, publishing `deployment.toml` secrets), third-party
upstream issues without an OwnMesh-specific impact (report upstream), social engineering,
physical attacks, denial of service from unbounded resource exhaustion without a
security-boundary bypass, and findings from automated scanners without a demonstrated
impact.

**Safe harbor:** good-faith research that follows this policy, avoids privacy violations,
data destruction, and service degradation, and gives reasonable time to fix before
disclosure will not be pursued by the project. Do not test against instances you do not own
or have explicit permission to test.

## Response targets

| Stage or severity | Target |
|---|---|
| Acknowledge report | ≤ 2 business days |
| Triage | ≤ 5 business days |
| Critical fix or mitigation | ≤ 7 days |
| High fix or mitigation | ≤ 30 days |
| Medium fix or mitigation | ≤ 90 days |
| Low fix | Next release |
| Active-exploitation incident containment | ≤ 24 hours |

Severity is assigned during triage and may be raised when exploitation is observed.
Active-exploitation containment applies regardless of initial severity classification.

## Disclosure

- Default embargo: 90 days from report or the fix release, whichever comes first. Earlier
  disclosure may be coordinated when a fix is available or exploitation is active.
- Advisories are published via GitHub Security Advisories; security fixes are called out in
  `CHANGELOG.md` under Security; a CVE is requested when warranted; reporters are credited
  unless they decline.
- The date and fixed versions of each advisory are recorded. A post-release review checks
  whether the issue class needs a new test or lint rule.

## Bounty and security team

- No monetary bounty is offered at launch. Public credit is offered unless declined.
- The security officer role exists from launch and may be held by the founder maintainer;
  once a second maintainer exists, at least two maintainers hold the security role, one as
  security officer, and triage/fix decisions involve one uninvolved maintainer. Conflicts of
  interest are recused.

## Incident response and key compromise

If a signing key, token, or secret is suspected to be exposed: pause releases and signing;
revoke the affected key and related tokens; audit workflow logs, artifacts, and access
records; publish an advisory with affected versions and artifacts; publish a key-rotation
statement signed by the old key (when still trusted) and the new key; re-sign and re-release
artifacts, removing compromised assets while retaining evidence; tell users how to update
pinned keys and which artifacts to distrust; complete a post-incident review. Committed
secrets are treated as public and rotated immediately; history rewriting is never the
remediation.

Release-key custody, registry, and verification details are in [`README.md`](README.md) and
[`release-keys.json`](release-keys.json).
