# Governance

OwnMesh is an open-source project built in public under GPL-3.0-or-later. This document
explains who decides what, how disagreements are resolved, and how maintainers are added or
removed.

## Launch governance (bootstrap phase)

At the initial open-source launch the project has **one human maintainer (the founder)**,
supported by contributors and delegated coding agents. We do not invent roles or claim
multi-person custody that does not exist:

- The founder acts as maintainer, release manager, and security contact until additional
  maintainers are appointed. Responsibilities may be delegated in writing (for example a
  release checklist owner) without changing quorum.
- Significant decisions (architecture, security model, license, platforms, breaking API or
  protocol changes, delegation of signing) require a public proposal (issue/Discussion or
  ADR) and a **7-day lazy-consensus window**: the maintainer approves after considering
  feedback; unresolved objections are answered in the decision record.
- Routine fixes, docs, tests, and small improvements merge with maintainer review and
  passing CI.

## Steady state (three or more maintainers)

- Maintainers are listed in `MAINTAINERS.md` with areas of ownership.
- A new maintainer is nominated by an existing maintainer, has a sustained contribution
  record, and is confirmed by at least two current maintainers with no unresolved objection
  after 7 days.
- Significant decisions require approval from at least **two maintainers** (lazy consensus
  after a 7-day comment period); security-sensitive changes touching `services/host-agent`,
  `04-security-trust-model`, auth, signing, or authorization require two approvals, one of
  whom is a security officer.
- A maintainer may step down or become emeritus at any time. Removal for inactivity (12
  months) or misconduct requires two maintainer approvals (with recusal for conflicts).

## Decision records

- Architecture, license, security, API, platform, and release-custody decisions are recorded
  as ADRs in `docs/adr/` and amended rather than silently rewritten.
- Design documents are the source of truth for behavior; code, tests, contracts, and copy
  follow them. Material changes update the design docs in the same PR.

## Voting and escalation

We prefer lazy consensus. If consensus fails after the comment period, maintainers vote;
each maintainer has one vote and a simple majority wins (ties go to the release manager for
release matters, otherwise the change is deferred). Security reports and Code of Conduct
cases are handled privately by uninvolved maintainers (or the founder during bootstrap).

## Release signing and custody

- During the launch phase the maintainer signs releases in an offline environment or with an
  organization HSM/hardware token, publishes public anchors, SBOM, checksums, and a
  reproducible verification procedure, and records the evidence in the release notes.
- When a second maintainer is appointed, release signing requires **two-person control**
  (split custody or two approvals in the protected signing environment). Until then, no
  document may claim dual control.
- Container images are signed keyless (Sigstore/OIDC) with provenance in the release
  workflow and referenced by digest in the signed release manifest.

## Amendments

Changes to this document follow the significant-decision process and are recorded in the
PR/ADR. Questions about governance can be raised in GitHub Discussions or privately with
the maintainer.
