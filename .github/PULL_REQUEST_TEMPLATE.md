# Pull request

## Summary

<!-- What changes, why, and what user/operational problem it solves. Keep one concern per PR. -->

- Squash title (Conventional Commit, becomes the CHANGELOG entry):
  `<type>(<scope>): <summary>`

## Scope and risk

- [ ] One concern only; unrelated refactors are split out.
- [ ] Risk, rollout, and rollback notes are described below (or "low risk, no rollout impact").
- [ ] No operator data, personal paths, real domains, credentials, tokens, keys, or generated build artifacts are included.
- [ ] Private keys/certificates and local state are not committed; screenshots/logs are redacted.

## Design and contracts

- [ ] Linked design section or accepted ADR for behavior/contract changes: <!-- e.g. 02 §4.6, ADR-0011 -->
- [ ] Contract/vector impact checked (`contracts/README.md`); breaking wire changes bump the protocol/schema version and add vectors for every consumer.
- [ ] `tools/vectors/build_vectors.py --check` passes if vectors or bootstrap examples are affected.
- [ ] Generated files are produced by scripts and not hand-edited; lockfiles reviewed where changed.

## Tests and evidence

- [ ] Tests added or updated for the changed behavior (unit/integration/contract/adversarial as applicable).
- [ ] Positive, negative, and boundary cases covered; fail-closed behavior verified where security-relevant.
- [ ] Manual verification steps and results are listed below; no results are claimed without being run.

## UI, copy, and documentation

- [ ] UI strings updated in both `contracts/i18n/en.json` and `contracts/i18n/zh-CN.json` with matching logical keys/placeholders and plural forms.
- [ ] Glossary terms from `contracts/i18n/glossary.json` reused; no forbidden alternatives or legacy brand names.
- [ ] User-facing documentation and design/ADR zh-CN mirrors updated in the same PR or a linked follow-up within the translation window.
- [ ] Screenshots for UI changes (light and dark, English and Chinese) are attached or the change is not visual.
- [ ] Accessibility checked (keyboard, focus, contrast, reduced motion/transparency, 200% text/zoom) for UI changes.

## Release and security

- [ ] No secrets, signing material, or workflow permission escalation added; CI stays least privilege (`contents: read`) and actions stay commit-pinned.
- [ ] Signing/release custody rules (ADR-0010, 13 §6) respected; no release signing in ordinary CI.
- [ ] Three-party evidence or BLOCKED items, if any, are recorded truthfully.

## Verification commands run

```text
# paste commands and outcomes
```
