# Contributing

English · [简体中文](../zh-CN/development/contributing.md)

[`CONTRIBUTING.md`](../../CONTRIBUTING.md) is the canonical contribution guide. This page
summarizes the rules that matter most for this documentation tree and for code changes, and
links to the policy documents instead of duplicating them.

## Before you start

- Read the [design overview](../design/00-product-scope.md) and the relevant design chapter or
  ADR. Changes touching trust, authentication, host agent, RFB, guards, or release engineering
  must reference the governing design clause or add an ADR.
- Check open issues/Discussions first. For a substantial change, open a design/feature issue
  describing the problem, constraints, and alternatives.
- **Security vulnerabilities must not be reported in public issues.** Use
  [`SECURITY.md`](../../SECURITY.md). Do not paste secrets, tokens, locators, or private logs
  into issues or Discussions.
- Follow the [Contributor Covenant](../../CODE_OF_CONDUCT.md); governance and maintainer
  expectations are in [GOVERNANCE.md](../../GOVERNANCE.md) and
  [MAINTAINERS.md](../../MAINTAINERS.md).

## Workflow and commits

1. Fork and branch from `main` using `feat/...`, `fix/...`, `docs/...`, or `refactor/...`.
2. Keep commits small and focused.
3. Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `perf:`,
   `docs:`, `refactor:`, `test:`, `build:`, `ci:`, `chore:`).
4. **Sign off every commit** with the Developer Certificate of Origin: `git commit -s`. By
   contributing you license your change under GPL-3.0-or-later (inbound = outbound),
   consistent with [ADR-0001](../adr/0001-clean-repository-gpl.md) and the repository
   [LICENSE](../../LICENSE).
5. Add or update tests: contract/golden vectors when wire formats change; unit tests for domain
   logic; integration/E2E for flows; adversarial tests for security controls.
6. Update documentation in the same PR:
   - UI strings and user-facing docs: English **and** Simplified Chinese in the same PR.
   - Design docs and ADRs: English is canonical; a zh-CN mirror update is expected within 10
     working days and is required before release.
   - Scope, architecture, security, API, or platform-policy changes need an ADR or design
     amendment.
7. Run the checks relevant to your change. CI's full PR matrix is specified in
   [design 12 §5](../design/12-quality-testing-release.md); in this repository today
   `.github/workflows/ci.yml` runs only the contracts job (vector freshness,
   `check_contracts.py`, `check_repo.py`). Do not add placeholder CI jobs that claim to pass.

Review and merge: required CI jobs must pass and at least one maintainer approval is needed;
once the project has three or more maintainers, significant/security changes need two
approvals. Describe the problem, approach, trade-offs, test evidence, and UI screenshots
(light/dark, EN/ZH, narrow/wide) in the PR.

## Bilingual documentation rules

The repository is bilingual from the start:

- **English is canonical.** User-facing guide pages under `docs/user-guide/`,
  `docs/self-hosting/`, `docs/development/`, and `docs/troubleshooting/` each have a Simplified
  Chinese mirror at the matching path under `docs/zh-CN/`, with a language switch link at the
  top. Pure indexes follow the same pattern unless noted.
- **Terminology** must follow [design 05 §4](../design/05-brand-identity-and-voice.md) and
  [`contracts/i18n/glossary.json`](../../contracts/i18n/glossary.json). Use the authoritative
  zh-CN terms (管理密码, 验证码, 可信设备, 出口, 受管主机, 仅代理, 在线/离线/数据已过期, 权限,
  远程桌面, 剪贴板共享, 文件权限, 撤销, 继续/暂停/取消, 未签名版本) and avoid the listed
  forbidden alternatives (for example 通行密钥, 管理员口令, 动态口令, 代理节点, 套餐周期).
- **Links:** use relative links to files that exist; an English page links to English design
  docs (`../design/...`), and its zh-CN mirror links to the zh-CN design docs under
  `docs/zh-CN/design/` with the same relative path. Keep table column counts consistent and
  code fences balanced. Do not invent commands or commands that do not exist; mark planned or
  unverified behaviour explicitly.
- **No personal data:** examples use `example.test`, `100.64.0.x`, and synthetic names. Never
  commit real domains, IPs, hostnames, subscriptions, tokens, keys, or logs. Do not include
  developer-machine absolute paths in repository docs.
- **Do not edit** `docs/design/`, `docs/adr/`, `docs/reviews/`, `contracts/`, or code from the
  documentation workstream unless your task owns them; link to code READMEs and flag
  discrepancies.

## Coding expectations (from CONTRIBUTING.md)

- **Security:** validate at trust boundaries, fail closed, never log secrets or clipboard
  contents, zeroize key material, avoid shell/string interpolation for paths/commands, and bound
  all inputs/sizes/queues. New dependencies need justification, GPL-3.0-or-later-compatible
  license review, pinning, and notices/SBOM updates.
- **Performance:** measure before/after on the reference workload and respect budgets in
  [design 11](../design/11-performance-engineering.md); include bundle-size/latency evidence in
  UI PRs.
- **Design system:** use semantic tokens from `contracts/design`; no raw hex or px font sizes in
  feature CSS; accessible names, focus management, reduced-motion/transparency support, and
  44 px touch targets.
- **Bilingual copy:** follow design 05 and the glossary; keep placeholder and plural parity; do
  not use machine translation without human review.

## Documentation tree ownership

This documentation set covers:

- `docs/user-guide/` and `docs/zh-CN/user-guide/` — end-user guide;
- `docs/self-hosting/` and `docs/zh-CN/self-hosting/` — operator guide;
- `docs/development/` and `docs/zh-CN/development/` — contributor guide;
- `docs/troubleshooting/` and `docs/zh-CN/troubleshooting/` — symptom-based diagnosis;
- `docs/README.md` — bilingual navigation entry point.

Design docs, ADRs, review records, contracts, and code READMEs remain owned by their
workstreams; documentation pages link to them and reference the specific sections they rely on.
When a component README changes its commands or test results, update the linked guide text
rather than copying the README wholesale.

## Change-affected checks (quick reference)

| Change | Minimum checks |
|---|---|
| Markdown/docs only | Link and table/fence consistency, `python tools/check_repo.py` (CI), bilingual mirror parity |
| Contracts/vectors | `tools/vectors/build_vectors.py --check`, `tools/check_contracts.py`, affected component suites |
| Control plane | `pytest` in `services/control-plane`; ruff; trust/bundle/auth/device tests |
| Go components | `go test ./...`, `go vet ./...`; Linux cross-build where relevant |
| Desktop core | `cargo test --workspace`; noVNC `node build.mjs --check` and Node tests |
| Web | `npm test`, `npm run lint`, `npm run typecheck`, `npm run build` |
| Mobile | Android `./gradlew testDebugUnitTest`; HarmonyOS `npm test`/`npm run check` under `apps/harmony/tests` |
| Deployment | `meshctl` tests; `meshctl config validate --strict`; Compose `config --quiet` on a Docker host (not available here) |
