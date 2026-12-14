# Contributing to OwnMesh

Thanks for helping make personal infrastructure calm, secure, and yours. This project is
design-led and bilingual; small, well-tested changes with clear rationale are welcome.

## Before you start

- Read the [design overview](docs/design/00-product-scope.md) and the relevant section of
  the [design set](docs/design/). Security-sensitive changes (trust, auth, host agent, RFB,
  guards, release) must reference the governing design clause or add an ADR.
- Check open issues and Discussions to avoid duplicate work. For a substantial change, open
  a design/feature issue first (problem, constraints, alternatives) so direction is agreed
  before code.
- Security vulnerabilities must **not** be reported in public issues; use
  [SECURITY.md](SECURITY.md).

## Development setup

The repository is a monorepo:

- `apps/web` — React 19 + Vite + TypeScript; Node 22+, npm; `npm ci`, `npm run build`,
  `npm run test`, `npm run lint`, `npm run test:e2e`.
- `apps/desktop` — Tauri 2 + Rust; Rust stable, platform toolchains; `cargo test --locked`,
  `cargo fmt --check`, `cargo clippy -- -D warnings`.
- `services/control-plane` — Python 3.12, FastAPI, SQLAlchemy, Alembic; `pytest`, `ruff`.
- `services/host-agent` — shared Go host agent (Windows + Linux adapters); Go 1.24+,
  `go test ./...`, `go test -race ./...`.
- `packages/remote-go` — shared Go engine (C ABI + JNI); `go test ./...`, `go test -race`.
- `apps/harmony` — ArkTS/ArkUI, DevEco Studio 26.0.1.450 / SDK 26.0.1.130, pinned
  singbox_harmony and ohos-go toolchains (see `apps/harmony/README.md` when landed).
- `apps/android` — Kotlin/Compose, Gradle wrapper, Android SDK 36; `./gradlew testDebugUnitTest`.
- `packages/guards` — Python 3.12; unit tests run everywhere, kernel tests use isolated
  namespaces/Windows runners.

Exact toolchain pins live in `contracts/version.json` and each package's lockfile. Do not
commit toolchain binaries, virtual environments, `node_modules`, build outputs, or any
secret/operator configuration.

## Workflow

1. Fork and branch from `main` (`feat/...`, `fix/...`, `docs/...`, `refactor/...`).
2. Keep commits small and focused; use [Conventional Commits](https://www.conventionalcommits.org/)
   (`feat:`, `fix:`, `perf:`, `docs:`, `refactor:`, `test:`, `build:`, `ci:`, `chore:`).
3. Sign off every commit with the Developer Certificate of Origin (`git commit -s`); by
   contributing you license your change under GPL-3.0-or-later (inbound=outbound).
4. Add or update tests: contract/golden vectors when wire formats change; unit tests for
   domain logic; integration/E2E for flows; adversarial tests for security controls.
5. Update documentation in the same PR:
   - UI strings and user-facing docs: English **and** Simplified Chinese in the same PR.
   - Design docs and ADRs: English canonical; open a zh-CN mirror update within 10 working
     days (required before release).
   - Changes to scope, architecture, security, API, or platform policy need an ADR or a
     design amendment.
6. Run the checks relevant to your change; CI runs the full matrix listed in
   `docs/design/12-quality-testing-release.md`.

## Coding expectations

- **Security:** validate at trust boundaries, fail closed, never log secrets or clipboard
  contents, zeroize key material, avoid shell/string interpolation for paths/commands, and
  bound all inputs/sizes/queues. New dependencies require justification, license review
  (GPL-3.0-or-later compatible), pinning, and inclusion in notices/SBOM.
- **Performance:** measure before/after on the reference workload; respect budgets in
  `docs/design/11-performance-engineering.md`; add bundle-size/latency evidence to UI PRs.
- **Design system:** use semantic tokens from `contracts/design`; no raw hex/px font sizes
  in feature CSS; accessible names, focus management, reduced-motion/transparency support,
  and 44 px touch targets are required.
- **Bilingual copy:** follow `docs/design/05-brand-identity-and-voice.md` and the glossary
  in `contracts/i18n/glossary.json`; keep placeholder and plural parity; do not use
  machine translation without human review.
- **No personal data:** examples use `example.test`, `100.64.0.x`, and synthetic device
  names; never commit real domains, subscriptions, tokens, hostnames, keys, or logs.

## Review and merge

- All required CI jobs must pass; at least one maintainer approval is required. Once the
  project has three or more maintainers, significant/security changes need two approvals.
- Keep pull requests reviewable: describe the problem, the approach, trade-offs, test
  evidence, and screenshots for UI changes (light/dark, EN/ZH, narrow/wide).
- Maintainers may ask to split a PR or move discussion to an ADR. Unresolved disagreement
  follows `GOVERNANCE.md`.

## Reporting bugs and requesting features

Use the GitHub issue templates. Include app/server versions, platform, reproduction steps,
expected vs actual behavior, and redacted diagnostics (`Copy diagnostics` in the app never
includes tokens, cookies, addresses, device names, or file paths). Do not paste secrets.
