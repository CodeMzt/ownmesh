# Support

OwnMesh is an open-source project maintained by its community on a best-effort, volunteer
basis. There is no commercial support or service-level agreement for self-hosted instances.

## Where to ask

- **Questions and ideas:** GitHub Discussions (Q&A / Ideas) or the issue forms.
- **Bugs:** GitHub issue template “Bug report” with version, platform, logs/diagnostics
  (redacted), and reproduction steps.
- **Security:** follow [SECURITY.md](SECURITY.md) — never file a public issue.
- **Self-hosting help:** see `docs/self-hosting/` and `docs/troubleshooting/` (English and
  Simplified Chinese). Include the output of `meshctl doctor --json` and redacted service
  logs; never include secrets, subscription URLs, or real device addresses.

## What to include

- OwnMesh version (`meshctl --version`, app About screen), installation type (single-host,
  split, managed host, desktop/mobile), OS/version, browser/device for UI issues.
- Exact steps, expected vs actual behavior, timestamps/timezone, and whether the issue is
  reproducible after restarting the VPN/service.
- Redacted diagnostics: `Copy diagnostics` in clients and `meshctl doctor --json` (review
  before posting; both avoid secrets by design, but always check manually).

## Scope of support

We support the latest stable release and current development branch on the platforms in
`docs/design/00-product-scope.md`. Older releases, unsupported distributions, modified
builds, third-party forks, and integrations not listed in the design docs are not supported.
Security fixes follow [SECURITY.md](SECURITY.md); feature requests are tracked in GitHub
issues and prioritized by maintainers.
