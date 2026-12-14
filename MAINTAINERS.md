# Maintainers

OwnMesh is in its open-source bootstrap phase. Roles reflect actual human coverage; we do
not list empty or fictitious roles.

| Area | Maintainer | Notes |
|---|---|---|
| Overall project, releases, security contact | Founder (`@CodeMzt` on GitHub) | Sole human maintainer at launch; contributor/agent help may be credited in release notes |

## Areas of ownership (review routing)

| Area | Paths | Primary reviewer |
|---|---|---|
| Architecture & contracts | `docs/design/01-*`, `contracts/`, ADRs | Founder |
| Control plane & data | `services/control-plane/`, `packages/policy/` | Founder |
| Security & trust | `docs/design/04-*`, auth/trust code, `security/` | Founder |
| Deployment & egress | `deploy/`, `services/egress-agent/` | Founder |
| Host agent & desktop | `services/host-agent/`, `apps/desktop/` | Founder |
| Web & design system | `apps/web/`, `design/`, `05`/`06`/`07` docs | Founder |
| Mobile (HarmonyOS/Android) | `apps/harmony/`, `apps/android/`, `packages/remote-go/` | Founder |
| Guards | `packages/guards/`, `15-guards.md` | Founder |
| Docs & translation | `docs/zh-CN/`, README files, i18n catalogs | Founder + fluent zh-CN reviewer when available |

## Becoming a maintainer

See `GOVERNANCE.md`. Once the project has three or more maintainers, this file must list
the new maintainer, their areas, and whether they are a security officer or release
manager. Until then the founder remains the only human approver and signer; review-load
limits are acknowledged in release planning rather than hidden.

## Contact

- Security reports: use GitHub private vulnerability reporting (preferred), or the contact
  published on the `@CodeMzt` GitHub profile. No dedicated security email is listed until a
  monitored mailbox exists; do not invent one.
- Conduct reports: same private channels, marked “OwnMesh conduct”.
