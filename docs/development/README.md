# OwnMesh development guide

English · [简体中文](../zh-CN/development/README.md)

This guide is for contributors and maintainers: toolchains, repository layout, tests, builds,
contracts and vectors, contribution rules, and the honest milestone/evidence status. Each
component README remains the source of truth for that component's current behaviour and test
results; this guide links to them instead of copying their full content.

> **In development.** M0.5 and M1 closed within their scope. See the
> [launch checklist](../zh-CN/development/milestones-and-evidence.md) and
> [product acceptance evidence](../reviews/release-readiness-v1.0.md).

## Guide map

| Page | Content |
|---|---|
| [Environment and repository structure](environment-and-structure.md) | Toolchains and pinned versions, directory ownership, component README links, environment notes |
| [Testing](testing.md) | How to select a focused check, command reference and evidence rules |
| [Building](building.md) | Web, desktop, Android, HarmonyOS, `meshctl`, containers, and release signing status |
| [Contracts and vectors](contracts-and-vectors.md) | `contracts/` layout, `tools/check_contracts.py`, `tools/vectors/build_vectors.py`, `tools/check_repo.py`, change rules |
| [Contributing](contributing.md) | Workflow, DCO, bilingual docs, commit conventions, review and ownership |
| [Launch scope and evidence](milestones-and-evidence.md) | Acceptance criteria, field trials and unresolved questions |

## Ground rules

- **Read before you run.** Commands differ per component (Windows vs Linux, virtualenv paths,
  optional toolchains). Use the component README and `--help`; do not assume a command exists
  because a design document mentions it.
- **Never claim an unrun test passed.** Record exact commands, environment, and output in the
  PR or release ticket. Missing runners or environments are BLOCKED evidence
  ([design 14 §1.2](../design/14-delivery-roadmap.md)), never waived.
- **Only test-only keys belong in the repository.** Fixed seeds in
  `tools/vectors/build_vectors.py` and `contracts/protocol/vectors/test-keys.json` are public
  test material and must never appear in a deployment.
- **No personal data.** Examples use `example.test`, `100.64.0.x`, and synthetic device names.
  Never commit real domains, hostnames, subscriptions, tokens, keys, logs, or personal paths.
- **Component READMEs:** [contracts](../../contracts/README.md),
  [tools](../../tools/README.md), [meshctl](../../tools/meshctl/README.md),
  [control plane](../../services/control-plane/README.md),
  [host agent](../../services/host-agent/README.md),
  [egress agent](../../services/egress-agent/README.md),
  [remote-go](../../packages/remote-go/README.md),
  [guards](../../packages/guards/README.md),
  [desktop](../../apps/desktop/README.md),
  [web](../../apps/web/README.md),
  [android](../../apps/android/README.md),
  [harmony](../../apps/harmony/README.md),
  [deploy](../../deploy/README.md),
  [brand](../../design/brand/README.md).
