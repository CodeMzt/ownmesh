# OwnMesh contracts

Machine-readable contracts shared by the control plane, clients, host agent, `meshctl`,
tests, and CI. Design ownership and invariants live in `docs/design/` and ADR-0011; this
directory is the implementation-facing source of truth for wire formats, schemas, tokens,
and terminology.

| Path | Contents | Documentation |
|---|---|---|
| [`version.json`](version.json) | Product/API/protocol/schema versions, design-tokens version, compatibility, upstream pins, toolchains. `version` mirrors repository `VERSION`. | this file |
| [`bootstrap/`](bootstrap/README.md) | Signed bootstrap bundle JSON Schema (draft 2020-12), locator parsed schema and grammar, synthetic examples. | [bootstrap/README.md](bootstrap/README.md), [bootstrap/locator.md](bootstrap/locator.md) |
| [`protocol/`](protocol/README.md) | Constants (`limits.json`, `errors.json`, `actions.json`), state machines, `ownmesh-transfer` framing, resume-journal schema, and frozen Ed25519 vectors in `protocol/vectors/`. | [protocol/README.md](protocol/README.md) |
| [`config/`](config/README.md) | `deployment.schema.json`, `control.schema.json`, and `guard-policy.schema.json` (with examples) plus render/validate and fixed-identity rules. | [config/README.md](config/README.md) |
| [`design/`](design/README.md) | `tokens.json` (light/dark colors, typography, spacing, radius, shadows, glass, motion, breakpoints, platform mapping) and token rules. | [design/README.md](design/README.md) |
| [`i18n/`](i18n/README.md) | `glossary.json` (05 §4) and initial `en.json` / `zh-CN.json` catalogs with plural and placeholder parity rules. | [i18n/README.md](i18n/README.md) |
| [`api/`](api/README.md) | Reserved for FastAPI-exported `openapi.json` and generated client contracts (not yet exported at M0). | [api/README.md](api/README.md) |

## Shared rules

- **Canonical JSON (`rfc8785-style-v1`):** UTF-8, object keys sorted by Unicode code point,
  no insignificant whitespace, minimal escaping, integers only (floats rejected), safe
  integer range `±(2^53-1)`. Scope and examples: [protocol/README.md](protocol/README.md).
- **Signatures:** Ed25519 over `ASCII(prefix) || canonical_json(payload)` for inventory
  (`OwnMesh inventory v1\n`), target certificates (`OwnMesh target-certificate v1\n`), host
  policy (`OwnMesh host policy v1\n`), and desktop-password tickets
  (`OwnMesh desktop password v1\n`). The bootstrap bundle signature is over
  `canonical_json(bundle without "signature")` with **no prefix**; its fingerprint is
  `SHA-256("OwnMesh bootstrap v1\n" || canonical_json(complete signed bundle including
  signature))`. Signature lists are witness lists only and never derive or expand trust.
- **Versions:** `contracts/version.json` is the compatibility ledger. Breaking wire/schema
  changes bump the relevant protocol/schema version and require updated vectors; additive
  optional fields are allowed only where the owning design section permits them.
- **Test-only material:** vectors and examples use fixed, public, test-only Ed25519 seeds
  documented in `tools/vectors/build_vectors.py` and
  `protocol/vectors/test-keys.json`. They are not secrets and must never appear in a
  deployment. No real instance keys, tokens, domains, or operator data belong here.

## Validation

```powershell
# repository-local virtual environment (Python 3.12)
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r tools\requirements.txt

.venv\Scripts\python.exe tools\vectors\build_vectors.py --check
.venv\Scripts\python.exe tools\check_contracts.py
.venv\Scripts\python.exe tools\check_repo.py
```

`tools/check_contracts.py` loads every JSON file and JSON Schema, validates the bootstrap
examples and config examples, checks i18n logical-key/placeholder parity and glossary
consistency, recomputes every vector digest, fingerprint, and Ed25519 signature, and
re-evaluates the inventory/host-policy/ticket trust verdicts. `build_vectors.py --write`
regenerates vectors and bootstrap examples deterministically.

## Ownership and change process

Protocol-affecting changes require a design/ADR reference, updated vectors for every affected
envelope, and synchronized consumers in Python, Rust, Go, Kotlin, ArkTS, and TypeScript
(`docs/design/12` §4). Schema changes to bootstrap bundles, config, or vectors are code-owner
reviewed under the protocol-owner rule. Generated artifacts (OpenAPI, client stubs, token
outputs, i18n manifests) are produced by scripts and validated in CI; do not hand-edit
generated copies.
