# Contracts and vectors

English · [简体中文](../zh-CN/development/contracts-and-vectors.md)

`contracts/` is the implementation-facing source of truth for wire formats, schemas, tokens,
and terminology shared by the control plane, clients, host agent, `meshctl`, tests, and CI.
Design ownership and invariants live in `docs/design/` and ADR-0011. Start with
[contracts/README.md](../../contracts/README.md).

## Layout

| Path | Contents |
|---|---|
| `contracts/version.json` | Product/API/protocol/schema versions, design-tokens version, upstream pins, toolchains. `version` mirrors repository `VERSION` (`1.0.0`) and `status` is `m0-contracts` at the time of writing |
| `contracts/bootstrap/` | Bootstrap bundle JSON Schema, locator parsed schema and grammar (`locator.md`), synthetic examples (`enroll-workstation`, `reauth-proxy-only`) |
| `contracts/protocol/` | `limits.json`, `errors.json` (API codes, one HTTP status per code, client codes), `actions.json` (Fresh vs Write action classes), `state-machines.md`, `transfer-framing.md`, `transfer-journal.schema.json`, and frozen Ed25519 vectors under `protocol/vectors/` |
| `contracts/config/` | `deployment.schema.json`, `control.schema.json`, `guard-policy.schema.json` with examples and render/validate rules; runtime config docs |
| `contracts/design/` | `tokens.json` (light/dark colours, typography, spacing, radius, shadows, glass, motion, breakpoints, platform mapping) |
| `contracts/i18n/` | `glossary.json` (design 05 §4), `en.json` / `zh-CN.json` catalogs, plural and placeholder parity rules |
| `contracts/api/` | Reserved for the FastAPI-exported `openapi.json` and generated client contracts; **still a documented placeholder** — the FastAPI app exists but OpenAPI export has not landed |

## Shared rules

- **Canonical JSON (`rfc8785-style-v1`):** UTF-8, object keys sorted by Unicode code point, no
  insignificant whitespace, minimal escaping, integers only (floats rejected) within
  `±(2^53−1)`. The transfer-journal schema (int64 `source_mtime_ns`) is the documented
  exception used only for non-signed local records and transfer control frames.
- **Signing prefixes:** Ed25519 over `ASCII(prefix) || canonical_json(payload)` for inventory
  (`OwnMesh inventory v1\n`), target certificates (`OwnMesh target-certificate v1\n`), host
  policy (`OwnMesh host policy v1\n`), and desktop-password tickets
  (`OwnMesh desktop password v1\n`). Bootstrap bundles sign `canonical_json(bundle without
  signature)` with **no prefix**; the fingerprint is
  `SHA-256(UTF8("OwnMesh bootstrap v1\n") || canonical_json(complete signed bundle including
  signature))`. Signature lists are witness lists and never extend trust.
- **Envelopes:** `{payload, signatures:[{kid, signature}]}` with strict fields, duplicate-kid
  rejection, unpadded canonical base64url; tickets use `{ticket:{payload, signatures}, expires_at}`.
- **Versioning:** breaking wire/schema changes bump the relevant version and require updated
  vectors; additive optional fields are allowed only where the owning design section permits.
- **Test-only material:** fixed public seeds in `tools/vectors/build_vectors.py` and
  `contracts/protocol/vectors/test-keys.json` are **not secrets** and must never appear in a
  deployment or in a fixture that expects real trust. Instance keys are generated per host.

## Tools and commands

Set up the repository-root virtual environment with Python 3.12 and install the pinned
dependencies (`cryptography==46.0.3`, `jsonschema==4.25.1`, `PyYAML==6.0.3`):

```sh
python -m venv .venv
# Windows: .venv\Scripts\python.exe -m pip install -r tools\requirements.txt
# Linux/macOS: .venv/bin/python -m pip install -r tools\requirements.txt
```

Then, from the repository root:

```sh
# 1. Vector freshness (fails on drift; regenerates in memory)
python tools/vectors/build_vectors.py --check

# 2. Validate every contract, example, schema, vector, i18n parity, tokens, config semantics
python tools/check_contracts.py

# 3. Repository hygiene: legacy brand, personal paths, secret markers, fences/tables/links, YAML
python tools/check_repo.py
```

All three exit 0 only on success and print a one-line summary. On Windows use
`.venv\Scripts\python.exe`; on Linux/macOS `.venv/bin/python`. During this documentation pass
`build_vectors.py --check` reported `vectors up to date (8 files)` and `check_contracts.py`
reported `check_contracts: OK (5922 checks)`; `check_repo.py` was not run to completion on this
working tree (it scans the whole tree, including local caches) and is run by CI.

### Regenerating vectors and examples

```sh
python tools/vectors/build_vectors.py --write
python tools/check_contracts.py
```

`--write` deterministically rewrites eight files:

- `contracts/protocol/vectors/{test-keys,target-certificate,inventory,host-policy,desktop-password,bootstrap}.json`
- `contracts/bootstrap/examples/{enroll-workstation,reauth-proxy-only}.json`

Ed25519 signing is deterministic, so repeated runs produce identical bytes, signatures,
`content_digest` values, and fingerprints. `--check` regenerates in memory and fails on any
difference. **Never hand-edit generated vectors or examples.** Reviewers must inspect the diff
whenever the generator changes, and update synchronizing consumers in the same PR.

### What `check_contracts.py` verifies

- Every JSON file parses with duplicate-key rejection; every JSON Schema is a loadable draft
  2020-12 schema; required files exist.
- Version ledger mirrors `VERSION` (`1.0.0`), API `v1`, protocol versions, feature prefixes,
  design-tokens version, upstream pins (no mutable `latest`), and toolchains.
- Bootstrap examples match schema and semantics (≤ 8192 signed bytes, ≤ 512-byte locator,
  distinct canonical origins, token binding, lifetime ≤ 900 s, signer status, signature,
  fingerprint, DNS rules); negative/positive schema cases; strict locator parser over 3 valid
  and 22 invalid vectors.
- Config examples validate against their schemas and semantic rules (CIDR containment,
  alignment, canonical text, hosts, timezone, TTL relationships, bind separation, egress/TLS
  constraints, removed keys) and against the deployment → control render mapping; guard-policy
  schema/examples including the UID/socket ownership matrix.
- i18n glossary structure/required concepts, catalog namespaces, non-empty values, plural
  rules, logical-key and placeholder parity, forbidden-term absence, required coverage keys.
- Protocol constants, action/auth classes, sole maintenance error code
  (`maintenance_in_progress`; `maintenance_freeze` is never an API error code), transfer-journal
  schema samples.
- All vector signatures, digests, fingerprints, trust verdicts and transitions (inventory
  catch-up/overlap/tombstone/witness cases, host policy and ticket rules, bootstrap bundles,
  locators); token design values; release-key metadata (empty `keys` at M0, no private material).

`check_repo.py` does text hygiene (legacy brand, personal absolute paths, secret markers)
except review history, binary/asset limits, Markdown fence balance, table consistency, relative
link checks for M0-authored Markdown, YAML parsing, generated-vs-checked vector freshness, and
required files. Keep Markdown tables column-consistent, fences balanced, links valid, and files
UTF-8/LF.

## Changing contracts or vectors

1. Cite the governing design clause or add/update an ADR; protocol-affecting changes need
   owner review under the protocol-owner rule ([contracts/README.md](../../contracts/README.md)).
2. Update the schema/constant and, when signed bytes or verdicts change, the vectors via
   `build_vectors.py --write`.
3. Update all consumers in the same PR when possible: Python control plane and `meshctl`,
   Rust desktop crates, Go host agent/egress/remote-go, Kotlin Android, ArkTS HarmonyOS, and
   TypeScript web. Each component README lists which vector files its tests read
   (`apps/desktop/README.md`, `packages/remote-go/README.md`, `services/host-agent/README.md`,
   `services/control-plane/README.md`).
4. Run `build_vectors.py --check`, `check_contracts.py`, `check_repo.py`, and the affected
   component suites. Record the results.
5. Do not modify `contracts/` from a component workstream without WS0/protocol-owner review;
   generated artifacts (OpenAPI, client stubs, token outputs, i18n manifests) must be produced
   by scripts and never hand-edited.

## Current gaps

- `contracts/api/openapi.json` is still a placeholder; OpenAPI snapshot/export from the
  FastAPI app and generated TypeScript types are pending.
- Cross-language exact-byte runners for the newest vector cases are not all wired in CI; the
  Go, Rust, Kotlin, ArkTS, and TS consumers read vectors in their own test suites, but the CI
  workflow currently runs only the Python contract checks.
- `contracts/version.json` keeps `status: "m0-contracts"`; release tooling will need to update
  it when the first signed release manifest exists.
