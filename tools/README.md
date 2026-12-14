# OwnMesh tooling (M0 foundation)

This directory contains the M0 contract tooling and the `meshctl` operator CLI
(`tools/meshctl/`, described in `docs/design/01` §6 and `10` §2.3; see its
[README](meshctl/README.md) for implemented commands and placeholders). All files are UTF-8,
LF, and safe to run on Windows and Linux with Python 3.12.

| File | Purpose |
|---|---|
| [`vectors/build_vectors.py`](vectors/build_vectors.py) | Deterministically generates protocol vectors and bootstrap examples from fixed test-only Ed25519 seeds; `--write` regenerates, `--check` fails on drift. |
| [`check_contracts.py`](check_contracts.py) | Validates every contract JSON/schema, examples, config semantic rules, i18n parity, protocol constants, tokens, release-key metadata, and recomputes all vector signatures/digests/fingerprints/trust verdicts. |
| [`check_repo.py`](check_repo.py) | Repository hygiene over the git candidate set (tracked + untracked non-ignored files; caches/build outputs are never scanned and fail if they become candidates): legacy brand/repository names outside review history, personal absolute paths (no allowlist), private-key blocks/secret markers, visual-asset vs binary/archive policy and 2 MiB size cap, Markdown fences/tables/links, YAML workflow policy (read-only permissions, no `pull_request_target`, timeouts, full-SHA pinned actions), required files, LICENSE/REUSE metadata, `.gitignore` sentinels, pinned noVNC version consistency, and vector freshness. Historical `docs/reviews/` records are exempt from brand/path scans only; the pinned noVNC `upstream/`/`patched/`/`dist/` trees are verified by `node build.mjs --check` rather than text-scanned. |
| [`meshctl/`](meshctl/README.md) | Operator CLI skeleton: config validation/rendering, bootstrap, key status/rotation plans, backup/restore/quarantine, host-agent pin helpers, doctor; several commands are explicit placeholders (see its README for the verified command list and limitations). |
| [`requirements.txt`](requirements.txt) | Pinned Python dependencies: `cryptography==46.0.3`, `jsonschema==4.25.1`, `PyYAML==6.0.3`. |

## Setup

```sh
py -3.12 -m venv .venv
# Windows: .venv\Scripts\python.exe -m pip install -r tools\requirements.txt
# Linux/macOS: .venv/bin/python -m pip install -r tools/requirements.txt
```

`.venv/` is ignored by git and must never be committed. The M0 environment used for the
checked-in validation is the repository-local `.venv` created with Python 3.12; dependency
versions are pinned in `tools/requirements.txt` and are not runtime dependencies of the
services.

## Run checks

```sh
.venv\Scripts\python.exe tools\vectors\build_vectors.py --check
.venv\Scripts\python.exe tools\check_contracts.py
.venv\Scripts\python.exe tools\check_repo.py
```

On Linux/macOS use `.venv/bin/python`. All three commands exit `0` only on success and
print a one-line summary. `check_repo.py` uses PyYAML when available to parse workflow and
issue-template YAML; without it, it falls back to a basic structural check.

## Regenerating vectors and examples

```sh
.venv\Scripts\python.exe tools\vectors\build_vectors.py --write
.venv\Scripts\python.exe tools\check_contracts.py
```

`--write` rewrites, deterministically:

- `contracts/protocol/vectors/{test-keys,target-certificate,inventory,host-policy,desktop-password,bootstrap}.json`
- `contracts/bootstrap/examples/{enroll-workstation,reauth-proxy-only}.json`

Ed25519 signing is deterministic, so repeated runs produce identical bytes, signatures,
`content_digest` values, and fingerprints. `--check` regenerates in memory and fails on any
difference; CI must run `--check` plus `check_contracts.py`. Reviewers should inspect the
diff of generated files whenever the generator changes.

### Test-only keys

`build_vectors.py` contains fixed, public, **test-only** 32-byte seeds (for example
`0x10` repeated 32 times for `ta_k0`) used to derive Ed25519 keys. They are reproduced in
`contracts/protocol/vectors/test-keys.json` together with a warning. They are not secrets,
but they must never be used by any deployment, test fixture that expects real trust, or
bundle outside contract vectors. Real instance keys are generated from an OS CSPRNG by
`meshctl` and never stored in this repository.

## Canonical JSON reference (`rfc8785-style-v1`)

Both `build_vectors.py` and `check_contracts.py` implement the profile described in
`contracts/protocol/README.md`: UTF-8, code-point-sorted object keys, no insignificant
whitespace, minimal JSON escapes, integers only in `±(2^53-1)`, no NaN/Infinity, and no
non-string keys. `check_contracts.py` self-tests this profile (ordering, escaping, rejection
of floats, unsafe integers, lone surrogates) and compares signed bytes against every vector.
The resume-journal schema is the documented exception for `source_mtime_ns`, an unsigned
int64 nanosecond timestamp that is not part of signed canonical JSON.

## What `check_contracts.py` verifies (summary)

- **JSON and schemas:** every JSON file parses with duplicate-key rejection; all JSON Schema
  files are loadable draft 2020-12 schemas; required files exist.
- **Version ledger:** `contracts/version.json` mirrors `VERSION` (`1.0.0`), API `v1`,
  protocol versions, feature prefixes, design-tokens version, upstream pins (no mutable
  `latest`, each with a release `lock` note), and toolchains.
- **Bootstrap:** examples match schema and semantic rules (≤ 8192 bytes signed, ≤ 512-byte
  locator, distinct canonical origins, token binding, lifetime ≤ 900 s, signer status,
  signature, fingerprint, DNS rules); 24 schema negative/positive cases; strict locator
  parser over 3 valid and 22 invalid vectors.
- **Config:** `deploy/deployment.example.toml` and `deploy/control.example.toml` validate
  against their schemas; semantic rules (CIDR containment/alignment/canonical text, hosts,
  timezone, TTL relationships, bind separation, egress/TLS constraints, removed keys) are
  checked; guard-policy schema/examples (including the UID/socket ownership matrix and
  G4-01 `egress-proxy`-owned `proxy/control.sock`) are validated; the example pair is
  verified against the deployment → control render mapping; removed keys and invalid
  prefixes are rejected by negative tests.
- **i18n:** glossary structure and required concepts, catalog namespaces, non-empty values,
  English `_one`/`_other` and zh-CN `_other` plural rules, logical-key and placeholder
  parity, forbidden-term absence, and required coverage keys.
- **Protocol constants:** limits, prefixes, sole `maintenance_in_progress` code (no
  `maintenance_freeze` API code), actions/auth classes, transfer-journal schema samples.
- **Vectors:** test-key derivation, target-certificate signatures, inventory
  digest/refresh/overlap/catch-up/tombstone/witness cases with trust-state simulation,
  host-policy and ticket verification rules, bundle signing/fingerprint/locator, and
  example-to-vector identity.
- **Tokens and security:** token groups, light/dark values, spacing/radius/typography/
  motion/breakpoint/platform mappings; `security/release-keys.json` schema, empty `keys`
  at M0, rotation rules, and no private key material.

## `check_repo.py` scope notes

- Text hygiene (legacy brand, personal absolute paths, secret markers) applies to all
  text files except `docs/reviews/` historical records. A narrow allowlist covers the
  pre-existing `design/brand/render.mjs` helper, which predates M0 and sits outside the M0
  edit scope (`design/` is owned by the brand workstream); it should be cleaned there.
- Binary/visual assets are allowed only under `design/brand/` and the pinned upstream
  noVNC tree `apps/desktop/third_party/novnc/` (icons, fonts, protocol PDFs, source
  archives). Other binary/archive extensions are rejected. No file may exceed 2 MiB
  (reviewed `design/brand/` visual assets up to 20 MiB).
- Markdown fence balance applies to every Markdown file; table consistency and relative
  link checks apply to M0-authored Markdown (`contracts/`, `security/`, `tools/`,
  `.github/`, `docs/README.md`). CRLF checks apply only to M0-authored files because
  several pre-existing design/ADR files use CRLF and are outside the M0 edit scope.
- `.github` YAML is parsed with PyYAML when installed (it is in `tools/requirements.txt`);
  the workflow must keep top-level `permissions: contents: read`, pin third-party actions
  to full commit SHAs, avoid `pull_request_target`, and run the real contract checks.

## Conventions for future tools

- Prefer the standard library plus the pinned dependencies; do not add unpinned downloads.
- Never print secrets, tokens, subscription URLs, bootstrap IDs, or decrypted bundle bytes.
- Keep scripts cross-platform (pathlib, explicit UTF-8, LF writes).
- Tools that generate checked-in files must provide a `--check` mode used by CI.
- CI workflows use least privilege (`contents: read`) and pinned action commits; the
  current `.github/workflows/ci.yml` runs only the contract checks implemented here.
