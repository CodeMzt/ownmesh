# Bootstrap contracts

This directory owns the signed bootstrap bundle schema, the compact locator definition, and
synthetic examples. Normative design text lives in `docs/design/02-control-plane-data-api.md`
§7.2, `docs/design/04-security-trust-model.md` §3.3/§4.1/§4.2, and ADR-0011.

| File | Purpose |
|---|---|
| [`bootstrap-bundle.schema.json`](bootstrap-bundle.schema.json) | JSON Schema draft 2020-12 for the complete signed bundle (`v1`). |
| [`bootstrap-locator.schema.json`](bootstrap-locator.schema.json) | JSON Schema for the parsed locator parameters `{s, b, f}`. |
| [`locator.md`](locator.md) | Locator grammar (ABNF), canonical percent-encoding, and validation flow. |
| `examples/enroll-workstation.json` | Synthetic signed `enroll` bundle for `dev_example_workstation` (`example.test`, `inst_example`). |
| `examples/reauth-proxy-only.json` | Synthetic signed `reauth` bundle for a `proxy_only` device (no `headscale_url`, no `membership_key`, no `dns_rules`). |
| `../protocol/vectors/bootstrap.json` | Frozen bundle, fingerprint, signing input, and valid/invalid locator vectors. |

## Bundle shape (v1)

A bundle is one JSON object with **no unknown fields** (`additionalProperties: false`):

- Always required: `v` (`1`), `purpose` (`enroll` | `reauth`), `instance_id`, `origin` (admin),
  `portal_origin`, `internal_origin`, `subscription_url`, `token` (43-char unpadded
  base64url), `device {id, name, kind}`, `authority_keys`, `host_policy_keys`,
  `password_ticket_keys`, `bootstrap_id` (32 lowercase hex), `issued_at`, `expires`
  (`YYYY-MM-DDTHH:MM:SSZ`), `signature`.
- Conditional fields:
  - `headscale_url`: required for overlay kinds (`client`, `target`, `infrastructure`) and
    forbidden for `proxy_only`. It is the public Headscale origin (`https://hs.<domain>`) and
    is never validated against `origin`.
  - `membership_key`: required for overlay `enroll` bundles and forbidden for `reauth` and for
    `proxy_only`.
  - `control_ca`: optional unpadded base64url DER; required only when the deployment uses
    `tls.provider = "internal-ca"` (a deployment property the schema cannot infer).
  - `dns_rules`: optional before address adoption; when present it maps only overlay-only
    management names (`admin.<domain>`, `internal.<domain>`) to adopted control-node
    addresses.
  - `metadata`: optional display/capability guidance (`min_client_version`, boolean
    `features`, boolean `gates` objects). It can only disable optional UI/data-plane features
    and never sets anchors, origins, tokens, or DNS rules.
- `host_policy_keys` and `password_ticket_keys` are always present as non-empty arrays of
  canonical key objects **without** a signer-status field (`{kid, purpose, public_key,
  not_before, not_after}`). The design requires them whenever the device is or will be a
  managed host (`device.kind == "target"` or an active `targets` row) and says they are
  included for completeness otherwise; requiring them everywhere is the strictest consistent
  reading and keeps the schema simple.
- `authority_keys` entries are status-bearing objects
  `{kid, purpose: "target-authority", public_key, not_before, not_after, status}` with
  `status ∈ {active, next, retiring, verify_only, retired}`. Initial trust may seed included
  `active`/`retiring` signers and record `next`; `verify_only`/`retired` never seed signing
  authority. The bundle signature must verify under an included `active` or `retiring` key.

The schema covers structure, types, patterns, and conditional presence
(`allOf`/`if`/`then`). Clients, `meshctl`, and `tools/check_contracts.py` additionally enforce
the semantic rules that JSON Schema cannot express: four distinct canonical origins,
`subscription_url` ending in `/sub/{token}` on `portal_origin` with the same token, unique
`kid`s, at least one `active`/`retiring` authority key, `issued_at < expires` with lifetime
`<= 900 s`, canonical unpadded base64url, and the **8192-byte** cap on the complete signed
bundle JSON in every delivery path.

## Signing, fingerprint, and limits

- **Signing input:** `canonical_json(bundle without "signature")` — RFC 8785-style canonical
  JSON, Ed25519, **no domain prefix and no trailing newline** (04 §4.1).
- **Fingerprint:** `SHA-256(UTF8("OwnMesh bootstrap v1\n") || canonical_json(complete signed
  bundle including "signature"))`, 64 lowercase hex characters. The canonical JSON of the
  bundle is what is hashed, not a pretty-printed file.
- **Limits:** complete signed bundle ≤ 8192 bytes; locator ≤ 512 bytes; bundle lifetime
  ≤ 15 minutes; client validation window ≤ 20 minutes. Ed25519 signing is deterministic, so
  the canonical signed bytes and fingerprint are stable once issued (03/G3-01 sealed store).
- `bootstrap_id` and token values are generated from a CSPRNG at runtime; the repository
  contains only synthetic examples signed with **test-only** keys from
  `tools/vectors/build_vectors.py`.

## Canonical JSON scope

The canonicalizer used by the vector generator and `tools/check_contracts.py` sorts object
keys by Unicode code point, emits UTF-8 with no insignificant whitespace, uses minimal JSON
escapes, and accepts only strings, booleans, null, arrays, objects, and integers in
`[-(2^53-1), 2^53-1]`. Floating-point numbers are rejected. All signed contract keys are
ASCII, so code-point ordering equals RFC 8785's UTF-16 ordering for these documents; the
exact rules and scope are documented in `contracts/protocol/README.md`.

## Examples and regeneration

`examples/*.json` and `../protocol/vectors/bootstrap.json` are generated together by:

```powershell
.venv\Scripts\python.exe tools\vectors\build_vectors.py --write
.venv\Scripts\python.exe tools\check_contracts.py
```

The example keys are derived from fixed, public, **test-only** seeds in
`tools/vectors/build_vectors.py`. Never use them for a real deployment and never copy keys,
tokens, or `bootstrap_id`s from examples into an instance. The generator's `--check` mode
verifies that checked-in files still match deterministic regeneration.
