# OwnMesh bootstrap locator v1 — grammar and canonicalization

Normative sources: `docs/design/04-security-trust-model.md` §4.2 and §3.3, ADR-0011,
`docs/design/12-quality-testing-release.md` §4. The parsed-parameter JSON Schema is
[`bootstrap-locator.schema.json`](bootstrap-locator.schema.json). Frozen valid/invalid
vectors, generated deterministically by `tools/vectors/build_vectors.py`, are in
[`../protocol/vectors/bootstrap.json`](../protocol/vectors/bootstrap.json) under
`locators`.

## Wire format

```text
ownmesh://join/v1?s=<percent-encoded canonical portal_origin>&b=<bootstrap_id>&f=<fingerprint>
```

The locator is ASCII, at most **512 bytes**, and carries only these three parameters in
exactly this order. It never carries the bundle, subscription token, membership key, or any
other credential.

### ABNF

```abnf
locator      = "ownmesh://join/v1?s=" s-param "&b=" bootstrap-id "&f=" fingerprint
s-param      = 1*( unreserved / pct-encoded )   ; canonical encoding of portal_origin
unreserved   = ALPHA / DIGIT / "-" / "." / "_" / "~"
pct-encoded  = "%" HEXDIG-UPPER HEXDIG-UPPER
bootstrap-id = 32( "0" / "1" / "2" / "3" / "4" / "5" / "6" / "7" / "8" / "9" /
                    "a" / "b" / "c" / "d" / "e" / "f" )
fingerprint  = 64( "0" / "1" / "2" / "3" / "4" / "5" / "6" / "7" / "8" / "9" /
                    "a" / "b" / "c" / "d" / "e" / "f" )
```

- Scheme `ownmesh`, authority `join`, path exactly `/v1`; no userinfo, port, fragment,
  trailing slash, extra path segment, or whitespace.
- Query parameters are exactly `s`, `b`, `f` in that order. Missing, duplicate, reordered,
  unknown, or empty parameters are rejected. Form-style `+` decoding is never performed.
- `s` is the canonical RFC 3986 percent-encoding of the canonical `portal_origin` bytes:
  every byte outside `A-Za-z0-9-._~` is encoded as `%XX` with **uppercase** hex digits
  (for example `https://mesh.example.test` becomes `https%3A%2F%2Fmesh.example.test`).
  Decode exactly once, require the origin to equal the canonical HTTPS portal origin (the
  only exception is the existing development `insecure_http` loopback origin), and require
  re-encoding to reproduce `s` byte-for-byte.
- `b` is exactly 32 lowercase hex characters (128-bit capability) and equals the bundle's
  `bootstrap_id`. Percent-encoding inside `b` is rejected.
- `f` is exactly 64 lowercase hex characters: the full `OwnMesh bootstrap v1` fingerprint
  `SHA-256(UTF8("OwnMesh bootstrap v1\n") || canonical_json(complete signed bundle including
  signature))`. A truncated value is rejected. The confirmation UI displays the first 16
  bytes as eight groups of four uppercase hex digits (`XXXX-XXXX-…`) and keeps the full
  digest copyable.
- Every byte value must be ASCII; bytes outside the grammar (including uppercase hex in
  `b`/`f`, lowercase percent hex in `s`, encoded `b`/`f`, fragments, and legacy
  `ownmesh://join/v1?b=<base64url…>` links) is rejected as `bootstrap_invalid`.

## Validation and use

1. Parse and validate the locator locally. No network request is made at this step.
2. Show the target portal host from decoded `s` and the fingerprint summary from `f`.
3. Only after explicit user confirmation ("Fetch bundle"), issue `GET <s>/api/v1/bootstrap/<b>`
   with redirects disabled, no credentials, no cookies, and an 8 KiB body cap on a protected
   physical-network socket.
4. Validate the returned complete signed bundle against
   [`bootstrap-bundle.schema.json`](bootstrap-bundle.schema.json), verify
   `bundle.portal_origin == s`, `bundle.bootstrap_id == b`, the Ed25519 signature under an
   included `active`/`retiring` authority key, and recompute `f` over the complete signed
   bundle including `signature`.
5. Show the full confirmation screen before storing any state. A locator or fetched bundle
   never silently replaces existing trust.

The parser limits and canonical examples are frozen in
`contracts/protocol/vectors/bootstrap.json`; `tools/check_contracts.py` recomputes and checks
every valid and invalid case.
