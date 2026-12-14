# API contract (placeholder)

This directory is reserved for the control-plane HTTP API contract. `openapi.json` is
**not present yet** at M0: the design requires it to be generated from the FastAPI
application (`services/control-plane`, not yet implemented), checked in, and diffed in CI
(`docs/design/13` §2, `docs/design/12` §4–§5). Do not hand-author or copy a synthetic
OpenAPI document in its place.

## Planned files

| File | Source | Policy |
|---|---|---|
| `openapi.json` | Exported from the FastAPI app by a documented script | Generated-and-checked: CI fails if the exported schema differs from the committed snapshot. |
| generated TypeScript types/client | Generated from `openapi.json` | Generated-at-build or generated-and-checked per the export pipeline; never hand-edited. |

## Normative API rules the export must reflect

- Base path `/api/v1` for the admin API, served only on the overlay-only
  `admin.<domain>` vhost through the control-plane Unix socket. The public portal vhost
  serves only `/sub/*`, `/usage/*`, `GET /api/v1/well-known/mesh`, and the exact
  `GET /api/v1/bootstrap/{32 lowercase hex}` lookup; every other public `/` and `/api/*`
  path returns `404 not_found`.
- Auth classes from `docs/design/02` §4.1: Public, Session, Write (Session + Origin + CSRF +
  JSON), Fresh (Write with `fresh_until > now`, else `403 fresh_login_required`), Target
  (overlay source mapped to an active target or bounded drain window), Portal, Service, and
  the loopback-only ops listener rules.
- Error format: RFC 9457 `application/problem+json` with `type`
  `urn:ownmesh:problem:<code>`, `title`, `status`, `detail`, `instance` (tokens redacted),
  `code`, `request_id`, `retryable`, plus `errors` for validation, `retry_after_s` for
  transient failures, and `recovery: "reset-enrollment"` where specified. Response
  `Cache-Control: no-store`.
- Machine codes and their single HTTP status are frozen in
  [`../protocol/errors.json`](../protocol/errors.json). `maintenance_in_progress` (503) is
  the sole maintenance error code; `maintenance_freeze` is only a database setting name.
- Every endpoint, request/response schema, cache/ETag rule, and rate-limit/Idempotency-Key
  behavior follows `docs/design/02` §4, §7, and ADR-0011. Signed inventory
  (`GET /api/v1/inventory`) returns the exact JSON-object envelope defined in
  `contracts/protocol/README.md`; timestamps are `YYYY-MM-DDTHH:MM:SSZ`; kids, keys, and
  signatures use the canonical encodings frozen in the vectors.
- `info.version` tracks `contracts/version.json` (`version`) through `tools/sync_version`.

## Contract tests (when the API lands)

- Export OpenAPI from the FastAPI app and diff against `openapi.json`; fail on drift.
- Assert problem shapes, single-status code mapping, ETag/cache headers, and client
  compatibility; snapshot the sole `maintenance_in_progress` code and the absence of a
  `maintenance_freeze` API error.
- Validate web and mobile client fixtures against the exported schema; verify bootstrap
  lookup cache/error semantics, locator handling, and signed-document byte equality with
  `contracts/protocol/vectors/`.

Until the control-plane exists, `contracts/protocol/` and `contracts/bootstrap/` are the
implemented, validated API-adjacent contracts. This placeholder intentionally contains no
fabricated endpoint output or fake openapi.json.
