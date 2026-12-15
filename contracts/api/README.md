# HTTP API contracts

The exporter reads the installed FastAPI application's routes offline. It does not start a
listener, initialize a database, load deployment secrets, or enable online documentation.
The control plane multiplexes three vhosts over one Unix socket and serves two additional
listeners. Each client should consume only the contract for its own surface.

| Snapshot | Listener and audience | Operations with modeled success responses |
|---|---|---:|
| [openapi.json](openapi.json) | Unix socket, overlay admin | 29/29 |
| [openapi.portal.json](openapi.portal.json) | Unix socket, public portal | 6/6 |
| [openapi.internal.json](openapi.internal.json) | Unix socket, overlay service calls | 4/4 |
| [openapi.egress.json](openapi.egress.json) | Egress service | 3/3 |
| [openapi.ops.json](openapi.ops.json) | Loopback operations and probes | 6/6 |

Counts include GET and HEAD separately and the three egress operations on both supported
listeners. The service uses pre-encoded responses and reads request bodies directly. The
exporter replaces FastAPI's inferred defaults with explicit wire schemas from
[`openapi_models.py`](../../services/control-plane/app/openapi_models.py). These types never
run in the request path. `x-ownmesh-auth` records the endpoint's authentication class.
Pairing also has `x-ownmesh-purpose-auth` to distinguish initial login from authenticated
registration. Admin requests must originate from the enrolled device for the session.
The edge supplies this identity through its trusted forwarding path.

The traffic stream uses `text/event-stream`. Its `x-ownmesh-sse` extension maps each named
event to the schema of its JSON data. The `traffic` event carries the live GET response.
Heartbeats and reconnect timing directives carry no event data.

The exporter fails on unclassified routes and missing success contracts. For the 13
device actions, `x-ownmesh-actions` maps each action to its request, response and
Fresh or Write requirement. Signed envelopes use
[dedicated models](../../services/control-plane/app/openapi_signed.py) and embed the
reachable definitions from the [bootstrap contract](../bootstrap/bootstrap-bundle.schema.json).
The [subscription schemas](../../services/control-plane/app/openapi_profiles.py)
distinguish mobile join, overlay and egress profiles from legacy flat JSON. The
proxy-only YAML document is represented as text. HEAD and 304 have no response body.

Wire validation covers message structure. Clients also enforce signer trust, canonical
encoding, key lifetimes, address ownership and cross-field bindings. See the
[signed protocol contracts](../protocol/README.md) for byte-level requirements.
Business rules, rate limits and idempotency behavior remain covered by the design
documents and service tests.

## Regenerate and verify

From the repository root, activate the control-plane Python 3.12 environment with
`services/control-plane[dev]` installed. Use the committed Web lockfile.

```sh
python tools/export_openapi.py
npm --prefix apps/web ci
npm --prefix apps/web run generate:api
```

Commit all five JSON files and [generated.ts](../../apps/web/src/api/generated.ts)
together with the handler and test changes. Use these read-only checks for drift.

```sh
python tools/export_openapi.py --check
python -m pytest services/control-plane/tests/test_openapi.py
npm --prefix apps/web run check:api
npm --prefix apps/web run check:api-wire
```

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

## Contract tests

[`test_openapi.py`](../../services/control-plane/tests/test_openapi.py) compares the
exported operation sets against the real listener and vhost gate, validates the complete
problem-code table including retry policy, and checks representative ASGI requests,
responses, all device actions, conditional GETs, signed documents, subscriptions and
SSE frames against JSON Schema. `check:api-wire` checks a sample of admin JSON requests
and responses from a disposable ASGI application against the generated TypeScript
`paths`. The compiler uses an in-memory source file. Failures report diagnostic codes
and sample line numbers without request or response data. Set `OWNMESH_CONTROL_PYTHON`
to select the control-plane Python interpreter outside the default local virtual
environment. The portal, internal, egress and ops surfaces have no Web client bindings.
