# ADR-0002 · Control plane on FastAPI, SQLAlchemy, SQLite, and Alembic

Status: Accepted (2026-12)

## Context

The legacy control plane spreads logic across socket-activated scripts, per-request Python
subprocesses, JSON files, and five SQLite databases with no migrations. Snapshots fork
processes and run Headscale CLI, systemctl, curl, and tunneled stats calls synchronously,
creating latency spikes and a client/server timeout race.

## Decision

- One Python 3.12 service built on **FastAPI + Uvicorn + Pydantic v2**.
- **SQLAlchemy 2 + SQLite (WAL, `synchronous=FULL`)** with one control database and
  **Alembic** migrations; security mutations commit durably before acknowledgement,
  signing, outbox side effects, or SSE emission.
- Background refresher/collector tasks run inside the single service; HTTP handlers read
  cached snapshots or short-lived read connections and never synchronously shell out.
- Headscale is accessed through an adapter (official API preferred; pinned CLI fallback
  only as an implementation detail of that adapter). Egress metrics/auth use authenticated
  HTTP adapters with timeouts.
- Proxy credentials are derived from an instance master key with HKDF; only token digests
  and credential metadata are persisted.

## Alternatives considered

- Keep stdlib HTTP handlers and split into more processes: minimal rewrite, but retains
  per-request process cost and ad-hoc validation/testing.
- Go control plane: strong runtime, but would require rewriting all policy/portal/access
  logic at once and reduce contributor accessibility for security scripts.
- PostgreSQL: unnecessary operational weight for a single-owner instance; SQLite WAL with
  a single writer and batched traffic writes meets the measured workload.

## Consequences

- OpenAPI is generated from one source; TS types and contract tests derive from it.
- Migration tests become mandatory; schema changes cannot rely on `CREATE TABLE IF NOT EXISTS`.
- The control container is self-contained and runs unchanged in single-host and split
  Compose profiles with host networking; Caddy proxies vhosts over a protected Unix socket
  while egress-auth and ops use loopback-only listeners (08/10).
- Restoring a backup enters quarantine and requires trust-key rotation and
  re-enrollment/re-authorization; there is no silent resume (10, ADR-0010 context).
