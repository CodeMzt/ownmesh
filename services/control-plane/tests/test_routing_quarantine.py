"""Host/vhost routing allowlists, public portal surface and restore quarantine."""

from __future__ import annotations

import hashlib
import secrets

from sqlalchemy import select

from app.db import schema
from app.domain.crypto import derive_egress_credential, iso_ts_to_epoch
from app.domain.trust import verify_host_policy
from app.services import ops as ops_service
from support import mutation_headers
from support import Harness, make_harness, reopen_harness

XFF_ADMIN = "100.64.0.10"
XFF_TARGET = "100.64.0.20"
FP_B = "SHA256:" + "A" * 43 + "="


def _admin(h: Harness):
    h.seed_active_admin_source("phone-a", XFF_ADMIN)
    data = h.admin_login()
    return h.admin, data["csrf"]


def _action(h: Harness, client, csrf: str, ref: str, action: str, **payload):
    return client.post(
        f"/api/v1/devices/{ref}/actions",
        json={"action": action, **payload},
        headers=mutation_headers(h.admin_headers(csrf)),
    )


def _uds(h: Harness, host: str):
    return h.fresh_uds_client(host)


def _problem_headers(r):
    return {k.lower(): v for k, v in r.headers.items()}


# ---------------------------------------------------------------------------
# Vhost / listener allowlists
# ---------------------------------------------------------------------------


def test_host_routing_allowlists_for_admin_portal_internal_and_listeners(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    admin_ids = {"X-Forwarded-For": XFF_ADMIN}

    # --- Unknown Host on the UDS app -> 404 before routing/auth -------------------
    evil = _uds(h, "evil.example.test")
    for method, path in (
        ("GET", "/api/v1/devices"),
        ("GET", "/sub/" + "A" * 43),
        ("GET", "/api/v1/well-known/mesh"),
        ("POST", "/internal/v1/egress/auth"),
        ("GET", "/healthz"),
        ("GET", "/"),
    ):
        r = evil.request(method, path, headers=admin_ids)
        assert r.status_code == 404, (method, path)
        assert r.json()["code"] == "not_found" and r.headers["content-type"].startswith("application/problem+json")
    # Other deployment hosts are not treated as vhosts either.
    for host in ("hs.example.test", "admin.example.test.evil", "mesh.example.test:444"):
        r = _uds(h, host).get("/api/v1/well-known/mesh")
        assert r.status_code == 404, host

    # --- Admin vhost ---------------------------------------------------------------
    r = client.get("/api/v1/devices", headers=admin_ids)
    assert r.status_code == 200
    # Admin does not serve portal/internal/management routes.
    for path in (
        "/",
        "/sub/" + "A" * 43,
        "/usage/" + "A" * 43,
        "/internal/v1/host-policy?nonce=" + "0" * 32,
        "/internal/v1/egress/auth",
        "/api/v1/well-known/mesh",
        "/api/v1/bootstrap/" + "0" * 32,
        "/healthz",
        "/readyz",
        "/metrics",
        "/ops/v1/egress/join-tokens",
        "/api/v2/devices",
        "/api/v1/does-not-exist",
    ):
        r = client.get(path, headers=admin_ids)
        assert r.status_code in (404, 405), path
        if r.status_code == 404:
            assert r.json()["code"] == "not_found", path
            assert r.headers["cache-control"] == "no-store"
    # Admin API paths keep working (session route exists; unauth GET /session reports public view).
    assert client.get("/api/v1/session", headers=admin_ids).status_code == 200

    # --- Portal vhost ------------------------------------------------------------------
    portal = h.portal
    for path in (
        "/",
        "/api/v1/devices",
        "/api/v1/session",
        "/api/v1/inventory",
        "/api/v1/restore/status",
        "/internal/v1/host-policy?nonce=" + "0" * 32,
        "/healthz",
        "/metrics",
        "/ops/v1/egress/join-tokens",
        "/api/v1/does-not-exist",
        "/sub",
        "/sub/x/y",
    ):
        r = portal.get(path, headers=admin_ids)
        assert r.status_code == 404, (path, r.status_code)
        assert r.json()["code"] == "not_found"
    # Public API is not callable on the portal host.
    r = portal.post("/api/v1/session", json={"password": h.admin_password}, headers={"X-Forwarded-For": XFF_ADMIN})
    assert r.status_code == 404
    # Bootstrap allowlist: exact GET /api/v1/bootstrap/<32 lowercase hex>.
    for bad in ("0" * 31, "0" * 33, "0" * 31 + "Z", "0" * 32 + "/extra", ""):
        r = portal.get(f"/api/v1/bootstrap/{bad}", headers=admin_ids)
        assert r.status_code == 404, bad
    r = portal.post(f"/api/v1/bootstrap/{'0' * 32}", headers=admin_ids)
    assert r.status_code == 404
    # Valid-format unknown id reaches the app route (uniform 404 problem body).
    r = portal.get(f"/api/v1/bootstrap/{'0' * 32}?x=1", headers=admin_ids)
    assert r.status_code == 400 and r.json()["code"] == "invalid_request"
    # /sub and /usage accept GET/HEAD only.
    for path in ("/sub/" + "A" * 43, "/usage/" + "A" * 43):
        assert portal.post(path, headers=admin_ids).status_code == 405
        assert portal.put(path, headers=admin_ids).status_code == 405
    # well-known discovery: public, cached, ETag/304, no tokens or inventory.
    r = portal.get("/api/v1/well-known/mesh", headers=admin_ids)
    assert r.status_code == 200
    wk = r.json()
    assert r.headers["cache-control"] == "public, max-age=300"
    etag = r.headers["etag"]
    assert set(wk) == {
        "instance_id", "api_base", "origin", "portal_origin", "internal_origin", "headscale_url", "authority_keys",
        "host_policy_keys", "password_ticket_keys", "endpoints", "contract_version", "min_client_version", "updated_at",
    }
    assert wk["origin"] == "https://admin.example.test" and wk["portal_origin"] == "https://mesh.example.test"
    assert wk["internal_origin"] == "https://internal.example.test" and wk["headscale_url"] == "https://hs.example.test"
    assert [k["kid"] for k in wk["authority_keys"]] == ["ta_a1"]
    assert {k["kid"] for k in wk["host_policy_keys"]} == {"hp_a1"}
    assert {k["kid"] for k in wk["password_ticket_keys"]} == {"pt_a1"}
    assert "token" not in r.text and "targets" not in wk and "inventory" not in wk
    r304 = portal.get("/api/v1/well-known/mesh", headers={**admin_ids, "If-None-Match": etag})
    assert r304.status_code == 304 and r304.content == b""
    assert portal.post("/api/v1/well-known/mesh", headers=admin_ids).status_code == 405

    # --- Internal vhost ---------------------------------------------------------------
    internal = h.internal
    r = internal.get("/internal/v1/host-policy?nonce=" + "0" * 32, headers={"X-Forwarded-For": "100.64.0.99"})
    assert r.status_code == 403 and r.json()["code"] == "forbidden"  # route exists, target auth fails
    r = internal.post("/internal/v1/egress/auth", json={"protocol": "hy2", "username": "x", "password": "y"}, headers={"Content-Type": "application/json"})
    assert r.status_code == 401 and r.json()["code"] == "service_auth_failed"
    for path in ("/api/v1/devices", "/api/v1/session", "/api/v1/well-known/mesh", "/sub/" + "A" * 43, "/api/v1/bootstrap/" + "0" * 32, "/healthz"):
        assert internal.get(path, headers=admin_ids).status_code == 404, path
    assert internal.get("/internal/v1/egress/auth").status_code == 405
    assert internal.get("/internal/v1/egress/register").status_code == 405
    assert internal.get("/internal/v1/host-policy", headers=admin_ids).status_code == 400  # missing nonce

    # --- Egress listener (Host / X-Forwarded-For ignored) --------------------------------
    egress = h.egress
    for path in ("/healthz", "/readyz", "/metrics", "/api/v1/devices", "/api/v1/well-known/mesh",
                 "/internal/v1/host-policy?nonce=" + "0" * 32, "/ops/v1/egress/join-tokens", "/sub/" + "A" * 43):
        r = egress.get(path, headers={"Host": "admin.example.test", "X-Forwarded-For": XFF_ADMIN})
        assert r.status_code == 404, path
    r = egress.post("/internal/v1/egress/auth", json={}, headers={"Content-Type": "application/json"})
    assert r.status_code == 401 and r.json()["code"] == "service_auth_failed"
    r = egress.post("/internal/v1/egress/register", json={}, headers={"Content-Type": "application/json"})
    assert r.status_code == 401 and r.json()["code"] == "service_auth_failed"
    r = egress.post("/internal/v1/egress/tls", json={}, headers={"Content-Type": "application/json"})
    assert r.status_code == 401 and r.json()["code"] == "service_auth_failed"
    assert egress.get("/internal/v1/egress/auth").status_code == 405
    # Host/forwarded headers are ignored: bogus Host with the right bearer still authenticates.
    r = egress.post(
        "/internal/v1/egress/auth",
        json={"protocol": "hy2", "username": "dev_none", "password": "x"},
        headers={"Authorization": f"Bearer {h.service_token}", "Content-Type": "application/json",
                 "Host": "admin.example.test", "X-Forwarded-For": "1.2.3.4"},
    )
    assert r.status_code == 200 and r.json() == {"ok": False}

    # --- Ops listener (Host ignored; not routed by Caddy) ---------------------------------
    ops = h.ops
    for path in ("/api/v1/devices", "/api/v1/session", "/api/v1/well-known/mesh",
                 "/internal/v1/host-policy?nonce=" + "0" * 32, "/internal/v1/egress/auth",
                 "/sub/" + "A" * 43, "/api/v1/bootstrap/" + "0" * 32, "/ops/v1/unknown"):
        r = ops.get(path, headers={"Host": "admin.example.test", "X-Forwarded-For": XFF_ADMIN})
        assert r.status_code == 404, path
    assert ops.post("/healthz").status_code == 405
    r = ops.post("/ops/v1/maintenance/freeze", json={"freeze_id": "0" * 32}, headers={"Host": "admin.example.test"})
    assert r.status_code == 401 and r.json()["code"] == "service_auth_failed"


def test_response_security_headers_request_id_and_problem_shape(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    r = client.get("/api/v1/devices", headers={"X-Forwarded-For": XFF_ADMIN})
    assert r.status_code == 200
    hdrs = _problem_headers(r)
    assert hdrs["x-content-type-options"] == "nosniff"
    assert hdrs["referrer-policy"] == "no-referrer"
    assert hdrs["x-frame-options"] == "DENY"
    assert len(hdrs["x-request-id"]) == 32
    # Problem details shape
    r = client.post("/api/v1/devices", json={"name": "bad name!", "kind": "client"}, headers=mutation_headers(h.admin_headers(csrf)))
    assert r.status_code == 422
    assert r.headers["content-type"].startswith("application/problem+json")
    body = r.json()
    for key in ("type", "title", "status", "detail", "instance", "code", "request_id", "retryable", "error"):
        assert key in body, key
    assert body["type"] == "urn:ownmesh:problem:validation_failed"
    assert body["status"] == 422 and body["code"] == "validation_failed" and body["error"] == "Validation failed"
    assert body["request_id"] == r.headers["x-request-id"]
    assert body["instance"] == "/api/v1/devices"
    assert r.headers["cache-control"] == "no-store"
    # Malformed JSON -> 400 invalid_request; non-object JSON -> 400.
    r = client.post("/api/v1/devices", content=b"{not-json", headers=mutation_headers(h.admin_headers(csrf)))
    assert r.status_code == 400 and r.json()["code"] == "invalid_request"
    r = client.post("/api/v1/devices", content=b"[1,2]", headers=mutation_headers(h.admin_headers(csrf)))
    assert r.status_code == 400 and r.json()["code"] == "invalid_request"
    # Oversized body -> 413 payload_too_large
    r = client.post("/api/v1/devices", content=b'{"x":"' + b"a" * 40000 + b'"}', headers=mutation_headers(h.admin_headers(csrf)))
    assert r.status_code == 413 and r.json()["code"] == "payload_too_large"


# ---------------------------------------------------------------------------
# Restore quarantine
# ---------------------------------------------------------------------------


def _setup_quarantine_env(h: Harness):
    client, csrf = _admin(h)
    # target for host policy target-auth (pinned target row; no cert needed for auth)
    target = h.seed_device("work-pc", kind="target", status="active", ipv4=XFF_TARGET, transport="exchange", fingerprint=FP_B)
    # pending proxy device with an issued, unconsumed bundle/token
    r = client.post("/api/v1/devices", json={"name": "proxy-q", "kind": "proxy_only", "platform": "linux"}, headers=mutation_headers(h.admin_headers(csrf)))
    pending_dev = r.json()
    pend = _action(h, client, csrf, pending_dev["id"], "enroll").json()
    # active proxy device with an active epoch-1 credential (bundle consumed before quarantine)
    r = client.post("/api/v1/devices", json={"name": "proxy-q2", "kind": "proxy_only", "platform": "linux"}, headers=mutation_headers(h.admin_headers(csrf)))
    active_dev = r.json()
    act = _action(h, client, csrf, active_dev["id"], "enroll").json()
    r = h.portal.get(
        f"/sub/{act['bundle']['token']}",
        headers={"X-Forwarded-For": XFF_ADMIN, "X-OwnMesh-Bootstrap": act["bootstrap_id"]},
    )
    assert r.status_code == 200
    cred = derive_egress_credential(h.runtime.master_key(), active_dev["id"], 1)
    return {
        "client": client, "csrf": csrf, "target": target, "pending_dev": pending_dev,
        "pending_out": pend, "active_dev": active_dev, "active_out": act, "cred": cred,
    }


def test_restore_quarantine_blocks_admin_portal_lookup_and_egress_auth(tmp_path):
    h = make_harness(tmp_path)
    ctx = _setup_quarantine_env(h)
    client, csrf = ctx["client"], ctx["csrf"]
    bid = ctx["pending_out"]["bootstrap_id"]
    token = ctx["pending_out"]["bundle"]["token"]
    # Pre-quarantine sanity
    assert client.get("/api/v1/devices", headers={"X-Forwarded-For": XFF_ADMIN}).status_code == 200
    assert h.portal.get(f"/api/v1/bootstrap/{bid}", headers={"X-Forwarded-For": XFF_ADMIN}).status_code == 200
    r = h.egress.post(
        "/internal/v1/egress/auth",
        json={"protocol": "hy2", "username": ctx["active_dev"]["id"], "password": ctx["cred"]},
        headers={"Authorization": f"Bearer {h.service_token}", "Content-Type": "application/json"},
    )
    assert r.json()["ok"] is True
    # Enter quarantine (settings/DB flag written by the host-side restore helper).
    status = ops_service.enter_quarantine(h.db, backup_id="backup_xyz")
    assert status["quarantined"] is True and status["backup_id"] == "backup_xyz"
    assert h.runtime.is_quarantined() is True
    # Health/readiness/metrics
    assert h.ops.get("/healthz").status_code == 200
    r = h.ops.get("/readyz")
    assert r.status_code == 503 and r.json()["mode"] == "quarantined" and r.json()["restore"]["backup_id"] == "backup_xyz"
    m = h.ops.get("/metrics")
    assert m.status_code == 200 and "ownmesh_quarantined 1" in m.text
    # Admin: only GET /api/v1/restore/status is served.
    r = client.get("/api/v1/restore/status", headers={"X-Forwarded-For": XFF_ADMIN})
    assert r.status_code == 200
    st = r.json()
    assert st["quarantined"] is True and st["backup_id"] == "backup_xyz" and st["restore_id"] and st["restored_at"]
    assert r.headers["cache-control"] == "no-store"
    for method, path, payload in (
        ("GET", "/api/v1/session", None),
        ("POST", "/api/v1/session", {"password": h.admin_password}),
        ("POST", "/api/v1/session/step-up", {"password": h.admin_password}),
        ("GET", "/api/v1/devices", None),
        ("POST", "/api/v1/devices", {"name": "nope-dev", "kind": "client"}),
        ("GET", "/api/v1/inventory", None),
        ("GET", "/api/v1/access", None),
        ("PUT", "/api/v1/access/rules/phone-a/work-pc", {"remote": "control", "files": "read"}),
        ("POST", "/api/v1/pairing/challenge", {"purpose": "login"}),
        ("GET", "/api/v1/overview", None),
    ):
        kwargs = {"headers": h.admin_headers(csrf) if method != "GET" else {"X-Forwarded-For": XFF_ADMIN}}
        if payload is not None:
            kwargs["json"] = payload
        r = client.request(method, path, **kwargs)
        assert r.status_code == 503, (method, path, r.status_code, r.text)
        assert r.json()["code"] == "restore_quarantined"
        assert r.headers["cache-control"] == "no-store"
    # An anonymous login attempt is also refused with 503 (no session created).
    anon = h.fresh_uds_client("admin.example.test")
    r = anon.post("/api/v1/session", json={"password": h.admin_password}, headers={"X-Forwarded-For": XFF_ADMIN})
    assert r.status_code == 503 and r.json()["code"] == "restore_quarantined"
    # Portal: /sub/*, /usage/* and valid-format bootstrap lookup return 503; nothing is consumed.
    for headers in ({"X-Forwarded-For": XFF_ADMIN}, {"X-Forwarded-For": XFF_ADMIN, "X-OwnMesh-Bootstrap": bid}):
        r = h.portal.get(f"/sub/{token}", headers=headers)
        assert r.status_code == 503 and r.json()["code"] == "restore_quarantined"
    r = h.portal.get(f"/usage/{token}", headers={"X-Forwarded-For": XFF_ADMIN})
    assert r.status_code == 503 and r.json()["code"] == "restore_quarantined"
    r = h.portal.get(f"/api/v1/bootstrap/{bid}", headers={"X-Forwarded-For": XFF_ADMIN})
    assert r.status_code == 503 and r.json()["code"] == "restore_quarantined"
    # Malformed bootstrap path is still 404 from the allowlist, not 503.
    assert h.portal.get("/api/v1/bootstrap/xyz", headers={"X-Forwarded-For": XFF_ADMIN}).status_code == 404
    # well-known discovery stays public.
    assert h.portal.get("/api/v1/well-known/mesh", headers={"X-Forwarded-For": XFF_ADMIN}).status_code == 200
    with h.db.read() as conn:
        brow = conn.execute(select(schema.bootstrap_bundles).where(schema.bootstrap_bundles.c.bootstrap_id == bid)).first()._mapping
        assert brow["status"] == "issued" and brow["erased_at"] is None
        trow = conn.execute(
            select(schema.subscription_tokens).where(schema.subscription_tokens.c.token_hash == hashlib.sha256(token.encode()).digest())
        ).first()._mapping
        assert trow["activated_at"] is None
    # Egress: auth returns 200 {ok:false} for every request; register/TLS return 503.
    for protocol in ("hy2", "socks5"):
        r = h.egress.post(
            "/internal/v1/egress/auth",
            json={"protocol": protocol, "username": ctx["active_dev"]["id"], "password": ctx["cred"]},
            headers={"Authorization": f"Bearer {h.service_token}", "Content-Type": "application/json"},
        )
        assert r.status_code == 200 and r.json() == {"ok": False}
    r = h.internal.post(
        "/internal/v1/egress/auth",
        json={"protocol": "hy2", "username": ctx["active_dev"]["id"], "password": ctx["cred"]},
        headers={"Authorization": f"Bearer {h.service_token}", "Content-Type": "application/json"},
    )
    assert r.status_code == 200 and r.json() == {"ok": False}
    for path, payload in (
        ("/internal/v1/egress/register", {"join_token": "A" * 43}),
        ("/internal/v1/egress/tls", {"action": "stage", "spki_sha256": "A" * 43}),
    ):
        for c in (h.egress, h.internal):
            r = c.post(path, json=payload, headers={"Authorization": f"Bearer {h.service_token}", "Content-Type": "application/json"})
            assert r.status_code == 503 and r.json()["code"] == "restore_quarantined", (path, r.status_code)
    # Host policy: signed empty-grant policy with a lease of at most 60 s.
    nonce = secrets.token_hex(16)
    r = h.internal.get(f"/internal/v1/host-policy?nonce={nonce}", headers={"X-Forwarded-For": XFF_TARGET})
    assert r.status_code == 200, r.text
    env = r.json()
    payload = env["payload"]
    assert payload["grants"] == [] and payload["peers"] == []
    duration = iso_ts_to_epoch(payload["expires_at"]) - iso_ts_to_epoch(payload["issued_at"])
    assert 0 < duration <= 60
    r_well = h.portal.get("/api/v1/well-known/mesh", headers={"X-Forwarded-For": XFF_ADMIN}).json()
    res = verify_host_policy(env, {"host_policy_keys": r_well["host_policy_keys"], "password_ticket_keys": r_well["password_ticket_keys"]},
                             now=iso_ts_to_epoch(payload["issued_at"]))
    assert res["accepted"], res
    # Ops: maintenance and join-token routes are unavailable; health/readyz/metrics stay.
    fid = secrets.token_hex(16)
    for path, payload in (
        ("/ops/v1/maintenance/freeze", {"freeze_id": fid}),
        ("/ops/v1/maintenance/thaw", {"freeze_id": fid}),
        ("/ops/v1/egress/join-tokens", {}),
    ):
        r = h.ops.post(path, json=payload, headers={"Authorization": f"Bearer {h.ops_token}", "Content-Type": "application/json"})
        assert r.status_code == 503 and r.json()["code"] == "restore_quarantined", path

    # --- Clear quarantine (minimal meshctl restore --quarantine reconciliation) ------------
    cleared = ops_service.clear_quarantine(h.runtime)
    assert cleared["quarantined"] is False and cleared["reconciled_at"]
    assert h.runtime.is_quarantined() is False
    assert h.ops.get("/readyz").status_code == 200
    r = client.get("/api/v1/restore/status", headers={"X-Forwarded-For": XFF_ADMIN})
    assert r.status_code == 200 and r.json()["quarantined"] is False
    # Reconciliation revoked sessions/tokens/credentials and erased issued bundles at a new epoch.
    r = client.get("/api/v1/devices", headers={"X-Forwarded-For": XFF_ADMIN})
    assert r.status_code == 401 and r.json()["code"] == "session_invalid"
    with h.db.read() as conn:
        brow = conn.execute(select(schema.bootstrap_bundles).where(schema.bootstrap_bundles.c.bootstrap_id == bid)).first()._mapping
        assert brow["status"] == "superseded" and brow["erased_at"] is not None and brow["bundle_ciphertext"] is None
        epoch = int(conn.execute(select(schema.settings.c.value).where(schema.settings.c.key == "master_key_epoch")).scalar())
        assert epoch >= 2
        assert conn.execute(select(schema.egress_credentials).where(schema.egress_credentials.c.status == "active")).first() is None
    assert h.portal.get(f"/api/v1/bootstrap/{bid}", headers={"X-Forwarded-For": XFF_ADMIN}).status_code == 404
    r = h.egress.post(
        "/internal/v1/egress/auth",
        json={"protocol": "hy2", "username": ctx["active_dev"]["id"], "password": ctx["cred"]},
        headers={"Authorization": f"Bearer {h.service_token}", "Content-Type": "application/json"},
    )
    # The new master key changes derived credentials; old credentials are denied.
    assert r.status_code == 200 and r.json() == {"ok": False}
    # Admin can log in again and mutations resume; the pending token was revoked so /sub is 404.
    fresh_admin = h.fresh_uds_client("admin.example.test")
    login = h.admin_login(client=fresh_admin)
    r = fresh_admin.get("/api/v1/devices", headers={"X-Forwarded-For": XFF_ADMIN})
    assert r.status_code == 200
    r = fresh_admin.post("/api/v1/devices", json={"name": "post-restore", "kind": "client"}, headers=mutation_headers(h.admin_headers(login["csrf"])))
    assert r.status_code == 201
    assert h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF_ADMIN}).status_code == 404


def test_restore_quarantine_env_flag(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    h.runtime.restore_env = True
    assert h.runtime.is_quarantined() is True
    r = client.get("/api/v1/restore/status", headers={"X-Forwarded-For": XFF_ADMIN})
    assert r.status_code == 200 and r.json()["quarantined"] is True and r.json().get("backup_id") is None
    r = client.get("/api/v1/devices", headers={"X-Forwarded-For": XFF_ADMIN})
    assert r.status_code == 503 and r.json()["code"] == "restore_quarantined"
    r = h.ops.get("/readyz")
    assert r.status_code == 503 and r.json()["mode"] == "quarantined" and r.json()["restore"]["backup_id"] is None
    assert h.ops.get("/healthz").status_code == 200
    # Opening the runtime with OWNMESH_RESTORE_QUARANTINE=1 sets the flag from the environment.
    h2 = reopen_harness(h, env={"OWNMESH_RESTORE_QUARANTINE": "1"})
    h.runtime.close()
    assert h2.runtime.is_quarantined() is True
    c2 = h2.fresh_uds_client("admin.example.test")
    r = c2.get("/api/v1/devices", headers={"X-Forwarded-For": XFF_ADMIN})
    assert r.status_code == 503 and r.json()["code"] == "restore_quarantined"
    # Clearing the flag resumes service (quarantine was never entered in the database).
    ops_service.clear_quarantine(h2.runtime)
    assert h2.runtime.is_quarantined() is False
    c3 = h2.fresh_uds_client("admin.example.test")
    login = h2.admin_login(client=c3)
    assert c3.get("/api/v1/devices", headers={"X-Forwarded-For": XFF_ADMIN}).status_code == 200
    assert c3.post("/api/v1/devices", json={"name": "env-cleared", "kind": "client"}, headers=mutation_headers(h2.admin_headers(login["csrf"]))).status_code == 201
