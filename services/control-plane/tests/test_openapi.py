"""Validate the committed contracts against the real gate, handlers and event frames."""

import json
import re

import pytest
from fastapi.routing import APIRoute
from jsonschema import Draft202012Validator
from sqlalchemy import update
from support import make_harness, make_p256, mutation_headers
from test_egress_ops import _egress_headers, _ops_headers, _register, _setup_infra, make_egress_cert
from test_hostpolicy import _challenge, _policy
from test_hostpolicy import _setup as setup_trust

from app.app import FrontMiddleware, create_app
from app.db import schema
from app.errors import problem_payload
from app.openapi import SURFACES, export
from app.services import devices, ops, traffic


@pytest.fixture(scope="module")
def codes(contracts_dir):
    return json.loads((contracts_dir / "protocol/errors.json").read_text(encoding="utf-8"))["codes"]


@pytest.fixture(scope="module")
def documents(contracts_dir, codes):
    result = {}
    for surface in SURFACES:
        filename = "openapi.json" if surface == "admin" else f"openapi.{surface}.json"
        doc = json.loads((contracts_dir / "api" / filename).read_text(encoding="utf-8"))
        assert doc == export(surface, codes)
        result[surface] = doc
    return result


@pytest.fixture
def harness(tmp_path):
    h = make_harness(
        tmp_path,
        overrides={
            "egress": {"enabled": True, "hy2_host": "egress.example.test"},
            "subscription": {"resolver_ip": "9.9.9.9"},
        },
    )
    try:
        yield h
    finally:
        h.runtime.close()


def _validate(doc, model, value):
    schema = {"components": doc["components"], **model}
    # Never include session contents, keys or credentials in validation diagnostics.
    errors = [(list(e.absolute_path), e.validator) for e in Draft202012Validator(schema).iter_errors(value)]
    assert not errors


def _check(doc, response, status=200, path=None):
    assert response.status_code == status
    operation = doc["paths"][path or response.request.url.path][response.request.method.lower()]
    assert operation["x-ownmesh-coverage"] == "modeled"
    if "requestBody" in operation:
        model = operation["requestBody"]["content"]["application/json"]["schema"]
        _validate(doc, model, json.loads(response.request.content))
    variants = operation["responses"]
    spec = variants.get(str(status), variants["default"])
    if "$ref" in spec:
        spec = doc["components"]["responses"][spec["$ref"].split("/")[-1]]
    for header, definition in spec["headers"].items():
        if "const" in definition["schema"]:
            assert response.headers[header] == definition["schema"]["const"]
    if "content" not in spec:
        assert len(response.content) == 0
        return
    media_type = response.headers["content-type"].split(";")[0]
    model = spec["content"][media_type]["schema"]
    if media_type in {"text/plain", "application/yaml"}:
        _validate(doc, model, response.text)
        return
    _validate(doc, model, response.json())


def test_paths_follow_actual_gate(harness, documents):
    hosts = {"admin": "admin.example.test", "portal": "mesh.example.test", "internal": "internal.example.test"}
    for surface, listener in SURFACES.items():
        doc = documents[surface]
        app = create_app(harness.runtime, listener)
        assert app.openapi_url is app.docs_url is app.redoc_url is None
        gate = FrontMiddleware(app, harness.runtime, listener)
        expected = set()
        for route in app.routes:
            if not isinstance(route, APIRoute):
                continue
            path = re.sub(r"\{[^}]+\}", "a" * 32, route.path_format)
            for method in route.methods:
                _, rejection = gate._decide(path, method, {}, hosts.get(surface, "localhost"), {})
                if rejection is None:
                    expected.add((route.path_format, method.lower()))
        actual = {(path, method) for path, methods in doc["paths"].items() for method in methods}
        assert actual == expected
        operations = [doc["paths"][path][method] for path, method in actual]
        assert len({op["operationId"] for op in operations}) == len(actual)
        for op in operations:
            assert op["x-ownmesh-auth"]
            assert op["x-ownmesh-coverage"] == "modeled"
            assert any(status in op["responses"] for status in ("200", "201", "202", "204"))
            assert "2XX" not in op["responses"]
            for scheme in op.get("security", []):
                assert scheme.keys() <= doc["components"]["securitySchemes"].keys()


def test_schemas_are_self_contained(documents):
    def visit(node, schemas):
        if isinstance(node, dict):
            assert "x-bootstrap-ref" not in node
            if "$ref" in node:
                prefix = "#/components/schemas/"
                assert node["$ref"].startswith(prefix)
                assert node["$ref"].removeprefix(prefix) in schemas
            for child in node.values():
                visit(child, schemas)
        elif isinstance(node, list):
            for child in node:
                visit(child, schemas)

    for surface, doc in documents.items():
        schemas = doc["components"]["schemas"]
        for model in schemas.values():
            Draft202012Validator.check_schema(model)
        visit(schemas, schemas)
        assert ("BootstrapBundle" in schemas) == (surface in {"admin", "portal"})
        assert ("SignedInventory" in schemas) == (surface == "admin")
        assert ("SignedPolicy" in schemas) == (surface == "internal")
        assert ("MobileEgress" in schemas) == (surface == "portal")


def test_problem_codes_and_status_are_bound(codes, documents):
    assert "maintenance_in_progress" in codes and "maintenance_freeze" not in codes
    for doc in documents.values():
        validator = Draft202012Validator(doc["components"]["schemas"]["Problem"])
        for code, policy in codes.items():
            body = problem_payload(code)
            assert body["type"] == f"urn:ownmesh:problem:{code}"
            assert body["status"] == policy["status"]
            assert validator.is_valid(body)
            assert not validator.is_valid({**body, "status": 200})
            assert not validator.is_valid({**body, "retryable": not body["retryable"]})
        assert not validator.is_valid({**body, "code": "maintenance_freeze"})
    with pytest.raises(ValueError, match="problem codes"):
        export("admin", {**codes, "unknown": {}})


def test_admin_session_overview_and_no_samples(harness, documents):
    h = harness
    h.seed_active_admin_source()
    doc = documents["admin"]
    client = h.admin
    _check(doc, client.get("/api/v1/session"))
    _check(doc, client.get("/api/v1/restore/status"))
    _check(doc, client.get("/api/v1/overview"), 401)
    login = client.post(
        "/api/v1/session", json={"password": h.admin_password}, headers={"X-Forwarded-For": "100.64.0.10"}
    )
    _check(doc, login)
    headers = h.admin_headers(login.json()["csrf"])
    for path in ("session", "sessions", "overview", "traffic?range=5m"):
        _check(doc, client.get("/api/v1/" + path, headers=headers))
    _check(doc, client.post("/api/v1/session/step-up", json={"password": h.admin_password}, headers=headers))
    _check(doc, client.get("/api/v1/traffic", headers=headers), 503)
    _check(doc, client.get("/api/v1/traffic?range=bogus", headers=headers), 422)
    conditional = {**headers, "If-None-Match": "*"}
    _check(doc, client.get("/api/v1/overview", headers=conditional), 304)
    _check(doc, client.get("/api/v1/traffic?range=5m", headers=conditional), 304)
    _check(doc, client.delete("/api/v1/session", headers=headers), 204)


def test_pairing_and_trusted_keys(harness, documents):
    h = harness
    h.seed_active_admin_source()
    headers = h.admin_headers(h.admin_login()["csrf"])
    doc = documents["admin"]
    public, sign, _ = make_p256()
    for purpose, status in (("register", 201), ("login", 200)):
        challenge = h.admin.post("/api/v1/pairing/challenge", json={"purpose": purpose}, headers=headers)
        _check(doc, challenge)
        data = challenge.json()
        proof = {"purpose": purpose, "nonce": data["nonce"], "public": public, "signature": sign(data["message"])}
        _check(doc, h.admin.post("/api/v1/pairing", json=proof, headers=headers), status)
        _check(doc, h.admin.get("/api/v1/trusted-devices", headers=headers))


def test_devices_trust_and_access(harness, documents):
    h = harness
    source = h.seed_active_admin_source()
    client = h.admin
    headers = h.admin_headers(h.admin_login()["csrf"])
    doc = documents["admin"]
    fp = "SHA256:" + "a" * 43 + "="
    target = h.seed_device("office", kind="target", transport="exchange", fingerprint=fp)
    for path in ("pairing", "trusted-devices", "access", "capabilities", "devices"):
        _check(doc, client.get("/api/v1/" + path, headers=headers))
        _check(doc, client.get("/api/v1/" + path, headers={**headers, "If-None-Match": "*"}), 304)
    template = "/api/v1/devices/{device}"
    for payload in [
        {"name": "tablet", "kind": "client"},
        {"name": "home", "kind": "target", "transport": "exchange", "ssh_host_fingerprint": fp},
    ]:
        created = client.post("/api/v1/devices", json=payload, headers=mutation_headers(headers))
        _check(doc, created, 201)
        path = created.headers["location"]
        _check(doc, client.get(path, headers=headers), path=template)
        _check(doc, client.patch(path, json={"display_order": 1}, headers=headers), path=template)
        _check(doc, client.delete(path, headers=mutation_headers(headers)), 202, template)
    rule = {"remote": "control", "files": "read"}
    template = "/api/v1/access/rules/{source}/{target}"
    names = {"source": source["name"], "target": target["name"]}
    path = template.format(**names)
    _check(doc, client.put(path, json=rule, headers=headers), path=template)
    _check(doc, client.post("/api/v1/access", json={**names, **rule}, headers=headers))
    _check(doc, client.get("/api/v1/access", headers=headers))
    _check(doc, client.get("/api/v1/capabilities", headers=headers))
    _check(doc, client.delete(path, headers=headers), 204, template)


def test_traffic_live_history_and_stream(harness, documents):
    h = harness
    device = h.seed_active_admin_source()
    headers = h.admin_headers(h.admin_login()["csrf"])
    infra = _setup_infra(h, None, None)
    registered, pin, *_ = _register(h, infra, transport="hy2")
    _check(documents["egress"], registered)
    request = {"action": "stage", "spki_sha256": pin}
    _check(documents["egress"], h.egress.post("/internal/v1/egress/tls", json=request, headers=_egress_headers(h)), 422)
    _, request["spki_sha256"] = make_egress_cert([infra["ip"]], h.now)
    _check(documents["egress"], h.egress.post("/internal/v1/egress/tls", json=request, headers=_egress_headers(h)))
    with h.db.write() as conn:
        conn.execute(update(schema.egress_registration).values(registered_at=h.now - 10))
    at = h.now // 2 * 2

    def read(tick, count):
        return {
            "at": tick,
            "generation": "test",
            "clock": tick,
            "counters": {"hy2": {device["id"]: {"rx": count * 1024, "tx": count * 2048}}},
        }

    packet = {
        **read(at, 2),
        "earlier": [read(at - 2, 1)],
        "cycle": {"start": at - 300, "end": at + 300, "quota_bytes": 0},
    }
    assert traffic.ingest(h.runtime, packet) == at
    doc = documents["admin"]
    for params in ({}, {"range": "5m"}, {"range": "24h", "source": "hy2", "device": device["id"]}):
        _check(doc, h.admin.get("/api/v1/traffic", params=params, headers=headers))
    _check(doc, h.admin.get("/api/v1/overview", headers=headers))
    stream = doc["paths"]["/api/v1/traffic/stream"]["get"]
    assert set(stream["responses"]["200"]["content"]) == {"text/event-stream"}
    events = stream["x-ownmesh-sse"]
    assert events["traffic"] == {"$ref": "#/components/schemas/Live"}
    snapshot = traffic.query(h.runtime)
    h.runtime.hub.sample(at, snapshot)
    frames = h.runtime.hub.replay(at - 10, (at, snapshot))
    assert len(frames) == 2
    for frame, name in zip(frames, ["reset", "traffic"], strict=True):
        assert f"event: {name}\n".encode() in frame
        _validate(doc, events[name], json.loads(frame.split(b"data: ", 1)[1]))


def test_signed_documents(harness, documents):
    h = harness
    ctx = setup_trust(h)
    client = ctx["client"]
    headers = h.admin_headers(ctx["csrf"])
    admin = documents["admin"]
    inventory = client.get("/api/v1/inventory", headers=headers)
    _check(admin, inventory)
    assert len(inventory.json()["payload"]["targets"]) == 1
    conditional = {**headers, "If-None-Match": inventory.headers["etag"]}
    _check(admin, client.get("/api/v1/inventory", headers=conditional), 304)
    policy, nonce = _policy(h)
    _check(documents["internal"], policy)
    assert len(policy.json()["payload"]["grants"]) == 1
    _check(documents["internal"], _policy(h, nonce=nonce)[0], 409)
    body = {"target": "work-pc", "challenge": "a" * 64}
    challenge = _challenge(h, client, ctx["csrf"], purpose="desktop-password", **body)
    _check(admin, challenge)
    data = challenge.json()
    body["proof"] = {"nonce": data["nonce"], "public": ctx["admin_pub"], "signature": ctx["sign"](data["message"])}
    _check(admin, client.post("/api/v1/desktop-password/authorize", json=body, headers=headers))
    _check(admin, client.delete("/api/v1/devices/work-pc", headers=mutation_headers(headers)), 202, "/api/v1/devices/{device}")
    inventory = client.get("/api/v1/inventory", headers=headers)
    _check(admin, inventory)
    assert len(inventory.json()["payload"]["revoked_targets"]) == 1


ACTION_PATH = "/api/v1/devices/{device}/actions"


def _action(h, doc, headers, device, action, **kwargs):
    body = {"action": action, **kwargs}
    operation = doc["paths"][ACTION_PATH]["post"]
    mapping = operation["x-ownmesh-actions"]
    assert set(mapping) == set(devices.ACTIONS)
    assert {name for name, metadata in mapping.items() if metadata["auth"] == "fresh"} == set(devices.FRESH_ACTIONS)
    intent = mutation_headers(headers)
    response = h.admin.post(ACTION_PATH.format(device=device), headers=intent, json=body)
    _check(doc, response, path=ACTION_PATH)
    _validate(doc, mapping[action]["request"], body)
    result = response.json()
    _validate(doc, mapping[action]["response"], result)
    repeated = h.admin.post(ACTION_PATH.format(device=device), headers=intent, json=body)
    _check(doc, repeated, path=ACTION_PATH)
    assert repeated.headers["Idempotent-Replayed"] == "true"
    _validate(doc, mapping[action].get("replay", mapping[action]["response"]), repeated.json())
    if action in ("enroll", "rotate-token"):
        assert repeated.json() == {"ok": True, "device": result["device"], "replay_secret_omitted": True}
    else:
        assert repeated.content == response.content
    return result


def test_device_actions(harness, documents):
    h = harness
    h.seed_active_admin_source()
    headers = h.admin_headers(h.admin_login()["csrf"])
    infra = _setup_infra(h, None, None)
    assert _register(h, infra, transport="both")[0].status_code == 200
    _, proxy_pin = make_egress_cert([infra["ip"]], h.now)
    body = {"action": "stage", "spki_sha256": proxy_pin}
    _check(documents["egress"], h.egress.post("/internal/v1/egress/tls", headers=_egress_headers(h), json=body))
    tower = h.seed_device("tower", ipv4="100.64.0.21")
    h.runtime.fake_headscale.register_node(tower["id"], "100.64.0.21")

    def action(name, **kwargs):
        _action(h, documents["admin"], headers, "tower", name, **kwargs)

    action("rename", display_title="Tower")
    action("set-egress", egress_pref="mesh-socks")
    action("enroll-target", transport="exchange", ssh_host_fingerprint="SHA256:" + "A" * 43 + "=")
    action("issue-certificate")
    action("rotate-host-key", ssh_host_fingerprint="SHA256:" + "B" * 43 + "=")
    action("rotate-credential")
    action("rotate-token")
    action("disable")
    action("enable")
    action("revoke", confirmation="tower")
    h.seed_device("orphan", status="disabled")
    _action(h, documents["admin"], headers, "orphan", "reset-enrollment")


@pytest.mark.parametrize(("kind", "platform"), [("client", "harmonyos"), ("client", ""), ("proxy_only", "")])
def test_subscription(harness, documents, kind, platform):
    h = harness
    h.seed_active_admin_source()
    h.seed_device("control", kind="infrastructure", ipv4="100.64.0.2")
    headers = h.admin_headers(h.admin_login()["csrf"])
    device = h.seed_device("new-node", kind=kind, status="pending", platform=platform)
    admin = documents["admin"]
    result = _action(h, admin, headers, device["id"], "enroll")
    portal = documents["portal"]
    lookup = "/api/v1/bootstrap/{bootstrap_id}"
    identifier = result["bootstrap_id"]
    _check(portal, h.portal.get(lookup.format(bootstrap_id=identifier)), path=lookup)
    path = "/sub/{token}"
    url = path.format(token=result["bundle"]["token"])
    activation = {"X-OwnMesh-Bootstrap": identifier}
    _check(portal, h.portal.head(url, headers=activation), 403, path)
    _check(portal, h.portal.get(url, headers=activation), path=path)
    _check(portal, h.portal.get(url, headers=activation), 409, path)
    refresh = h.portal.get(url)
    _check(portal, refresh, path=path)
    _check(portal, h.portal.head(url), path=path)
    for request in (h.portal.get, h.portal.head):
        _check(portal, request(url, headers={"If-None-Match": refresh.headers["etag"]}), 304, path)
    if kind == "client":
        h.runtime.fake_headscale.register_node(device["id"], "100.64.0.11")
        _action(h, admin, headers, device["id"], "recheck")
        _check(portal, h.portal.get(url), path=path)
        infra = _setup_infra(h, None, None)
        assert _register(h, infra, transport="both")[0].status_code == 200
        _, proxy_pin = make_egress_cert([infra["ip"]], h.now)
        body = {"action": "stage", "spki_sha256": proxy_pin}
        _check(documents["egress"], h.egress.post("/internal/v1/egress/tls", headers=_egress_headers(h), json=body))
        final = h.portal.get(url)
        _check(portal, final, path=path)
        if platform:
            data = final.json()
            assert data["profile"]["egress_available"]
            model = portal["paths"][path]["get"]["responses"]["200"]["content"]["application/json"]["schema"]
            validator = Draft202012Validator({"components": portal["components"], **model})
            for stack in ("mixed", "system", None):
                variant = final.json()
                if stack:
                    variant["inbounds"][0]["stack"] = stack
                else:
                    del variant["inbounds"][0]["stack"]
                accepted = validator.is_valid(variant)
                assert not accepted
            data["outbounds"][1]["tls"]["certificate_public_key_sha256"] = ["invalid"]
            accepted = validator.is_valid(data)
            assert not accepted
            data = final.json()
            del data["route"]["default_domain_resolver"]
            accepted = validator.is_valid(data)
            assert not accepted


def test_quarantine_readiness(harness, documents):
    h = harness
    ops.enter_quarantine(h.db, backup_id="backup_ready")
    _check(documents["ops"], h.ops.get("/readyz"), 503)
    _check(documents["admin"], h.admin.get("/api/v1/restore/status"))
    _check(documents["admin"], h.admin.get("/api/v1/session"), 503)


def test_other_surfaces(harness, documents):
    h = harness
    portal = documents["portal"]
    _check(portal, h.portal.get("/api/v1/well-known/mesh"))
    _check(portal, h.portal.get("/api/v1/well-known/mesh", headers={"If-None-Match": "*"}), 304)
    _check(portal, h.portal.get("/api/v1/bootstrap/" + "a" * 32), 404, "/api/v1/bootstrap/{bootstrap_id}")
    ops = documents["ops"]
    for path in ("/healthz", "/readyz", "/metrics"):
        _check(ops, h.ops.get(path))
    _check(ops, h.ops.post("/ops/v1/egress/join-tokens", headers=_ops_headers(h)))
    for action in ("freeze", "thaw"):
        response = h.ops.post(f"/ops/v1/maintenance/{action}", json={"freeze_id": "a" * 32}, headers=_ops_headers(h))
        _check(ops, response)
    for name, client in [("internal", h.internal), ("egress", h.egress)]:
        body = {"protocol": "hy2", "username": "unknown", "password": "invalid"}
        response = client.post("/internal/v1/egress/auth", json=body, headers=_egress_headers(h))
        _check(documents[name], response)
