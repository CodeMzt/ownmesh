"""Offline, listener-specific FastAPI contract export. The running app serves no docs."""

import json
from collections import defaultdict
from copy import copy
from pathlib import Path
from typing import Any, cast

from fastapi.openapi.utils import get_openapi
from fastapi.routing import APIRoute
from pydantic import TypeAdapter

from app import openapi_models as m
from app import openapi_profiles as p
from app import openapi_signed as s
from app.app import EGRESS_PATHS, OPS_PATHS, SESSION_COOKIE, create_app
from app.domain.crypto import B64URL43_RE
from app.errors import ERROR_STATUS, RETRYABLE
from app.runtime import Runtime
from app.services import devices
from app.services.idempotency import KEY_PATTERN
from app.services.traffic_data import SOURCES
from app.services.traffic_queries import RANGES

SURFACES = {"admin": "uds", "portal": "uds", "internal": "uds", "egress": "egress", "ops": "ops"}

# The listener gate runs before routing. Do not expose all registered routes to
# each client. New endpoints require a review of their surface and credentials.
ADMIN = {
    "public": {"get_session", "restore_status"},
    "login": {"post_session"},
    "session": {
        "list_sessions",
        "list_trusted_devices",
        "get_traffic",
        "traffic_stream",
        "overview",
        "list_devices",
        "get_device",
        "get_host_agent_config",
        "get_inventory",
        "get_access",
        "capabilities",
    },
    "write": {"post_step_up", "delete_session", "delete_session_by_id", "patch_device", "desktop_password_authorize"},
    "fresh": {
        "delete_trusted_device",
        "_create_device",
        "delete_device",
        "put_access_rule",
        "delete_access_rule",
        "post_access_legacy",
    },
    "action-dependent": {"device_action"},
    "purpose-dependent": {"pairing", "pairing_challenge"},
}
ADMIN_AUTH = {name: auth for auth, names in ADMIN.items() for name in names}
PORTAL = {"/api/v1/well-known/mesh", "/api/v1/bootstrap/{bootstrap_id}", "/sub/{token}", "/usage/{token}"}
BODY = {
    "post_session": (m.Credentials, m.ProofLogin),
    "post_step_up": (m.Credentials,),
    "pairing_challenge": (m.LoginChallenge, m.RegisterChallenge, m.DesktopChallenge),
    "pairing": (m.PairLogin, m.PairRegister),
    "_create_device": (m.CreateDevice, m.CreatePinnedDevice),
    "patch_device": (m.PatchDevice,),
    "device_action": tuple(s.ACTIONS),
    "desktop_password_authorize": (s.AuthorizePassword,),
    "put_access_rule": (m.GrantInput,),
    "post_access_legacy": (m.NamedGrant,),
    "ops_freeze": (m.Freeze,),
    "ops_thaw": (m.FreezeRef,),
    "egress_auth_endpoint": (m.VerifyCredential,),
    "egress_register": (m.Register,),
    "egress_tls": (m.ChangePin,),
}
RESULT = {
    "get_session": (m.Anonymous, m.Authenticated),
    "post_session": (m.LoggedIn,),
    "post_step_up": (m.StepUp,),
    "pairing_challenge": (m.Challenge,),
    "pairing": (m.LoggedIn,),
    "list_sessions": (m.Sessions,),
    "list_trusted_devices": (m.TrustedKeys,),
    "get_access": (m.Access,),
    "capabilities": (m.Capabilities,),
    "put_access_rule": (m.SavedRule,),
    "post_access_legacy": (m.SavedRule,),
    "list_devices": (m.Devices,),
    "get_device": (m.Device,),
    "get_host_agent_config": (m.HostAgentConfig,),
    "_create_device": (m.Device,),
    "patch_device": (m.Device,),
    "delete_device": (m.RevokedDevice,),
    "device_action": (*dict.fromkeys(s.ACTIONS.values()), s.BundleReceipt),
    "get_inventory": (s.SignedInventory,),
    "host_policy": (s.SignedPolicy,),
    "desktop_password_authorize": (s.Authorized,),
    "subscription": (p.MobileJoin, p.MobileOverlay, p.MobileEgress, p.DesktopJoin, p.DesktopFinal),
    "overview": (m.Overview,),
    "get_traffic": (m.Live, m.History),
    "restore_status": (m.RestoreStatus,),
    "well_known": (m.Discovery,),
    "usage": (m.Usage,),
    "healthz": (m.Health,),
    "readyz": (m.Readiness,),
    "ops_freeze": (m.Frozen,),
    "ops_thaw": (m.Thawed,),
    "ops_join_tokens": (m.JoinToken,),
    "egress_auth_endpoint": (m.Granted, m.Denied),
    "egress_register": (m.Registration,),
    "egress_tls": (m.Pins,),
}
EMPTY = {"delete_session", "delete_session_by_id", "delete_trusted_device", "delete_access_rule"}
EVENTS = {"traffic": m.Live, "invalidate": m.Invalidate, "reset": m.Wire, "error": m.StreamError}
CACHE = {
    "subscription",
    "get_inventory",
    "get_traffic",
    "overview",
    "well_known",
    "usage",
    "list_trusted_devices",
    "list_devices",
    "get_device",
    "get_access",
    "capabilities",
}
SCHEMES = {
    "Session": {"type": "apiKey", "in": "cookie", "name": SESSION_COOKIE},
    "CSRF": {"type": "apiKey", "in": "header", "name": "X-CSRF-Token"},
    "Egress": {"type": "http", "scheme": "bearer"},
    "Ops": {"type": "http", "scheme": "bearer"},
}


def exposure(route: APIRoute) -> dict[str, str]:
    path = route.path_format
    if path in PORTAL:
        return {"portal": "portal-token" if "{token}" in path else "public"}
    if path in EGRESS_PATHS:
        return {"internal": "egress-service", "egress": "egress-service"}
    if path == "/internal/v1/host-policy":
        return {"internal": "target"}
    if path in OPS_PATHS:
        return {"ops": "ops-service"}
    if path in {"/healthz", "/readyz", "/metrics"}:
        return {"ops": "loopback"}
    if route.name in ADMIN_AUTH and path.startswith("/api/v1/"):
        return {"admin": ADMIN_AUTH[route.name]}
    raise ValueError(f"Unclassified API route {route.name} {path}")


def _ref(model):
    return {"$ref": f"#/components/schemas/{model.__name__}"}


def _content(models):
    schema = _ref(models[0]) if len(models) == 1 else {"oneOf": [_ref(model) for model in models]}
    return {"application/json": {"schema": schema}}


def _parameter(name, location="query", *, required=False, **schema):
    return {"name": name, "in": location, "required": required, "schema": {"type": "string", **schema}}


def _header(value=None):
    schema = {"type": "string"}
    if value is not None:
        schema["const"] = value
    return {"schema": schema}


def _actions():
    mapping = {}
    for request, result in s.ACTIONS.items():
        field = TypeAdapter(request).json_schema()["properties"]["action"]
        for name in field["enum"] if "enum" in field else [field["const"]]:
            if name in mapping:
                raise ValueError(f"Duplicate device action {name}")
            mapping[name] = {
                "auth": "fresh" if name in devices.FRESH_ACTIONS else "write",
                "request": _ref(request),
                "response": _ref(result),
            }
            if result is s.IssuedBundle:
                mapping[name]["replay"] = _ref(s.BundleReceipt)
    fresh, write = set(devices.FRESH_ACTIONS), set(devices.WRITE_ACTIONS)
    if mapping.keys() != set(devices.ACTIONS) or fresh & write or fresh | write != mapping.keys():
        raise ValueError("Incomplete device action contract")
    return mapping


def _describe(operation, route, method, auth):
    name = route.name
    operation["x-ownmesh-auth"] = auth
    params = operation.setdefault("parameters", [])
    if auth == "session":
        operation["security"] = [{"Session": []}]
    elif auth in {"write", "fresh", "action-dependent"}:
        operation["security"] = [{"Session": [], "CSRF": []}]
        params.append(_parameter("Origin", "header", required=True))
    elif auth == "purpose-dependent":
        operation["security"] = [{}, {"Session": [], "CSRF": []}]
        operation["x-ownmesh-purpose-auth"] = {"login": "login", "register": "fresh"}
        if name == "pairing_challenge":
            operation["x-ownmesh-purpose-auth"]["desktop-password"] = "write"
        params.append(_parameter("Origin", "header"))
    elif auth in {"egress-service", "ops-service"}:
        operation["security"] = [{"Egress" if auth == "egress-service" else "Ops": []}]
    if name == "get_traffic":
        params.extend(
            [
                _parameter("range", enum=["live", *RANGES], default="live"),
                _parameter("source", enum=["all", *SOURCES], default="all"),
                _parameter("device", minLength=1, maxLength=128),
            ]
        )
    if name == "get_host_agent_config":
        params.extend(
            [
                _parameter("platform", enum=["linux", "windows"]),
                _parameter("files_root", required=True, minLength=1, maxLength=512),
                _parameter("resolve_internal", enum=["1"]),
            ]
        )
    if name == "host_policy":
        params.append(_parameter("nonce", required=True, pattern="^[0-9a-f]{32}$"))
    if name == "device_action":
        operation["x-ownmesh-actions"] = _actions()
    if name == "subscription":
        operation["description"] = (
            "First GET requires X-OwnMesh-Bootstrap and consumes the issued bundle. "
            "Refresh without this header. HEAD cannot activate a subscription. "
            "A pending mobile join refresh omits auth_key and is only a status update."
        )
        params.append(_parameter("X-OwnMesh-Bootstrap", "header", pattern="^[0-9a-f]{32}$"))
    if name == "bootstrap_lookup":
        params[0]["schema"]["pattern"] = "^[0-9a-f]{32}$"
    if auth == "portal-token":
        params[0]["schema"]["pattern"] = B64URL43_RE.pattern
    if name in {"patch_device", "delete_device", "put_access_rule", "post_access_legacy"}:
        params.append(_parameter("If-Match", "header"))

    # FastAPI cannot infer status, content type or DTOs from pre-encoded
    # Response objects. Its automatic 200, JSON and 422 guesses are unsafe here.
    responses = operation["responses"] = {"default": {"$ref": "#/components/responses/Problem"}}
    if method == "HEAD":
        responses["default"] = {
            "description": "Problem response without a body",
            "headers": {"Cache-Control": _header("no-store"), "Retry-After": _header()},
        }
    headers = {"Cache-Control": _header("no-store")}
    if name in {"_create_device", "device_action", "delete_device"}:
        params.append(_parameter("Idempotency-Key", "header", required=True, pattern=KEY_PATTERN))
        headers["Idempotent-Replayed"] = _header()
    if name in CACHE:
        headers.update(
            {
                "Cache-Control": _header("public, max-age=300" if name == "well_known" else "private, no-cache"),
                "ETag": _header(),
            }
        )
        params.append(_parameter("If-None-Match", "header"))
        responses["304"] = {"description": "Not modified", "headers": headers}
    if name in {"post_session", "delete_session", "delete_session_by_id", "pairing"}:
        headers["Set-Cookie"] = _header()
    if name in {"_create_device", "patch_device"}:
        headers.update({"Cache-Control": _header("private, no-cache"), "ETag": _header()})
    if name == "_create_device":
        headers["Location"] = _header()
    if name == "subscription":
        headers["Referrer-Policy"] = _header("no-referrer")
    if name in BODY:
        operation["requestBody"] = {"required": True, "content": _content(BODY[name])}
    success = {"description": "Success", "headers": headers}
    operation["x-ownmesh-coverage"] = "modeled"
    if name in EMPTY:
        responses["204"] = success
        return
    if name in RESULT:
        if method != "HEAD":
            success["content"] = _content(RESULT[name])
            if name == "subscription":
                success["content"]["application/yaml"] = {
                    "schema": {"type": "string", "description": "Proxy-only subscription in YAML format."}
                }
        if name == "readyz":
            responses["503"] = {**success, "description": "Dependency unavailable or restore quarantined"}
        if name == "pairing":
            responses["201"] = {
                "description": "Trusted key registered",
                "content": _content((m.Paired,)),
                "headers": {"Cache-Control": _header("no-store")},
            }
    elif name == "traffic_stream":
        params.append(_parameter("Last-Event-ID", "header", pattern="^[0-9]{1,16}$"))
        headers["X-Accel-Buffering"] = _header("no")
        success["content"] = {"text/event-stream": {"schema": {"type": "string"}}}
        operation["x-ownmesh-sse"] = {kind: _ref(model) for kind, model in EVENTS.items()}
        responses["429"] = {"$ref": "#/components/responses/Problem"}
    elif name == "metrics":
        success["content"] = {"text/plain": {"schema": {"type": "string"}}}
    elif name == "bootstrap_lookup":
        headers["Pragma"] = _header("no-cache")
        success["content"] = {"application/json": {"schema": {"$ref": "#/components/schemas/BootstrapBundle"}}}
    else:
        raise ValueError(f"Missing wire contract for {method} {route.path_format}")
    responses[{"_create_device": "201", "delete_device": "202"}.get(name, "200")] = success


def _bootstrap_components(schemas: dict, *, include_bundle: bool):
    """Embed only the reachable parts of the repository's signed bundle schema."""
    source = Path(__file__).resolve().parents[3] / "contracts/bootstrap/bootstrap-bundle.schema.json"
    bundle = json.loads(source.read_text(encoding="utf-8"))
    definitions = bundle.pop("$defs")
    del bundle["$id"], bundle["$schema"]
    definitions["bundle"] = bundle
    pending = {"bundle"} if include_bundle else set()

    def key(name):
        return "Bootstrap" + name[0].upper() + name[1:]

    def resolve(node):
        if isinstance(node, list):
            for item in node:
                resolve(item)
        elif isinstance(node, dict):
            ref = node.pop("x-bootstrap-ref", None)
            if node.get("$ref", "").startswith("#/$defs/"):
                ref = node["$ref"].removeprefix("#/$defs/")
            if ref:
                node["$ref"] = "#/components/schemas/" + key(ref)
                if key(ref) not in schemas:
                    pending.add(ref)
            for child in node.values():
                resolve(child)

    resolve(schemas)
    while pending:
        ref = pending.pop()
        schemas[key(ref)] = definitions[ref]
        resolve(definitions[ref])


def _components(names: set[str], codes: dict[str, dict], surface: str) -> dict:
    models = {m.Problem}
    for name in names:
        models.update(BODY.get(name, ()))
        models.update(RESULT.get(name, ()))
    if "traffic_stream" in names:
        models.update(EVENTS.values())
    if "pairing" in names:
        models.add(m.Paired)
    _, definitions = TypeAdapter.json_schemas(
        [(model, "validation", TypeAdapter(model)) for model in sorted(models, key=lambda model: model.__name__)],
        ref_template="#/components/schemas/{model}",
    )
    schemas = definitions["$defs"]
    if surface in {"portal", "admin", "internal"}:
        _bootstrap_components(schemas, include_bundle="bootstrap_lookup" in names)
    # The same code cannot be paired with another status or retry policy.
    groups = defaultdict(list)
    for code, spec in sorted(codes.items()):
        groups[spec["status"], spec["retryable"]].append(code)
    schemas["Problem"]["oneOf"] = [
        {"properties": {"code": {"enum": keys}, "status": {"const": status}, "retryable": {"const": retryable}}}
        for (status, retryable), keys in sorted(groups.items())
    ]
    security = {"admin": ["Session", "CSRF"], "internal": ["Egress"], "egress": ["Egress"], "ops": ["Ops"]}
    return {
        "schemas": schemas,
        "securitySchemes": {name: SCHEMES[name] for name in security.get(surface, [])},
        "responses": {
            "Problem": {
                "description": "OwnMesh problem details",
                "headers": {"Cache-Control": _header("no-store"), "Retry-After": _header()},
                "content": {"application/problem+json": {"schema": _ref(m.Problem)}},
            }
        },
    }


def export(surface: str, codes: dict[str, dict]) -> dict[str, Any]:
    actual = {code: {"status": status, "retryable": RETRYABLE[code]} for code, status in ERROR_STATUS.items()}
    if codes != actual or set(RETRYABLE) != set(codes):
        raise ValueError("Runtime problem codes differ from contracts/protocol/errors.json")
    listener = SURFACES[surface]
    # Registration only. No lifespan, secrets, config files or network calls.
    app = create_app(cast(Runtime, None), listener)
    operations = {}
    for route in app.routes:
        if not isinstance(route, APIRoute) or not route.include_in_schema:
            continue
        auth = exposure(route).get(surface)
        if auth is None:
            continue
        for method in sorted(route.methods):
            # A combined GET/HEAD APIRoute needs a distinct ID per operation.
            single = copy(route)
            single.methods = {method}
            single.operation_id = (
                method.lower()
                + "_"
                + route.path_format.strip("/")
                .replace("/", "_")
                .translate(str.maketrans({"-": "_", "{": None, "}": None}))
            )
            key = (route.path_format, method)
            if key in operations:
                raise ValueError(f"Duplicate route {key}")
            operations[key] = (single, auth)
    doc = get_openapi(
        title=f"{app.title} ({surface})",
        version=app.version,
        openapi_version=app.openapi_version,
        routes=[single for single, _ in operations.values()],
    )
    for (path, method), (route, auth) in operations.items():
        _describe(doc["paths"][path][method.lower()], route, method, auth)
    doc["x-ownmesh-surface"] = {"listener": listener, "vhost": surface if listener == "uds" else None}
    doc["components"] = _components({single.name for single, _ in operations.values()}, codes, surface)
    return doc
