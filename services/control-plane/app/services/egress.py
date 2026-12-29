"""Egress credential verification, registration, TLS pin staging, join tokens."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import select, update

from app.db import schema
from app.domain.crypto import B64URL43_RE, b64url_decode, b64url_encode, derive_egress_credential
from app.errors import ProblemError
from app.services.ops import active_freeze
from app.services.store import append_audit, bump_rev, get_rev, now_s


def egress_state(conn) -> dict[str, Any]:
    row = conn.execute(select(schema.egress_registration).where(schema.egress_registration.c.id == 1)).first()
    if row is None:
        return {
            "phase": "pending",
            "node_id": None,
            "addresses": [],
            "metrics_port": None,
            "metrics_url": None,
            "spki_sha256": None,
            "pin_set": [],
            "transport": None,
            "registered_at": None,
        }
    m = row._mapping
    try:
        addresses = json.loads(m["addresses_json"])
    except ValueError:
        addresses = []
    try:
        pin_set = json.loads(m["pin_set_json"])
    except ValueError:
        pin_set = []
    pins: list[str] = []
    for item in pin_set:
        if isinstance(item, str):
            pins.append(item)
        elif isinstance(item, dict) and isinstance(item.get("spki_sha256"), str):
            pins.append(item["spki_sha256"])
    # Never export the separate metrics trust anchor to a proxy profile,
    # including when loading a stale or manually edited registration.
    pins = [p for p in pins if p != m["metrics_spki_sha256"]] if m["metrics_spki_sha256"] else []
    return {
        "phase": m["phase"],
        "node_id": m["node_id"],
        "addresses": addresses,
        "metrics_port": m["metrics_port"],
        "metrics_url": m["metrics_url"],
        "spki_sha256": m["spki_sha256"] if m["spki_sha256"] in pins else None,
        "pin_set": pins,
        "transport": m["transport"],
        "registered_at": m["registered_at"],
    }


def egress_ready(settings, registration: dict[str, Any]) -> bool:
    return settings.egress.enabled and registration["phase"] in ("active", "degraded") and bool(registration["pin_set"])


def egress_preferences(settings, registration: dict[str, Any]) -> tuple[str, ...]:
    """Usable profile choices, in default order. Never infer a missing transport."""
    if not egress_ready(settings, registration) or not registration["spki_sha256"] or not registration["addresses"]:
        return ()
    transport = registration["transport"]
    choices = []
    if transport in ("hy2", "both") and settings.egress.hy2_host:
        choices.append("hy2")
    if transport in ("socks5", "both"):
        choices.append("mesh-socks")
    return tuple(choices)


def effective_preference(device, choices: tuple[str, ...]) -> str:
    # A temporary fallback must not replace the stored choice when a transport returns.
    pref = device.get("egress_pref") or "hy2"
    return choices[0] if choices and pref not in choices else pref


# ---------------------------------------------------------------------------
# Egress credential authentication (POST /internal/v1/egress/auth)
# ---------------------------------------------------------------------------


def egress_auth(runtime, body: Any, *, now: int | None = None) -> dict[str, Any]:
    """Validate {protocol, username, password}; every invalid case is 200 {ok:false}."""

    if not isinstance(body, dict):
        raise ProblemError("invalid_request", "body must be a JSON object")
    extra = set(body) - {"protocol", "username", "password"}
    if extra:
        raise ProblemError("invalid_request", f"unknown fields: {sorted(extra)}")
    protocol = body.get("protocol")
    username = body.get("username")
    password = body.get("password")
    if protocol not in ("hy2", "socks5"):
        raise ProblemError("invalid_request", "protocol must be hy2 or socks5")
    if not isinstance(username, str) or not isinstance(password, str) or not username or not password:
        raise ProblemError("invalid_request", "username and password are required")
    deny = {"ok": False}
    if runtime.is_quarantined():
        return deny
    if len(username) > 128 or len(password) > 256:
        return deny
    with runtime.db.read() as conn:
        devices, creds, settings = schema.devices, schema.egress_credentials, schema.settings
        # One snapshot: never associate a retired password with a new session.
        cred = conn.execute(
            select(creds.c.epoch, settings.c.value)
            .select_from(devices.join(creds, creds.c.device_id == devices.c.id))
            .outerjoin(settings, settings.c.key == f"egress_session:{username}")
            .where(devices.c.id == username, devices.c.status == "active", creds.c.status == "active")
        ).first()
    if cred is None:
        return deny
    epoch = int(cred._mapping["epoch"])
    try:
        expected = derive_egress_credential(runtime.master_key(), username, epoch)
    except Exception:  # noqa: BLE001 - fail closed
        return deny
    if not hmac.compare_digest(expected.encode("ascii"), password.encode("utf-8")):
        return deny
    return {"ok": True, "device_id": username, "epoch": epoch, "generation": cred.value or "1"}


# ---------------------------------------------------------------------------
# Certificate / SPKI verification
# ---------------------------------------------------------------------------


def validate_spki_pin(value: Any) -> str:
    if not isinstance(value, str) or not B64URL43_RE.fullmatch(value):
        raise ProblemError("validation_failed", "spki_sha256 must be a 43-char unpadded base64url string")
    try:
        raw = b64url_decode(value, expected_len=32, label="spki_sha256")
    except Exception as exc:  # noqa: BLE001
        raise ProblemError("validation_failed", f"spki_sha256 is malformed: {exc}") from exc
    if b64url_encode(raw) != value:
        raise ProblemError("validation_failed", "spki_sha256 is not canonical base64url")
    return value


def validate_egress_certificate(
    certificate_pem: Any, spki_sha256: str, declared_addresses: list[str], now: int
) -> int:
    """Verify the PEM certificate matches the SPKI pin, validity and SAN addresses."""

    if not isinstance(certificate_pem, str) or "BEGIN CERTIFICATE" not in certificate_pem:
        raise ProblemError("validation_failed", "certificate_pem must be a PEM X.509 certificate")
    if len(certificate_pem) > 16384:
        raise ProblemError("validation_failed", "certificate_pem is too large")
    try:
        cert = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
    except Exception as exc:  # noqa: BLE001
        raise ProblemError("validation_failed", f"certificate_pem is not a valid X.509 certificate: {exc}") from exc
    not_before = cert.not_valid_before_utc.timestamp()
    not_after = cert.not_valid_after_utc.timestamp()
    if not (not_before <= now < not_after):
        raise ProblemError("validation_failed", "egress certificate is outside its validity window")
    pub = cert.public_key()
    if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP256R1):
        raise ProblemError("validation_failed", "egress metrics requires a P-256 public key")
    try:
        der = pub.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    except Exception as exc:  # noqa: BLE001
        raise ProblemError("validation_failed", "egress certificate public key is unsupported") from exc
    computed = b64url_encode(hashlib.sha256(der).digest())
    if not hmac.compare_digest(computed, spki_sha256):
        raise ProblemError("validation_failed", "certificate SPKI does not match spki_sha256")
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        san_ips = {str(ip) for ip in san.get_values_for_type(x509.IPAddress)}
    except x509.ExtensionNotFound:
        san_ips = set()
    if not set(declared_addresses).issubset(san_ips):
        raise ProblemError("validation_failed", "certificate SAN does not cover the declared addresses")
    return int(not_after)


# ---------------------------------------------------------------------------
# Registration (POST /internal/v1/egress/register)
# ---------------------------------------------------------------------------


def _in_mesh(runtime, ip: str, version: int) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.version != version:
        return False
    if version == 4:
        net = ipaddress.ip_network(runtime.settings.mesh.cidrs[0], strict=True)
        return addr in net
    if len(runtime.settings.mesh.cidrs) < 2:
        return False
    net6 = ipaddress.ip_network(runtime.settings.mesh.cidrs[1], strict=True)
    return addr in net6


async def register_egress(runtime, body: Any, *, request_id: str = "", now: int | None = None) -> dict[str, Any]:
    if runtime.is_quarantined():
        raise ProblemError("restore_quarantined")
    ts = now_s() if now is None else now
    if not isinstance(body, dict):
        raise ProblemError("invalid_request", "body must be a JSON object")
    extra = set(body) - {"join_token", "node_id", "addresses", "metrics_port", "spki_sha256", "certificate_pem", "transport"}
    if extra:
        raise ProblemError("validation_failed", f"unknown fields: {sorted(extra)}")
    join_token = body.get("join_token")
    if not isinstance(join_token, str) or not B64URL43_RE.fullmatch(join_token):
        raise ProblemError("join_token_invalid", "join token is malformed")
    node_id = body.get("node_id")
    if not isinstance(node_id, str) or not node_id or len(node_id) > 128:
        raise ProblemError("validation_failed", "node_id is required")
    if not runtime.settings.development.fake_headscale and (
        not node_id.isascii() or not node_id.isdecimal() or node_id.startswith("0") or int(node_id) >= 2**64
    ):
        raise ProblemError("validation_failed", "node_id must be a positive decimal Headscale ID")
    addresses = body.get("addresses")
    if not isinstance(addresses, dict) or set(addresses) - {"ipv4", "ipv6"} or "ipv4" not in addresses:
        raise ProblemError("validation_failed", "addresses must contain ipv4 and optional ipv6")
    ipv4 = addresses.get("ipv4")
    ipv6 = addresses.get("ipv6")
    if not isinstance(ipv4, str) or not isinstance(ipaddress.ip_address(ipv4) if _is_ip(ipv4) else None, type(None)):
        pass
    try:
        ipaddress.IPv4Address(ipv4)
    except (ValueError, TypeError):
        raise ProblemError("validation_failed", "addresses.ipv4 must be a canonical IPv4 address") from None
    declared = [str(ipaddress.IPv4Address(ipv4))]
    if ipv4 != declared[0]:
        raise ProblemError("validation_failed", "addresses.ipv4 must be canonical")
    if ipv6 is not None:
        try:
            parsed6 = ipaddress.IPv6Address(ipv6)
        except (ValueError, TypeError):
            raise ProblemError("validation_failed", "addresses.ipv6 must be a canonical IPv6 address") from None
        if str(parsed6) != ipv6:
            raise ProblemError("validation_failed", "addresses.ipv6 must be canonical")
        declared.append(str(parsed6))
    if not (_in_mesh(runtime, declared[0], 4) and (len(declared) == 1 or _in_mesh(runtime, declared[1], 6))):
        raise ProblemError("validation_failed", "addresses must lie inside mesh.cidrs")
    metrics_port = body.get("metrics_port")
    if isinstance(metrics_port, bool) or not isinstance(metrics_port, int) or not 1 <= metrics_port <= 65535:
        raise ProblemError("validation_failed", "metrics_port must be an integer in 1..65535")
    spki = validate_spki_pin(body.get("spki_sha256"))
    cert_not_after = validate_egress_certificate(body.get("certificate_pem"), spki, declared, ts)
    transport = body.get("transport") or "both"
    if transport not in ("hy2", "socks5", "both"):
        raise ProblemError("validation_failed", "transport must be hy2, socks5, or both")
    token_hash = hashlib.sha256(join_token.encode("ascii")).digest()
    with runtime.db.read() as conn:
        trow = conn.execute(
            select(schema.egress_join_tokens).where(schema.egress_join_tokens.c.token_hash == token_hash)
        ).first()
        if trow is None:
            raise ProblemError("join_token_invalid", "join token is unknown")
        tm = trow._mapping
        if tm["consumed_at"] is not None or int(tm["expires_at"]) <= ts:
            raise ProblemError("join_token_invalid", "join token is expired or already used")
    # Do not hold the SQLite writer during network I/O. The guarded UPDATE
    # below revalidates expiry and one-time consumption after the await.
    node = await runtime.headscale.get_node(node_id)
    ts = max(ts, now_s())
    if runtime.is_quarantined():
        raise ProblemError("restore_quarantined")
    if active_freeze(runtime, ts):
        raise ProblemError("maintenance_in_progress", retry_after_s=5)
    with runtime.db.write() as conn:
        if node is None:
            raise ProblemError("device_state_invalid", "Headscale node does not exist")
        if sorted(node.get("addresses") or []) != sorted(declared):
            raise ProblemError("device_state_invalid", "declared addresses do not match the Headscale node")
        owner = (
            schema.devices.c.id == node["device_id"]
            if runtime.settings.development.fake_headscale
            else schema.devices.c.headscale_user == node["user"]
        )
        infra = conn.execute(select(schema.devices).where(owner)).first()
        if infra is None:
            raise ProblemError("device_state_invalid", "no infrastructure device matches this node")
        infra_d = dict(infra._mapping)
        if infra_d["headscale_node_id"] not in (None, node_id):
            raise ProblemError("device_state_invalid", "infrastructure device is bound to a different node")
        if infra_d["kind"] != "infrastructure" or infra_d["status"] != "active":
            raise ProblemError("device_state_invalid", "egress node must belong to an active infrastructure device")
        if infra_d["ipv4"] not in (None, declared[0]) or infra_d["ipv6"] not in (None, ipv6):
            raise ProblemError("device_state_invalid", "infrastructure device address does not match")
        consume = conn.execute(
            update(schema.egress_join_tokens)
            .where(
                schema.egress_join_tokens.c.token_hash == token_hash,
                schema.egress_join_tokens.c.consumed_at.is_(None),
                schema.egress_join_tokens.c.expires_at > ts,
            )
            .values(consumed_at=ts, consumed_request_id=request_id)
        )
        if int(consume.rowcount or 0) != 1:
            raise ProblemError("join_token_invalid", "join token was already consumed")
        # Adopt overlay identity onto the infrastructure device if not yet stored.
        conn.execute(
            update(schema.devices)
            .where(schema.devices.c.id == infra_d["id"])
            .values(
                ipv4=declared[0],
                ipv6=declared[1] if len(declared) > 1 else None,
                headscale_node_id=node_id,
                updated_at=ts,
            )
        )
        metrics_url = f"https://{declared[0]}:{metrics_port}/traffic"
        previous = conn.execute(select(schema.egress_registration)).one()
        same_node = previous.phase in ("active", "degraded") and previous.node_id == node_id
        same_endpoint = same_node and previous.metrics_url == metrics_url and previous.metrics_spki_sha256 == spki
        if not same_endpoint:
            # Retain stored history and the replay high water, but never replay
            # the previous endpoint's live data. Discard it only after commit.
            conn.execute(schema.traffic_latest.delete())
            conn.info["ownmesh_revisions"]["traffic_reset"] = 1
        old = egress_state(conn)
        tls = schema.egress_tls_pins
        verified = dict(conn.execute(select(tls.c.spki_sha256, tls.c.status).where(
            tls.c.status.in_(("active", "staged", "retiring"))
        )).all())
        if spki in verified:
            raise ProblemError("validation_failed", "metrics and HY2 keys must be distinct")
        pin_set = list(dict.fromkeys(p for p in old["pin_set"] if p in verified)) if same_node else []
        selected = old["spki_sha256"] if old["spki_sha256"] in pin_set else None
        if not selected or verified[selected] != "active":
            selected = None
            pin_set = []
        elif len(pin_set) > 2:
            # A legacy set has no trustworthy ordering of excess candidates.
            # Keep only the confirmed active key, leaving a slot for ctl to stage.
            pin_set = [selected]
        conn.execute(
            update(tls).where(tls.c.spki_sha256.not_in(pin_set), tls.c.status != "retired")
            .values(status="retired", retired_at=ts, updated_at=ts)
        )
        conn.execute(
            update(schema.egress_registration)
            .where(schema.egress_registration.c.id == 1)
            .values(
                phase="active",
                node_id=node_id,
                addresses_json=json.dumps(declared),
                metrics_port=metrics_port,
                metrics_url=metrics_url,
                metrics_spki_sha256=spki,
                spki_sha256=selected,
                pin_set_json=json.dumps(pin_set),
                certificate_not_after=cert_not_after,
                transport=transport,
                registered_at=ts,
                last_health_at=None,
                updated_at=ts,
                last_error=None,
            )
        )
        rev = bump_rev(conn, "subscription_rev", ts)
        append_audit(
            conn,
            actor_type="service",
            actor_id="egress-ctl",
            action="egress-register",
            target=node_id,
            result="ok",
            detail={"metrics_url": metrics_url, "phase": "active", "spki_sha256": spki},
            request_id=request_id,
            now=ts,
        )
    return {"phase": "active", "subscription_rev": rev, "metrics_url": metrics_url}


def _is_ip(value: Any) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------------------
# TLS pin staging / retirement (POST /internal/v1/egress/tls)
# ---------------------------------------------------------------------------


def egress_tls_action(runtime, body: Any, *, request_id: str = "", now: int | None = None) -> dict[str, Any]:
    if runtime.is_quarantined():
        raise ProblemError("restore_quarantined")
    ts = now_s() if now is None else now
    if not isinstance(body, dict):
        raise ProblemError("invalid_request", "body must be a JSON object")
    extra = set(body) - {"action", "spki_sha256"}
    if extra:
        raise ProblemError("invalid_request", f"unknown fields: {sorted(extra)}")
    action = body.get("action")
    if action not in ("stage", "retire"):
        raise ProblemError("invalid_request", "action must be stage or retire")
    spki = validate_spki_pin(body.get("spki_sha256"))
    with runtime.db.write() as conn:
        reg = conn.execute(select(schema.egress_registration).where(schema.egress_registration.c.id == 1)).first()
        if reg is None or reg._mapping["phase"] not in ("active", "degraded"):
            raise ProblemError("device_state_invalid", "egress must be registered before staging TLS pins")
        if spki == reg.metrics_spki_sha256:
            raise ProblemError("validation_failed", "metrics and HY2 keys must be distinct")
        state = egress_state(conn)
        pins = list(state["pin_set"])
        changed = False
        old_selected = state.get("spki_sha256")
        new_selected = old_selected
        if action == "stage":
            if spki not in pins:
                if len(pins) >= 2:
                    raise ProblemError("device_state_invalid", "retire an existing HY2 pin before staging another")
                first = not pins
                if first:
                    new_selected = spki
                pins.append(spki)
                changed = True
                existing = conn.execute(
                    select(schema.egress_tls_pins).where(schema.egress_tls_pins.c.spki_sha256 == spki)
                ).first()
                if existing is None:
                    conn.execute(
                        schema.egress_tls_pins.insert().values(
                            spki_sha256=spki,
                            status="active" if first else "staged",
                            staged_at=ts,
                            activated_at=ts if first else None,
                            retired_at=None,
                            updated_at=ts,
                        )
                    )
                else:
                    conn.execute(
                        update(schema.egress_tls_pins)
                        .where(schema.egress_tls_pins.c.spki_sha256 == spki)
                        .values(status="active" if first else "staged", staged_at=ts,
                                activated_at=ts if first else None, retired_at=None, updated_at=ts)
                    )
            audit_action = "egress-tls-stage"
        else:
            if spki not in pins:
                raise ProblemError("invalid_request", "pin is not in the current pin set")
            if len(pins) <= 1:
                raise ProblemError("device_state_invalid", "cannot retire the last active egress TLS pin")
            pins = [p for p in pins if p != spki]
            changed = True
            conn.execute(
                update(schema.egress_tls_pins)
                .where(schema.egress_tls_pins.c.spki_sha256 == spki)
                .values(status="retired", retired_at=ts, updated_at=ts)
            )
            if spki == old_selected and pins:
                # The remaining pin becomes the selected/active pin for the registration.
                new_selected = pins[0]
                conn.execute(
                    update(schema.egress_tls_pins)
                    .where(schema.egress_tls_pins.c.spki_sha256 == new_selected)
                    .values(status="active", activated_at=ts, retired_at=None, updated_at=ts)
                )
            audit_action = "egress-tls-retire"
        current_rev = get_rev(conn, "subscription_rev")
        rev = bump_rev(conn, "subscription_rev", ts) if changed else current_rev
        if changed:
            conn.execute(
                update(schema.egress_registration)
                .where(schema.egress_registration.c.id == 1)
                .values(pin_set_json=json.dumps(pins), spki_sha256=new_selected, updated_at=ts)
            )
            append_audit(
                conn,
                actor_type="service",
                actor_id="egress-ctl",
                action=audit_action,
                target=spki,
                result="ok",
                detail={"pin_set_size": len(pins)},
                request_id=request_id,
                now=ts,
            )
    return {"pin_set": pins, "subscription_rev": rev}
