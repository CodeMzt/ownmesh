"""Bootstrap bundle issuance, sealed store, public lookup, /sub profiles."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import secrets
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select, update

from app.db import schema
from app.domain.crypto import (
    B64URL43_RE,
    HEX32_RE,
    b64url_encode,
    bootstrap_fingerprint,
    build_bootstrap_locator,
    canonical_bytes,
    derive_egress_credential,
    fingerprint_display,
    iso_utc,
    open_bootstrap_bytes,
    open_membership_key,
    seal_bootstrap_bytes,
    seal_membership_key,
    sha256_hex,
)
from app.domain.trust import verify_bootstrap_bundle
from app.errors import ProblemError
from app.services import mobile_profile
from app.services.store import (
    append_audit,
    bump_rev,
    get_setting,
    iso,
    next_credential_epoch,
    now_s,
    set_setting,
)

BUNDLE_LIFETIME_S = 900
MAX_BUNDLE_BYTES = 8192


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def state_directory(runtime, device_id: str) -> str:
    return f"/var/lib/ownmesh/client/{device_id}"


def link_address(device_id: str) -> str:
    """Deterministic link-only TUN address inside 169.254.0.0/16 (never routed)."""

    digest = hashlib.sha256(("OwnMesh link-only v1\n" + device_id).encode("utf-8")).digest()
    a = digest[0] % 254 + 1
    b = digest[1] % 254 + 1
    return f"169.254.{a}.{b}"


def _control_address(conn) -> str | None:
    explicit = conn.execute(
        select(schema.devices.c.ipv4)
        .where(
            schema.devices.c.id == "dev_control",
            schema.devices.c.kind == "infrastructure",
            schema.devices.c.status == "active",
            schema.devices.c.ipv4.is_not(None),
        )
    ).first()
    if explicit is not None:
        return explicit[0]
    # A present but unusable explicit control row is authoritative and must not
    # fall back to another infrastructure row (notably split dev_egress).
    if conn.execute(select(schema.devices.c.id).where(schema.devices.c.id == "dev_control")).first() is not None:
        return None
    # Legacy compatibility for pre-adoption infrastructure rows: choose the
    # oldest active row, but never let the split egress identity become control.
    rows = conn.execute(
        select(schema.devices.c.id, schema.devices.c.ipv4, schema.devices.c.headscale_user)
        .where(
            schema.devices.c.kind == "infrastructure",
            schema.devices.c.status == "active",
            schema.devices.c.ipv4.is_not(None),
        )
        .order_by(schema.devices.c.created_at, schema.devices.c.id)
    ).all()
    for device_id, ipv4, headscale_user in rows:
        if device_id == "dev_egress" or headscale_user == "om-dev-egress":
            continue
        return ipv4
    return None


def dns_rules(runtime, conn) -> list[dict[str, str]]:
    address = _control_address(conn)
    if not address:
        return []
    names: list[str] = []
    for origin in (runtime.settings.server.public_origin, runtime.settings.server.internal_origin):
        host = urlsplit(origin).hostname
        if host:
            try:
                ipaddress.ip_address(host)
                is_ip = True
            except ValueError:
                is_ip = False
            if not is_ip and host not in names:
                names.append(host)
    return [{"name": name, "address": address} for name in sorted(names)]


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


def egress_available(egress: dict[str, Any]) -> bool:
    return egress["phase"] in ("active", "degraded") and bool(egress["pin_set"])


# ---------------------------------------------------------------------------
# Issuance
# ---------------------------------------------------------------------------


def build_unsigned_bundle(
    runtime,
    conn,
    device: dict[str, Any],
    *,
    purpose: str,
    token: str,
    bootstrap_id: str,
    issued_at: int,
    expires_at: int,
    membership_key: str | None,
) -> dict[str, Any]:
    settings = runtime.settings
    server = settings.server
    is_overlay = device["kind"] != "proxy_only"
    if is_overlay and not server.headscale_url:
        raise ProblemError("headscale_unavailable", "server.headscale_url is not configured")
    bundle: dict[str, Any] = {
        "v": 1,
        "purpose": purpose,
        "instance_id": runtime.instance_id,
        "origin": server.public_origin,
        "portal_origin": server.portal_origin,
        "internal_origin": server.internal_origin,
        "subscription_url": f"{server.portal_origin}/sub/{token}",
        "token": token,
        "device": {"id": device["id"], "name": device["name"], "kind": device["kind"]},
        "authority_keys": runtime.keys.authority_key_objects(conn),
        "host_policy_keys": runtime.keys.host_policy_key_objects(conn),
        "password_ticket_keys": runtime.keys.password_ticket_key_objects(conn),
        "bootstrap_id": bootstrap_id,
        "issued_at": iso(issued_at),
        "expires": iso(expires_at),
    }
    if is_overlay:
        bundle["headscale_url"] = server.headscale_url
    if purpose == "enroll" and is_overlay:
        if not membership_key:
            raise ProblemError("headscale_unavailable", "membership key is required for overlay enroll bundles")
        bundle["membership_key"] = membership_key
    rules = dns_rules(runtime, conn)
    if rules:
        bundle["dns_rules"] = rules
    return bundle


def issue_bundle(
    runtime,
    conn,
    device: dict[str, Any],
    *,
    purpose: str,
    token: str,
    membership_key: str | None = None,
    now: int | None = None,
    request_id: str = "",
) -> dict[str, Any]:
    """Sign, seal and insert a bootstrap bundle inside the caller's transaction.

    The caller commits and only then returns the bundle/locator to the client.
    """

    ts = now_s() if now is None else now
    bootstrap_id = secrets.token_hex(16)
    issued_at = ts
    expires_at = ts + BUNDLE_LIFETIME_S
    unsigned = build_unsigned_bundle(
        runtime,
        conn,
        device,
        purpose=purpose,
        token=token,
        bootstrap_id=bootstrap_id,
        issued_at=issued_at,
        expires_at=expires_at,
        membership_key=membership_key,
    )
    bundle = runtime.keys.sign_bundle(conn, unsigned)
    check = verify_bootstrap_bundle(bundle, now=issued_at)
    if not check["valid"]:
        raise ProblemError("internal_error", f"issued bundle failed self-validation: {check.get('reason')}")
    plaintext = canonical_bytes(bundle)
    if len(plaintext) > MAX_BUNDLE_BYTES:
        raise ProblemError("internal_error", "issued bootstrap bundle exceeds 8192 bytes")
    master = runtime.master_key()
    instance_id = runtime.instance_id
    epoch = int(get_setting(conn, "master_key_epoch", 1))
    sealed = seal_bootstrap_bytes(
        master_key=master,
        instance_id=instance_id,
        bootstrap_id=bootstrap_id,
        device_id=device["id"],
        purpose=purpose,
        expires_at_iso=bundle["expires"],
        plaintext=plaintext,
    )
    membership_enc = (
        seal_membership_key(master, instance_id, bootstrap_id, membership_key) if membership_key else None
    )
    fingerprint = bootstrap_fingerprint(bundle)
    locator = build_bootstrap_locator(runtime.settings.server.portal_origin, bootstrap_id, fingerprint)
    payload_hash = hashlib.sha256(canonical_bytes({k: v for k, v in bundle.items() if k != "signature"})).digest()
    conn.execute(
        schema.bootstrap_bundles.insert().values(
            bootstrap_id=bootstrap_id,
            device_id=device["id"],
            purpose=purpose,
            status="issued",
            issued_at=issued_at,
            expires_at=expires_at,
            consumed_at=None,
            consumed_request_id=None,
            payload_hash=payload_hash,
            membership_key_enc=membership_enc,
            bundle_ciphertext=sealed["bundle_ciphertext"],
            bundle_nonce=sealed["bundle_nonce"],
            bundle_aead="aes-256-gcm",
            bundle_key_epoch=epoch,
            bundle_sha256=sealed["bundle_sha256"],
            bundle_bytes=sealed["bundle_bytes"],
            erased_at=None,
        )
    )
    append_audit(
        conn,
        actor_type="admin",
        actor_id="admin",
        action="bootstrap-issue",
        target=device["id"],
        result="ok",
        detail={
            "bootstrap_id": bootstrap_id,
            "purpose": purpose,
            "bundle_key_epoch": epoch,
            "expires_at": bundle["expires"],
        },
        request_id=request_id,
        now=ts,
    )
    return {
        "bundle": bundle,
        "locator": locator,
        "fingerprint": fingerprint,
        "fingerprint_display": fingerprint_display(fingerprint),
        "bootstrap_id": bootstrap_id,
        "purpose": purpose,
        "expires_at": bundle["expires"],
    }


# ---------------------------------------------------------------------------
# Erasure helpers
# ---------------------------------------------------------------------------


def erase_fields(*, status: str, now: int, consumed: bool = False) -> dict[str, Any]:
    values: dict[str, Any] = {
        "status": status,
        "erased_at": iso(now),
        "bundle_ciphertext": None,
        "bundle_nonce": None,
        "membership_key_enc": None,
    }
    if consumed:
        values["consumed_at"] = now
    return values


def supersede_open_bundles(conn, device_id: str, now: int, *, request_id: str = "") -> int:
    result = conn.execute(
        update(schema.bootstrap_bundles)
        .where(schema.bootstrap_bundles.c.device_id == device_id, schema.bootstrap_bundles.c.status == "issued")
        .values(status="superseded", erased_at=iso(now), bundle_ciphertext=None, bundle_nonce=None, membership_key_enc=None)
    )
    count = int(result.rowcount or 0)
    if count:
        append_audit(
            conn,
            actor_type="system",
            actor_id="bundle-store",
            action="bootstrap-supersede",
            target=device_id,
            result="ok",
            detail={"count": count},
            request_id=request_id,
            now=now,
        )
    return count


def supersede_all_issued_bundles(conn, now: int, *, reason: str) -> int:
    result = conn.execute(
        update(schema.bootstrap_bundles)
        .where(schema.bootstrap_bundles.c.status == "issued")
        .values(status="superseded", erased_at=iso(now), bundle_ciphertext=None, bundle_nonce=None, membership_key_enc=None)
    )
    return int(result.rowcount or 0)


def erase_expired_bundles(conn, now: int) -> int:
    """Expiry reaper: mark expired and erase blobs in one transaction."""

    result = conn.execute(
        update(schema.bootstrap_bundles)
        .where(
            schema.bootstrap_bundles.c.status == "issued",
            schema.bootstrap_bundles.c.expires_at <= now,
        )
        .values(status="expired", erased_at=iso(now), bundle_ciphertext=None, bundle_nonce=None, membership_key_enc=None)
    )
    count = int(result.rowcount or 0)
    if count:
        append_audit(
            conn,
            actor_type="system",
            actor_id="bundle-reaper",
            action="bootstrap-expire",
            target=None,
            result="ok",
            detail={"count": count},
            now=now,
        )
    return count


def rotate_master_key(runtime, new_master: bytes | None = None, now: int | None = None) -> int:
    """Rotate the instance master key: supersede/erase old-epoch issued bundles."""

    ts = now_s() if now is None else now
    raw = secrets.token_bytes(32) if new_master is None else new_master
    runtime.secrets.write_master_key(raw)
    with runtime.db.write() as conn:
        epoch = int(get_setting(conn, "master_key_epoch", 1)) + 1
        set_setting(conn, "master_key_epoch", epoch, ts)
        erased = supersede_all_issued_bundles(conn, ts, reason="master-key-rotation")
        append_audit(
            conn,
            actor_type="admin",
            actor_id="system",
            action="master-key-rotate",
            target=None,
            result="ok",
            detail={"master_key_epoch": epoch, "bundles_erased": erased},
            now=ts,
        )
        bump_rev(conn, "subscription_rev", ts)
    return epoch


# ---------------------------------------------------------------------------
# Public non-consuming lookup (G3-01)
# ---------------------------------------------------------------------------


def _audit_lookup_failure(runtime, bootstrap_id: str, reason: str, now: int) -> None:
    try:
        with runtime.db.write() as conn:
            append_audit(
                conn,
                actor_type="system",
                actor_id="bootstrap-lookup",
                action="bootstrap-lookup-integrity-failure",
                target=bootstrap_id[:8] + "…",
                result="failed",
                detail={"reason": reason},
                now=now,
            )
    except Exception:  # noqa: BLE001 - audit failure must never leak detail
        pass


def _unseal_issued(runtime, row, now):
    plaintext = open_bootstrap_bytes(
        master_key=runtime.master_key(),
        instance_id=runtime.instance_id,
        bootstrap_id=row["bootstrap_id"],
        device_id=row["device_id"],
        purpose=row["purpose"],
        expires_at_iso=iso_utc(int(row["expires_at"])),
        bundle_sha256=bytes(row["bundle_sha256"]),
        bundle_bytes=int(row["bundle_bytes"]),
        ciphertext=bytes(row["bundle_ciphertext"]),
        nonce=bytes(row["bundle_nonce"]),
    )
    parsed = json.loads(plaintext.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("bundle plaintext is not an object")
    verify = verify_bootstrap_bundle(parsed, now=now)
    if not verify["valid"] or verify["fingerprint"] != sha256_hex(b"OwnMesh bootstrap v1\n" + plaintext):
        raise ValueError("stored bundle failed validation")
    return plaintext, parsed


def get_public_bundle(runtime, bootstrap_id: str, now: int | None = None) -> bytes | None:
    """Return stored canonical signed bytes or None (uniform miss). Never mutates on hit."""

    if not isinstance(bootstrap_id, str) or not HEX32_RE.fullmatch(bootstrap_id):
        return None
    if runtime.is_quarantined():
        raise ProblemError("restore_quarantined")
    ts = now_s() if now is None else now
    with runtime.db.read() as conn:
        row = conn.execute(
            select(schema.bootstrap_bundles, schema.devices.c.status.label("device_status"))
            .join(schema.devices, schema.devices.c.id == schema.bootstrap_bundles.c.device_id)
            .where(schema.bootstrap_bundles.c.bootstrap_id == bootstrap_id)
        ).first()
        epoch = int(get_setting(conn, "master_key_epoch", 1))
    if row is None:
        return None
    m = row._mapping
    if m["status"] != "issued" or m["erased_at"] is not None:
        return None
    if int(m["expires_at"]) <= ts or int(m["bundle_key_epoch"]) != epoch:
        return None
    if m["device_status"] not in ("pending", "active"):
        return None
    if m["bundle_ciphertext"] is None or m["bundle_nonce"] is None:
        return None
    try:
        return _unseal_issued(runtime, m, ts)[0]
    except ProblemError:
        raise
    except Exception:  # noqa: BLE001 - fail closed with uniform 404 + integrity audit
        _audit_lookup_failure(runtime, bootstrap_id, "decrypt-or-integrity-failure", ts)
        return None


# ---------------------------------------------------------------------------
# Profile rendering
# ---------------------------------------------------------------------------


def _egress_endpoint(runtime, egress: dict[str, Any], pref: str) -> tuple[str | None, int | None]:
    if not egress["addresses"]:
        raise ProblemError("subscription_template_unavailable")
    if pref == "mesh-socks":
        return egress["addresses"][0], runtime.settings.egress.socks_port
    hy2_host = runtime.settings.egress.hy2_host
    if not hy2_host:
        raise ProblemError("subscription_template_unavailable")
    return hy2_host, runtime.settings.egress.hy2_port


def render_join_profile(runtime, device: dict[str, Any], *, membership_key: str | None) -> dict[str, Any]:
    link = link_address(device["id"])
    body: dict[str, Any] = {
        "phase": "join",
        "profile_version": 1,
        "type": "ownmesh-profile",
        "device": {"id": device["id"], "name": device["name"], "kind": device["kind"]},
        "control_url": runtime.settings.server.headscale_url,
        "state_directory": state_directory(runtime, device["id"]),
        "link_address": link,
        "inbounds": [
            {
                "type": "tun",
                "tag": "bootstrap-tun",
                "address": [f"{link}/32"],
                "auto_route": False,
                "strict_route": False,
            }
        ],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"rules": [], "final": "direct", "auto_detect_interface": False},
        "routes": [],
        "egress_available": False,
        "egress": None,
        "dns_rules": [],
        "pins": [],
    }
    if membership_key is not None:
        body["auth_key"] = membership_key
    return body


def render_final_profile(
    runtime,
    conn,
    device: dict[str, Any],
    *,
    egress: dict[str, Any],
    rules: list[dict[str, str]],
) -> dict[str, Any]:
    addresses: list[str] = []
    if device.get("ipv4"):
        addresses.append(device["ipv4"])
    if device.get("ipv6"):
        addresses.append(device["ipv6"])
    available = egress_available(egress)
    pins = list(egress["pin_set"]) if available else []
    routes = list(runtime.settings.mesh.cidrs)
    outbounds: list[dict[str, Any]] = [{"type": "direct", "tag": "direct"}]
    egress_obj: dict[str, Any] | None = None
    if available:
        pref = device.get("egress_pref") or "hy2"
        server, port = _egress_endpoint(runtime, egress, pref)
        cred = _profile_egress_credential(runtime, conn, device)
        routes = routes + ["0.0.0.0/0", "::/0"]
        egress_obj = {
            "phase": egress["phase"],
            "type": pref,
            "server": server,
            "port": port,
            "available": True,
            "pins": pins,
            "username": device["id"],
        }
        outbound: dict[str, Any] = {
            "type": pref,
            "tag": "egress",
            "server": server,
            "server_port": port,
            "pin_set": pins,
            "username": device["id"],
        }
        if cred is not None:
            egress_obj["credential_epoch"] = cred[0]
            egress_obj["password"] = cred[1]
            outbound["credential_epoch"] = cred[0]
            outbound["password"] = cred[1]
        outbounds.append(outbound)
    tun_addresses = [f"{a}/{'128' if ':' in a else '32'}" for a in addresses]
    body: dict[str, Any] = {
        "phase": "final",
        "profile_version": 1,
        "type": "ownmesh-profile",
        "device": {"id": device["id"], "name": device["name"], "kind": device["kind"]},
        "control_url": runtime.settings.server.headscale_url,
        "state_directory": state_directory(runtime, device["id"]),
        "addresses": addresses,
        "routes": routes,
        "inbounds": [
            {
                "type": "tun",
                "tag": "overlay-tun",
                "address": tun_addresses,
                "auto_route": True,
                "strict_route": False,
            }
        ],
        "outbounds": outbounds,
        "route": {"rules": [], "final": "direct", "auto_detect_interface": True},
        "egress_available": available,
        "egress": egress_obj,
        "dns_rules": rules,
        "pins": pins,
    }
    return body


def _profile_egress_credential(runtime, conn, device: dict[str, Any]) -> tuple[int, str] | None:
    row = conn.execute(
        select(schema.egress_credentials.c.epoch).where(
            schema.egress_credentials.c.device_id == device["id"], schema.egress_credentials.c.status == "active"
        )
    ).first()
    if row is None:
        return None
    epoch = int(row[0])
    credential = derive_egress_credential(runtime.master_key(), device["id"], epoch)
    return epoch, credential


def render_proxy_yaml(
    runtime,
    conn,
    device: dict[str, Any],
    *,
    egress: dict[str, Any],
    rules: list[dict[str, str]],
) -> str:
    available = egress_available(egress)
    pins = list(egress["pin_set"]) if available else []
    pref = device.get("egress_pref") or "hy2"
    server, port = _egress_endpoint(runtime, egress, pref) if available else (None, None)
    lines: list[str] = [
        "# OwnMesh proxy-only subscription profile v1",
        "phase: final",
        "profile_version: 1",
        'type: "ownmesh-profile"',
        "mode: proxy_only",
        "device:",
        f"  id: {json.dumps(device['id'])}",
        f"  name: {json.dumps(device['name'])}",
        '  kind: "proxy_only"',
        f"egress_available: {'true' if available else 'false'}",
    ]
    if available:
        cred = _profile_egress_credential(runtime, conn, device)
        lines += [
            "egress:",
            f"  type: {json.dumps(pref)}",
            f"  server: {json.dumps(server)}",
            f"  port: {port}",
            f"  username: {json.dumps(device['id'])}",
        ]
        if cred is not None:
            lines += [f"  credential_epoch: {cred[0]}", f"  password: {json.dumps(cred[1])}"]
    else:
        lines.append("egress: null")
    if pins:
        lines.append("pins:")
        lines += [f"  - {json.dumps(pin)}" for pin in pins]
    else:
        lines.append("pins: []")
    if rules:
        lines.append("dns_rules:")
        for rule in rules:
            lines += [f"  - name: {json.dumps(rule['name'])}", f"    address: {json.dumps(rule['address'])}"]
    else:
        lines.append("dns_rules: []")
    return "\n".join(lines) + "\n"


def render_profile(
    runtime,
    conn,
    device: dict[str, Any],
    *,
    membership_key: str | None = None,
) -> tuple[bytes, str]:
    """Return (body bytes, content type) for the device's current phase."""

    egress = egress_state(conn)
    rules = dns_rules(runtime, conn)
    if device["kind"] == "proxy_only":
        text = render_proxy_yaml(runtime, conn, device, egress=egress, rules=rules)
        return text.encode("utf-8"), "application/yaml; charset=utf-8"
    if mobile_profile.applies(device):
        credential = None
        if device["status"] == "active" and runtime.settings.egress.enabled and egress_available(egress):
            active = _profile_egress_credential(runtime, conn, device)
            if active:
                credential = active[1]
        document = mobile_profile.render(
            runtime.settings, device, link=link_address(device["id"]), rules=rules, egress=egress,
            membership_key=membership_key, credential=credential,
        )
        return canonical_bytes(document), "application/json"
    if device["status"] == "active" and device.get("ipv4"):
        final = render_final_profile(runtime, conn, device, egress=egress, rules=rules)
        return canonical_bytes(final), "application/json"
    join = render_join_profile(runtime, device, membership_key=membership_key)
    return canonical_bytes(join), "application/json"


# ---------------------------------------------------------------------------
# /sub consumption and refresh
# ---------------------------------------------------------------------------


def _etag_matches(if_none_match: str | None, etag: str) -> bool:
    if not if_none_match:
        return False
    for part in if_none_match.split(","):
        candidate = part.strip()
        if candidate.startswith("W/"):
            candidate = candidate[2:].strip()
        if candidate == "*" or candidate == etag:
            return True
    return False


def etag_for(body: bytes) -> str:
    return '"' + b64url_encode(hashlib.sha256(body).digest()) + '"'


def _device_dict(row) -> dict[str, Any]:
    return dict(row._mapping)


def _load_subscription(conn, token_hash: bytes) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    tok = conn.execute(
        select(schema.subscription_tokens).where(schema.subscription_tokens.c.token_hash == token_hash)
    ).first()
    if tok is None:
        return None, None
    tok_d = dict(tok._mapping)
    dev = conn.execute(select(schema.devices).where(schema.devices.c.id == tok_d["device_id"])).first()
    return tok_d, (_device_dict(dev) if dev is not None else None)


def _is_serviceable(tok: dict[str, Any], dev: dict[str, Any], now: int) -> bool:
    if dev["status"] not in ("pending", "active"):
        return False
    if tok["revoked_at"] is not None:
        return False
    if tok["expires_at"] is not None and int(tok["expires_at"]) <= now:
        return False
    return True


def _consume_bundle(
    runtime,
    token_hash: bytes,
    bootstrap_id: str,
    request_id: str,
    now: int,
) -> tuple[bytes, str]:
    """Consume only when the complete first profile can be returned."""

    with runtime.db.write() as conn:
        if runtime.restore_env or conn.scalar(select(schema.restore_state.c.quarantined)):
            raise ProblemError("restore_quarantined")
        if (conn.scalar(select(schema.maintenance.c.expires_at)) or 0) > now:
            raise ProblemError("maintenance_in_progress", headers={"Retry-After": "5"})
        tok, dev = _load_subscription(conn, token_hash)
        if tok is None or dev is None or not _is_serviceable(tok, dev, now):
            raise ProblemError("not_found")
        brow = conn.execute(
            select(schema.bootstrap_bundles).where(schema.bootstrap_bundles.c.bootstrap_id == bootstrap_id)
        ).first()
        if brow is None or brow._mapping["device_id"] != dev["id"]:
            raise ProblemError("bootstrap_invalid")
        bm = brow._mapping
        if bm["status"] == "consumed":
            raise ProblemError("bootstrap_consumed")
        if tok["activated_at"] is not None:
            raise ProblemError("not_found")
        if bm["status"] != "issued" or bm["erased_at"] is not None:
            raise ProblemError("bootstrap_invalid")
        if int(bm["expires_at"]) <= now:
            raise ProblemError("bootstrap_invalid")
        epoch = int(get_setting(conn, "master_key_epoch", 1))
        if int(bm["bundle_key_epoch"]) != epoch:
            raise ProblemError("bootstrap_invalid")
        membership_key: str | None = None
        if bm["membership_key_enc"] is not None:
            try:
                membership_key = open_membership_key(
                    runtime.master_key(), runtime.instance_id, bootstrap_id, bytes(bm["membership_key_enc"])
                )
            except Exception as exc:  # noqa: BLE001
                raise ProblemError("bootstrap_invalid") from exc
        if mobile_profile.applies(dev):
            try:
                _, issued = _unseal_issued(runtime, bm, now)
                if (issued["device"]["id"] != dev["id"] or issued.get("membership_key") != membership_key
                        or hashlib.sha256(issued["token"].encode("ascii")).digest() != token_hash
                        or (dev["status"] == "pending" and not membership_key)):
                    raise ValueError
            except Exception:
                raise ProblemError("bootstrap_invalid") from None
            if (issued.get("headscale_url") != runtime.settings.server.headscale_url
                    or not issued.get("dns_rules") or issued["dns_rules"] != dns_rules(runtime, conn)):
                raise ProblemError("subscription_template_unavailable")
        result = conn.execute(
            update(schema.bootstrap_bundles)
            .where(
                schema.bootstrap_bundles.c.bootstrap_id == bootstrap_id,
                schema.bootstrap_bundles.c.status == "issued",
                schema.bootstrap_bundles.c.erased_at.is_(None),
                schema.bootstrap_bundles.c.expires_at > now,
            )
            .values(
                status="consumed",
                consumed_at=now,
                consumed_request_id=request_id,
                erased_at=iso(now),
                bundle_ciphertext=None,
                bundle_nonce=None,
                membership_key_enc=None,
            )
        )
        if int(result.rowcount or 0) != 1:
            raise ProblemError("bootstrap_consumed")
        conn.execute(
            update(schema.subscription_tokens)
            .where(schema.subscription_tokens.c.id == tok["id"], schema.subscription_tokens.c.activated_at.is_(None))
            .values(activated_at=now)
        )
        purpose = bm["purpose"]
        if dev["kind"] == "proxy_only" and dev["status"] == "pending":
            conn.execute(
                update(schema.devices)
                .where(schema.devices.c.id == dev["id"], schema.devices.c.status == "pending")
                .values(status="active", updated_at=now)
            )
            dev = dict(dev, status="active", updated_at=now)
            existing = conn.execute(
                select(schema.egress_credentials.c.epoch).where(
                    schema.egress_credentials.c.device_id == dev["id"],
                    schema.egress_credentials.c.status == "active",
                )
            ).first()
            if existing is None:
                conn.execute(
                    schema.egress_credentials.insert().values(
                        device_id=dev["id"],
                        epoch=next_credential_epoch(conn, dev["id"]),
                        algorithm="hkdf-sha256-v1",
                        status="active",
                        created_at=now,
                        retired_at=None,
                    )
                )
            bump_rev(conn, "policy_rev", now)
            bump_rev(conn, "subscription_rev", now)
        # No response or credential is released before this write commits.
        # A missing resolver, corrupt pin or invalid address rolls back erasure.
        rendered = render_profile(runtime, conn, dev, membership_key=membership_key)
        append_audit(
            conn,
            actor_type="device",
            actor_id=dev["id"],
            action="bootstrap-consume",
            target=dev["id"],
            result="ok",
            detail={"bootstrap_id": bootstrap_id, "purpose": purpose},
            request_id=request_id,
            now=now,
        )
    return rendered


def handle_subscription(
    runtime,
    token_plain: str,
    header: str | None,
    *,
    request_id: str,
    now: int | None = None,
    if_none_match: str | None = None,
    head: bool = False,
) -> dict[str, Any]:
    """Implements GET/HEAD /sub/{token}: bootstrap consumption, refresh, 304 and uniform misses."""

    ts = now_s() if now is None else now
    if not isinstance(token_plain, str) or not B64URL43_RE.fullmatch(token_plain):
        raise ProblemError("not_found")
    if runtime.is_quarantined():
        raise ProblemError("restore_quarantined")
    token_hash = hashlib.sha256(token_plain.encode("ascii")).digest()
    header_val = header.strip() if isinstance(header, str) and header.strip() else None

    with runtime.db.read() as conn:
        tok, dev = _load_subscription(conn, token_hash)
        if tok is None or dev is None or not _is_serviceable(tok, dev, ts):
            raise ProblemError("not_found")
        issued_row = conn.execute(
            select(schema.bootstrap_bundles).where(
                schema.bootstrap_bundles.c.device_id == dev["id"],
                schema.bootstrap_bundles.c.status == "issued",
            )
        ).first()
        consumed_hit = None
        if header_val and HEX32_RE.fullmatch(header_val):
            brow = conn.execute(
                select(schema.bootstrap_bundles).where(schema.bootstrap_bundles.c.bootstrap_id == header_val)
            ).first()
            if brow is not None and brow._mapping["device_id"] == dev["id"] and brow._mapping["status"] == "consumed":
                consumed_hit = brow._mapping
        consume_id: str | None = None
        if tok["activated_at"] is None:
            if consumed_hit is not None:
                raise ProblemError("bootstrap_consumed")
            if issued_row is None:
                raise ProblemError("not_found")
            im = issued_row._mapping
            if im["erased_at"] is not None:
                raise ProblemError("not_found")
            if head or header_val is None:
                raise ProblemError("bootstrap_required")
            if header_val != im["bootstrap_id"]:
                raise ProblemError("bootstrap_invalid")
            if int(im["expires_at"]) <= ts:
                raise ProblemError("bootstrap_invalid")
            epoch = int(get_setting(conn, "master_key_epoch", 1))
            if int(im["bundle_key_epoch"]) != epoch:
                raise ProblemError("bootstrap_invalid")
            consume_id = im["bootstrap_id"]
        elif consumed_hit is not None:
            raise ProblemError("bootstrap_consumed")
        else:
            body, content_type = render_profile(runtime, conn, dev)

    if consume_id is not None:
        from app.services.ops import active_freeze

        if active_freeze(runtime, ts) is not None:
            raise ProblemError("maintenance_in_progress", headers={"Retry-After": "5"})
        body, content_type = _consume_bundle(runtime, token_hash, consume_id, request_id, ts)

    etag = etag_for(body)
    headers = {
        "ETag": etag,
        "Cache-Control": "private, no-cache",
        "Referrer-Policy": "no-referrer",
    }
    if consume_id is None and _etag_matches(if_none_match, etag):
        return {"status": 304, "headers": headers, "body": b"", "content_type": None, "etag": etag}
    return {"status": 200, "headers": headers, "body": body, "content_type": content_type, "etag": etag}
