"""Authentication: admin verifier, TOTP, sessions, CSRF, pairing and step-up."""

from __future__ import annotations

import logging
import re
import secrets
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from sqlalchemy import select, update
from sqlalchemy.exc import OperationalError

from app.db import schema
from app.domain.crypto import (
    B64URL43_RE,
    compute_csrf,
    random_token,
    sha256_bytes,
)
from app.domain.password import VerifierFormatError, verify_password
from app.domain.totp import decode_totp_seed, verify_totp_code
from app.errors import ProblemError
from app.services.store import (
    append_audit,
    bump_rev,
    get_rev,
    get_setting,
    iso,
    now_s,
    set_setting,
)

SESSION_COOKIE = "mesh_admin_session"
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
SESSION_ACTIVITY_MAX_INTERVAL_S = 60
logger = logging.getLogger(__name__)


class TotpRace(Exception):
    """TOTP step changed between verification and commit (replay)."""


# ---------------------------------------------------------------------------
# P-256 helpers
# ---------------------------------------------------------------------------


def decode_p256_point(value: Any, *, field: str = "public") -> bytes:
    from app.domain.crypto import EncodingError, b64url_decode

    if not isinstance(value, str) or len(value) != 87:
        raise ProblemError("challenge_invalid", f"{field} must be an 87-character base64url uncompressed P-256 point")
    try:
        raw = b64url_decode(value, expected_len=65, label=field)
    except EncodingError as exc:
        raise ProblemError("challenge_invalid", str(exc)) from exc
    if raw[0] != 0x04:
        raise ProblemError("challenge_invalid", f"{field} must be an uncompressed P-256 point (0x04 prefix)")
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
    except ValueError as exc:
        raise ProblemError("challenge_invalid", f"{field} is not a valid P-256 point") from exc
    return raw


def decode_raw_p256_signature(value: Any) -> bytes:
    from app.domain.crypto import EncodingError, b64url_decode

    if not isinstance(value, str) or len(value) != 86:
        raise ProblemError("challenge_invalid", "signature must be 86 base64url characters (raw r||s)")
    try:
        raw = b64url_decode(value, expected_len=64, label="signature")
    except EncodingError as exc:
        raise ProblemError("challenge_invalid", str(exc)) from exc
    return raw


def verify_p256_signature(public_point: bytes, message: bytes, signature_raw: bytes) -> bool:
    """Verify raw 64-byte r||s P-256 ECDSA-SHA256 (DER is built internally)."""

    if len(public_point) != 65 or public_point[0] != 0x04 or len(signature_raw) != 64:
        return False
    r = int.from_bytes(signature_raw[:32], "big")
    s = int.from_bytes(signature_raw[32:], "big")
    if r == 0 or s == 0:
        return False
    try:
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_point)
        key.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:  # noqa: BLE001 - invalid signature/point fails closed
        return False


def pairing_message(origin: str, purpose: str, device_id: str, nonce: str, suffix: str = "") -> str:
    base = f"OwnMesh v1\n{origin}\n{purpose}\n{device_id}\n{nonce}"
    return base + (suffix or "")


def register_suffix(ssh_public: str | None) -> str:
    return f"\nssh-p256:{ssh_public}" if ssh_public else ""


def desktop_password_suffix(target_id: str, challenge: str) -> str:
    return f"\n{target_id}\n{challenge}"


# ---------------------------------------------------------------------------
# Login failure budgets (persistent rate_limit_counters)
# ---------------------------------------------------------------------------


def _window_start(now: int, window_s: int) -> int:
    return now - (now % window_s)


def _counter_value(conn, scope_key: str, window_start: int) -> int:
    row = conn.execute(
        select(schema.rate_limit_counters.c.count).where(
            schema.rate_limit_counters.c.scope_key == scope_key,
            schema.rate_limit_counters.c.window_start == window_start,
        )
    ).first()
    return int(row[0]) if row is not None else 0


def login_blocked(runtime, source_key: str, now: int) -> int | None:
    """Return Retry-After seconds when the shared login/step-up budget is exhausted."""

    cfg = runtime.settings.rate_limit
    window = int(cfg.window_s)
    start = _window_start(now, window)
    with runtime.db.read() as conn:
        per_source = _counter_value(conn, f"login:source:{source_key}", start)
        total = _counter_value(conn, "login:global", start)
    if per_source >= cfg.login_failures_per_source or total >= cfg.login_failures_total:
        return max(1, start + window - now)
    return None


def record_login_failure(runtime, source_key: str, now: int, *, context: str, reason: str) -> None:
    cfg = runtime.settings.rate_limit
    window = int(cfg.window_s)
    start = _window_start(now, window)
    with runtime.db.write() as conn:
        for scope in (f"login:source:{source_key}", "login:global"):
            row = conn.execute(
                select(schema.rate_limit_counters.c.count, schema.rate_limit_counters.c.blocked_until).where(
                    schema.rate_limit_counters.c.scope_key == scope,
                    schema.rate_limit_counters.c.window_start == start,
                )
            ).first()
            if row is None:
                conn.execute(
                    schema.rate_limit_counters.insert().values(
                        scope_key=scope, window_start=start, count=1, blocked_until=None
                    )
                )
            else:
                conn.execute(
                    update(schema.rate_limit_counters)
                    .where(
                        schema.rate_limit_counters.c.scope_key == scope,
                        schema.rate_limit_counters.c.window_start == start,
                    )
                    .values(count=int(row[0]) + 1)
                )
        append_audit(
            conn,
            actor_type="admin",
            actor_id=None,
            action=f"{context}-failure",
            target=source_key if not source_key.startswith("anonymous") else None,
            result="failed",
            detail={"reason": reason},
            now=now,
        )


# ---------------------------------------------------------------------------
# Credential verification (password + TOTP, legacy upgrade)
# ---------------------------------------------------------------------------


def verify_admin_credentials(runtime, password: Any, code: Any, now: int) -> dict[str, Any]:
    """Read-only worker. Persist an upgrade only after rechecking the caller."""

    if not isinstance(password, str) or not password:
        return {"ok": False, "reason": "password_missing"}
    content = runtime.secrets.read_verifier()
    if content is None:
        return {"ok": False, "reason": "verifier_missing"}
    try:
        ok, upgraded = verify_password(content, password)
    except VerifierFormatError:
        return {"ok": False, "reason": "verifier_invalid"}
    if not ok:
        return {"ok": False, "reason": "password"}
    totp_text = runtime.secrets.read_totp_text()
    step: int | None = None
    last_step_read: int | None = None
    if totp_text is not None:
        try:
            seed = decode_totp_seed(totp_text)
        except ValueError:
            return {"ok": False, "reason": "totp_config"}
        if not isinstance(code, str) or not code:
            return {"ok": False, "reason": "totp_missing"}
        with runtime.db.read() as conn:
            raw_last = get_setting(conn, "totp_last_step")
        last_step_read = int(raw_last) if isinstance(raw_last, int) and not isinstance(raw_last, bool) else None
        step = verify_totp_code(seed, code, now=now, last_step=last_step_read)
        if step is None:
            return {"ok": False, "reason": "totp"}
    return {
        "ok": True,
        "upgraded_hash": upgraded,
        "totp_step": step,
        "totp_last_step_read": last_step_read,
        "had_totp": totp_text is not None,
    }


def _apply_verifier_upgrade(conn, runtime, upgrade: dict[str, Any], now: int, *, exempt_session_id: str | None = None) -> None:
    if upgrade.get("upgraded_hash") is None:
        return
    try:
        runtime.secrets.write_verifier(upgrade["upgraded_hash"])
    except Exception as exc:
        raise ProblemError(
            "verifier_upgrade_failed", "could not persist the upgraded admin verifier; no session was created"
        ) from exc
    digest = runtime.secrets.file_sha256(runtime.secrets.verifier_path)
    set_setting(conn, "verifier_digest", digest, now)
    rev = bump_rev(conn, "verifier_rev", now)
    stmt = update(schema.sessions).where(
        schema.sessions.c.auth_method == "password_totp", schema.sessions.c.revoked_at.is_(None)
    )
    if exempt_session_id is not None:
        stmt = stmt.where(schema.sessions.c.id != exempt_session_id)
    conn.execute(stmt.values(revoked_at=now))
    append_audit(
        conn,
        actor_type="admin",
        actor_id="admin",
        action="verifier-upgrade",
        target=None,
        result="ok",
        detail={"verifier_rev": rev},
        now=now,
    )


def _apply_totp_step(conn, upgrade: dict[str, Any], now: int) -> None:
    if upgrade.get("totp_step") is None:
        return
    current = get_setting(conn, "totp_last_step")
    current_int = int(current) if isinstance(current, int) and not isinstance(current, bool) else None
    if current_int != upgrade.get("totp_last_step_read"):
        raise TotpRace("TOTP step changed concurrently")
    set_setting(conn, "totp_last_step", int(upgrade["totp_step"]), now)


# ---------------------------------------------------------------------------
# Sessions
# ---------------------------------------------------------------------------


def _session_bytes(token: str) -> bytes:
    return sha256_bytes(token.encode("ascii"))


def _password_rev_valid(conn, session: dict[str, Any]) -> bool:
    if session["auth_method"] != "password_totp":
        return True
    return int(session["verifier_rev"]) == get_rev(conn, "verifier_rev")


def _validated_session_device(conn, runtime, session: dict[str, Any], now: int) -> dict[str, Any] | None:
    """Shared session validity check used by reads and activity-touch rechecks."""

    if session["revoked_at"] is not None:
        return None
    if int(session["expires_at"]) <= now:
        return None
    if now - int(session["last_used_at"]) > int(runtime.settings.security.session_idle_s):
        return None
    if not _password_rev_valid(conn, session):
        return None
    if session["key_id"] is not None:
        krow = conn.execute(
            select(schema.device_keys.c.revoked_at).where(schema.device_keys.c.id == session["key_id"])
        ).first()
        if krow is None or krow[0] is not None:
            return None
    drow = conn.execute(select(schema.devices).where(schema.devices.c.id == session["device_id"])).first()
    if drow is None:
        return None
    device = dict(drow._mapping)
    if device["status"] != "active":
        return None
    return device


def resolve_session(runtime, token: str | None, now: int | None = None) -> dict[str, Any] | None:
    """Validate a session cookie; returns {session, device, csrf} or None."""

    ts = now_s() if now is None else now
    if not isinstance(token, str) or not B64URL43_RE.fullmatch(token):
        return None
    token_hash = _session_bytes(token)
    with runtime.db.read() as conn:
        row = conn.execute(select(schema.sessions).where(schema.sessions.c.token_hash == token_hash)).first()
        if row is None:
            return None
        session = dict(row._mapping)
        device = _validated_session_device(conn, runtime, session, ts)
        if device is None:
            return None
    csrf = compute_csrf(runtime.master_key(), token)
    return {"session": session, "device": device, "csrf": csrf, "token": token}


def _session_activity_interval(runtime) -> int:
    """Normal cap is 60 s; very short legal idle windows need an earlier touch."""

    idle_s = int(runtime.settings.security.session_idle_s)
    return min(SESSION_ACTIVITY_MAX_INTERVAL_S, max(1, idle_s // 2))


def _maintenance_active(conn, now: int) -> bool:
    row = conn.execute(
        select(schema.maintenance.c.freeze_id, schema.maintenance.c.expires_at).where(schema.maintenance.c.id == 1)
    ).first()
    if row is None:
        return False
    m = row._mapping
    return m["expires_at"] is not None and int(m["expires_at"]) > now


def _read_only_period_active(runtime, conn, now: int) -> bool:
    if runtime.restore_env:
        return True
    quarantined = conn.scalar(select(schema.restore_state.c.quarantined).where(schema.restore_state.c.id == 1))
    if bool(quarantined):
        return True
    return _maintenance_active(conn, now)


def _touch_session_activity(runtime, session: dict[str, Any], address: str | None, now: int) -> None:
    """Persist bounded session activity without extending expiry or touching trust state.

    This is best-effort: a read-only/frozen database or a racing revocation must not
    turn an otherwise valid read into an error, and a stale concurrent request must
    never overwrite a newer ``last_used_at`` with an older timestamp.
    """

    sid = session.get("id")
    last_used = session.get("last_used_at")
    if not isinstance(sid, str) or last_used is None:
        return
    interval = _session_activity_interval(runtime)
    if now - int(last_used) < interval:
        return
    try:
        with runtime.db.read() as conn:
            if _read_only_period_active(runtime, conn, now):
                return
        idle_s = int(runtime.settings.security.session_idle_s)
        with runtime.db.write() as conn:
            if _read_only_period_active(runtime, conn, now):
                return
            row = conn.execute(select(schema.sessions).where(schema.sessions.c.id == sid)).first()
            if row is None:
                return
            current = dict(row._mapping)
            if current["device_id"] != session.get("device_id"):
                return
            device = _validated_session_device(conn, runtime, current, now)
            if device is None or not address or address not in (device["ipv4"], device["ipv6"]):
                return
            conn.execute(
                update(schema.sessions)
                .where(
                    schema.sessions.c.id == sid,
                    schema.sessions.c.device_id == current["device_id"],
                    schema.sessions.c.revoked_at.is_(None),
                    schema.sessions.c.expires_at > now,
                    # Recheck validity and throttle in the UPDATE itself so a
                    # slower concurrent request cannot write an older timestamp.
                    schema.sessions.c.last_used_at >= now - idle_s,
                    schema.sessions.c.last_used_at <= now - interval,
                )
                .values(last_used_at=now)
            )
    except OperationalError:
        logger.warning("session activity update skipped after operational database error")


def record_session_activity(runtime, ctx: dict[str, Any], now: int) -> None:
    """Record a bounded activity touch after auth, source and write/fresh checks."""

    session = ctx.get("session")
    if isinstance(session, dict):
        _touch_session_activity(runtime, session, ctx.get("source_ip"), now)


def bound_session(runtime, token, address, now, request_id=""):
    """Check the source adopted by Headscale even when the cookie is otherwise valid."""
    ctx = resolve_session(runtime, token, now)
    if not ctx:
        return None
    device = ctx["device"]
    if address and address in (device["ipv4"], device["ipv6"]):
        ctx["source_ip"] = address
        return ctx
    source = resolve_source_device(runtime, address)
    if not source:
        raise ProblemError("source_not_enrolled")
    # An enrolled device presented another device's cookie. Never issue a new
    # session from it or expose the bound device's identity to the caller.
    sid = ctx["session"]["id"]
    with runtime.db.write() as conn:
        if (conn.scalar(select(schema.maintenance.c.expires_at)) or 0) > now:
            raise ProblemError("maintenance_in_progress", retry_after_s=5)
        changed = conn.execute(update(schema.sessions).where(
            schema.sessions.c.id == sid, schema.sessions.c.revoked_at.is_(None)
        ).values(revoked_at=now)).rowcount
        if changed:
            append_audit(
                conn, actor_type="device", actor_id=source["id"], action="session-source-mismatch",
                target=sid, result="failed", detail={}, request_id=request_id, source_addr=address, now=now,
            )
    raise ProblemError("session_invalid")


def session_is_fresh(session: dict[str, Any], now: int) -> bool:
    fresh_until = session.get("fresh_until")
    return fresh_until is not None and int(fresh_until) > now


def _create_session_row(
    runtime,
    conn,
    *,
    device_id: str,
    auth_method: str,
    key_id: str | None,
    source_addr: str | None,
    now: int,
    fresh: bool,
    request_id: str = "",
    action: str = "login",
) -> dict[str, Any]:
    token = random_token(32)
    session_id = "ses_" + secrets.token_hex(8)
    ttl = int(runtime.settings.security.session_ttl_s)
    expires_at = now + ttl
    fresh_until = (now + int(runtime.settings.security.session_fresh_s)) if fresh else None
    verifier_rev = get_rev(conn, "verifier_rev")
    # Evict the oldest sessions beyond the configured cap.
    max_sessions = int(runtime.settings.security.max_sessions)
    active = conn.execute(
        select(schema.sessions.c.id, schema.sessions.c.last_used_at)
        .where(schema.sessions.c.revoked_at.is_(None), schema.sessions.c.expires_at > now)
        .order_by(schema.sessions.c.last_used_at.desc())
    ).all()
    if len(active) >= max_sessions:
        for row in active[max_sessions - 1 :]:
            conn.execute(update(schema.sessions).where(schema.sessions.c.id == row[0]).values(revoked_at=now))
    conn.execute(
        schema.sessions.insert().values(
            id=session_id,
            token_hash=_session_bytes(token),
            device_id=device_id,
            key_id=key_id,
            auth_method=auth_method,
            source_addr=source_addr,
            verifier_rev=verifier_rev,
            created_at=now,
            last_used_at=now,
            fresh_until=fresh_until,
            expires_at=expires_at,
            revoked_at=None,
        )
    )
    append_audit(
        conn,
        actor_type="device",
        actor_id=device_id,
        action=action,
        target=device_id,
        result="ok",
        detail={"auth_method": auth_method, "fresh": bool(fresh_until)},
        request_id=request_id,
        source_addr=source_addr,
        now=now,
    )
    return {
        "token": token,
        "session_id": session_id,
        "device_id": device_id,
        "expires_at": expires_at,
        "fresh_until": fresh_until,
        "verifier_rev": verifier_rev,
        "csrf": compute_csrf(runtime.master_key(), token),
    }


def create_password_session(
    runtime,
    device: dict[str, Any],
    upgrade: dict[str, Any],
    *,
    source_addr: str | None,
    now: int,
    request_id: str = "",
) -> dict[str, Any]:
    """Persist a fresh password+TOTP session (and any verifier upgrade/TOTP step) atomically."""

    try:
        with runtime.db.write() as conn:
            _apply_verifier_upgrade(conn, runtime, upgrade, now)
            _apply_totp_step(conn, upgrade, now)
            created = _create_session_row(
                runtime,
                conn,
                device_id=device["id"],
                auth_method="password_totp",
                key_id=None,
                source_addr=source_addr,
                now=now,
                fresh=True,
                request_id=request_id,
                action="login",
            )
    except TotpRace:
        raise
    except ProblemError:
        raise
    except Exception as exc:  # noqa: BLE001 - upgrade commit failure -> 503, no session
        if upgrade.get("upgraded_hash") is not None:
            raise ProblemError(
                "verifier_upgrade_failed", "verifier upgrade commit failed; no session was created"
            ) from exc
        raise
    return created


def create_trusted_key_session(
    runtime,
    device: dict[str, Any],
    key_id: str,
    *,
    source_addr: str | None,
    now: int,
    request_id: str = "",
) -> dict[str, Any]:
    with runtime.db.write() as conn:
        created = _create_session_row(
            runtime,
            conn,
            device_id=device["id"],
            auth_method="trusted_key",
            key_id=key_id,
            source_addr=source_addr,
            now=now,
            fresh=False,
            request_id=request_id,
            action="login-trusted-key",
        )
        conn.execute(
            update(schema.device_keys).where(schema.device_keys.c.id == key_id).values(last_used_at=now)
        )
    return created


def step_up_session(
    runtime,
    session: dict[str, Any],
    device: dict[str, Any],
    upgrade: dict[str, Any],
    *,
    now: int,
    request_id: str = "",
) -> dict[str, Any]:
    """Apply a password+TOTP check to the current session, preserving id/token/cookie."""

    if not upgrade["ok"]:
        record_login_failure(runtime, device["id"], now, context="step-up", reason=upgrade["reason"])
        raise ProblemError("step_up_failed", "step-up authentication failed")
    fresh_until = now + int(runtime.settings.security.session_fresh_s)
    try:
        with runtime.db.write() as conn:
            _apply_verifier_upgrade(conn, runtime, upgrade, now, exempt_session_id=session["id"])
            _apply_totp_step(conn, upgrade, now)
            # Step-up keeps the existing session id, token and cookie.
            row = conn.execute(select(schema.sessions).where(schema.sessions.c.id == session["id"])).first()
            if row is None or row._mapping["revoked_at"] is not None or int(row._mapping["expires_at"]) <= now:
                raise ProblemError("session_invalid", "session is no longer valid")
            if row._mapping["auth_method"] == "password_totp":
                new_rev = get_rev(conn, "verifier_rev")
                if int(row._mapping["verifier_rev"]) != new_rev:
                    # A verifier upgrade inside this very step-up revoked prior password sessions;
                    # keep this session valid by binding it to the new verifier revision.
                    conn.execute(
                        update(schema.sessions)
                        .where(schema.sessions.c.id == session["id"])
                        .values(verifier_rev=new_rev)
                    )
            conn.execute(
                update(schema.sessions)
                .where(schema.sessions.c.id == session["id"])
                .values(fresh_until=fresh_until, last_used_at=now)
            )
            append_audit(
                conn,
                actor_type="device",
                actor_id=device["id"],
                action="step-up",
                target=session["id"],
                result="ok",
                detail={"fresh_until": iso(fresh_until)},
                request_id=request_id,
                now=now,
            )
    except TotpRace:
        record_login_failure(runtime, device["id"], now, context="step-up", reason="totp_replay")
        raise ProblemError("step_up_failed", "step-up authentication failed") from None
    except ProblemError as exc:
        if exc.code == "verifier_upgrade_failed":
            raise
        record_login_failure(runtime, device["id"], now, context="step-up", reason="session_changed")
        raise ProblemError("step_up_failed", "step-up authentication failed") from None
    except Exception as exc:  # noqa: BLE001
        if upgrade.get("upgraded_hash") is not None:
            raise ProblemError("verifier_upgrade_failed", "verifier upgrade commit failed") from exc
        raise
    return {"fresh": True, "fresh_until": iso(fresh_until), "fresh_until_epoch": fresh_until}


# ---------------------------------------------------------------------------
# Pairing challenges and trusted-device keys
# ---------------------------------------------------------------------------


def _device_by_source_ip(conn, ip: str | None) -> dict[str, Any] | None:
    if not ip:
        return None
    row = conn.execute(
        select(schema.devices).where(
            schema.devices.c.status == "active",
            (schema.devices.c.ipv4 == ip) | (schema.devices.c.ipv6 == ip),
        )
    ).first()
    return dict(row._mapping) if row is not None else None


def resolve_source_device(runtime, ip: str | None) -> dict[str, Any] | None:
    with runtime.db.read() as conn:
        return _device_by_source_ip(conn, ip)


def create_challenge(
    runtime,
    *,
    device: dict[str, Any],
    purpose: str,
    suffix: str = "",
    now: int,
    request_id: str = "",
) -> dict[str, Any]:
    """Issue a single-use pairing challenge nonce (hashed at rest)."""

    if purpose not in ("login", "register", "desktop-password"):
        raise ProblemError("validation_failed", "purpose must be login, register, or desktop-password")
    cfg = runtime.settings.rate_limit
    ok, retry = runtime.limiter.hit(
        f"pairing-create:{device['id']}", int(cfg.pairing_creations_per_device), int(cfg.window_s), now
    )
    if not ok:
        raise ProblemError("rate_limited", "pairing challenge creation is rate limited", retry_after_s=retry)
    nonce = random_token(32)
    nonce_hash = sha256_bytes(nonce.encode("ascii"))
    ttl = int(runtime.settings.security.challenge_ttl_s)
    expires_at = now + ttl
    origin = runtime.settings.server.public_origin
    with runtime.db.write() as conn:
        # Prune expired challenges for this device, then enforce the outstanding cap.
        outstanding = conn.execute(
            select(schema.pairing_challenges.c.nonce_hash).where(
                schema.pairing_challenges.c.device_id == device["id"],
                schema.pairing_challenges.c.consumed_at.is_(None),
                schema.pairing_challenges.c.expires_at > now,
            )
        ).all()
        if len(outstanding) >= int(runtime.settings.security.max_challenges_per_device):
            raise ProblemError("rate_limited", "too many outstanding pairing challenges", retry_after_s=ttl)
        conn.execute(
            schema.pairing_challenges.insert().values(
                nonce_hash=nonce_hash,
                device_id=device["id"],
                purpose=purpose,
                origin=origin,
                created_at=now,
                expires_at=expires_at,
                consumed_at=None,
            )
        )
    message = pairing_message(origin, purpose, device["id"], nonce, suffix)
    return {"nonce": nonce, "message": message, "expires_at": iso(expires_at)}


def consume_challenge_tx(
    conn,
    runtime,
    *,
    nonce: Any,
    device_id: str,
    purpose: str,
    now: int,
) -> dict[str, Any]:
    """Burn the nonce atomically inside the caller's write transaction."""

    if not isinstance(nonce, str) or not NONCE_RE.fullmatch(nonce):
        raise ProblemError("challenge_invalid", "challenge nonce is malformed")
    nonce_hash = sha256_bytes(nonce.encode("ascii"))
    row = conn.execute(
        select(schema.pairing_challenges).where(schema.pairing_challenges.c.nonce_hash == nonce_hash)
    ).first()
    if row is None:
        raise ProblemError("challenge_invalid", "challenge is unknown")
    m = row._mapping
    if m["device_id"] != device_id or m["purpose"] != purpose:
        raise ProblemError("challenge_invalid", "challenge is not valid for this device/purpose")
    if m["origin"] != runtime.settings.server.public_origin:
        raise ProblemError("challenge_invalid", "challenge origin mismatch")
    if m["consumed_at"] is not None:
        raise ProblemError("challenge_used", "challenge was already used")
    if int(m["expires_at"]) <= now:
        raise ProblemError("challenge_invalid", "challenge is expired")
    result = conn.execute(
        update(schema.pairing_challenges)
        .where(schema.pairing_challenges.c.nonce_hash == nonce_hash, schema.pairing_challenges.c.consumed_at.is_(None))
        .values(consumed_at=now)
    )
    if int(result.rowcount or 0) != 1:
        raise ProblemError("challenge_used", "challenge was already used")
    return dict(m)


def consume_challenge(
    runtime,
    *,
    nonce: Any,
    device_id: str,
    purpose: str,
    now: int,
) -> dict[str, Any]:
    """Burn the nonce atomically before signature verification (own transaction)."""

    with runtime.db.write() as conn:
        return consume_challenge_tx(
            conn, runtime, nonce=nonce, device_id=device_id, purpose=purpose, now=now
        )


def find_admin_key(conn, device_id: str, public_point: bytes) -> dict[str, Any] | None:
    row = conn.execute(
        select(schema.device_keys).where(
            schema.device_keys.c.device_id == device_id,
            schema.device_keys.c.kind == "admin_login",
            schema.device_keys.c.public_point == public_point,
            schema.device_keys.c.revoked_at.is_(None),
        )
    ).first()
    return dict(row._mapping) if row is not None else None


def login_with_proof(
    runtime,
    device: dict[str, Any],
    nonce: Any,
    public: Any,
    signature: Any,
    *,
    now: int,
    request_id: str = "",
    source_addr: str | None = None,
) -> dict[str, Any]:
    """Trusted-device key login: burns the nonce, verifies P-256 proof, mints a non-fresh session."""

    point = decode_p256_point(public, field="public")
    sig = decode_raw_p256_signature(signature)
    if not isinstance(nonce, str) or not NONCE_RE.fullmatch(nonce):
        raise ProblemError("challenge_invalid", "challenge nonce is malformed")
    consume_challenge(runtime, nonce=nonce, device_id=device["id"], purpose="login", now=now)
    message = pairing_message(runtime.settings.server.public_origin, "login", device["id"], nonce).encode("ascii")
    with runtime.db.read() as conn:
        key = find_admin_key(conn, device["id"], point)
    if key is None or not verify_p256_signature(point, message, sig):
        with runtime.db.write() as conn:
            append_audit(
                conn,
                actor_type="device",
                actor_id=None,
                action="login-trusted-key",
                target=device["id"],
                result="failed",
                detail={"reason": "challenge_invalid"},
                request_id=request_id,
                now=now,
            )
        raise ProblemError("challenge_invalid", "proof did not verify for a registered trusted key")
    created = create_trusted_key_session(
        runtime, device, key["id"], source_addr=source_addr, now=now, request_id=request_id
    )
    return created


def _registration_login_id(conn, device_id: str, point: bytes, ssh_point: bytes | None) -> str | None:
    """Classify a verified, Fresh registration under the same write lock as insertion.

    An existing login may sign for a *new* SSH key on its own device. Never
    re-activate retained revocations or replace a live SSH key. Recovery hints
    describe only exact matches, never a device label or another device's keys.
    """
    k = schema.device_keys.c
    login = conn.execute(
        select(k.id, k.device_id, k.kind, k.revoked_at).where(k.public_point == point)
    ).all()
    duplicate = ProblemError("duplicate_key", "key is already registered or has been revoked")
    if ssh_point is None:
        if login:
            raise duplicate
        return None
    # Both same-device active SSH keys and any past use of the proposed
    # SSH point are relevant. Ambiguous legacy rows never authorize recovery.
    ssh = conn.execute(
        select(k.device_id, k.kind, k.public_point, k.revoked_at).where(
            ((k.device_id == device_id) & (k.kind == "ssh_access") & k.revoked_at.is_(None))
            | (k.public_point == ssh_point)
        )
    ).all()
    if len(login) > 1 or len(ssh) > 1:
        raise duplicate
    if login and (login[0].device_id != device_id or login[0].kind != "admin_login"):
        raise duplicate
    if ssh and (ssh[0].device_id != device_id or ssh[0].kind != "ssh_access" or ssh[0].public_point != ssh_point):
        raise duplicate
    if not ssh:
        if not login:
            return None
        if login[0].revoked_at is not None:
            raise duplicate
        return login[0].id

    # A new challenge is required after a conflict. No row changes on this path.
    if not login and ssh[0].revoked_at is None:
        hint = "register-login-only"
    elif login and login[0].revoked_at is not None:
        hint = "renew-both-keys" if ssh[0].revoked_at is not None else "renew-login-key"
    elif login and ssh[0].revoked_at is not None:
        hint = "renew-ssh-key"
    else:
        raise duplicate
    raise ProblemError("duplicate_key", "pairing needs review", extra={"recovery": hint})


def register_trusted_key(
    runtime,
    device: dict[str, Any],
    *,
    nonce: Any,
    public: Any,
    signature: Any,
    ssh_public: Any = None,
    label: Any = None,
    now: int,
    request_id: str = "",
) -> dict[str, Any]:
    """Register an admin trusted key (and optionally an SSH P-256 key) from a fresh session."""

    point = decode_p256_point(public, field="public")
    sig = decode_raw_p256_signature(signature)
    ssh_point: bytes | None = None
    if ssh_public is not None:
        ssh_point = decode_p256_point(ssh_public, field="sshPublic")
    if label is not None and (not isinstance(label, str) or len(label) > 64 or any(not c.isprintable() for c in label)):
        raise ProblemError("validation_failed", "label must be a short printable string")
    if not isinstance(nonce, str) or not NONCE_RE.fullmatch(nonce):
        raise ProblemError("challenge_invalid", "challenge nonce is malformed")
    consume_challenge(runtime, nonce=nonce, device_id=device["id"], purpose="register", now=now)
    suffix = register_suffix(ssh_public if isinstance(ssh_public, str) else None)
    message = pairing_message(
        runtime.settings.server.public_origin, "register", device["id"], nonce, suffix
    ).encode("ascii")
    if not verify_p256_signature(point, message, sig):
        raise ProblemError("challenge_invalid", "proof did not verify")
    if ssh_point == point:
        raise ProblemError("duplicate_key", "SSH and admin keys must be distinct")
    with runtime.db.write() as conn:
        key_id = _registration_login_id(conn, device["id"], point, ssh_point)
        if key_id is None:
            count = conn.execute(
                select(schema.device_keys.c.id).where(
                    schema.device_keys.c.device_id == device["id"],
                    schema.device_keys.c.kind == "admin_login",
                    schema.device_keys.c.revoked_at.is_(None),
                )
            ).all()
            if len(count) >= int(runtime.settings.security.max_trusted_keys):
                raise ProblemError("key_limit_reached", "trusted key limit reached for this device")
            key_id = "key_" + secrets.token_hex(8)
            conn.execute(
                schema.device_keys.insert().values(
                    id=key_id,
                    device_id=device["id"],
                    kind="admin_login",
                    public_point=point,
                    label=label,
                    created_at=now,
                    last_used_at=None,
                    revoked_at=None,
                )
            )
        ssh_key_id: str | None = None
        if ssh_point is not None:
            ssh_key_id = "key_" + secrets.token_hex(8)
            conn.execute(
                schema.device_keys.insert().values(
                    id=ssh_key_id,
                    device_id=device["id"],
                    kind="ssh_access",
                    public_point=ssh_point,
                    label=label,
                    created_at=now,
                    last_used_at=None,
                    revoked_at=None,
                )
            )
            bump_rev(conn, "policy_rev", now)
        append_audit(
            conn,
            actor_type="device",
            actor_id=device["id"],
            action="trusted-key-register",
            target=key_id,
            result="ok",
            detail={"ssh_key": bool(ssh_key_id)},
            request_id=request_id,
            now=now,
        )
    return {"id": key_id, "kind": "admin_login", "ssh_key_id": ssh_key_id}


def revoke_trusted_key(runtime, conn, key_id: str, now: int, request_id: str = "") -> bool:
    row = conn.execute(select(schema.device_keys).where(schema.device_keys.c.id == key_id)).first()
    if row is None:
        return False
    if row._mapping["revoked_at"] is None:
        conn.execute(update(schema.device_keys).where(schema.device_keys.c.id == key_id).values(revoked_at=now))
        if row._mapping["kind"] == "ssh_access":
            bump_rev(conn, "policy_rev", now)
    conn.execute(
        update(schema.sessions)
        .where(schema.sessions.c.key_id == key_id, schema.sessions.c.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    append_audit(
        conn,
        actor_type="admin",
        actor_id="admin",
        action="trusted-key-revoke",
        target=key_id,
        result="ok",
        detail={},
        request_id=request_id,
        now=now,
    )
    return True
