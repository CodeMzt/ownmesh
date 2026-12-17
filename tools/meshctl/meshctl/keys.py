"""Deployment key primitives and host-side key status/rotation helpers.

File formats (per docs/design/02 搂3.2):
- ``master.key``: 43-character unpadded base64url text of 32 random bytes.
- ``signing/<kid>.key`` and host-side ``backup-signing-<suffix>.key``: raw 32-byte Ed25519 seed.
- ``ops.token`` / ``egress.service_token`` / ``egress.metrics_token``: one or more lines of
  >=32 random bytes encoded as unpadded base64url (first line current, extra lines overlap).
- ``admin.verifier``: Argon2id PHC string.
- ``admin.totp``: base32 seed.

The host-side rotation helper is intentionally file/plan level only: control-plane
``signing_keys`` rows and ``settings.master_key_epoch`` live in the control database owned by
the control-plane workstream. Rotation plans record the exact DB/API steps that still need the
control-plane integration; this module never pretends those steps ran.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .util import (
    MeshctlError,
    atomic_write_bytes,
    atomic_write_text,
    b64u_decode,
    b64u_encode,
    canonical_json,
    format_duration,
    isoformat_z,
    now_utc,
    parse_duration,
    parse_iso8601,
    random_token,
    sha256_bytes,
    sha256_hex,
    try_chmod,
    try_chown,
)

MASTER_KEY_BYTES = 32
SEED_BYTES = 32
TOKEN_LINES_RE = re.compile(r"^[A-Za-z0-9_-]{43,}$")

SIGNING_PURPOSES = ("host-policy", "password-ticket", "target-authority", "audit-archive")
PURPOSE_ALIASES = {
    "host_policy": "host-policy",
    "password_ticket": "password-ticket",
    "target-authority": "target-authority",
    "target_certificate": "target-authority",
    "target-certificate": "target-authority",
    "audit-archive": "audit-archive",
    "audit_archive": "audit-archive",
    "backup-signing": "backup-signing",
    "backup_signing": "backup-signing",
    "instance-master": "instance-master",
    "instance_master": "instance-master",
    "egress-tls": "egress-tls",
}
DEFAULT_OVERLAP = {
    "host-policy": "7d",
    "password-ticket": "7d",
    "target-authority": "30d",
    "audit-archive": "7d",
    "backup-signing": "7d",
}
# Design 02 §7.5/§7.7 mandatory minimums. audit-archive/backup-signing have no
# numeric minimum in the design; their defaults above remain 7d.
MIN_OVERLAP = {
    "host-policy": 7 * 86400,
    "password-ticket": 7 * 86400,
    "target-authority": 30 * 86400,
}
MIN_OVERLAP_LABEL = {
    "host-policy": "7d",
    "password-ticket": "7d",
    "target-authority": "30d",
}
CONTROL_UID = 10001
CONTROL_GID = 10001
BACKUP_KEY_DIR_DEFAULT = "/etc/ownmesh"


@dataclass
class KeyRecord:
    kid: str
    purpose: str
    public_key: str
    fingerprint: str
    path: str
    status: str = "active"
    not_before: str | None = None
    not_after: str | None = None
    overlap_until: str | None = None
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "kid": self.kid,
            "purpose": self.purpose,
            "public_key": self.public_key,
            "fingerprint": self.fingerprint,
            "path": self.path,
            "status": self.status,
        }
        for key in ("not_before", "not_after", "overlap_until"):
            if getattr(self, key):
                out[key] = getattr(self, key)
        if self.meta:
            out["meta"] = self.meta
        return out


# ---------------------------------------------------------------------------
# low-level crypto helpers
# ---------------------------------------------------------------------------

def public_from_seed(seed: bytes) -> bytes:
    if len(seed) != SEED_BYTES:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )


def key_fingerprint(public_raw: bytes) -> str:
    return "sha256:" + sha256_hex(public_raw)


def read_ed25519_seed(path: Path) -> bytes:
    data = Path(path).read_bytes()
    if len(data) == SEED_BYTES:
        return data
    # tolerate 43-char base64url text files (convenience, not the canonical format)
    if len(data) in (43, 44):
        try:
            seed = b64u_decode(data.decode("ascii").strip())
            if len(seed) == SEED_BYTES:
                return seed
        except (ValueError, UnicodeDecodeError):
            pass
    raise MeshctlError(
        f"{path}: expected a raw 32-byte Ed25519 seed, found {len(data)} bytes",
        code="KEY002",
    )


def load_ed25519_private(path: Path) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(read_ed25519_seed(path))


def load_ed25519_public_text(text: str) -> Ed25519PublicKey:
    raw = b64u_decode(text.strip())
    if len(raw) != 32:
        raise MeshctlError("Ed25519 public key must be 32 bytes", code="KEY003")
    return Ed25519PublicKey.from_public_bytes(raw)


def ed25519_sign_b64u(private_key: Ed25519PrivateKey, message: bytes) -> str:
    return b64u_encode(private_key.sign(message))


def ed25519_verify_b64u(public_key_b64u: str, message: bytes, signature_b64u: str) -> bool:
    try:
        pub = load_ed25519_public_text(public_key_b64u)
        pub.verify(b64u_decode(signature_b64u), message)
        return True
    except (InvalidSignature, ValueError, MeshctlError):
        return False


def generate_ed25519_key_file(path: Path, *, mode: int = 0o400, uid: int | None = None, gid: int | None = None) -> bytes:
    seed = os.urandom(SEED_BYTES)
    atomic_write_bytes(path, seed, mode=mode, uid=uid, gid=gid)
    return seed


def generate_ops_token_file(path: Path, *, uid: int | None = None, gid: int | None = None) -> str:
    token = random_token()
    atomic_write_text(path, token + "\n", mode=0o400, uid=uid, gid=gid)
    return token


def read_master_key(path: Path) -> bytes:
    try:
        text = Path(path).read_text(encoding="ascii").strip()
    except OSError as exc:
        raise MeshctlError(f"cannot read master.key: {exc}", code="KEY004") from exc
    try:
        key = b64u_decode(text)
    except ValueError as exc:
        raise MeshctlError("master.key is not unpadded base64url", code="KEY005") from exc
    if len(key) != MASTER_KEY_BYTES:
        raise MeshctlError(f"master.key must decode to 32 bytes, got {len(key)}", code="KEY005")
    return key


def read_token_lines(path: Path) -> list[str]:
    try:
        lines = [ln.strip() for ln in Path(path).read_text(encoding="ascii").splitlines() if ln.strip()]
    except (OSError, UnicodeDecodeError) as exc:
        raise MeshctlError(f"cannot read token file {path}: {exc}", code="KEY006") from exc
    return lines


def check_token_file(path: Path) -> list[str]:
    lines = read_token_lines(path)
    problems: list[str] = []
    if not lines:
        problems.append("empty token file")
    for i, line in enumerate(lines):
        if not TOKEN_LINES_RE.fullmatch(line):
            problems.append(f"line {i + 1} is not a >=32-byte unpadded base64url token")
    return problems


def purpose_of_kid(kid: str) -> str:
    for prefix in ("host-policy", "password-ticket", "target-authority", "audit-archive", "backup-signing"):
        if kid.startswith(prefix + "-") or kid == prefix:
            return prefix
    return "unknown"


def new_kid(purpose: str) -> str:
    return f"{purpose}-{os.urandom(6).hex()}"


def key_object(record: KeyRecord, *, canonical_purpose: str | None = None) -> dict[str, Any]:
    """Canonical public key object used by bundles/host-policy pins (no private material)."""
    obj: dict[str, Any] = {
        "kid": record.kid,
        "purpose": canonical_purpose or record.purpose,
        "public_key": record.public_key,
    }
    if record.not_before:
        obj["not_before"] = record.not_before
    if record.not_after:
        obj["not_after"] = record.not_after
    return obj


def purpose_canonical(purpose: str) -> str:
    return {"target-authority": "target-authority"}.get(purpose, purpose)


# ---------------------------------------------------------------------------
# manifest + scanning
# ---------------------------------------------------------------------------

def manifest_path(secrets_dir: Path) -> Path:
    return Path(secrets_dir) / "keys-manifest.json"


def load_manifest(secrets_dir: Path) -> dict[str, Any]:
    path = manifest_path(secrets_dir)
    if not path.exists():
        return {"version": 1, "keys": []}
    import json

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise MeshctlError(f"cannot parse keys manifest {path}: {exc}", code="KEY007") from exc
    if not isinstance(data, dict) or not isinstance(data.get("keys", []), list):
        raise MeshctlError(f"malformed keys manifest {path}", code="KEY007")
    return data


def save_manifest(secrets_dir: Path, manifest: dict[str, Any], *, uid: int | None = None, gid: int | None = None) -> None:
    manifest = dict(manifest)
    manifest["version"] = 1
    manifest["updated_at"] = isoformat_z()
    atomic_write_text(
        manifest_path(secrets_dir),
        canonical_json(manifest) + "\n",
        mode=0o600,
        uid=uid,
        gid=gid,
    )


def upsert_manifest(secrets_dir: Path, entries: list[dict[str, Any]], *, uid: int | None = None, gid: int | None = None) -> dict[str, Any]:
    manifest = load_manifest(secrets_dir)
    keys: list[dict[str, Any]] = list(manifest.get("keys", []))
    by_kid = {k["kid"]: i for i, k in enumerate(keys) if isinstance(k, dict) and "kid" in k}
    for entry in entries:
        if entry["kid"] in by_kid:
            keys[by_kid[entry["kid"]]] = entry
        else:
            by_kid[entry["kid"]] = len(keys)
            keys.append(entry)
    manifest["keys"] = keys
    save_manifest(secrets_dir, manifest, uid=uid, gid=gid)
    return manifest


def _rel(path: Path, base: Path) -> str:
    try:
        return path.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def scan_keys(secrets_dir: Path, backup_key_dir: Path | None = None) -> dict[str, Any]:
    """Scan key files and compare with the manifest. Never prints key material."""
    secrets_dir = Path(secrets_dir)
    backup_key_dir = Path(backup_key_dir) if backup_key_dir else Path(BACKUP_KEY_DIR_DEFAULT)
    manifest = load_manifest(secrets_dir) if secrets_dir.exists() else {"keys": []}
    tracked = {k["kid"]: dict(k) for k in manifest.get("keys", []) if isinstance(k, dict) and "kid" in k}
    found: dict[str, dict[str, Any]] = {}
    issues: list[dict[str, Any]] = []

    def inspect_file(path: Path, expected_purpose: str | None) -> None:
        kid = path.name[: -len(".key")] if path.name.endswith(".key") else path.stem
        try:
            seed = read_ed25519_seed(path)
            pub = public_from_seed(seed)
        except (OSError, ValueError, MeshctlError) as exc:
            issues.append({"code": "KEY101", "path": _rel(path, secrets_dir), "message": f"unreadable key file: {exc}"})
            return
        purpose = purpose_of_kid(kid)
        if expected_purpose and purpose == "unknown":
            purpose = expected_purpose
        entry = tracked.get(kid, {})
        rec = {
            "kid": kid,
            "purpose": purpose,
            "public_key": b64u_encode(pub),
            "fingerprint": key_fingerprint(pub),
            "path": path.as_posix(),
            "status": entry.get("status", "untracked"),
        }
        for key in ("not_before", "not_after", "overlap_until"):
            if entry.get(key):
                rec[key] = entry[key]
        if entry.get("public_key") and entry["public_key"] != rec["public_key"]:
            issues.append({"code": "KEY102", "path": path.as_posix(), "message": f"manifest public key mismatch for kid {kid}"})
        try:
            path.resolve().relative_to(secrets_dir.resolve())
            rec["location"] = "immutable-root"
        except ValueError:
            rec["location"] = "host-side"
        found[kid] = rec
        mode = None
        if os.name != "nt":
            try:
                mode = path.stat().st_mode & 0o777
            except OSError:
                mode = None
            if mode is not None and (mode & 0o077) != 0:
                issues.append({"code": "SEC002", "path": path.as_posix(), "message": f"group/world-accessible key mode {mode:04o}; hint: chmod 0400"})

    signing_dir = secrets_dir / "signing"
    if signing_dir.is_dir():
        for path in sorted(signing_dir.glob("*.key")):
            inspect_file(path, None)
    if backup_key_dir.is_dir():
        for path in sorted(backup_key_dir.glob("backup-signing-*.key")):
            inspect_file(path, "backup-signing")

    for kid, entry in tracked.items():
        if kid not in found:
            issues.append({"code": "KEY103", "path": entry.get("file", kid), "message": f"manifest lists kid {kid} but its key file is missing"})

    # master key / tokens
    master_path = secrets_dir / "master.key"
    master: dict[str, Any] | None = None
    if master_path.exists():
        try:
            raw = read_master_key(master_path)
            master = {"path": master_path.as_posix(), "fingerprint": "sha256:" + sha256_hex(raw), "length": len(raw)}
        except MeshctlError as exc:
            issues.append({"code": "KEY104", "path": master_path.as_posix(), "message": exc.message})
        if os.name != "nt" and (os.stat(master_path).st_mode & 0o077) != 0:
            issues.append({"code": "SEC002", "path": master_path.as_posix(), "message": "master.key is group/world-accessible; hint: chmod 0400"})
    else:
        issues.append({"code": "KEY105", "path": master_path.as_posix(), "message": "master.key is missing (run meshctl bootstrap --apply)"})

    tokens: dict[str, Any] = {}
    for name in ("ops.token", "egress.service_token", "egress.metrics_token"):
        candidates = [secrets_dir / name, secrets_dir / "control" / name, secrets_dir / "egress" / name]
        for path in candidates:
            if path.exists():
                problems = check_token_file(path)
                tokens[path.as_posix()] = {"ok": not problems, "lines": len(read_token_lines(path))}
                for problem in problems:
                    issues.append({"code": "KEY106", "path": path.as_posix(), "message": problem})

    by_purpose: dict[str, list[str]] = {}
    for rec in found.values():
        by_purpose.setdefault(rec["purpose"], []).append(rec["kid"])
    for purpose, kids in by_purpose.items():
        if purpose in SIGNING_PURPOSES:
            active = [k for k in kids if found[k]["status"] in ("active", "untracked")]
            if len(active) > 1:
                issues.append({"code": "KEY107", "path": f"signing/{purpose}", "message": f"multiple active/untracked keys for {purpose}: {', '.join(sorted(active))}"})

    return {
        "secrets_dir": secrets_dir.as_posix(),
        "keys": list(found.values()),
        "master_key": master,
        "tokens": tokens,
        "issues": issues,
        "ok": not issues,
    }


# ---------------------------------------------------------------------------
# rotation
# ---------------------------------------------------------------------------

def _write_plan(secrets_dir: Path, purpose: str, payload: dict[str, Any], *, uid: int | None = None, gid: int | None = None) -> Path:
    plans_dir = Path(secrets_dir) / "rotation-plans"
    plans_dir.mkdir(parents=True, exist_ok=True)
    try_chmod(plans_dir, 0o700)
    if uid is not None or gid is not None:
        try_chown(plans_dir, uid, gid)
    name = f"rotation-{purpose}-{payload.get('new_kid') or payload.get('new_key', 'master')}.json"
    path = plans_dir / name
    atomic_write_text(path, _pretty_json(payload), mode=0o600, uid=uid, gid=gid)
    return path


def _pretty_json(value: Any) -> str:
    import json

    return json.dumps(value, ensure_ascii=False, indent=2) + "\n"


def _active_entries(manifest: dict[str, Any], purpose: str) -> list[dict[str, Any]]:
    return [
        k
        for k in manifest.get("keys", [])
        if isinstance(k, dict) and k.get("purpose") == purpose and k.get("status") in ("active", "untracked")
    ]


def rotate_key(
    purpose_raw: str,
    *,
    secrets_dir: Path,
    backup_key_dir: Path | None = None,
    overlap: str | None = None,
    apply: bool = True,
    promote: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Rotate a deployment key at the file level and write an integration plan.

    Returns a dict describing files written and the steps that still need the control plane.
    """
    purpose = PURPOSE_ALIASES.get(purpose_raw, purpose_raw)
    if purpose not in (*SIGNING_PURPOSES, "backup-signing", "instance-master", "egress-tls"):
        raise MeshctlError(
            f"unknown key purpose {purpose_raw!r}",
            code="KEY200",
            hint="choose host-policy, password-ticket, target-authority, audit-archive, backup-signing, instance-master, or egress-tls",
            exit_code=2,
        )
    secrets_dir = Path(secrets_dir)
    backup_key_dir = Path(backup_key_dir) if backup_key_dir else Path(BACKUP_KEY_DIR_DEFAULT)
    now = now or now_utc()
    uid = CONTROL_UID if os.name != "nt" and os.geteuid() == 0 else None
    gid = CONTROL_GID if os.name != "nt" and os.geteuid() == 0 else None

    if purpose == "egress-tls":
        plan = {
            "format_version": 1,
            "purpose": "egress-tls",
            "created_at": isoformat_z(now),
            "status": "not_performed_by_host_helper",
            "reason": "egress-ctl owns the writable egress-tls directory and the staged-pin flow",
            "steps": [
                "egress-ctl generates new HY2 and metrics P-256 pairs inside /var/lib/ownmesh/egress-tls (temp+fsync+rename) while old pairs keep serving",
                "POST /internal/v1/egress/tls {action:'stage', spki_sha256} with egress.service_token; control adds pins, bumps subscription_rev, re-renders profiles",
                "wait >= profiles.refresh_interval or explicit operator confirmation",
                "egress-ctl atomically replaces cert/key and signals egress-proxy reload over /run/ownmesh/egress/proxy/control.sock (peer UID 10003)",
                "POST /internal/v1/egress/tls {action:'retire', spki_sha256} for the old pins",
            ],
            "references": ["docs/design/10 搂4.3", "docs/design/02 搂4.3"],
        }
        plan_path = _write_plan(secrets_dir, purpose, plan, uid=uid, gid=gid) if apply else None
        return {"purpose": purpose, "performed": False, "plan_path": plan_path.as_posix() if plan_path else None, "plan": plan}

    if purpose == "instance-master":
        return _rotate_instance_master(secrets_dir, now=now, apply=apply, promote=promote, uid=uid, gid=gid)

    if purpose == "backup-signing":
        key_dir = backup_key_dir
        try:
            overlap_s = parse_duration(overlap or DEFAULT_OVERLAP[purpose])
        except ValueError as exc:
            raise MeshctlError(f"invalid --overlap value: {exc}", code="KEY201", hint="use a duration such as 7d, 12h, or 30d", exit_code=2) from exc
        _validate_overlap(purpose, overlap_s)
        return _rotate_signing_key(
            purpose,
            key_dir=key_dir,
            secrets_dir=secrets_dir,
            overlap_s=overlap_s,
            now=now,
            apply=apply,
            uid=None,
            gid=None,
        )

    try:
        overlap_s = parse_duration(overlap or DEFAULT_OVERLAP[purpose])
    except ValueError as exc:
        raise MeshctlError(f"invalid --overlap value: {exc}", code="KEY201", hint="use a duration such as 7d, 12h, or 30d", exit_code=2) from exc
    _validate_overlap(purpose, overlap_s)
    return _rotate_signing_key(
        purpose,
        key_dir=secrets_dir / "signing",
        secrets_dir=secrets_dir,
        overlap_s=overlap_s,
        now=now,
        apply=apply,
        uid=uid,
        gid=gid,
    )


def _validate_overlap(purpose: str, overlap_s: int) -> None:
    minimum = MIN_OVERLAP.get(purpose)
    if minimum is not None and overlap_s < minimum:
        raise MeshctlError(
            f"--overlap for {purpose} must be at least {MIN_OVERLAP_LABEL.get(purpose, format_duration(minimum))} "
            f"({minimum}s), got {overlap_s}s",
            code="KEY202",
            hint=(
                "host-policy and password-ticket require >= 7d; "
                "target-authority requires >= 30d"
            ),
            exit_code=2,
        )


def _rotate_instance_master(
    secrets_dir: Path,
    *,
    now: datetime,
    apply: bool,
    promote: bool,
    uid: int | None,
    gid: int | None,
) -> dict[str, Any]:
    live = secrets_dir / "master.key"
    if not live.exists():
        raise MeshctlError(f"{live} does not exist; run meshctl bootstrap --apply first", code="KEY210")
    old_raw = read_master_key(live)
    new_path = secrets_dir / "master.key.new"
    staged_raw: bytes | None = None
    if new_path.exists():
        try:
            candidate = read_master_key(new_path)
            if len(candidate) == MASTER_KEY_BYTES:
                staged_raw = candidate
        except MeshctlError:
            staged_raw = None
    # With --promote, reuse an already staged master.key.new so promote swaps exactly what was staged.
    new_raw = staged_raw if (apply and promote and staged_raw is not None) else os.urandom(MASTER_KEY_BYTES)
    result: dict[str, Any] = {
        "purpose": "instance-master",
        "performed": False,
        "old_fingerprint": "sha256:" + sha256_hex(old_raw),
        "new_fingerprint": "sha256:" + sha256_hex(new_raw),
        "new_key_file": new_path.as_posix(),
        "promoted": False,
    }
    if apply:
        atomic_write_text(new_path, b64u_encode(new_raw) + "\n", mode=0o400, uid=uid, gid=gid)
        result["files_written"] = [new_path.as_posix()]
    if apply and promote:
        retired = secrets_dir / f"master.key.retired-{now.strftime('%Y%m%dT%H%M%SZ')}"
        os.replace(live, retired)
        os.replace(new_path, live)
        try_chmod(retired, 0o400)
        try_chmod(live, 0o400)
        result["promoted"] = True
        result["retired_copy"] = retired.as_posix()
    plan = {
        "format_version": 1,
        "purpose": "instance-master",
        "created_at": isoformat_z(now),
        "new_fingerprint": result["new_fingerprint"],
        "old_fingerprint": result["old_fingerprint"],
        "status": "awaiting_control_plane_integration",
        "required_steps": [
            "Stop mutations or run during maintenance; confirm control-plane integration for master-key epoch rotation is deployed",
            "In one control-plane transaction: increment settings.master_key_epoch, mark all issued bootstrap_bundles superseded and erase old-epoch sealed blobs (erased_at set, bundle_ciphertext=NULL, bundle_nonce=NULL, membership_key_enc=NULL), retire egress credentials and bump subscription_rev",
            "Swap master.key atomically (already staged at master.key.new; use --promote to swap files only after the DB step is reachable)",
            "Bump subscription_rev/restart control-plane; egress re-authenticates with the new epoch; devices refresh subscriptions",
        ],
        "reference_sql": [
            "BEGIN IMMEDIATE;",
            "UPDATE settings SET value = CAST(json_extract(value, '$') + 1 AS TEXT), updated_at = strftime('%s','now') WHERE key = 'master_key_epoch';",
            "UPDATE bootstrap_bundles SET status='superseded', erased_at=strftime('%Y-%m-%dT%H:%M:%SZ','now'), bundle_ciphertext=NULL, bundle_nonce=NULL, membership_key_enc=NULL WHERE erased_at IS NULL;",
            "COMMIT;",
        ],
        "references": ["docs/design/02 搂5.5", "docs/design/10 搂5.3", "docs/design/10 搂5.2"],
        "honesty_note": "File rotation is complete only with the control-plane DB epoch/erase transaction; this host helper does not modify control.db for ordinary key rotation.",
    }
    plan_path = _write_plan(secrets_dir, "instance-master", plan, uid=uid, gid=gid) if apply else None
    result["plan_path"] = plan_path.as_posix() if plan_path else None
    result["plan"] = plan
    return result


def _rotate_signing_key(
    purpose: str,
    *,
    key_dir: Path,
    secrets_dir: Path,
    overlap_s: int,
    now: datetime,
    apply: bool,
    uid: int | None,
    gid: int | None,
    manifest_file_base: Path | None = None,
    file_prefix_in_manifest: str | None = None,
) -> dict[str, Any]:
    manifest = load_manifest(secrets_dir)
    active = _active_entries(manifest, purpose)
    if len(active) > 1:
        raise MeshctlError(
            f"multiple active manifest entries for {purpose}; resolve keys-manifest.json before rotating",
            code="KEY211",
        )
    old = active[0] if active else None
    if old is None:
        # adopt an existing single file as active
        candidates = sorted(
            p for p in key_dir.glob(f"{purpose}-*.key") if p.name.count("-") >= 1
        ) if key_dir.is_dir() else []
        if len(candidates) == 1:
            seed = read_ed25519_seed(candidates[0])
            pub = public_from_seed(seed)
            old = {
                "kid": candidates[0].name[: -len(".key")],
                "purpose": purpose,
                "public_key": b64u_encode(pub),
                "fingerprint": key_fingerprint(pub),
                "status": "active",
                "file": candidates[0].as_posix(),
            }
        elif len(candidates) > 1:
            raise MeshctlError(
                f"cannot determine the active {purpose} key: {len(candidates)} key files and no manifest",
                code="KEY211",
                hint="restore keys-manifest.json or remove stale retired key files after confirming status",
            )

    kid = new_kid(purpose)
    key_path = key_dir / f"{kid}.key"
    overlap_until = isoformat_z(now + timedelta(seconds=overlap_s))
    new_status = "next" if purpose == "target-authority" else "active"
    old_retiring_status = "retiring" if old and purpose in ("host-policy", "password-ticket", "audit-archive", "backup-signing") else None

    result: dict[str, Any] = {
        "purpose": purpose,
        "new_kid": kid,
        "overlap_seconds": overlap_s,
        "overlap_until": overlap_until,
        "performed": False,
    }
    if apply:
        seed = generate_ed25519_key_file(key_path, mode=0o400, uid=uid, gid=gid)
        pub_raw = public_from_seed(seed)
        new_entry = {
            "kid": kid,
            "purpose": purpose,
            "public_key": b64u_encode(pub_raw),
            "fingerprint": key_fingerprint(pub_raw),
            "file": key_path.as_posix(),
            "status": new_status,
            "not_before": isoformat_z(now),
            "not_after": isoformat_z(now + timedelta(days=730 if purpose == "target-authority" else 365)),
            "created_at": isoformat_z(now),
            "overlap_until": overlap_until if new_status == "active" else None,
        }
        if purpose == "backup-signing":
            new_entry["host_side"] = True
        new_entry = {k: v for k, v in new_entry.items() if v is not None}
        entries = [new_entry]
        if old:
            old_entry_written = {
                k: v for k, v in old.items() if k not in ("meta",)
            }
            if old_retiring_status:
                old_entry_written["status"] = old_retiring_status
                old_entry_written["retiring_since"] = isoformat_z(now)
                old_entry_written["overlap_until"] = overlap_until
            entries.append(old_entry_written)
        upsert_manifest(secrets_dir, entries, uid=uid, gid=gid)
        result["files_written"] = [key_path.as_posix()]
        result["public_key"] = new_entry["public_key"]
        result["fingerprint"] = new_entry["fingerprint"]
        result["performed"] = True
        if old:
            result["old_kid"] = old["kid"]
            result["old_status"] = old_retiring_status or "active"

    plan = _rotation_plan(purpose, kid, old, new_status, overlap_until, key_path, overlap_s, now)
    plan_path = _write_plan(secrets_dir, purpose, plan, uid=uid, gid=gid) if apply else None
    result["plan_path"] = plan_path.as_posix() if plan_path else None
    result["plan"] = plan
    return result


def _rotation_plan(
    purpose: str,
    kid: str,
    old: dict[str, Any] | None,
    new_status: str,
    overlap_until: str,
    key_path: Path,
    overlap_s: int,
    now: datetime,
) -> dict[str, Any]:
    old_kid = old["kid"] if old else None
    plan: dict[str, Any] = {
        "format_version": 1,
        "purpose": purpose,
        "created_at": isoformat_z(now),
        "new_kid": kid,
        "old_kid": old_kid,
        "new_key_file": key_path.as_posix(),
        "overlap": format_duration(overlap_s),
        "overlap_until": overlap_until,
        "status": "awaiting_control_plane_integration",
        "honesty_note": "Key file and file manifest are updated. Control-plane signing_keys rows / announcements are owned by the control-plane workstream and are NOT modified by this helper.",
    }
    if purpose == "host-policy":
        plan["overlap_until_basis"] = (
            "computed from file rotation time; control-plane pending_announced_at + 7d and "
            "retiring_since + 7d are authoritative"
        )
        plan["required_steps"] = [
            "Add the new public key as pending via control-plane signing_keys (host_policy) and announce it in host-policy/inventory/bundle key arrays for at least 7 days (>=2 host poll intervals); pending keys never sign",
            "Only after the 7-day pre-announcement, activate: new key active, old key retiring; every host-policy response must be multi-signed by the active key and every retiring key during the >=7-day overlap",
            "Hosts verify under persisted pre-existing pins and persist new bindings atomically to policy-keys.json",
            f"After retiring_since + 7d (file-plan reference {overlap_until}; actual activation/retiring_since in control DB is authoritative), mark the old key retired in the control DB and have the operator destroy old private key {old_kid}.key from the read-only secrets/signing root",
        ]
        plan["public_key_object"] = {"kid": kid, "purpose": "host-policy", "public_key": None}
    elif purpose == "password-ticket":
        plan["overlap_until_basis"] = (
            "computed from file rotation time; control-plane pending_announced_at + 7d and "
            "retiring_since + 7d are authoritative"
        )
        plan["required_steps"] = [
            "Add the new public key as pending via control-plane signing_keys (password_ticket) and announce it in host-policy/inventory/bundle key arrays for at least 7 days (>=2 host poll intervals); pending keys never sign",
            "Only after the 7-day pre-announcement, activate: new key active, old key retiring; tickets and host-policy responses must carry the active key and every retiring password_ticket key during the >=7-day overlap",
            "Hosts persist new ticket key pins from verified host-policy responses",
            f"After retiring_since + 7d (file-plan reference {overlap_until}; actual activation/retiring_since in control DB is authoritative), mark the old key retired in the control DB and have the operator destroy old private key {old_kid}.key from the read-only secrets/signing root",
        ]
        plan["public_key_object"] = {"kid": kid, "purpose": "password-ticket", "public_key": None}
    elif purpose == "target-authority":
        plan["overlap_until_basis"] = (
            "computed from file rotation time; control-plane promotion time and the >=30-day "
            "retiring overlap are authoritative"
        )
        plan["required_steps"] = [
            "Insert new authority key in control-plane signing_keys as 'next' and announce it in signed inventory/bundles (not yet a signer)",
            "Promote: new key active, old key retiring; inventory envelopes MUST be dual/multi-signed by active + every retiring authority key for >=30 days",
            "Reissue ALL active target certificates under the new authority (higher revision, fresh certificate_id, old rows revoked); the control plane refuses retiring -> verify_only until retiring_since + 30d and no active certificate references the old kid",
            "Move old key to verify_only only after the >=30d overlap and all active certificates are reissued; retiring cannot jump directly to retired",
            "Move verify_only to retired only after every certificate it signed (including revoked rows) has expired (<=180 days), then delete old private key",
            "Clients accept unseen successor only when introduced by a payload verified under a pre-existing eligible signer",
        ]
        plan["public_key_object"] = {"kid": kid, "purpose": "target-authority", "public_key": None, "status": "next"}
    elif purpose == "audit-archive":
        plan["required_steps"] = [
            "Insert new audit_archive public key in control-plane signing_keys; keep old public keys while archives signed under them remain in retention",
            "Control-plane reaper signs new audit archive manifests with the active key (read-only signing/audit-archive-<kid>.key)",
            f"After {overlap_until} and retention of old archives, retire old key and remove {old_kid}.key",
        ]
    elif purpose == "backup-signing":
        plan["required_steps"] = [
            "Pin the new backup-signing public key offline (backup-recipient/config) before it is used",
            "New detached backup manifests use the new kid; keep old public keys pinned offline for existing archives",
            f"After {overlap_until}, remove old private key {old_kid}.key from the host backup key directory",
        ]
    return plan


def key_object_json(secrets_dir: Path, kid: str) -> dict[str, Any]:
    """Return the public key object for a tracked signing key (for host-agent initial pins)."""
    manifest = load_manifest(secrets_dir)
    for key in manifest.get("keys", []):
        if key.get("kid") == kid:
            return key_object(
                KeyRecord(
                    kid=key["kid"],
                    purpose=key["purpose"],
                    public_key=key["public_key"],
                    fingerprint=key.get("fingerprint", ""),
                    path=key.get("file", ""),
                    status=key.get("status", "active"),
                    not_before=key.get("not_before"),
                    not_after=key.get("not_after"),
                )
            )
    raise MeshctlError(f"kid {kid} not found in manifest", code="KEY212")
