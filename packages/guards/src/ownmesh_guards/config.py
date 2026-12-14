"""Guard policy loading, JSON Schema validation and semantic validation.

The bundled JSON Schema is a byte-identical copy of
``contracts/config/guard-policy.schema.json`` (a unit test asserts equality while the
repository checkout is available). Semantic rules that JSON Schema cannot express are
enforced here: rescue subject membership, unicast rescue literal, platform-specific
subject/interface/path rules, reparse-point/ADS path rejection, and policy fingerprint.
"""

from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from .canonical import CanonicalJsonError, DuplicateKeyError, fingerprint, key_id, loads_strict
from .errors import (
    POLICY_DUPLICATE_KEY,
    POLICY_INVALID,
    POLICY_IO_ERROR,
    POLICY_UNKNOWN_KEY,
    GuardError,
)
from .models import GuardPolicy, RescueEndpoint

SCHEMA_PATH = Path(__file__).with_name("schemas") / "guard-policy.schema.json"
REPO_SCHEMA_PATH = Path(__file__).resolve().parents[4] / "contracts" / "config" / "guard-policy.schema.json"

ALLOWED_RESCUE_PORTS = frozenset({22, 443, 63333})
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_LINUX_IFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
_WIN_GUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_WIN_FORBIDDEN_CHARS = set('<>:"|?*') | {chr(c) for c in range(0x20)}
_WIN_RESERVED_NAMES = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} | {
    f"{prefix}{i}" for prefix in ("COM", "LPT") for i in range(1, 10)
}

# Exact key sets mirror the contract schema; used for clearer unknown/missing key codes.
_POLICY_KEYS = {"version", "platform", "device", "subjects", "interfaces", "allow_loopback", "rescue", "recovery_key", "mode"}
_RESCUE_KEYS = {"subject", "ip", "port"}


@lru_cache(maxsize=1)
def _validator() -> Draft202012Validator:
    schema = loads_strict(SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def _invalid(message: str, *, code: str = POLICY_INVALID, hint: str = "") -> GuardError:
    return GuardError(code, message, hint=hint)


def _path_string(parts: Any) -> str:
    out = ""
    for part in parts:
        if isinstance(part, int):
            out += f"[{part}]"
        else:
            out += ("." if out else "") + str(part)
    return out or "<root>"


def validate_windows_executable_path(value: object) -> list[str]:
    """Validate a Windows executable path syntactically (no host filesystem access).

    Rejects forward slashes, NTFS alternate data streams (extra ``:``), wildcard and
    device characters, ``.``/``..`` segments, trailing dots/spaces (which Win32 strips,
    permitting aliasing), reserved device names, and empty segments. Reparse points and
    administrator ownership are host properties verified by the install-time preflight
    (which requires Windows and administrator rights), not by this syntax check.
    """

    if not isinstance(value, str):
        return ["must be a string"]
    errors: list[str] = []
    if len(value) < 3 or len(value) > 260:
        return ["length must be between 3 and 260 characters"]
    if "/" in value:
        errors.append("forward slashes are not allowed")
    is_unc = value.startswith("\\\\")
    if is_unc:
        remainder = value[2:]
        if ":" in value:
            errors.append("colon (alternate data stream) is not allowed in UNC paths")
        if len(remainder) >= 2 and remainder[0] == "\\":
            errors.append("empty UNC server segment")
    else:
        if not re.match(r"^[A-Za-z]:\\", value):
            return ["must be an absolute drive (C:\\...) or UNC (\\\\server\\share\\...) path"]
        if value.count(":") != 1:
            errors.append("colon (alternate data stream) is not allowed after the drive letter")
        remainder = value[3:]
        if not remainder:
            errors.append("path must name an executable file below the drive root")
    # The drive colon (C:\) is the only permitted colon; everything after the drive or
    # UNC prefix is checked for forbidden characters (including ADS colons).
    if any(ch in _WIN_FORBIDDEN_CHARS for ch in value[2:]):
        errors.append("path contains a forbidden Windows path character")
    if value.endswith(("\\", ".", " ")):
        errors.append("path must not end with a backslash, dot or space")
    raw_segments = remainder.split("\\")
    segments: list[str] = []
    for seg in raw_segments:
        if seg == "":
            errors.append("empty path segment")
            continue
        if seg in (".", ".."):
            errors.append("relative path segments (. or ..) are not allowed")
            continue
        if seg.endswith(".") or seg.endswith(" "):
            errors.append("path segments must not end with a dot or space")
            continue
        base = seg.split(".", 1)[0].upper()
        if base in _WIN_RESERVED_NAMES:
            errors.append("reserved Windows device names are not allowed")
            continue
        segments.append(seg)
    if is_unc:
        # \\server\share\path\to\file.exe -> at least server, share and the executable.
        if len(segments) < 3:
            errors.append("UNC path must include server, share and executable file")
    elif len(segments) < 1:
        errors.append("path must include an executable file name")
    return errors


def _validate_rescue_ip(value: object) -> str | None:
    if not isinstance(value, str) or not value or "%" in value:
        return "rescue.ip must be a plain IP literal without a zone identifier"
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError:
        return "rescue.ip must be an IP literal"
    if parsed.is_unspecified or parsed.is_multicast or parsed.is_loopback or parsed.is_reserved:
        return "rescue.ip must be a unicast literal (not unspecified, multicast, loopback or reserved)"
    if str(parsed) != value:
        return "rescue.ip must use its canonical literal form"
    return None


def _schema_errors(policy: Any) -> list[tuple[str, str]]:
    errors: list[tuple[str, str]] = []
    for err in sorted(_validator().iter_errors(policy), key=lambda e: (_path_string(e.absolute_path), e.message)):
        errors.append((_path_string(err.absolute_path), err.message))
    return errors


def validate_policy_dict(obj: Any) -> GuardPolicy:
    """Validate a parsed policy object and return :class:`GuardPolicy`."""

    if not isinstance(obj, dict):
        raise _invalid("policy must be a JSON object")
    for key in obj:
        if key not in _POLICY_KEYS:
            raise _invalid(f"unknown policy key: {key}", code=POLICY_UNKNOWN_KEY)
    missing = sorted(_POLICY_KEYS - set(obj))
    if missing:
        raise _invalid(f"missing policy key(s): {', '.join(missing)}")
    rescue = obj.get("rescue")
    if isinstance(rescue, dict):
        for key in rescue:
            if key not in _RESCUE_KEYS:
                raise _invalid(f"unknown policy key: rescue.{key}", code=POLICY_UNKNOWN_KEY)

    schema_errors = _schema_errors(obj)
    if schema_errors:
        path, message = schema_errors[0]
        raise _invalid(f"{path}: {message}")
    if not isinstance(obj.get("rescue"), dict):  # pragma: no cover - schema enforces object
        raise _invalid("rescue must be an object")

    platform = obj["platform"]
    subjects = obj["subjects"]
    interfaces = obj["interfaces"]
    rescue = obj["rescue"]

    if rescue["subject"] not in subjects:
        raise _invalid("rescue.subject must be included in subjects")

    ip_error = _validate_rescue_ip(rescue["ip"])
    if ip_error:
        raise _invalid(ip_error)

    if platform == "linux":
        for subject in subjects:
            if isinstance(subject, bool) or not isinstance(subject, int) or subject < 1:
                raise _invalid("linux subjects must be non-zero UID/GID integers")
            if subject > 4294967294:
                raise _invalid("linux subject UID is out of range")
        if isinstance(rescue["subject"], bool) or not isinstance(rescue["subject"], int):
            raise _invalid("linux rescue.subject must be a UID integer")
        for iface in interfaces:
            if not isinstance(iface, str) or not _LINUX_IFACE_RE.fullmatch(iface) or iface in (".", ".."):
                raise _invalid(f"invalid linux interface name: {iface!r}")
    elif platform == "windows":
        for subject in subjects:
            if not isinstance(subject, str):
                raise _invalid("windows subjects must be absolute executable paths")
            path_errors = validate_windows_executable_path(subject)
            if path_errors:
                raise _invalid(f"invalid windows subject path {subject!r}: {path_errors[0]}")
        path_errors = validate_windows_executable_path(rescue["subject"])
        if path_errors:
            raise _invalid(f"invalid windows rescue.subject path: {path_errors[0]}")
        for iface in interfaces:
            if not isinstance(iface, str) or not _WIN_GUID_RE.fullmatch(iface):
                raise _invalid(f"windows interfaces must be lowercase adapter GUIDs without braces: {iface!r}")
    else:  # pragma: no cover - schema enum
        raise _invalid(f"unsupported platform: {platform!r}")

    recovery_key_hex = obj["recovery_key"]
    if not isinstance(recovery_key_hex, str) or not _HEX64_RE.fullmatch(recovery_key_hex):
        raise _invalid("recovery_key must be exactly 64 lowercase hex characters (32 bytes)")
    recovery_key = bytes.fromhex(recovery_key_hex)

    try:
        policy_fingerprint = fingerprint(obj)
    except CanonicalJsonError as exc:  # pragma: no cover - schema restricts values
        raise _invalid(str(exc)) from exc

    rescue_endpoint = RescueEndpoint(subject=rescue["subject"], ip=rescue["ip"], port=int(rescue["port"]))
    return GuardPolicy(
        version=int(obj["version"]),
        platform=platform,
        device=obj["device"],
        subjects=tuple(subjects),
        interfaces=tuple(interfaces),
        allow_loopback=bool(obj["allow_loopback"]),
        rescue=rescue_endpoint,
        recovery_key=recovery_key,
        mode=obj["mode"],
        fingerprint=policy_fingerprint,
        key_id=key_id(recovery_key),
        raw=obj,
    )


def parse_policy_text(text: str) -> GuardPolicy:
    """Parse policy JSON text strictly and validate it."""

    try:
        obj = loads_strict(text)
    except DuplicateKeyError as exc:
        raise _invalid(f"duplicate policy key: {exc.key}", code=POLICY_DUPLICATE_KEY) from exc
    except CanonicalJsonError as exc:
        raise _invalid(f"policy is not valid strict JSON: {exc}") from exc
    return validate_policy_dict(obj)


def load_policy(path: str | Path) -> GuardPolicy:
    """Load and validate a guard policy file."""

    policy_path = Path(path)
    try:
        raw = policy_path.read_bytes()
    except OSError as exc:
        raise GuardError(POLICY_IO_ERROR, f"cannot read policy file: {exc.strerror or exc}") from exc
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _invalid("policy file is not valid UTF-8") from exc
    return parse_policy_text(text)
