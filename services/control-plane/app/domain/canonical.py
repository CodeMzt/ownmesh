"""RFC 8785-style canonical JSON used by every OwnMesh signed document.

Only JSON types that survive the OwnMesh profile are accepted: integers within
the IEEE-754 safe range, strings, booleans, null, arrays, and objects with
string keys. Floating point numbers are rejected outright (no NaN/Infinity, no
precision guesses). Keys sort by Unicode code point, escaping is minimal UTF-8.
"""

from __future__ import annotations

import json
from typing import Any

MAX_SAFE_INTEGER = 9007199254740991
MIN_SAFE_INTEGER = -9007199254740991


class CanonicalJSONError(ValueError):
    """Input is not representable in OwnMesh canonical JSON."""


def _validate(value: Any, path: str = "$") -> Any:
    if value is None or isinstance(value, bool) or isinstance(value, str):
        if isinstance(value, str):
            try:
                value.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise CanonicalJSONError(f"{path}: invalid Unicode string") from exc
        return value
    if isinstance(value, int):
        if not MIN_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER:
            raise CanonicalJSONError(f"{path}: integer outside safe range")
        return value
    if isinstance(value, float):
        raise CanonicalJSONError(f"{path}: floating-point values are forbidden in signed canonical JSON")
    if isinstance(value, (list, tuple)):
        return [_validate(item, f"{path}[{idx}]") for idx, item in enumerate(value)]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalJSONError(f"{path}: object keys must be strings")
            try:
                key.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise CanonicalJSONError(f"{path}: invalid Unicode object key") from exc
            out[key] = _validate(item, f"{path}.{key}")
        return out
    raise CanonicalJSONError(f"{path}: unsupported type {type(value).__name__}")


def canonical_json(value: Any) -> str:
    """Serialize ``value`` deterministically (UTF-8 text, no whitespace)."""

    normalized = _validate(value)
    return json.dumps(
        normalized,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def canonical_bytes(value: Any) -> bytes:
    return canonical_json(value).encode("utf-8")

