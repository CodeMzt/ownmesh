"""RFC 8785 style canonical JSON (integer-only profile) and strict parsing.

The guards profile follows ``04-security-trust-model.md`` 3.3: UTF-8, sorted keys, no
insignificant whitespace, no duplicate keys, integers only, no NaN/Infinity. Keys are
ordered by UTF-16 code units exactly as RFC 8785 requires for JCS. Since guard policies
and recovery grants contain no floating point values, non-integer numbers are rejected
instead of being coerced through ECMAScript number formatting.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

MAX_SAFE_INTEGER = 2**53 - 1
MIN_SAFE_INTEGER = -(2**53 - 1)

_SHORT_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


class CanonicalJsonError(ValueError):
    """Input cannot be represented in the strict guard canonical JSON profile."""

    def __init__(self, message: str, *, code: str = "canonical_json_invalid") -> None:
        super().__init__(message)
        self.code = code


class DuplicateKeyError(CanonicalJsonError):
    """A JSON object contains the same key twice."""

    def __init__(self, key: str) -> None:
        super().__init__(f"duplicate JSON object key: {key!r}", code="duplicate_key")
        self.key = key


def _encode_string(value: str) -> str:
    out: list[str] = ['"']
    for ch in value:
        esc = _SHORT_ESCAPES.get(ch)
        if esc is not None:
            out.append(esc)
            continue
        code = ord(ch)
        if code < 0x20:
            out.append(f"\\u{code:04x}")
        elif 0xD800 <= code <= 0xDFFF:
            raise CanonicalJsonError("lone UTF-16 surrogate is not valid Unicode")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _encode_int(value: int) -> str:
    if value > MAX_SAFE_INTEGER or value < MIN_SAFE_INTEGER:
        raise CanonicalJsonError("integer outside the IEEE-754 exact range is not allowed")
    return str(value)


def _utf16_sort_key(text: str) -> bytes:
    try:
        return text.encode("utf-16-be")
    except UnicodeEncodeError as exc:  # pragma: no cover - defensive
        raise CanonicalJsonError("string is not valid Unicode") from exc


def canonical_json(value: Any) -> str:
    """Serialize *value* to the guard canonical JSON form.

    Supported types: dict (str keys), list, str, int, bool, None. Floats and non-string
    object keys are rejected; booleans are intentionally checked before integers because
    ``bool`` is a subclass of ``int`` in Python.
    """

    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return _encode_int(value)
    if isinstance(value, float):
        raise CanonicalJsonError("floating point numbers are not allowed in canonical JSON")
    if isinstance(value, str):
        result = _encode_string(value)
        # Guarantee the result is encodable as UTF-8 (no lone surrogates survived).
        try:
            result.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise CanonicalJsonError("string is not valid UTF-8") from exc
        return result
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json(item) for item in value) + "]"
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise CanonicalJsonError("object keys must be strings")
        keys = sorted(value.keys(), key=_utf16_sort_key)
        return "{" + ",".join(_encode_string(k) + ":" + canonical_json(value[k]) for k in keys) + "}"
    raise CanonicalJsonError(f"unsupported type for canonical JSON: {type(value).__name__}")


def canonical_bytes(value: Any) -> bytes:
    """Return UTF-8 encoded canonical JSON bytes."""

    return canonical_json(value).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fingerprint(value: Any) -> str:
    """SHA-256 hex digest of the canonical JSON of *value*."""

    return sha256_hex(canonical_bytes(value))


def key_id(public_key: bytes) -> str:
    """Derived key identifier for an Ed25519 public key: SHA-256(pubkey)[:16] hex."""

    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != 32:
        raise CanonicalJsonError("Ed25519 public key must be 32 raw bytes")
    return hashlib.sha256(bytes(public_key)).hexdigest()[:16]


def _reject_float(token: str) -> Any:
    raise CanonicalJsonError("floating point numbers are not allowed in signed/canonical JSON")


def _reject_constant(token: str) -> Any:
    raise CanonicalJsonError(f"non-finite number is not allowed: {token}")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateKeyError(key)
        result[key] = value
    return result


def loads_strict(text: str) -> Any:
    """Parse JSON rejecting duplicate object keys, floats and NaN/Infinity."""

    if not isinstance(text, str):
        raise CanonicalJsonError("JSON input must be text")
    try:
        return json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except DuplicateKeyError:
        raise
    except CanonicalJsonError:
        raise
    except json.JSONDecodeError as exc:
        raise CanonicalJsonError(f"invalid JSON: {exc.msg} at line {exc.lineno} column {exc.colno}") from exc
    except (TypeError, ValueError) as exc:
        raise CanonicalJsonError("invalid JSON input") from exc
