"""Minimal RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30 s step) with replay tracking."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import struct

DIGITS = 6
PERIOD_S = 30
WINDOW_STEPS = 1


def decode_totp_seed(text: str) -> bytes:
    """Decode a Base32 TOTP seed (whitespace and '=' padding tolerated)."""

    cleaned = re.sub(r"[\s=]", "", text).upper()
    if not cleaned or not re.fullmatch(r"[A-Z2-7]+", cleaned):
        raise ValueError("admin.totp must contain a Base32 seed")
    try:
        raw = base64.b32decode(cleaned + "=" * (-len(cleaned) % 8))
    except (binascii.Error, ValueError) as exc:
        raise ValueError("admin.totp is not valid Base32") from exc
    if len(raw) < 10:
        raise ValueError("admin.totp seed is too short")
    return raw


def encode_totp_seed(raw: bytes) -> str:
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def totp_code(seed: bytes, step: int, *, digits: int = DIGITS) -> str:
    counter = int(step).to_bytes(8, "big")
    digest = hmac.new(seed, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return f"{code_int:0{digits}d}"


def current_step(now: float) -> int:
    return int(now // PERIOD_S)


def verify_totp_code(seed: bytes, code: str, *, now: float, last_step: int | None) -> int | None:
    """Validate ``code`` within ±1 step and strictly after ``last_step``.

    Returns the accepted step (to be persisted as ``totp_last_step``) or None.
    """

    if not isinstance(code, str) or not re.fullmatch(r"\d{6}", code):
        return None
    step_now = current_step(now)
    for step in range(step_now - WINDOW_STEPS, step_now + WINDOW_STEPS + 1):
        if step < 0:
            continue
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(totp_code(seed, step), code):
            return step
    return None


def generate_totp_seed(nbytes: int = 20) -> bytes:
    import os

    return os.urandom(nbytes)
