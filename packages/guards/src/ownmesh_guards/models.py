"""Validated guard policy data model."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

Subject = int | str

#: Conntrack mark namespace for recovery flows: 0x4f000000 | 24 bits from the grant nonce.
RECOVERY_MARK_PREFIX = 0x4F000000
RECOVERY_MARK_MASK = 0x00FFFFFF


def recovery_mark(nonce: str) -> int:
    """Deterministic, window-specific conntrack mark (used by nft recovery rules)."""

    if not isinstance(nonce, str) or len(nonce) != 32:
        raise ValueError("nonce must be 32 hex characters")
    return RECOVERY_MARK_PREFIX | (int(nonce[:6], 16) & RECOVERY_MARK_MASK)


@dataclass(frozen=True)
class RecoveryWindow:
    """One verified, active recovery grant window."""

    nonce: str
    subject: Subject
    ip: str
    port: int
    mark: int
    issued_at: datetime
    expires_at: datetime
    policy_sha256: str
    grant_sha256: str
    key_id: str
    platform: str = "linux"

    @property
    def endpoint(self) -> str:
        return f"[{self.ip}]:{self.port}" if ":" in self.ip else f"{self.ip}:{self.port}"

    @property
    def mark_hex(self) -> str:
        return f"0x{self.mark:08x}"

    @property
    def family(self) -> str:
        return "ipv4" if ipaddress.ip_address(self.ip).version == 4 else "ipv6"


@dataclass(frozen=True)
class RescueEndpoint:
    subject: Subject
    ip: str
    port: int

    @property
    def address(self) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
        return ipaddress.ip_address(self.ip)

    @property
    def family(self) -> str:
        return "ipv4" if self.address.version == 4 else "ipv6"

    @property
    def addresses_version(self) -> int:
        return self.address.version

    @property
    def display(self) -> str:
        if self.address.version == 6:
            return f"[{self.ip}]:{self.port}"
        return f"{self.ip}:{self.port}"


@dataclass(frozen=True)
class GuardPolicy:
    version: int
    platform: str
    device: str
    subjects: tuple[Subject, ...]
    interfaces: tuple[str, ...]
    allow_loopback: bool
    rescue: RescueEndpoint
    recovery_key: bytes
    mode: str
    fingerprint: str
    key_id: str
    raw: dict[str, Any] = field(repr=False, compare=False)

    @property
    def addresses_version(self) -> int:
        return self.rescue.addresses_version

    def public_summary(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "platform": self.platform,
            "device": self.device,
            "subjects": list(self.subjects),
            "interfaces": list(self.interfaces),
            "allow_loopback": self.allow_loopback,
            "rescue": {"subject": self.rescue.subject, "ip": self.rescue.ip, "port": self.rescue.port},
            "mode": self.mode,
            "recovery_key": self.recovery_key.hex(),
            "key_id": self.key_id,
            "policy_sha256": self.fingerprint,
        }
