"""Shared fixtures for guards unit tests.

Test keys are generated at test time with the OS CSPRNG; no production key material is
stored in the repository. Unit tests never call real nft/WFP or modify host firewalls.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ownmesh_guards.config import validate_policy_dict
from ownmesh_guards.grants import (
    GRANT_PAYLOAD_FIELDS,
    public_key_hex,
    sign_grant_payload,
)
from ownmesh_guards.models import GuardPolicy

REPO_ROOT = Path(__file__).resolve().parents[3]
CONTRACTS_DIR = REPO_ROOT / "contracts" / "config"

NOW = datetime(2026, 6, 1, 0, 1, 0, tzinfo=UTC)
ISSUED = "2026-06-01T00:00:00Z"
EXPIRES = "2026-06-01T00:02:00Z"
NONCE = "00112233445566778899aabbccddeeff"
LINUX_SUBJECT = 1000
WINDOWS_SUBJECT = r"C:\Program Files\OwnMesh\client.exe"
WINDOWS_GUID = "01234567-89ab-cdef-0123-456789abcdef"


@pytest.fixture(scope="session")
def recovery_private() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture(scope="session")
def other_private() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture(scope="session")
def recovery_pub_hex(recovery_private: Ed25519PrivateKey) -> str:
    return public_key_hex(recovery_private)


def base_policy_dict(platform: str, recovery_key: str) -> dict[str, Any]:
    if platform == "linux":
        return {
            "version": 1,
            "platform": "linux",
            "device": "workstation-1",
            "subjects": [LINUX_SUBJECT],
            "interfaces": ["ownmesh0", "tun0"],
            "allow_loopback": True,
            "rescue": {"subject": LINUX_SUBJECT, "ip": "100.64.0.10", "port": 22},
            "recovery_key": recovery_key,
            "mode": "block-except-allowed",
        }
    return {
        "version": 1,
        "platform": "windows",
        "device": "workstation-1",
        "subjects": [WINDOWS_SUBJECT],
        "interfaces": [WINDOWS_GUID],
        "allow_loopback": True,
        "rescue": {"subject": WINDOWS_SUBJECT, "ip": "100.64.0.10", "port": 443},
        "recovery_key": recovery_key,
        "mode": "block-except-allowed",
    }


@pytest.fixture
def policy_factory(recovery_pub_hex: str) -> Callable[..., GuardPolicy]:
    def make(platform: str = "linux", **overrides: Any) -> GuardPolicy:
        data = base_policy_dict(platform, recovery_pub_hex)
        for key, value in overrides.items():
            if key == "rescue" and isinstance(value, dict):
                data["rescue"] = {**data["rescue"], **value}
            else:
                data[key] = value
        return validate_policy_dict(data)

    return make


@pytest.fixture
def linux_policy(policy_factory: Callable[..., GuardPolicy]) -> GuardPolicy:
    return policy_factory("linux")


@pytest.fixture
def windows_policy(policy_factory: Callable[..., GuardPolicy]) -> GuardPolicy:
    return policy_factory("windows")


@pytest.fixture
def now() -> datetime:
    return NOW


@pytest.fixture
def payload_factory() -> Callable[..., dict[str, Any]]:
    def make(policy: GuardPolicy, **overrides: Any) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "version": 1,
            "platform": policy.platform,
            "device": policy.device,
            "policy_sha256": policy.fingerprint,
            "subject": policy.rescue.subject,
            "ip": policy.rescue.ip,
            "port": policy.rescue.port,
            "issued_at": ISSUED,
            "expires_at": EXPIRES,
            "nonce": NONCE,
        }
        assert set(payload) == set(GRANT_PAYLOAD_FIELDS)
        payload.update(overrides)
        return payload

    return make


@pytest.fixture
def grant_factory(payload_factory: Callable[..., dict[str, Any]], recovery_private: Ed25519PrivateKey) -> Callable[..., dict[str, Any]]:
    def make(policy: GuardPolicy, *, key: Ed25519PrivateKey | None = None, signed: bool = True, **overrides: Any) -> dict[str, Any]:
        payload = payload_factory(policy, **overrides)
        grant = dict(payload)
        if signed:
            grant["signature"] = sign_grant_payload(key or recovery_private, payload)
        return grant

    return make


@pytest.fixture
def write_json(tmp_path: Path) -> Callable[..., Path]:
    def write(obj: Any, name: str = "policy.json") -> Path:
        path = tmp_path / name
        path.write_text(json.dumps(obj, indent=2), encoding="utf-8")
        return path

    return write


def clone(obj: Any) -> Any:
    return copy.deepcopy(obj)
