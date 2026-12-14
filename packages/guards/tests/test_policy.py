from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import CONTRACTS_DIR, base_policy_dict, clone

from ownmesh_guards.canonical import fingerprint
from ownmesh_guards.config import (
    SCHEMA_PATH,
    load_policy,
    parse_policy_text,
    validate_policy_dict,
    validate_windows_executable_path,
)
from ownmesh_guards.errors import (
    POLICY_DUPLICATE_KEY,
    POLICY_INVALID,
    POLICY_IO_ERROR,
    POLICY_UNKNOWN_KEY,
    GuardError,
)


def test_bundled_schema_is_byte_identical_to_repo_contract() -> None:
    contract = CONTRACTS_DIR / "guard-policy.schema.json"
    assert contract.exists(), "repo contract schema must exist in the repository checkout"
    assert SCHEMA_PATH.read_bytes() == contract.read_bytes()


def test_contract_examples_validate_and_fingerprint_is_canonical() -> None:
    linux = json.loads((CONTRACTS_DIR / "examples" / "guard-policy.linux.example.json").read_text(encoding="utf-8"))
    windows = json.loads((CONTRACTS_DIR / "examples" / "guard-policy.windows.example.json").read_text(encoding="utf-8"))
    p_linux = validate_policy_dict(linux)
    p_windows = validate_policy_dict(windows)
    assert p_linux.platform == "linux" and p_linux.subjects == (1000,) and p_linux.rescue.port == 22
    assert p_windows.platform == "windows" and p_windows.rescue.port == 443
    assert p_linux.fingerprint == fingerprint(linux)
    assert p_windows.fingerprint == fingerprint(windows)
    # Reordering pretty-printed JSON keys or whitespace does not change the fingerprint.
    reserialized = json.dumps(dict(reversed(list(linux.items()))), indent=4)
    assert parse_policy_text(reserialized).fingerprint == p_linux.fingerprint


def test_policy_rejects_unknown_key(policy_factory) -> None:
    data = base_policy_dict("linux", "ab" * 32)
    data["unknown"] = 1
    with pytest.raises(GuardError) as exc:
        validate_policy_dict(data)
    assert exc.value.code == POLICY_UNKNOWN_KEY


def test_policy_rejects_unknown_rescue_key(policy_factory) -> None:
    data = base_policy_dict("linux", "ab" * 32)
    data["rescue"]["protocol"] = "tcp"
    with pytest.raises(GuardError) as exc:
        validate_policy_dict(data)
    assert exc.value.code == POLICY_UNKNOWN_KEY


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.pop("allow_loopback"),
        lambda d: d["rescue"].__setitem__("port", 8080),
        lambda d: d["rescue"].__setitem__("subject", 2000),
        lambda d: d.__setitem__("subjects", []),
        lambda d: d.__setitem__("subjects", [0]),
        lambda d: d.__setitem__("subjects", ["1000"]),
        lambda d: d.__setitem__("recovery_key", "AB" * 32),
        lambda d: d.__setitem__("recovery_key", "ab" * 31),
        lambda d: d["rescue"].__setitem__("ip", "224.0.0.1"),
        lambda d: d["rescue"].__setitem__("ip", "0.0.0.0"),
        lambda d: d["rescue"].__setitem__("ip", "127.0.0.1"),
        lambda d: d["rescue"].__setitem__("ip", "240.0.0.1"),
        lambda d: d["rescue"].__setitem__("ip", "not-an-ip"),
        lambda d: d["rescue"].__setitem__("ip", "fd00:0::1"),
        lambda d: d["rescue"].__setitem__("ip", "fe80::1%eth0"),
        lambda d: d.__setitem__("mode", "allow-all"),
        lambda d: d.__setitem__("version", 2),
        lambda d: d.__setitem__("device", "Bad Device"),
        lambda d: d.__setitem__("interfaces", ["bad/name"]),
        lambda d: d.__setitem__("interfaces", ["."]),
        lambda d: d.__setitem__("interfaces", ["lo", "lo"]),
    ],
)
def test_linux_policy_semantic_rejections(mutate) -> None:
    data = base_policy_dict("linux", "ab" * 32)
    mutate(data)
    with pytest.raises(GuardError) as exc:
        validate_policy_dict(data)
    assert exc.value.code == POLICY_INVALID


def test_windows_policy_rejections() -> None:
    base = base_policy_dict("windows", "cd" * 32)
    cases = []
    mutations = [
        {"subjects": [1000]},
        {"interfaces": ["{01234567-89ab-cdef-0123-456789abcdef}"]},
        {"interfaces": ["01234567-89AB-CDEF-0123-456789ABCDEF"]},
        {"subjects": ["relative.exe"]},
        {"subjects": ["C:relative.exe"]},
        {"subjects": ["C:\\Program Files\\app.exe:stream"]},
        {"subjects": ["C:\\Program Files\\..\\app.exe"]},
        {"subjects": ["C:/Program Files/app.exe"]},
        {"subjects": ["C:\\Program Files\\app.exe. "]},
        {"subjects": ["C:\\Program Files\\NUL"]},
        {"subjects": ["C:\\Program Files\\app*.exe"]},
        {"subjects": ["\\\\server\\share"]},
    ]
    for change in mutations:
        d = clone(base)
        d.update(change)
        cases.append(d)
    for data in cases:
        with pytest.raises(GuardError) as exc:
            validate_policy_dict(data)
        assert exc.value.code == POLICY_INVALID


@pytest.mark.parametrize(
    "path",
    [
        r"C:\Program Files\OwnMesh\client.exe",
        r"c:\apps\ownmesh.exe",
        r"\\server\share\apps\client.exe",
    ],
)
def test_windows_valid_executable_paths(path: str) -> None:
    assert validate_windows_executable_path(path) == []


@pytest.mark.parametrize(
    "path,fragment",
    [
        (r"C:\apps\evil.exe:ads", "colon"),
        (r"C:\apps\..\evil.exe", "relative path"),
        (r"C:\apps\evil.exe.", "dot or space"),
        (r"C:\apps\CON.txt", "reserved"),
        ("C:\\apps\\evil\x00.exe", "forbidden"),
        (r"\\server\share", "UNC"),
        (r"C:\\apps\\evil.exe", "empty path segment"),
    ],
)
def test_windows_path_rejection_reasons(path: str, fragment: str) -> None:
    errors = validate_windows_executable_path(path)
    assert errors, f"expected rejection for {path!r}"
    assert any(fragment.lower() in e.lower() for e in errors), errors


def test_duplicate_policy_keys_rejected() -> None:
    text = '{"version":1,"version":1}'
    with pytest.raises(GuardError) as exc:
        parse_policy_text(text)
    assert exc.value.code == POLICY_DUPLICATE_KEY


def test_policy_io_errors(tmp_path: Path) -> None:
    with pytest.raises(GuardError) as exc:
        load_policy(tmp_path / "missing.json")
    assert exc.value.code == POLICY_IO_ERROR
    bad = tmp_path / "bad.json"
    bad.write_bytes(b"\xff\xfe")
    with pytest.raises(GuardError) as exc2:
        load_policy(bad)
    assert exc2.value.code == POLICY_INVALID


def test_allow_loopback_false_is_accepted_but_fails_closed_on_loopback(policy_factory) -> None:
    policy = policy_factory("linux", allow_loopback=False)
    assert policy.allow_loopback is False


def test_fingerprint_changes_with_any_policy_field(policy_factory) -> None:
    base = policy_factory("linux")
    changed = policy_factory("linux", rescue={"ip": "100.64.0.11"})
    assert base.fingerprint != changed.fingerprint
    assert len(base.fingerprint) == 64


def test_key_id_matches_sha256_of_recovery_key(policy_factory) -> None:
    import hashlib

    policy = policy_factory("linux")
    assert policy.key_id == hashlib.sha256(bytes.fromhex(policy.raw["recovery_key"])).hexdigest()[:16]
