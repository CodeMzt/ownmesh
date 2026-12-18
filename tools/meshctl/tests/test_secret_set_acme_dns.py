"""Tests for `meshctl secret set acme-dns --stdin`."""

from __future__ import annotations

import base64
import hashlib
import json
import os

import pytest
from typer.testing import CliRunner

from meshctl import secret_set
from meshctl.cli import app
from meshctl.secret_set import ACME_DNS_KEYS

runner = CliRunner()
SECRET_VALUE = base64.b64encode(b"canary-tsig-secret-value-12345678").decode("ascii")
VALID = {
    "ACME_DNS_NAMESERVER": "127.0.0.1:53",
    "ACME_DNS_TSIG_KEY_NAME": "ownmesh-acme",
    "ACME_DNS_TSIG_KEY": SECRET_VALUE,
    "ACME_DNS_TSIG_ALGORITHM": "hmac-sha256",
}


def _stdin(values: dict[str, str]) -> str:
    return "".join(f"{key}={value}\n" for key, value in values.items())


def test_secret_set_acme_dns_writes_file_and_json_only_keys_sha256(tmp_path, monkeypatch):
    monkeypatch.setattr(secret_set, "_enforce_permissions", lambda: False)
    root = tmp_path / "state"
    root.mkdir()
    result = runner.invoke(
        app,
        ["secret", "set", "acme-dns", "--stdin", "--state-root", str(root), "--json"],
        input=_stdin(VALID),
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert set(payload) == {"keys", "sha256"}
    assert payload["keys"] == list(ACME_DNS_KEYS)
    target = root / "secrets" / "caddy" / "acme-dns.env"
    data = target.read_bytes()
    assert payload["sha256"] == hashlib.sha256(data).hexdigest()
    assert data == "".join(f"{key}={VALID[key]}\n" for key in ACME_DNS_KEYS).encode("ascii")
    assert SECRET_VALUE not in result.output
    assert VALID["ACME_DNS_NAMESERVER"] not in result.output
    if os.name != "nt":
        assert target.stat().st_mode & 0o777 == 0o400
        if os.geteuid() == 0:
            assert (target.stat().st_uid, target.stat().st_gid) == (20001, 20001)


@pytest.mark.parametrize(
    "mutate, line_name",
    [
        (lambda v: v.pop("ACME_DNS_TSIG_KEY"), "missing"),
        (lambda v: v.update({"EXTRA_KEY": "x"}), "unknown"),
        (lambda v: v.update({"ACME_DNS_NAMESERVER": "127.0.0.1"}), "nameserver"),
        (lambda v: v.update({"ACME_DNS_NAMESERVER": "127.0.0.1:99999"}), "nameserver"),
        (lambda v: v.update({"ACME_DNS_TSIG_KEY_NAME": "bad name"}), "key_name"),
        (lambda v: v.update({"ACME_DNS_TSIG_KEY": "not-base64!!!"}), "tsig_key"),
        (lambda v: v.update({"ACME_DNS_TSIG_ALGORITHM": "md5"}), "algorithm"),
        (lambda v: v.update({"ACME_DNS_TSIG_ALGORITHM": "supersecretvalue"}), "algorithm_secret"),
    ],
)
def test_secret_set_rejects_invalid_input_and_does_not_echo_values(tmp_path, mutate, line_name):
    root = tmp_path / "state"
    root.mkdir()
    target = root / "secrets" / "caddy" / "acme-dns.env"
    target.parent.mkdir(parents=True)
    old = b"# old placeholder\n"
    target.write_bytes(old)
    values = dict(VALID)
    mutate(values)
    result = runner.invoke(
        app,
        ["secret", "set", "acme-dns", "--stdin", "--state-root", str(root)],
        input=_stdin(values),
    )
    assert result.exit_code == 2, result.output
    assert target.read_bytes() == old
    assert SECRET_VALUE not in result.output
    assert "supersecretvalue" not in result.output


def test_secret_set_rejects_duplicate_malformed_and_missing_stdin(tmp_path):
    root = tmp_path / "state"
    root.mkdir()
    dup = _stdin(VALID) + "ACME_DNS_TSIG_KEY=" + SECRET_VALUE + "\n"
    for text in (dup, "ACME_DNS_NAMESERVER=127.0.0.1:53\nmalformed\n"):
        result = runner.invoke(
            app,
            ["secret", "set", "acme-dns", "--stdin", "--state-root", str(root)],
            input=text,
        )
        assert result.exit_code == 2
        assert "acme-dns.env" not in result.output
        assert not (root / "secrets" / "caddy" / "acme-dns.env").exists()
        assert SECRET_VALUE not in result.output
    no_stdin = runner.invoke(
        app,
        ["secret", "set", "acme-dns", "--state-root", str(root)],
        input=_stdin(VALID),
    )
    assert no_stdin.exit_code == 2
    unknown = runner.invoke(
        app,
        ["secret", "set", "other", "--stdin", "--state-root", str(root)],
        input=_stdin(VALID),
    )
    assert unknown.exit_code == 2
    assert SECRET_VALUE not in unknown.output


@pytest.mark.skipif(os.name == "nt", reason="symlink permissions are platform-specific")
def test_secret_set_rejects_symlink_target(tmp_path, monkeypatch):
    monkeypatch.setattr(secret_set, "_enforce_permissions", lambda: False)
    root = tmp_path / "state"
    target = root / "secrets" / "caddy" / "acme-dns.env"
    target.parent.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.write_text("keep\n", encoding="utf-8")
    target.symlink_to(outside)
    result = runner.invoke(
        app,
        ["secret", "set", "acme-dns", "--stdin", "--state-root", str(root)],
        input=_stdin(VALID),
    )
    assert result.exit_code == 2
    assert outside.read_text(encoding="utf-8") == "keep\n"
    assert SECRET_VALUE not in result.output


def test_secret_set_unknown_key_error_never_echoes_pasted_key_text(tmp_path):
    root = tmp_path / "state"
    root.mkdir()
    pasted_prefix = "AbCdEfGhIjKlMnOpQrSt"
    pasted_line = pasted_prefix + "==\n"
    malformed_bare = pasted_prefix + "\n"
    for text in (pasted_line, malformed_bare):
        result = runner.invoke(
            app,
            ["secret", "set", "acme-dns", "--stdin", "--state-root", str(root)],
            input=text,
        )
        assert result.exit_code == 2
        assert pasted_prefix not in result.output
        assert (
            "unknown key" in result.output
            or "malformed" in result.output
            or "expected NAME=VALUE" in result.output
        )


@pytest.mark.skipif(
    os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="requires non-root POSIX to exercise owner/mode enforcement",
)
def test_secret_set_fails_when_ownership_is_not_applied_and_preserves_old_file(tmp_path):
    root = tmp_path / "state"
    target = root / "secrets" / "caddy" / "acme-dns.env"
    target.parent.mkdir(parents=True)
    old = b"# old placeholder\n"
    target.write_bytes(old)
    result = runner.invoke(
        app,
        ["secret", "set", "acme-dns", "--stdin", "--state-root", str(root)],
        input=_stdin(VALID),
    )
    assert result.exit_code == 2
    assert target.read_bytes() == old
    assert not list(target.parent.glob(".acme-dns.env.tmp-*"))
    assert SECRET_VALUE not in result.output

    fresh = tmp_path / "fresh-state"
    fresh.mkdir()
    result = runner.invoke(
        app,
        ["secret", "set", "acme-dns", "--stdin", "--state-root", str(fresh)],
        input=_stdin(VALID),
    )
    assert result.exit_code == 2
    assert not (fresh / "secrets" / "caddy" / "acme-dns.env").exists()
    assert not list(fresh.rglob(".acme-dns.env.tmp-*"))
    assert SECRET_VALUE not in result.output
