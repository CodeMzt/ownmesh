"""Operator CLI smoke tests (db upgrade, init, keys, restore quarantine)."""

from __future__ import annotations

import json

from app import cli
from app.config import write_test_config
from app.db import migrate


def _run(capsys, argv: list[str], *, env: dict | None = None, monkeypatch=None) -> tuple[int, dict | str]:
    if env and monkeypatch is not None:
        for k, v in env.items():
            monkeypatch.setenv(k, v)
    code = cli.main(argv)
    captured = capsys.readouterr()
    out = captured.out.strip()
    try:
        payload = json.loads(out.splitlines()[-1]) if out else {}
    except ValueError:
        payload = out
    return code, payload


def test_cli_db_init_keys_and_restore(tmp_path, capsys, monkeypatch):
    cfg = write_test_config(tmp_path / "cfg")
    # db upgrade
    code, out = _run(capsys, ["--config", str(cfg), "db", "upgrade"])
    assert code == 0 and out["ok"] is True and out["revision"] == migrate.head_revision()
    code, out = _run(capsys, ["--config", str(cfg), "db", "current"])
    assert code == 0 and out["revision"] == out["head"] == migrate.head_revision()
    # init with password + TOTP seed from the environment
    code, out = _run(
        capsys,
        ["--config", str(cfg), "init"],
        env={"OWNMESH_ADMIN_PASSWORD": "cli-admin-password-123", "OWNMESH_TOTP_SEED": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"},
        monkeypatch=monkeypatch,
    )
    assert code == 0, out
    assert out["ok"] is True and out["admin_verifier"] is True and out["admin_totp"] is True
    assert out["instance_id"].startswith("inst_")
    secrets_dir = tmp_path / "cfg" / "secrets"
    state_dir = tmp_path / "cfg" / "auth-secrets"
    for name in ("master.key", "ops.token", "egress.service_token", "egress.metrics_token"):
        assert (secrets_dir / name).exists(), name
    assert (secrets_dir / "signing" / "target-authority-ta_a1.key").exists()
    assert (state_dir / "admin.verifier").read_text(encoding="utf-8").strip().startswith("$argon2id$")
    assert (state_dir / "admin.totp").exists()
    # key listing and authority rotation
    code, out = _run(capsys, ["--config", str(cfg), "key", "list"])
    assert code == 0
    active = {k["purpose"]: k["kid"] for k in out["keys"] if k["status"] == "active"}
    assert active == {"target_certificate": "ta_a1", "host_policy": "hp_a1", "password_ticket": "pt_a1", "audit_archive": "aa_a1"}
    code, out = _run(capsys, ["--config", str(cfg), "key", "announce-next-authority"])
    assert code == 0 and out["status"] == "next"
    new_kid = out["kid"]
    code, out = _run(capsys, ["--config", str(cfg), "key", "promote-authority", new_kid])
    assert code == 0 and out["status"] == "active"
    # Direct retiring -> retired and a <30-day retiring -> verify_only are
    # refused by the CLI with a non-zero exit code.
    code, _ = _run(capsys, ["--config", str(cfg), "key", "transition-authority", "ta_a1", "retired"])
    assert code == 2
    code, _ = _run(capsys, ["--config", str(cfg), "key", "transition-authority", "ta_a1", "verify_only"])
    assert code == 2
    # Advance the recorded overlap start past 30 days; no target certificates
    # reference ta_a1 in this CLI smoke test, so verify_only/retired succeed.
    import time

    from sqlalchemy import update

    from app.db import schema
    from app.db.database import Database

    db = Database(tmp_path / "cfg" / "data" / "control.db")
    try:
        with db.write() as conn:
            conn.execute(
                update(schema.signing_keys)
                .where(schema.signing_keys.c.kid == "ta_a1")
                .values(retiring_since=int(time.time()) - 30 * 86400 - 10)
            )
    finally:
        db.dispose()
    code, out = _run(capsys, ["--config", str(cfg), "key", "transition-authority", "ta_a1", "verify_only"])
    assert code == 0 and out["status"] == "verify_only"
    code, out = _run(capsys, ["--config", str(cfg), "key", "transition-authority", "ta_a1", "retired"])
    assert code == 0 and out["status"] == "retired"
    code, out = _run(capsys, ["--config", str(cfg), "key", "add-host-key", "host_policy"])
    assert code == 0 and out["status"] == "pending"
    # restore quarantine helpers
    code, out = _run(capsys, ["--config", str(cfg), "restore", "enter-quarantine", "--backup-id", "backup_cli"])
    assert code == 0 and out["quarantined"] is True and out["backup_id"] == "backup_cli"
    code, out = _run(capsys, ["--config", str(cfg), "restore", "status"])
    assert code == 0 and out["quarantined"] is True
    # clearing requires --confirm
    code, _ = _run(capsys, ["--config", str(cfg), "restore", "clear-quarantine"])
    assert code == 2
    code, out = _run(capsys, ["--config", str(cfg), "restore", "clear-quarantine", "--confirm"])
    assert code == 0 and out["quarantined"] is False and out["reconciled_at"]
    code, out = _run(capsys, ["--config", str(cfg), "restore", "status"])
    assert code == 0 and out["quarantined"] is False


def test_cli_errors(tmp_path, capsys):
    assert cli.main(["db", "upgrade"]) == 2  # missing --config
    cfg = write_test_config(tmp_path / "cfg2")
    code = cli.main(["--config", str(cfg), "db", "upgrade"])
    # init without any admin password in non-interactive mode (stdin is empty) still initializes secrets.
    import io
    import sys

    old_stdin = sys.stdin
    sys.stdin = io.StringIO("")
    try:
        code = cli.main(["--config", str(cfg), "init"])
    finally:
        sys.stdin = old_stdin
    assert code == 0
    out = capsys.readouterr().out
    assert '"admin_verifier": false' in out
