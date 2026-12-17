"""keys status/rotate tests: file formats, fingerprints, overlap metadata, honest plans, CLI exit codes."""

from __future__ import annotations

import json
import os
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from typer.testing import CliRunner

from meshctl.cli import app
from meshctl.keys import (
    check_token_file,
    key_object_json,
    load_manifest,
    rotate_key,
    scan_keys,
)
from meshctl.util import MeshctlError, b64u_decode

runner = CliRunner()


def _secrets_snapshot(secrets_dir: Path) -> dict[str, bytes]:
    return {
        p.relative_to(secrets_dir).as_posix(): p.read_bytes()
        for p in sorted(secrets_dir.rglob("*"))
        if p.is_file()
    }


def test_status_reports_all_keys_and_fingerprints(state_env):
    report = scan_keys(state_env.secrets, state_env.backup_key_dir)
    assert report["ok"] is True, report["issues"]
    purposes = sorted(k["purpose"] for k in report["keys"])
    assert purposes == ["audit-archive", "backup-signing", "host-policy", "password-ticket", "target-authority"]
    for key in report["keys"]:
        assert key["fingerprint"].startswith("sha256:") and len(key["fingerprint"]) == 71
        assert len(b64u_decode(key["public_key"])) == 32
        assert key["status"] == "active"
    backup = [k for k in report["keys"] if k["purpose"] == "backup-signing"][0]
    assert backup["location"] == "host-side"
    hp = [k for k in report["keys"] if k["purpose"] == "host-policy"][0]
    assert hp["location"] == "immutable-root"
    assert report["master_key"]["fingerprint"].startswith("sha256:")
    assert len(report["master_key"]["fingerprint"]) == 71
    assert report["tokens"]
    # report does not leak secret material
    dumped = json.dumps(report)
    master_text = (state_env.secrets / "master.key").read_text().strip()
    assert master_text not in dumped
    for kf in (state_env.secrets / "signing").glob("*.key"):
        assert kf.read_bytes().hex() not in dumped


def test_status_detects_corrupt_key_missing_master_manifest_mismatch_and_mode(state_env):
    report = scan_keys(state_env.secrets, state_env.backup_key_dir)
    hp = next(k for k in report["keys"] if k["purpose"] == "host-policy")
    hp_path = Path(hp["path"])
    original = hp_path.read_bytes()
    def rewrite(p: Path, data: bytes) -> None:
        if p.exists():
            os.chmod(p, 0o600)
        p.write_bytes(data)
        os.chmod(p, 0o400)
    # 1. corrupt length
    rewrite(hp_path, b"short")
    bad = scan_keys(state_env.secrets, state_env.backup_key_dir)
    assert bad["ok"] is False and any(i["code"] == "KEY101" for i in bad["issues"])
    # 2. wrong public key vs manifest (valid key material but swapped in)
    pt = next(k for k in report["keys"] if k["purpose"] == "password-ticket")
    rewrite(hp_path, Path(pt["path"]).read_bytes())
    bad = scan_keys(state_env.secrets, state_env.backup_key_dir)
    assert any(i["code"] == "KEY102" for i in bad["issues"])
    rewrite(hp_path, original)
    # 3. missing key file listed in manifest
    pt_path = Path(pt["path"])
    pt_bytes = pt_path.read_bytes()
    pt_path.unlink()
    bad = scan_keys(state_env.secrets, state_env.backup_key_dir)
    assert any(i["code"] == "KEY103" for i in bad["issues"])
    rewrite(pt_path, pt_bytes)
    # 4. missing master.key
    master = state_env.secrets / "master.key"
    master_bytes = master.read_bytes()
    master.unlink()
    bad = scan_keys(state_env.secrets, state_env.backup_key_dir)
    assert any(i["code"] == "KEY105" for i in bad["issues"])
    rewrite(master, master_bytes)
    # 5. insecure token file content
    bad_tok = state_env.tmp / "bad.token"
    bad_tok.write_text("short\n", encoding="utf-8")
    assert any("not a >=32-byte" in p for p in check_token_file(bad_tok))
    assert scan_keys(state_env.secrets, state_env.backup_key_dir)["ok"] is True


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits only")
def test_status_detects_loose_key_mode(state_env):
    hp = next(k for k in scan_keys(state_env.secrets, state_env.backup_key_dir)["keys"] if k["purpose"] == "host-policy")
    os.chmod(hp["path"], 0o644)
    report = scan_keys(state_env.secrets, state_env.backup_key_dir)
    assert any(i["code"] == "SEC002" for i in report["issues"])


def test_rotate_host_policy_creates_new_key_overlap_manifest_and_plan(state_env):
    before = scan_keys(state_env.secrets, state_env.backup_key_dir)
    old = next(k for k in before["keys"] if k["purpose"] == "host-policy")
    old_bytes = Path(old["path"]).read_bytes()
    result = rotate_key("host-policy", secrets_dir=state_env.secrets, backup_key_dir=state_env.backup_key_dir, overlap="7d")
    assert result["performed"] is True
    assert result["purpose"] == "host-policy"
    assert result["new_kid"].startswith("host-policy-") and result["new_kid"] != old["kid"]
    assert result["old_kid"] == old["kid"] and result["old_status"] == "retiring"
    assert result["overlap_seconds"] == 7 * 86400
    new_path = Path(result["files_written"][0])
    assert new_path.parent == state_env.secrets / "signing"
    assert new_path.name == result["new_kid"] + ".key"
    assert new_path.read_bytes() != old_bytes and len(new_path.read_bytes()) == 32
    assert Path(old["path"]).exists(), "retiring private key stays for the overlap window"
    # manifest updated with overlap metadata
    manifest = load_manifest(state_env.secrets)
    entries = {e["kid"]: e for e in manifest["keys"]}
    assert entries[old["kid"]]["status"] == "retiring"
    assert entries[old["kid"]]["overlap_until"] == result["overlap_until"]
    assert "retiring_since" in entries[old["kid"]]
    assert entries[result["new_kid"]]["status"] == "active"
    assert entries[result["new_kid"]]["public_key"] == result["public_key"]
    # overlap_until is ~7 days in the future
    dt = datetime.fromisoformat(result["overlap_until"].replace("Z", "+00:00"))
    delta = dt - datetime.now(timezone.utc)
    assert timedelta(days=6, hours=23) < delta < timedelta(days=7, minutes=5)
    # plan is honest about control-plane DB steps
    plan_path = Path(result["plan_path"])
    assert plan_path.is_file() and plan_path.name.startswith("rotation-host-policy-")
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    assert plan["status"] == "awaiting_control_plane_integration"
    assert "NOT modified" in plan["honesty_note"]
    assert plan["old_kid"] == old["kid"] and plan["new_kid"] == result["new_kid"]
    assert any("multi-signed" in step or "retiring" in step for step in plan["required_steps"])
    # status remains consistent: exactly one active host-policy key
    after = scan_keys(state_env.secrets, state_env.backup_key_dir)
    assert after["ok"] is True, after["issues"]
    hp = [k for k in after["keys"] if k["purpose"] == "host-policy"]
    assert sorted(k["status"] for k in hp) == ["active", "retiring"]
    # rotating again moves activity forward and retires the previous active key
    result2 = rotate_key("host-policy", secrets_dir=state_env.secrets)
    assert result2["old_kid"] == result["new_kid"]
    manifest2 = load_manifest(state_env.secrets)
    statuses = {e["kid"]: e["status"] for e in manifest2["keys"] if e["purpose"] == "host-policy"}
    assert statuses[old["kid"]] == "retiring" and statuses[result["new_kid"]] == "retiring" and statuses[result2["new_kid"]] == "active"
    assert scan_keys(state_env.secrets, state_env.backup_key_dir)["ok"] is True


def test_rotate_password_ticket_audit_archive_and_target_authority(state_env):
    pt = rotate_key("password-ticket", secrets_dir=state_env.secrets, overlap="7d")
    assert pt["old_status"] == "retiring" and pt["overlap_seconds"] == 7 * 86400
    assert "password_ticket" in json.dumps(pt["plan"]["required_steps"])
    aa = rotate_key("audit-archive", secrets_dir=state_env.secrets)
    assert aa["old_status"] == "retiring"
    assert "audit_archive" in json.dumps(aa["plan"]) or "audit-archive" in json.dumps(aa["plan"])
    # target-authority: new key is only 'next' (not a signer) and old remains active until promotion/reissue
    ta = rotate_key("target-authority", secrets_dir=state_env.secrets)
    assert ta["performed"] is True and ta["old_kid"] is None or ta["old_kid"]
    assert ta["overlap_seconds"] == 30 * 86400
    ta_entry = next(e for e in load_manifest(state_env.secrets)["keys"] if e["kid"] == ta["new_kid"])
    assert ta_entry["status"] == "next"
    manifest = load_manifest(state_env.secrets)
    active_ta = [e for e in manifest["keys"] if e["purpose"] == "target-authority" and e["status"] == "active"]
    assert len(active_ta) == 1 and active_ta[0]["kid"] != ta["new_kid"]
    ta_plan = json.loads(Path(ta["plan_path"]).read_text(encoding="utf-8"))
    steps = " ".join(ta_plan["required_steps"])
    assert "next" in steps and "reissue" in steps.lower() and "verify_only" in steps
    assert ta_plan["public_key_object"]["status"] == "next"


def test_rotate_backup_signing_key_host_side(state_env):
    manifest_before = load_manifest(state_env.secrets)
    old = next(e for e in manifest_before["keys"] if e["purpose"] == "backup-signing" and e["status"] == "active")
    before_files = set(p.name for p in state_env.backup_key_dir.glob("backup-signing-*"))
    res = rotate_key("backup-signing", secrets_dir=state_env.secrets, backup_key_dir=state_env.backup_key_dir)
    assert res["performed"] is True and res["old_kid"] == old["kid"]
    new_path = Path(res["files_written"][0])
    assert new_path.parent == state_env.backup_key_dir
    assert new_path.name == res["new_kid"] + ".key" and new_path.exists()
    assert Path(old["file"]).exists()
    after = set(p.name for p in state_env.backup_key_dir.glob("backup-signing-*"))
    assert before_files < after
    manifest = load_manifest(state_env.secrets)
    entries = {e["kid"]: e for e in manifest["keys"]}
    assert entries[old["kid"]]["status"] == "retiring"
    assert entries[res["new_kid"]]["status"] == "active" and entries[res["new_kid"]].get("host_side") is True
    assert not (state_env.secrets / "signing" / f"{res['new_kid']}.key").exists()
    # new .pub.json is not automatically written by rotation; verify how operators pin keys
    plan = json.loads(Path(res["plan_path"]).read_text(encoding="utf-8"))
    assert any("offline" in s.lower() for s in plan["required_steps"])
    assert scan_keys(state_env.secrets, state_env.backup_key_dir)["ok"] is True


def test_rotate_instance_master_stages_new_key_never_silently_swaps(state_env):
    master = state_env.secrets / "master.key"
    old_text = master.read_text()
    res = rotate_key("instance-master", secrets_dir=state_env.secrets)
    assert res["performed"] is False and res["promoted"] is False
    assert master.read_text() == old_text
    staged = state_env.secrets / "master.key.new"
    assert staged.is_file()
    new_text = staged.read_text().strip()
    assert len(new_text) == 43 and new_text != old_text.strip()
    assert res["new_fingerprint"] != res["old_fingerprint"]
    plan = json.loads(Path(res["plan_path"]).read_text(encoding="utf-8"))
    assert plan["status"] == "awaiting_control_plane_integration"
    joined = " ".join(plan["required_steps"]) + " " + " ".join(plan["reference_sql"])
    assert "master_key_epoch" in joined and "bootstrap_bundles" in joined and "erased_at" in joined
    assert "does not modify control.db" in plan["honesty_note"]
    # plan-only does not write staged key or plan
    res_plan = rotate_key("instance-master", secrets_dir=state_env.secrets, apply=False)
    assert res_plan["performed"] is False and res_plan["plan_path"] is None
    # explicit promote swaps master.key and archives the old one
    res2 = rotate_key("instance-master", secrets_dir=state_env.secrets, promote=True)
    assert res2["promoted"] is True
    assert master.read_text().strip() == new_text
    retired = list(state_env.secrets.glob("master.key.retired-*"))
    assert len(retired) == 1 and retired[0].read_text() == old_text
    assert not staged.exists()


def test_rotate_egress_tls_defers_to_egress_ctl(state_env):
    tls = state_env.state / "egress-tls"
    before = {p.relative_to(tls).as_posix(): p.read_bytes() for p in tls.rglob("*") if p.is_file()}
    res = rotate_key("egress-tls", secrets_dir=state_env.secrets)
    assert res["performed"] is False
    assert res["plan"]["status"] == "not_performed_by_host_helper"
    steps = " ".join(res["plan"]["steps"])
    assert "/internal/v1/egress/tls" in steps and "control.sock" in steps and "stage" in steps and "retire" in steps
    after = {p.relative_to(tls).as_posix(): p.read_bytes() for p in tls.rglob("*") if p.is_file()}
    assert before == after, "host helper must not touch live egress TLS files"
    cli = runner.invoke(app, ["keys", "rotate", "egress-tls", "--secrets-dir", str(state_env.secrets), "--json"])
    assert cli.exit_code == 4
    payload = json.loads(cli.stdout)
    assert payload["performed"] is False and payload["plan"]["status"] == "not_performed_by_host_helper"


def test_rotate_unknown_purpose_and_bad_overlap(state_env):
    with pytest.raises(Exception) as exc:
        rotate_key("nonsense", secrets_dir=state_env.secrets)
    assert getattr(exc.value, "code", "") == "KEY200"
    with pytest.raises(Exception) as exc2:
        rotate_key("host-policy", secrets_dir=state_env.secrets, overlap="soon")
    assert getattr(exc2.value, "code", "") == "KEY201"
    with pytest.raises(Exception) as exc3:
        rotate_key("host-policy", secrets_dir=state_env.secrets, overlap="6d")
    assert getattr(exc3.value, "code", "") == "KEY202"


@pytest.mark.parametrize(
    ("purpose", "overlap"),
    [
        ("host-policy", "6d"),
        ("host_policy", "6d"),
        ("password-ticket", "12h"),
        ("password_ticket", "604799s"),
        ("target-authority", "29d"),
        ("target-authority", "2591999s"),
    ],
)
@pytest.mark.parametrize("apply", [True, False])
def test_rotate_rejects_overlap_below_minimum_without_side_effects(state_env, purpose, overlap, apply):
    before = _secrets_snapshot(state_env.secrets)
    with pytest.raises(MeshctlError) as exc:
        rotate_key(
            purpose,
            secrets_dir=state_env.secrets,
            backup_key_dir=state_env.backup_key_dir,
            overlap=overlap,
            apply=apply,
        )
    assert exc.value.code == "KEY202" and exc.value.exit_code == 2
    assert "at least" in exc.value.message
    assert _secrets_snapshot(state_env.secrets) == before


def test_rotate_overlap_exact_minimums_and_plan_only_no_side_effects(state_env):
    before = _secrets_snapshot(state_env.secrets)
    hp = rotate_key("host_policy", secrets_dir=state_env.secrets, overlap="604800s", apply=False)
    assert hp["performed"] is False and hp["plan_path"] is None and hp["overlap_seconds"] == 7 * 86400
    pt = rotate_key("password_ticket", secrets_dir=state_env.secrets, overlap="7d", apply=False)
    assert pt["performed"] is False and pt["plan_path"] is None and pt["overlap_seconds"] == 7 * 86400
    ta = rotate_key("target-authority", secrets_dir=state_env.secrets, overlap="30d", apply=False)
    assert ta["performed"] is False and ta["plan_path"] is None and ta["overlap_seconds"] == 30 * 86400
    assert _secrets_snapshot(state_env.secrets) == before
    # Required steps are honest about pending pre-announcement, overlap and
    # operator destruction of read-only private key files.
    hp_steps = " ".join(hp["plan"]["required_steps"])
    assert "pending" in hp_steps and "7 days" in hp_steps and "retiring" in hp_steps
    assert "destroy" in hp_steps and "pending_announced_at" in hp["plan"]["overlap_until_basis"]
    pt_steps = " ".join(pt["plan"]["required_steps"])
    assert "pending" in pt_steps and "7 days" in pt_steps and "retiring" in pt_steps
    assert "destroy" in pt_steps and "pending_announced_at" in pt["plan"]["overlap_until_basis"]
    assert "30 days" in " ".join(ta["plan"]["required_steps"])
    assert "promotion time" in ta["plan"]["overlap_until_basis"]


def test_cli_rotate_rejects_short_overlap_without_side_effects(state_env):
    before = _secrets_snapshot(state_env.secrets)
    res = runner.invoke(
        app,
        [
            "keys", "rotate", "host_policy",
            "--secrets-dir", str(state_env.secrets),
            "--backup-key-dir", str(state_env.backup_key_dir),
            "--overlap", "6d", "--json",
        ],
    )
    assert res.exit_code == 2, res.output
    assert "KEY202" in res.output and "at least 7d" in res.output
    assert _secrets_snapshot(state_env.secrets) == before
    res_plan = runner.invoke(
        app,
        [
            "keys", "rotate", "password-ticket",
            "--secrets-dir", str(state_env.secrets),
            "--overlap", "12h", "--plan-only", "--json",
        ],
    )
    assert res_plan.exit_code == 2, res_plan.output
    assert "KEY202" in res_plan.output
    assert _secrets_snapshot(state_env.secrets) == before


def test_cli_keys_status_rotate_and_pins(state_env):
    res = runner.invoke(app, ["keys", "status", "--secrets-dir", str(state_env.secrets), "--backup-key-dir", str(state_env.backup_key_dir), "--json"])
    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)
    assert payload["ok"] is True
    assert len(payload["keys"]) == 5

    res = runner.invoke(app, ["keys", "rotate", "host-policy", "--secrets-dir", str(state_env.secrets), "--backup-key-dir", str(state_env.backup_key_dir), "--overlap", "7d", "--json"])
    assert res.exit_code == 0, res.output
    rotated = json.loads(res.stdout)
    assert rotated["performed"] is True and rotated["old_status"] == "retiring"
    # plan-only writes nothing
    res = runner.invoke(app, ["keys", "rotate", "password-ticket", "--secrets-dir", str(state_env.secrets), "--plan-only", "--json"])
    assert res.exit_code == 0, res.output
    plan_only = json.loads(res.stdout)
    assert plan_only["performed"] is False and plan_only["plan_path"] is None
    # status via state root
    res = runner.invoke(app, ["keys", "status", "--state-root", str(state_env.state), "--backup-key-dir", str(state_env.backup_key_dir), "--json"])
    assert res.exit_code == 0
    # rotate egress-tls exits 4 with clear note
    res = runner.invoke(app, ["keys", "rotate", "egress-tls", "--secrets-dir", str(state_env.secrets)])
    assert res.exit_code == 4 and "egress-ctl" in res.output
    # pins prints active public keys only
    pins = key_object_json(state_env.secrets, rotated["new_kid"])
    assert pins["kid"] == rotated["new_kid"] and pins["purpose"] == "host-policy"
    assert "public_key" in pins and "seed" not in pins
    res = runner.invoke(app, ["keys", "pins", "--purpose", "host-policy", "--secrets-dir", str(state_env.secrets), "--json"])
    assert res.exit_code == 0, res.output
    out = json.loads(res.stdout)
    assert len(out["keys"]) == 1 and out["keys"][0]["kid"] == rotated["new_kid"]
    assert "not_before" in out["keys"][0] and "not_after" in out["keys"][0]


def test_cli_keys_status_nonzero_on_issues(state_env):
    master = state_env.secrets / "master.key"
    master.unlink()
    res = runner.invoke(app, ["keys", "status", "--secrets-dir", str(state_env.secrets), "--backup-key-dir", str(state_env.backup_key_dir), "--json"])
    assert res.exit_code == 3
    assert json.loads(res.stdout)["ok"] is False
