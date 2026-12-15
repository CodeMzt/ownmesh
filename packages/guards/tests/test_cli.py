from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from conftest import (
    EXPIRES,
    ISSUED,
    NONCE,
    NOW,
    WINDOWS_SUBJECT,
    base_policy_dict,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ownmesh_guards import cli
from ownmesh_guards.grants import (
    create_signed_grant,
    verify_grant,
    write_grant_file,
    write_private_key_pem,
)
from ownmesh_guards.nftables import CompletedCommand
from ownmesh_guards.nonce_store import RecoveryStateStore

SRC_DIR = Path(__file__).resolve().parents[1] / "src"


def run_cli(*args: str, env_extra: dict[str, str] | None = None, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC_DIR) + os.pathsep + env.get("PYTHONPATH", "")
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-m", "ownmesh_guards", *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
        check=False,
    )


def _policy_file(tmp_path: Path, platform: str, recovery_key: str, name: str = "policy.json", **overrides) -> Path:
    data = base_policy_dict(platform, recovery_key)
    for key, value in overrides.items():
        if key == "rescue" and isinstance(value, dict):
            data["rescue"] = {**data["rescue"], **value}
        else:
            data[key] = value
    path = tmp_path / name
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def _valid_grant(policy_path: Path, private_key: Ed25519PrivateKey, **kwargs):
    from ownmesh_guards.config import load_policy

    policy = load_policy(policy_path)
    defaults = dict(subject=policy.rescue.subject, ip=policy.rescue.ip, port=policy.rescue.port, seconds=120, issued_at=NOW - timedelta(minutes=1), nonce=NONCE)
    defaults.update(kwargs)
    return create_signed_grant(private_key, policy, **defaults), policy


# --------------------------------------------------------------------------- plan/apply
def test_plan_linux_json_and_outputs(tmp_path: Path, recovery_pub_hex: str) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    state = tmp_path / "state"
    out = tmp_path / "plan.json"
    rules = tmp_path / "guard.nft"
    res = run_cli("plan", str(policy_path), "--json", "--state-dir", str(state), "--out", str(out), "--rules-out", str(rules), "--now", ISSUED)
    assert res.returncode == 0, res.stderr
    plan = json.loads(res.stdout)
    assert plan["kind"] == "install" and plan["platform"] == "linux"
    assert plan["dry_run"] is True and plan["applied"] is False and plan["system_changed"] is False
    assert plan["default_policy"]["rescue_endpoint"]["allowed"] is False
    assert plan["default_policy"]["rescue_endpoint"]["status"] == "BLOCKED"
    assert plan["default_policy"]["allowed_by_default"]["loopback"] is True
    assert plan["default_policy"]["allowed_by_default"]["interfaces"] == ["ownmesh0", "tun0"]
    ruleset = plan["ruleset"]
    assert "table inet ownmesh_guard {" in ruleset and "ct direction reply accept" in ruleset
    assert "ct state" not in ruleset and "established" not in ruleset.lower() and "related" not in ruleset.lower()
    assert rules.read_text(encoding="utf-8") == ruleset
    assert json.loads(out.read_text(encoding="utf-8"))["policy_sha256"] == plan["policy_sha256"]
    assert plan["outputs_written"]["plan"] == str(out) and plan["outputs_written"]["rules"] == str(rules)
    assert plan["audit"]["written"] is True
    assert (state / "audit.jsonl").exists()
    assert not (state / "recovery-state.json").exists()


def test_plan_human_output_states_loopback_interfaces_and_rescue_blocked(tmp_path: Path, recovery_pub_hex: str) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    res = run_cli("plan", str(policy_path), "--state-dir", str(tmp_path / "state"))
    assert res.returncode == 0, res.stderr
    out = res.stdout
    assert "allowed by default: loopback=True interfaces=['ownmesh0', 'tun0']" in out
    assert "rescue endpoint 100.64.0.10:22" in out and "BLOCKED by default" in out
    assert "ct direction reply" in out
    assert "dry-run: no system change" in out
    assert "apply" in out


def test_plan_does_not_create_default_state_dir_for_dry_run(tmp_path: Path, recovery_pub_hex: str) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    env_state = tmp_path / "env-state-should-not-exist"
    res = run_cli("plan", str(policy_path), "--json", env_extra={"OWNMESH_GUARDS_STATE_DIR": str(env_state)})
    assert res.returncode == 0, res.stderr
    plan = json.loads(res.stdout)
    assert plan["audit"]["written"] is False
    assert not env_state.exists()


def test_plan_platform_mismatch_rejected(tmp_path: Path, recovery_pub_hex: str) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    res = run_cli("plan", str(policy_path), "--platform", "windows", "--json", "--state-dir", str(tmp_path / "state"))
    assert res.returncode == 1
    err = json.loads(res.stdout)["error"]
    assert err["code"] == "platform_mismatch"
    res2 = run_cli("plan", str(policy_path), "--platform", "windows", "--state-dir", str(tmp_path / "state"))
    assert res2.returncode == 1 and "platform_mismatch" in res2.stderr


def test_plan_and_status_accept_explicit_dry_run(tmp_path: Path, recovery_pub_hex: str) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    sysfs = tmp_path / "sysfs"
    (sysfs / "ownmesh0").mkdir(parents=True)
    (sysfs / "tun0").mkdir(parents=True)
    state = tmp_path / "state"
    res = run_cli("plan", str(policy_path), "--dry-run", "--json", "--state-dir", str(state))
    assert res.returncode == 0 and json.loads(res.stdout)["dry_run"] is True
    res2 = run_cli("status", str(policy_path), "--dry-run", "--json", "--state-dir", str(state), "--sysfs-root", str(sysfs))
    assert res2.returncode == 0 and json.loads(res2.stdout)["ok"] is True


def test_plan_windows_policy_json(tmp_path: Path, recovery_pub_hex: str) -> None:
    policy_path = _policy_file(tmp_path, "windows", recovery_pub_hex)
    res = run_cli("plan", str(policy_path), "--platform", "windows", "--json", "--state-dir", str(tmp_path / "state"))
    assert res.returncode == 0, res.stderr
    plan = json.loads(res.stdout)
    assert plan["platform"] == "windows" and plan["wfp"]["kind"] == "windows-wfp-persistent-install"
    assert plan["ruleset"] is None and plan["nft"] is None
    assert plan["wfp"]["dynamic_session"] is False
    assert plan["wfp"]["default_allow"]["rescue"]["allowed"] is False
    assert plan["system_changed"] is False
    # rules-out is not available for a WFP plan: clean structured failure
    res2 = run_cli("plan", str(policy_path), "--rules-out", str(tmp_path / "x.nft"), "--json", "--state-dir", str(tmp_path / "state"))
    assert res2.returncode == 1 and json.loads(res2.stdout)["error"]["code"] == "ruleset_invalid"


def test_apply_defaults_to_dry_run(tmp_path: Path, recovery_pub_hex: str) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    res = run_cli("apply", str(policy_path), "--json", "--state-dir", str(tmp_path / "state"))
    assert res.returncode == 0, res.stderr
    plan = json.loads(res.stdout)
    assert plan["dry_run"] is True and plan["applied"] is False and plan["system_changed"] is False
    res2 = run_cli("apply", str(policy_path), "--apply", "--dry-run", "--json", "--state-dir", str(tmp_path / "state"))
    assert res2.returncode == 2 and json.loads(res2.stdout)["error"]["code"] == "usage_error"


def test_apply_and_cleanup_require_admin_before_touching_anything(monkeypatch, capsys, tmp_path: Path, recovery_pub_hex: str) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    state = tmp_path / "state"
    monkeypatch.setattr("ownmesh_guards.privileges.is_admin", lambda: False)
    for argv in (
        ["apply", str(policy_path), "--apply", "--state-dir", str(state), "--json"],
        ["cleanup", str(policy_path), "--apply", "--state-dir", str(state), "--json"],
    ):
        capsys.readouterr()
        code = cli.main(argv)
        out = capsys.readouterr().out
        err = json.loads(out)["error"]
        assert code == 3 and err["code"] == "privilege_required", out
    assert not (state / "recovery-state.json").exists()


def test_apply_windows_admin_reports_unverified_backend_without_changes(monkeypatch, capsys, tmp_path: Path, recovery_pub_hex: str) -> None:
    policy_path = _policy_file(tmp_path, "windows", recovery_pub_hex)
    state = tmp_path / "state"
    monkeypatch.setattr("ownmesh_guards.privileges.is_admin", lambda: True)
    code = cli.main(["apply", str(policy_path), "--apply", "--state-dir", str(state), "--json"])
    out = capsys.readouterr().out
    assert code == 1 and json.loads(out)["error"]["code"] == "wfp_native_apply_unverified"
    assert not (state / "recovery-state.json").exists()


def test_apply_linux_admin_missing_interfaces_refuses(monkeypatch, capsys, tmp_path: Path, recovery_pub_hex: str) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    state = tmp_path / "state"
    sysfs = tmp_path / "sysfs"
    sysfs.mkdir()
    monkeypatch.setattr("ownmesh_guards.privileges.is_admin", lambda: True)
    code = cli.main(["apply", str(policy_path), "--apply", "--state-dir", str(state), "--sysfs-root", str(sysfs), "--json"])
    out = capsys.readouterr().out
    err = json.loads(out)["error"]
    assert code == 1 and err["code"] == "interface_missing"
    assert err["details"]["missing"] == ["ownmesh0", "tun0"]


def test_apply_linux_admin_missing_nft_fails_closed(monkeypatch, capsys, tmp_path: Path, recovery_pub_hex: str, recovery_private) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    state = tmp_path / "state"
    sysfs = tmp_path / "sysfs"
    (sysfs / "ownmesh0").mkdir(parents=True)
    (sysfs / "tun0").mkdir(parents=True)
    monkeypatch.setattr("ownmesh_guards.privileges.is_admin", lambda: True)
    import ownmesh_guards.nftables as nft_mod

    monkeypatch.setattr(nft_mod.shutil, "which", lambda name: None)
    code = cli.main(["apply", str(policy_path), "--apply", "--state-dir", str(state), "--sysfs-root", str(sysfs), "--json"])
    out = capsys.readouterr().out
    assert code == 1 and json.loads(out)["error"]["code"] == "nft_unavailable"
    assert not (state / "recovery-state.json").exists()


def test_apply_linux_admin_success_with_injected_runner(monkeypatch, capsys, tmp_path: Path, recovery_pub_hex: str) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    state = tmp_path / "state"
    sysfs = tmp_path / "sysfs"
    (sysfs / "ownmesh0").mkdir(parents=True)
    (sysfs / "tun0").mkdir(parents=True)
    monkeypatch.setattr("ownmesh_guards.privileges.is_admin", lambda: True)
    calls: list[tuple] = []

    def fake_apply(ruleset, *, runner=None, nft=None, verify_check=True):
        calls.append((ruleset, runner, nft, verify_check))
        return [["nft", "--check", "--file", "-"], ["nft", "-f", "-"]]

    monkeypatch.setattr("ownmesh_guards.cli.apply_ruleset_atomic", fake_apply)
    code = cli.main(["apply", str(policy_path), "--apply", "--state-dir", str(state), "--sysfs-root", str(sysfs), "--json"])
    out = capsys.readouterr().out
    assert code == 0, out
    plan = json.loads(out)
    assert plan["applied"] is True and plan["system_changed"] is True and plan["dry_run"] is False
    assert plan["executed"] == [["nft", "--check", "--file", "-"], ["nft", "-f", "-"]]
    assert plan["audit"]["written"] is True
    assert plan["interfaces"]["missing"] == []
    assert len(calls) == 1 and "table inet ownmesh_guard {" in calls[0][0]
    events = [json.loads(line)["event"] for line in (state / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
    assert "apply_installed" in events


def test_cleanup_linux_admin_success_with_injected_runner(monkeypatch, capsys, tmp_path: Path, recovery_pub_hex: str) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    state = tmp_path / "state"
    store = RecoveryStateStore(state / "recovery-state.json")
    now = NOW
    store.consume_and_activate(
        nonce=NONCE, now=now, issued_at=now - timedelta(seconds=10), expires_at=now + timedelta(seconds=120),
        grant_sha256="a" * 64, key_id="kid", subject=1000, endpoint="100.64.0.10:22", policy_sha256="b" * 64,
    )
    monkeypatch.setattr("ownmesh_guards.privileges.is_admin", lambda: True)
    captured: list[str] = []

    def fake_apply(ruleset, *, runner=None, nft=None, verify_check=True):
        captured.append(ruleset)
        return [["nft", "--check", "--file", "-"], ["nft", "-f", "-"]]

    monkeypatch.setattr("ownmesh_guards.cli.apply_ruleset_atomic", fake_apply)
    code = cli.main(["cleanup", str(policy_path), "--apply", "--state-dir", str(state), "--json"])
    out = capsys.readouterr().out
    assert code == 0, out
    plan = json.loads(out)
    assert plan["applied"] is True and plan["active_recovery_cleared"] is True
    assert captured and "delete table inet ownmesh_guard" in captured[0] and "flush" not in captured[0].lower()
    snap = store.snapshot(now)
    assert snap["active_recovery"] is None and snap["consumed_count"] == 1


def test_cleanup_plan_linux_and_windows(tmp_path: Path, recovery_pub_hex: str) -> None:
    linux_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    res = run_cli("cleanup", str(linux_path), "--json", "--state-dir", str(tmp_path / "state"))
    assert res.returncode == 0, res.stderr
    plan = json.loads(res.stdout)
    assert plan["kind"] == "cleanup" and plan["platform"] == "linux"
    assert "delete table inet ownmesh_guard" in plan["ruleset"] and "flush" not in plan["ruleset"].lower()
    assert plan["system_changed"] is False
    res2 = run_cli("cleanup", "--platform", "windows", "--json", "--state-dir", str(tmp_path / "state"))
    assert res2.returncode == 0, res2.stderr
    plan2 = json.loads(res2.stdout)
    assert plan2["platform"] == "windows" and plan2["wfp"]["kind"] == "windows-wfp-remove"
    assert plan2["wfp"]["touches_only_own_provider"] is True


# --------------------------------------------------------------------------- status
def test_status_ok_and_interface_missing(tmp_path: Path, recovery_pub_hex: str) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    sysfs = tmp_path / "sysfs"
    (sysfs / "ownmesh0").mkdir(parents=True)
    state = tmp_path / "state"
    res = run_cli("status", str(policy_path), "--json", "--state-dir", str(state), "--sysfs-root", str(sysfs))
    assert res.returncode == 1  # tun0 missing
    status = json.loads(res.stdout)
    assert status["ok"] is False and status["interface_missing"] == ["tun0"]
    assert status["error"]["code"] == "interface_missing"
    assert status["rescue_endpoint"]["allowed"] is False
    (sysfs / "tun0").mkdir()
    res2 = run_cli("status", str(policy_path), "--json", "--state-dir", str(state), "--sysfs-root", str(sysfs))
    assert res2.returncode == 0, res2.stderr
    status2 = json.loads(res2.stdout)
    assert status2["ok"] is True and status2["interface_missing"] == []
    assert all(item["exists"] for item in status2["interfaces"]["items"])
    assert status2["recovery_window"] is None and status2["consumed_nonces"] == 0
    assert status2["default_policy"]["rescue_endpoint"]["allowed"] is False
    assert status2["rescue_endpoint"]["allowed"] is False
    assert status2["installed_rules"]["status"] in ("unknown", "present", "absent_or_unreadable")
    res3 = run_cli("status", str(policy_path), "--state-dir", str(state), "--sysfs-root", str(sysfs))
    assert res3.returncode == 0 and "interface probe: performed" in res3.stdout


def test_status_uses_fake_nft_probe(tmp_path: Path) -> None:
    def runner_ok(argv, *, input_text=None, timeout=15.0):
        return CompletedCommand(argv=list(argv), returncode=0, stdout='{"nftables":[{"table":{"family":"inet","name":"ownmesh_guard"}}]}')

    probe = cli.probe_installed_rules("linux", nft="nft", runner=runner_ok)
    assert probe["status"] == "present" and "ownmesh_guard" in probe["detail"]

    def runner_denied(argv, *, input_text=None, timeout=15.0):
        return CompletedCommand(argv=list(argv), returncode=1, stderr="Operation not permitted")

    probe2 = cli.probe_installed_rules("linux", nft="nft", runner=runner_denied)
    assert probe2["status"] == "absent_or_unreadable" and "Operation not permitted" in probe2["detail"]
    probe3 = cli.probe_installed_rules("windows")
    assert probe3["status"] == "unknown" and "verify_wfp_persistence" in probe3["detail"]


def test_status_reports_active_and_expired_recovery_window(tmp_path: Path, recovery_private, recovery_pub_hex: str) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    sysfs = tmp_path / "sysfs"
    (sysfs / "ownmesh0").mkdir(parents=True)
    (sysfs / "tun0").mkdir(parents=True)
    state = tmp_path / "state"
    store = RecoveryStateStore(state / "recovery-state.json")
    grant, policy = _valid_grant(policy_path, recovery_private)
    verified = verify_grant(grant, policy, now=NOW)
    store.consume_and_activate(
        nonce=verified.nonce, now=NOW, issued_at=verified.issued_at, expires_at=verified.expires_at,
        grant_sha256=verified.grant_sha256, key_id=verified.key_id, subject=verified.subject, endpoint=verified.endpoint, policy_sha256=verified.policy_sha256,
    )
    res = run_cli("status", str(policy_path), "--json", "--state-dir", str(state), "--sysfs-root", str(sysfs), "--now", "2026-06-01T00:01:30Z")
    assert res.returncode == 0, res.stderr
    status = json.loads(res.stdout)
    assert status["recovery_window"]["nonce"] == NONCE and status["recovery_window"]["expired"] is False
    assert status["rescue_endpoint"]["allowed"] is True and status["consumed_nonces"] == 1
    res2 = run_cli("status", str(policy_path), "--json", "--state-dir", str(state), "--sysfs-root", str(sysfs), "--now", "2026-06-01T00:02:00Z")
    assert res2.returncode == 0, res2.stderr
    status2 = json.loads(res2.stdout)
    assert status2["recovery_window"]["expired"] is True
    assert status2["rescue_endpoint"]["allowed"] is False  # expired window never counts as allowed


# --------------------------------------------------------------------------- recover
def test_recover_dry_run_does_not_consume_nonce_and_replay_still_dry_runs(tmp_path: Path, recovery_private, recovery_pub_hex: str) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    grant, policy = _valid_grant(policy_path, recovery_private)
    grant_path = tmp_path / "grant.json"
    write_grant_file(grant_path, grant)
    state = tmp_path / "state"
    args = ("recover", str(grant_path), str(policy_path), "--json", "--state-dir", str(state), "--now", "2026-06-01T00:01:00Z")
    res = run_cli(*args)
    assert res.returncode == 0, res.stderr
    plan = json.loads(res.stdout)
    assert plan["kind"] == "recovery" and plan["dry_run"] is True and plan["applied"] is False
    assert plan["nonce"]["consumed"] is False
    assert plan["window"]["expires_at"] == EXPIRES and plan["window"]["kernel_timeout_seconds"] == 60
    assert plan["default_policy"]["rescue_endpoint"]["allowed"] is True
    assert "timeout 60s;" in plan["nft"]["ruleset"] and "ct mark set" in plan["nft"]["ruleset"]
    assert "ownmesh-guard-recovery-expired-marked-drop" in plan["nft"]["expiry_mark_drop_ruleset"]
    assert plan["audit"]["written"] is True
    assert not (state / "recovery-state.json").exists()
    # second dry-run of the same grant still verifies: dry-run never consumes the nonce
    res2 = run_cli(*args)
    assert res2.returncode == 0, res2.stderr
    assert not (state / "recovery-state.json").exists()
    # human output
    res3 = run_cli("recover", str(grant_path), str(policy_path), "--state-dir", str(state), "--now", "2026-06-01T00:01:00Z")
    assert res3.returncode == 0 and "VERIFIED" in res3.stdout and "nonce NOT consumed" in res3.stdout


def test_recover_dry_run_rejections_are_audited_without_secrets(tmp_path: Path, recovery_private, recovery_pub_hex: str) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    grant, policy = _valid_grant(policy_path, recovery_private)
    grant_path = tmp_path / "grant.json"
    write_grant_file(grant_path, grant)
    state = tmp_path / "state"
    res = run_cli("recover", str(grant_path), str(policy_path), "--json", "--state-dir", str(state), "--now", "2026-06-01T00:02:00Z")
    assert res.returncode == 1 and json.loads(res.stdout)["error"]["code"] == "grant_expired"
    res2 = run_cli("recover", str(grant_path), str(policy_path), "--json", "--state-dir", str(state), "--now", "2026-06-01T00:01:00Z", "--key-id", "deadbeefdeadbeef")
    assert res2.returncode == 1 and json.loads(res2.stdout)["error"]["code"] == "grant_kid_mismatch"
    audit_text = (state / "audit.jsonl").read_text(encoding="utf-8")
    events = [json.loads(line) for line in audit_text.splitlines()]
    rejected = [e for e in events if e["event"] == "recovery_grant_rejected"]
    assert [e["error_code"] for e in rejected] == ["grant_expired", "grant_kid_mismatch"]
    assert grant["signature"] not in audit_text and "PRIVATE KEY" not in audit_text
    assert not (state / "recovery-state.json").exists()


def test_recover_dry_run_with_wrong_device_signature_etc(tmp_path: Path, recovery_private, recovery_pub_hex: str, other_private) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    _, policy = _valid_grant(policy_path, recovery_private)
    # wrong key: sign a payload with another key but same policy fields
    from ownmesh_guards.grants import build_grant_payload, sign_grant_payload

    payload = build_grant_payload(policy, subject=1000, ip="100.64.0.10", port=22, seconds=120, issued_at=NOW - timedelta(seconds=60), nonce=NONCE)
    wrong = dict(payload)
    wrong["signature"] = sign_grant_payload(other_private, payload)
    grant_path = tmp_path / "wrong.json"
    write_grant_file(grant_path, wrong)
    state = tmp_path / "state"
    res = run_cli("recover", str(grant_path), str(policy_path), "--json", "--state-dir", str(state), "--now", "2026-06-01T00:01:00Z")
    assert res.returncode == 1 and json.loads(res.stdout)["error"]["code"] == "grant_signature_invalid"
    assert not (state / "recovery-state.json").exists()


def test_recover_apply_requires_admin_and_does_not_consume_nonce(monkeypatch, capsys, tmp_path: Path, recovery_private, recovery_pub_hex: str) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    grant, _ = _valid_grant(policy_path, recovery_private)
    grant_path = tmp_path / "grant.json"
    write_grant_file(grant_path, grant)
    state = tmp_path / "state"
    monkeypatch.setattr("ownmesh_guards.privileges.is_admin", lambda: False)
    code = cli.main(["recover", str(grant_path), str(policy_path), "--apply", "--json", "--state-dir", str(state)])
    out = capsys.readouterr().out
    assert code == 3 and json.loads(out)["error"]["code"] == "privilege_required"
    assert not (state / "recovery-state.json").exists()


def test_recover_apply_rejects_simulated_clock(tmp_path: Path, recovery_private, recovery_pub_hex: str) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    grant, _ = _valid_grant(policy_path, recovery_private)
    grant_path = tmp_path / "grant.json"
    write_grant_file(grant_path, grant)
    state = tmp_path / "state"
    res = run_cli(
        "recover", str(grant_path), str(policy_path), "--apply",
        "--now", "2026-06-01T00:01:00Z", "--json", "--state-dir", str(state),
    )
    assert res.returncode == 2, (res.stdout, res.stderr)
    err = json.loads(res.stdout)["error"]
    assert err["code"] == "usage_error"
    assert "--now" in err["message"] and "recover --apply" in err["message"]
    assert not (state / "recovery-state.json").exists()
    assert not (state / "audit.jsonl").exists()


def test_recover_apply_windows_blocked_before_nonce_consumed(monkeypatch, capsys, tmp_path: Path, recovery_private, recovery_pub_hex: str) -> None:
    policy_path = _policy_file(tmp_path, "windows", recovery_pub_hex)
    issued_now = datetime.now(UTC).replace(microsecond=0)
    grant, _ = _valid_grant(policy_path, recovery_private, issued_at=issued_now)
    grant_path = tmp_path / "grant.json"
    write_grant_file(grant_path, grant)
    state = tmp_path / "state"
    monkeypatch.setattr("ownmesh_guards.privileges.is_admin", lambda: True)
    code = cli.main(["recover", str(grant_path), str(policy_path), "--apply", "--json", "--state-dir", str(state)])
    out = capsys.readouterr().out
    assert code == 1 and json.loads(out)["error"]["code"] == "wfp_native_recovery_unverified"
    assert not (state / "recovery-state.json").exists()
    events = [json.loads(line)["event"] for line in (state / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
    assert "recover_requested" in events and "recovery_apply_failed" in events


def test_recover_default_policy_path_missing(tmp_path: Path, recovery_private, recovery_pub_hex: str) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    grant, _ = _valid_grant(policy_path, recovery_private)
    grant_path = tmp_path / "grant.json"
    write_grant_file(grant_path, grant)
    res = run_cli(
        "recover", str(grant_path), "--json", "--state-dir", str(tmp_path / "state"), "--now", "2026-06-01T00:01:00Z",
        env_extra={"ProgramData": str(tmp_path / "programdata"), "OWNMESH_GUARDS_STATE_DIR": str(tmp_path / "state")},
    )
    if sys.platform == "win32":
        assert res.returncode == 1 and json.loads(res.stdout)["error"]["code"] == "policy_file_missing"


# --------------------------------------------------------------------------- sign / keygen
def test_keygen_sign_recover_roundtrip_via_cli(tmp_path: Path) -> None:
    key_path = tmp_path / "offline" / "recovery.key"
    state = tmp_path / "state"
    res = run_cli("keygen", "--out", str(key_path), "--json")
    assert res.returncode == 0, res.stderr
    kg = json.loads(res.stdout)
    assert kg["algorithm"] == "Ed25519" and len(kg["public_key"]) == 64 and len(kg["key_id"]) == 16
    assert key_path.exists() and key_path.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")
    assert key_path.read_text(encoding="utf-8").splitlines()[1] not in res.stdout
    # no overwrite
    res_dup = run_cli("keygen", "--out", str(key_path), "--json")
    assert res_dup.returncode == 1 and json.loads(res_dup.stdout)["error"]["code"] == "key_exists"
    policy_path = _policy_file(tmp_path, "linux", kg["public_key"])
    grant_path = tmp_path / "grant.json"
    res_sign = run_cli(
        "sign", str(policy_path), str(key_path), str(grant_path),
        "--subject", "1000", "--ip", "100.64.0.10", "--port", "22", "--seconds", "120",
        "--issued-at", ISSUED, "--nonce", NONCE, "--key-id", kg["key_id"], "--json",
        "--state-dir", str(state), "--now", ISSUED,
    )
    assert res_sign.returncode == 0, res_sign.stderr
    signed = json.loads(res_sign.stdout)
    assert signed["grant"]["nonce"] == NONCE and signed["key_id"] == kg["key_id"]
    assert signed["issued_at"] == ISSUED and signed["expires_at"] == EXPIRES
    grant_obj = json.loads(grant_path.read_text(encoding="utf-8"))
    assert grant_obj == signed["grant"]
    from ownmesh_guards.config import load_policy

    policy = load_policy(policy_path)
    verified = verify_grant(grant_obj, policy, now=NOW)
    assert verified.nonce == NONCE
    audit_text = (state / "audit.jsonl").read_text(encoding="utf-8")
    assert "grant_signed" in audit_text and "PRIVATE KEY" not in audit_text and key_path.read_text(encoding="utf-8").splitlines()[1] not in audit_text
    # recover dry-run accepts the CLI-produced grant
    res_rec = run_cli("recover", str(grant_path), str(policy_path), "--json", "--state-dir", str(state), "--now", "2026-06-01T00:01:00Z")
    assert res_rec.returncode == 0, res_rec.stderr
    assert json.loads(res_rec.stdout)["kind"] == "recovery"


def test_sign_validation_and_overwrite_protection(tmp_path: Path, recovery_private, recovery_pub_hex: str, other_private) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    key_path = tmp_path / "recovery.key"
    write_private_key_pem(key_path, recovery_private)
    other_path = tmp_path / "other.key"
    write_private_key_pem(other_path, other_private)
    grant_path = tmp_path / "grant.json"
    base = [
        "sign", str(policy_path), str(key_path), str(grant_path),
        "--subject", "1000", "--ip", "100.64.0.10", "--port", "22", "--seconds", "120",
        "--issued-at", ISSUED, "--nonce", NONCE, "--state-dir", str(tmp_path / "state"), "--now", ISSUED,
    ]
    res = run_cli(*base)
    assert res.returncode == 0, res.stderr
    assert "Signed recovery grant written" in res.stdout and "100.64.0.10:22" in res.stdout
    # refuses overwrite without --force
    res_again = run_cli(*base, "--json")
    assert res_again.returncode == 1 and json.loads(res_again.stdout)["error"]["code"] == "grant_output_exists"
    res_force = run_cli(*base, "--force", "--json")
    assert res_force.returncode == 0, res_force.stderr
    # wrong signing key
    res_wrong_key = run_cli("sign", str(policy_path), str(other_path), str(tmp_path / "g2.json"), "--subject", "1000", "--ip", "100.64.0.10", "--port", "22", "--seconds", "120", "--issued-at", ISSUED, "--json", "--state-dir", str(tmp_path / "state"))
    assert res_wrong_key.returncode == 1 and json.loads(res_wrong_key.stdout)["error"]["code"] == "grant_signing_key_mismatch"
    # invalid requests
    for replacement, code in (
        (["--seconds", "301"], "sign_request_invalid"),
        (["--seconds", "0"], "sign_request_invalid"),
        (["--ip", "100.64.0.11"], "sign_request_invalid"),
        (["--port", "443"], "sign_request_invalid"),
        (["--port", "8080"], "sign_request_invalid"),
        (["--subject", "1001"], "sign_request_invalid"),
        (["--subject", "not-a-uid"], "sign_request_invalid"),
        (["--nonce", "ZZ"], "sign_request_invalid"),
        (["--key-id", "0000000000000000"], "grant_kid_mismatch"),
    ):
        args = list(base)
        if replacement[0] in args:
            args[args.index(replacement[0]) + 1] = replacement[1]
        else:
            args.extend(replacement)
        out_path = tmp_path / f"bad-{abs(hash(tuple(replacement)))}.json"
        args[3] = str(out_path)
        res_bad = run_cli(*args, "--json")
        assert res_bad.returncode == 1, (replacement, res_bad.stdout, res_bad.stderr)
        assert json.loads(res_bad.stdout)["error"]["code"] == code, replacement
        assert not out_path.exists()


def test_sign_windows_policy_with_path_subject(tmp_path: Path, recovery_private, recovery_pub_hex: str) -> None:
    from ownmesh_guards.config import load_policy

    policy_path = _policy_file(tmp_path, "windows", recovery_pub_hex)
    policy = load_policy(policy_path)
    key_path = tmp_path / "recovery.key"
    write_private_key_pem(key_path, recovery_private)
    grant_path = tmp_path / "win-grant.json"
    res = run_cli(
        "sign", str(policy_path), str(key_path), str(grant_path),
        "--subject", WINDOWS_SUBJECT, "--ip", "100.64.0.10", "--port", "443", "--seconds", "300",
        "--issued-at", ISSUED, "--nonce", NONCE, "--state-dir", str(tmp_path / "state"), "--now", ISSUED,
    )
    assert res.returncode == 0, res.stderr
    grant = json.loads(grant_path.read_text(encoding="utf-8"))
    verified = verify_grant(grant, policy, now=NOW)
    assert verified.subject == WINDOWS_SUBJECT and verified.port == 443 and verified.validity_seconds == 300


def test_sign_without_issued_at_keeps_second_precision_format(
    monkeypatch, capsys, tmp_path: Path, recovery_private, recovery_pub_hex: str
) -> None:
    fixed = datetime(2026, 6, 1, 0, 1, 0, 987654, tzinfo=UTC)
    monkeypatch.setattr(cli, "now_utc", lambda: fixed)
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    key_path = tmp_path / "recovery.key"
    write_private_key_pem(key_path, recovery_private)
    grant_path = tmp_path / "grant.json"
    code = cli.main(
        [
            "sign", str(policy_path), str(key_path), str(grant_path),
            "--subject", "1000", "--ip", "100.64.0.10", "--port", "22", "--seconds", "120",
            "--nonce", NONCE, "--state-dir", str(tmp_path / "state"), "--json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0, captured.out + captured.err
    result = json.loads(captured.out)
    assert result["issued_at"] == "2026-06-01T00:01:00Z"
    assert result["expires_at"] == "2026-06-01T00:03:00Z"
    grant = json.loads(grant_path.read_text(encoding="utf-8"))
    assert grant["issued_at"] == "2026-06-01T00:01:00Z"
    assert grant["expires_at"] == "2026-06-01T00:03:00Z"


def test_cli_error_codes_for_bad_policy(tmp_path: Path) -> None:
    missing = run_cli("plan", str(tmp_path / "nope.json"), "--json")
    assert missing.returncode == 1 and json.loads(missing.stdout)["error"]["code"] == "policy_io_error"
    dup = tmp_path / "dup.json"
    dup.write_text('{"version":1,"version":1}', encoding="utf-8")
    res = run_cli("plan", str(dup), "--json")
    assert res.returncode == 1 and json.loads(res.stdout)["error"]["code"] == "policy_duplicate_key"
    res_bad_cmd = run_cli("plan", str(dup), "--platform", "solaris")
    assert res_bad_cmd.returncode == 2
