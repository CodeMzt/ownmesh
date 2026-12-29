"""A live host verdict must match the files being diagnosed."""

import hashlib
from pathlib import Path

import pytest

from meshctl import firewall_check
from meshctl.compose_render import check_compose_project, single_host_project
from meshctl.doctor import run_doctor


def states(root: Path, *, pending=False):
    configs = root / "config" / "egress"
    configs.mkdir(parents=True)
    role = firewall_check.NODE_ID_PLACEHOLDER if pending else "infra-1"
    ctl = f'[egress]\nnode_id = "{role}"\n'.encode()
    proxy = b'[listeners]\noverlay_ip = "100.64.0.5"\n'
    (configs / "egress-ctl.toml").write_bytes(ctl)
    (configs / "egress-proxy.toml").write_bytes(proxy)
    return ctl, proxy


def test_security_doctor_does_not_certify_stun_reachability(repo, tmp_path):
    result = run_doctor(
        config_path=repo / "deploy/deployment.example.toml", state_root=tmp_path,
        runtime_root=tmp_path / "run", security=True,
    )
    stun = next(c for c in result["checks"] if c["code"] == "NET005")
    assert stun["status"] == "skip" and "UDP 3478" in stun["message"]


def test_doctor_missing_verifier_for_adopted_egress(tmp_path):
    states(tmp_path)
    result = run_doctor(state_root=tmp_path, runtime_root=tmp_path / "run")
    assert any(c["code"] == "NET003" and c["status"] == "fail" for c in result["checks"])
    assert result["exit_code"] == 3
    assert firewall_check.verify(tmp_path, tmp_path, "control")[0] == "skip"


def test_doctor_pending_never_certifies_an_active_node(tmp_path):
    states(tmp_path, pending=True)
    assert firewall_check.verify(tmp_path, tmp_path, "single-host")[0] == "skip"
    assert firewall_check.verify(tmp_path, tmp_path, "egress")[0] == "fail"
    p = tmp_path / "volumes" / "egress-state"
    p.mkdir(parents=True)
    (p / "state.json").write_text("{}")
    assert firewall_check.verify(tmp_path, tmp_path, "single-host")[0] == "fail"


def test_doctor_validates_both_raw_digests_and_namespace(tmp_path, monkeypatch):
    ctl, proxy = states(tmp_path)
    ns = b"net:[100]/user:[100]"
    fields = [b"OMFW1", ns, *(hashlib.sha256(b).hexdigest().encode() for b in (ctl, proxy, b"a", b"b"))]
    proof = b" ".join(fields) + b"\n"
    monkeypatch.setattr(firewall_check.sys, "platform", "linux")
    monkeypatch.setattr(firewall_check, "_namespace", lambda: ns)
    for reply in (proof, proof[:-1], proof * 2, proof.replace(ns, b"net:[100]/user:[200]"),
                  proof.replace(fields[2], fields[3]), proof.replace(fields[3], fields[2]),
                  proof.replace(b"OMFW1", b"OMFW0"), b""):
        monkeypatch.setattr(firewall_check, "_receive", lambda path: reply)
        assert firewall_check.verify(tmp_path, tmp_path, "single-host")[0] == ("ok" if reply == proof else "fail")


@pytest.mark.parametrize("role", ["egress-ctl", "egress-proxy"])
def test_no_writable_verifier_or_egress_net_admin(role):
    project = single_host_project()
    svc = project["services"][role]
    assert not check_compose_project(project)
    svc["volumes"] = [s.replace("firewall:ro", "firewall:rw") for s in svc["volumes"]]
    assert any("firewall verifier" in issue for issue in check_compose_project(project))
    svc.setdefault("cap_add", []).append("NET_ADMIN")
    assert any("firewall administration" in issue for issue in check_compose_project(project))
