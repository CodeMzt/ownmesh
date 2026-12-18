"""Regression checks for the R13 follow-up runbook and unit changes."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_firewall_service_collect_mode_and_nft_persist_guidance() -> None:
    unit = (ROOT / "deploy/systemd/ownmesh-firewall@.service").read_text(encoding="utf-8")
    unit_section = unit.split("[Service]", 1)[0]
    assert "[Unit]" in unit_section
    assert "CollectMode=inactive-or-failed" in unit_section

    readme = (ROOT / "deploy/systemd/README.md").read_text(encoding="utf-8")
    assert 'include "/srv/ownmesh/config/egress/firewall.nft"' in readme
    assert "flush ruleset" in readme
    assert "must NOT contain" in readme
    assert "fail-closed" in readme
    assert "nftables.service" in readme
    assert "CollectMode=inactive-or-failed" in readme


def test_etc_ownmesh_reserved_for_backup_keys_and_operator_files_boom() -> None:
    for rel in (
        "deploy/systemd/README.md",
        "docs/self-hosting/install-and-bootstrap.md",
        "docs/troubleshooting/egress.md",
    ):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "/etc/ownmesh" in text, rel
        assert "backup keys only" in text.lower(), rel
        assert "admin-password" in text, rel
        assert "BOOT013" in text, rel


def test_acme_secret_command_and_r13_references_documented() -> None:
    meshctl_readme = (ROOT / "tools/meshctl/README.md").read_text(encoding="utf-8")
    assert "meshctl secret set acme-dns --stdin" in meshctl_readme
    install = (ROOT / "docs/self-hosting/install-and-bootstrap.md").read_text(encoding="utf-8")
    assert "meshctl secret set acme-dns" in install
    egress_doc = (ROOT / "docs/troubleshooting/egress.md").read_text(encoding="utf-8")
    assert "R13" in egress_doc
