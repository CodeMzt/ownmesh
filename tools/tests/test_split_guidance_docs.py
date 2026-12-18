"""Documentation checks for split egress host prerequisites."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_split_egress_docs_cover_dns_hosts_and_etc_ownmesh() -> None:
    for rel in (
        "deploy/systemd/README.md",
        "docs/self-hosting/install-and-bootstrap.md",
    ):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "internal.<domain>" in text, rel
        assert "overlay IP" in text, rel
        assert "underlay IP" in text, rel
        assert "/etc/hosts" in text, rel
        assert "recreate" in text, rel
        assert "/etc/ownmesh" in text, rel
        assert "BOOT013" in text, rel
        assert "backup" in text.lower(), rel
