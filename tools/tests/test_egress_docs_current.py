"""Regression checks that current egress documentation matches implemented behavior."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_stale_egress_stub_and_placeholder_claims_are_removed() -> None:
    files = (
        "docs/self-hosting/install-and-bootstrap.md",
        "docs/self-hosting/README.md",
        "docs/troubleshooting/egress.md",
        "tools/meshctl/README.md",
    )
    forbidden = (
        "egress image is a stub",
        "egress image is still a stub",
        "egress image is a stub whose",
        "no Docker image\n>   has been built",
        "no real Headscale adapter",
        "no egress collector",
        "`meshctl egress join|register|status`",
        "`meshctl egress join` is a placeholder",
        "`meshctl egress join`, `egress register`",
        "not runtime-verified",
        "does not poll `/traffic` yet",
        "real split runs are an M0.5 gate",
    )
    for rel in files:
        text = (ROOT / rel).read_text(encoding="utf-8")
        for phrase in forbidden:
            assert phrase not in text, f"{rel}: stale phrase {phrase!r}"


def test_current_egress_flow_and_split_guidance_are_documented() -> None:
    install = (ROOT / "docs/self-hosting/install-and-bootstrap.md").read_text(encoding="utf-8")
    for token in (
        "egress join-token",
        "egress adopt",
        "--identity-file",
        "--join-token",
        "overlay IP",
        "/etc/hosts",
        "recreate",
        "/etc/ownmesh",
        "BOOT013",
    ):
        assert token in install, f"install-and-bootstrap.md missing {token!r}"
    meshctl_readme = (ROOT / "tools/meshctl/README.md").read_text(encoding="utf-8")
    for token in ("egress adopt", "egress join --state-root", "--force-recreate", "unsigned/unresolved"):
        assert token in meshctl_readme, f"tools/meshctl/README.md missing {token!r}"
    egress_doc = (ROOT / "docs/troubleshooting/egress.md").read_text(encoding="utf-8")
    for token in ("R11", "R12", "collector", "degraded", "recreate", "BOOT013"):
        assert token in egress_doc, f"troubleshooting/egress.md missing {token!r}"
