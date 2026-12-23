#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Lightweight license and third-party notices checker for OwnMesh releases."""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]

REQUIRED_NOTICE_FILES = (
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "apps/desktop/third_party/novnc/dist/novnc/OWNMESH_NOTICE.txt",
    "apps/desktop/third_party/novnc/LICENSE.txt",
    "apps/desktop/third_party/novnc/patches/0001-ownmesh-strict-rfb.patch",
    "deploy/images/egress/LICENSE.hysteria",
    "services/egress-agent/patches/LICENSE.go-gost-x",
)

REQUIRED_NOTICE_TERMS = (
    "GPL-3.0-or-later",
    "MPL-2.0",
    "noVNC",
    "Hysteria",
    "GOST",
    "Headscale",
    "sing-box",
    "Caddy",
)

PINNED_REQ_RE = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?==([^\s;#]+)")


def _parse_requirements_pins(path: Path) -> tuple[dict[str, str], list[str]]:
    pins: dict[str, str] = {}
    unpinned: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        match = PINNED_REQ_RE.match(line)
        if match:
            pins[match.group(1).lower().replace("_", "-")] = match.group(2)
        else:
            unpinned.append(line)
    return pins, unpinned


def _parse_pyproject_pins(path: Path) -> tuple[dict[str, Any], dict[str, str]]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    project = data.get("project", {})
    pins: dict[str, str] = {}
    for dep in project.get("dependencies", []):
        if isinstance(dep, str):
            match = PINNED_REQ_RE.match(dep.strip())
            if match:
                pins[match.group(1).lower().replace("_", "-")] = match.group(2)
    return project, pins


def check_notices(root: Path = REPO_ROOT) -> dict[str, Any]:
    """Check required license/notice files and scan dependency manifests."""
    errors: list[str] = []
    warnings: list[str] = []
    checked_files: list[str] = []
    manifests: dict[str, Any] = {}

    for rel in REQUIRED_NOTICE_FILES:
        path = root / rel
        if not path.is_file():
            errors.append(f"missing required license/notice file: {rel}")
        elif path.stat().st_size == 0:
            errors.append(f"empty required license/notice file: {rel}")
        else:
            checked_files.append(rel)

    notices_path = root / "THIRD_PARTY_NOTICES.md"
    if notices_path.is_file():
        notices_text = notices_path.read_text(encoding="utf-8")
        for term in REQUIRED_NOTICE_TERMS:
            if term not in notices_text:
                errors.append(f"THIRD_PARTY_NOTICES.md missing expected entry/term: {term}")

    for rel in ("apps/web/package.json",):
        path = root / rel
        if not path.is_file():
            errors.append(f"missing manifest: {rel}")
            continue
        pkg = json.loads(path.read_text(encoding="utf-8"))
        lic = pkg.get("license")
        if not isinstance(lic, str) or not lic.strip():
            errors.append(f"{rel}: missing license field")
        manifests[rel] = {
            "license": lic,
            "dependencies_count": len(pkg.get("dependencies", {})),
            "dev_dependencies_count": len(pkg.get("devDependencies", {})),
        }

    cargo_rel = "apps/desktop/src-tauri/Cargo.toml"
    cargo_path = root / cargo_rel
    if cargo_path.is_file():
        cargo = tomllib.loads(cargo_path.read_text(encoding="utf-8"))
        pkg = cargo.get("package", {})
        lic = pkg.get("license")
        if not isinstance(lic, str) or not lic.strip():
            errors.append(f"{cargo_rel}: missing package.license field")
        manifests[cargo_rel] = {
            "license": lic,
            "dependencies_count": len(cargo.get("dependencies", {})),
        }
    else:
        errors.append(f"missing manifest: {cargo_rel}")

    pyproject_pins: dict[str, dict[str, str]] = {}
    for rel in (
        "tools/meshctl/pyproject.toml",
        "services/control-plane/pyproject.toml",
        "packages/guards/pyproject.toml",
    ):
        path = root / rel
        if not path.is_file():
            continue
        project, pins = _parse_pyproject_pins(path)
        pyproject_pins[rel] = pins
        manifests[rel] = {
            "name": project.get("name"),
            "version": project.get("version"),
            "dependencies_count": len(project.get("dependencies", [])),
            "exact_pins_count": len(pins),
        }

    req_pins: dict[str, dict[str, str]] = {}
    for rel in (
        "tools/requirements.txt",
        "tools/meshctl/requirements.txt",
        "services/control-plane/requirements.txt",
        "packages/guards/requirements.txt",
    ):
        path = root / rel
        if not path.is_file():
            continue
        pins, unpinned = _parse_requirements_pins(path)
        req_pins[rel] = pins
        manifests[rel] = {"exact_pins_count": len(pins), "unpinned_count": len(unpinned)}
        if unpinned:
            warnings.append(f"{rel}: contains {len(unpinned)} unpinned requirement line(s)")

    # Warn if meshctl pyproject.toml and requirements.txt diverge on exact pins.
    m_py = pyproject_pins.get("tools/meshctl/pyproject.toml", {})
    m_req = req_pins.get("tools/meshctl/requirements.txt", {})
    for pkg_name in sorted(set(m_py) & set(m_req)):
        if m_py[pkg_name] != m_req[pkg_name]:
            warnings.append(
                f"tools/meshctl pin drift for {pkg_name}: "
                f"pyproject.toml={m_py[pkg_name]} vs requirements.txt={m_req[pkg_name]}"
            )

    return {
        "ok": not errors,
        "checked_files": checked_files,
        "manifests": manifests,
        "warnings": warnings,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=REPO_ROOT)
    parser.add_argument("--json", action="store_true", help="emit JSON report")
    args = parser.parse_args(argv)
    report = check_notices(args.root)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        for warn in report["warnings"]:
            print(f"warning: {warn}", file=sys.stderr)
        for err in report["errors"]:
            print(f"error: {err}", file=sys.stderr)
        status = "ok" if report["ok"] else "fail"
        print(
            f"{status}: checked {len(report['checked_files'])} notice/license files, "
            f"{len(report['manifests'])} manifests, "
            f"{len(report['warnings'])} warning(s), {len(report['errors'])} error(s)"
        )
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
