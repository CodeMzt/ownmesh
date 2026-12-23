"""Tests for release packaging, source bundling, soak runner, and notices checks."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
import tarfile
import zipapp
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools" / "release"
sys.path.insert(0, str(TOOLS))

import build_meshctl_pyz  # noqa: E402
import build_source_bundle  # noqa: E402
import check_notices  # noqa: E402
import run_soak  # noqa: E402


def test_meshctl_pyz_reproducible_clean_and_runs_help(tmp_path, capsys):
    out1 = tmp_path / "run1" / "meshctl.pyz"
    out2 = tmp_path / "run2" / "meshctl.pyz"
    pyz1, sha1, digest1, count1 = build_meshctl_pyz.build_meshctl_pyz(
        out_path=out1, epoch=1700000000
    )
    pyz2, sha2, digest2, count2 = build_meshctl_pyz.build_meshctl_pyz(
        out_path=out2, epoch=1700000000
    )
    assert count1 == count2 and count1 > 5
    assert digest1 == digest2
    assert pyz1.read_bytes() == pyz2.read_bytes()
    assert sha1.read_text(encoding="utf-8") == f"{digest1}  meshctl.pyz\n"
    assert sha1.read_bytes() == sha2.read_bytes()
    assert zipapp.get_interpreter(pyz1) == "/usr/bin/env python3"

    with zipfile.ZipFile(pyz1, "r") as zf:
        names = zf.namelist()
        assert names == sorted(names)
        assert "__main__.py" in names
        assert "meshctl/cli.py" in names
        assert not any("__pycache__" in n for n in names)
        assert not any(n.endswith((".pyc", ".pyo")) for n in names)
        for info in zf.infolist():
            assert info.date_time == (2023, 11, 14, 22, 13, 20)

    # Run from outside the repository so imports come strictly from meshctl.pyz.
    # Control-plane's CI venv does not install meshctl's runtime dep `typer`, so
    # skip only the execution check when typer is unavailable in this interpreter.
    if importlib.util.find_spec("typer") is not None:
        proc = subprocess.run(
            [sys.executable, str(pyz1), "--help"],
            cwd=str(tmp_path),
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert "OwnMesh operator CLI" in proc.stdout

    # CLI prints runtime dependency note.
    cli_out = tmp_path / "cli" / "meshctl.pyz"
    rc = build_meshctl_pyz.main(["--out", str(cli_out)])
    assert rc == 0
    assert "requirements.txt" in capsys.readouterr().out


def test_meshctl_pyz_rejects_personal_path_in_source(tmp_path):
    bad_src = tmp_path / "meshctl"
    bad_src.mkdir()
    (bad_src / "__init__.py").write_text("", encoding="utf-8")
    fake_path = "C:" + "\\Users\\someone\\secret.txt"
    (bad_src / "cli.py").write_text(f'X = "{fake_path}"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="Windows user path"):
        build_meshctl_pyz.build_meshctl_pyz(src_dir=bad_src, out_path=tmp_path / "out.pyz")


def test_source_bundle_reproducible_and_contains_required_notices(tmp_path):
    out1 = tmp_path / "b1"
    out2 = tmp_path / "b2"
    bundle1, sha1, digest1, manifest1 = build_source_bundle.build_source_bundle(
        repo=ROOT, ref="HEAD", version="1.0.0", out_dir=out1
    )
    bundle2, sha2, digest2, manifest2 = build_source_bundle.build_source_bundle(
        repo=ROOT, ref="HEAD", version="1.0.0", out_dir=out2
    )
    assert bundle1.name == "ownmesh-1.0.0-source.tar.gz"
    assert digest1 == digest2
    assert bundle1.read_bytes() == bundle2.read_bytes()
    assert sha1.read_text(encoding="utf-8") == f"{digest1}  ownmesh-1.0.0-source.tar.gz\n"
    assert sha1.read_bytes() == sha2.read_bytes()
    assert manifest1 == manifest2
    assert len(manifest1["commit"]) == 40
    assert manifest1["version"] == "1.0.0"

    with tarfile.open(bundle1, "r:gz") as tf:
        members = {m.name: m for m in tf.getmembers() if m.isfile()}
        prefix = "ownmesh-1.0.0/"
        for required in (
            "LICENSE",
            "THIRD_PARTY_NOTICES.md",
            "apps/desktop/third_party/novnc/build.mjs",
            "apps/desktop/third_party/novnc/LICENSE.txt",
            "apps/desktop/third_party/novnc/README.md",
            "apps/desktop/third_party/novnc/dist/novnc/OWNMESH_NOTICE.txt",
            "apps/desktop/third_party/novnc/upstream/novnc-1.7.0-github.tar.gz",
            "apps/desktop/third_party/novnc/patches/0001-ownmesh-strict-rfb.patch",
            "deploy/images/egress/LICENSE.hysteria",
            "services/egress-agent/patches/go-gost-x-v0.28.1-udp-metrics.patch",
            "SOURCE_BUNDLE_MANIFEST.json",
        ):
            assert prefix + required in members, f"missing {required}"

        embedded = json.loads(tf.extractfile(members[prefix + "SOURCE_BUNDLE_MANIFEST.json"]).read())
        assert embedded == manifest1
        for entry in embedded["included_notices_and_patches"]:
            payload = tf.extractfile(members[prefix + entry["name"]]).read()
            assert hashlib.sha256(payload).hexdigest() == entry["sha256"]
            assert len(payload) == entry["size"]


def test_source_bundle_fails_when_required_patch_missing():
    minimal = {
        "LICENSE": b"GPL",
        "THIRD_PARTY_NOTICES.md": b"notices",
        "apps/desktop/third_party/novnc/build.mjs": b"build",
        "apps/desktop/third_party/novnc/LICENSE.txt": b"mpl",
        "apps/desktop/third_party/novnc/README.md": b"readme",
        "apps/desktop/third_party/novnc/dist/novnc/OWNMESH_NOTICE.txt": b"notice",
        "apps/desktop/third_party/novnc/upstream/novnc-1.7.0-github.tar.gz": b"tgz",
        "apps/desktop/third_party/novnc/patches/0001.patch": b"patch",
        "deploy/images/egress/LICENSE.hysteria": b"mit",
    }
    with pytest.raises(ValueError, match="egress .patch file"):
        build_source_bundle._verify_and_index_entries(minimal)


def test_soak_dry_run_cli_writes_honest_result_and_sums(tmp_path):
    out_dir = tmp_path / "soak-dry"
    proc = subprocess.run(
        [
            sys.executable,
            str(TOOLS / "run_soak.py"),
            "--duration-seconds",
            "0.2",
            "--sample-interval-seconds",
            "0.1",
            "--dry-run",
            "--out-dir",
            str(out_dir),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "DRY_RUN" in proc.stdout
    result_md = (out_dir / "RESULT.md").read_text(encoding="utf-8")
    assert "`DRY_RUN`" in result_md
    assert "DRY-RUN NOTICE" in result_md
    assert "`PASS`" not in result_md

    samples = [
        json.loads(line)
        for line in (out_dir / "samples.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert len(samples) >= 2
    assert all(s["errors_total"] == 0 for s in samples)

    sums_lines = (out_dir / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    assert len(sums_lines) == 2
    for line in sums_lines:
        want, name = line.split("  ", 1)
        got = hashlib.sha256((out_dir / name).read_bytes()).hexdigest()
        assert got == want


def test_soak_fake_clock_compose_mode_and_guaranteed_cleanup_on_failure(tmp_path):
    compose_file = tmp_path / "compose.yml"
    compose_file.write_text("services: {}\n", encoding="utf-8")
    commands: list[list[str]] = []
    now = [0.0]

    def fake_clock() -> float:
        return now[0]

    def fake_sleep(dt: float) -> None:
        now[0] += dt

    def fake_runner(cmd, env=None, timeout=1800.0):
        commands.append(list(cmd))
        if "ps" in cmd:
            return SimpleNamespace(returncode=0, stdout="cid123\n")
        return SimpleNamespace(returncode=0, stdout="ok\n")

    summary = run_soak.run_soak(
        out_dir=tmp_path / "ok",
        duration_seconds=120.0,
        sample_interval_seconds=60.0,
        dry_run=False,
        compose_file=compose_file,
        project_name="om-test-soak",
        runner=fake_runner,
        sampler=lambda: {"disk_free_bytes": 1000, "disk_total_bytes": 2000, "containers": []},
        clock=fake_clock,
        sleep=fake_sleep,
    )
    assert summary["status"] == "PASS"
    assert summary["cleanup_attempted"] is True
    assert summary["cleanup_ok"] is True
    assert any("up" in c for c in commands)
    assert any("down" in c and "-v" in c for c in commands)

    # Failure path: compose up fails, cleanup down -v MUST still run in finally.
    fail_cmds: list[list[str]] = []

    def fail_runner(cmd, env=None, timeout=1800.0):
        fail_cmds.append(list(cmd))
        if "up" in cmd:
            return SimpleNamespace(returncode=1, stdout="boom")
        return SimpleNamespace(returncode=0, stdout="")

    fail_summary = run_soak.run_soak(
        out_dir=tmp_path / "fail",
        duration_seconds=60.0,
        sample_interval_seconds=30.0,
        dry_run=False,
        compose_file=compose_file,
        project_name="om-test-fail",
        runner=fail_runner,
        sampler=lambda: {"disk_free_bytes": 1000, "disk_total_bytes": 2000, "containers": []},
        clock=lambda: 0.0,
        sleep=lambda _dt: None,
    )
    assert fail_summary["status"] == "FAIL"
    assert fail_summary["errors_total"] == 1
    assert fail_summary["cleanup_attempted"] is True
    assert fail_summary["cleanup_ok"] is True
    assert any("down" in c and "-v" in c for c in fail_cmds)


def test_check_notices_repo_and_missing_file_failure(tmp_path):
    report = check_notices.check_notices(ROOT)
    assert report["ok"] is True, report["errors"]
    assert len(report["checked_files"]) == len(check_notices.REQUIRED_NOTICE_FILES)
    assert "apps/web/package.json" in report["manifests"]
    assert "apps/desktop/src-tauri/Cargo.toml" in report["manifests"]

    # Empty repo fixture fails closed.
    bad = check_notices.check_notices(tmp_path)
    assert bad["ok"] is False
    assert any("LICENSE" in err for err in bad["errors"])
    assert any("THIRD_PARTY_NOTICES.md" in err for err in bad["errors"])
