"""Tests for unsigned image release helper scripts (no Docker daemon required)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools" / "release"
sys.path.insert(0, str(TOOLS))

import release_manifest  # noqa: E402
import release_utils  # noqa: E402


def _digest(label: str) -> str:
    return "sha256:" + hashlib.sha256(label.encode()).hexdigest()


def _write_results(results_dir: Path, *, mismatch: bool = False) -> None:
    results_dir.mkdir(parents=True, exist_ok=True)
    for index, name in enumerate(("control", "caddy", "egress", "overlay", "egress-core")):
        first = {"manifest_digest": _digest(f"{name}:manifest"), "config_digest": _digest(f"{name}:config")}
        second = dict(first)
        if mismatch and name == "control":
            second["manifest_digest"] = _digest("drift")
        (results_dir / f"{name}-1.json").write_text(json.dumps(first), encoding="utf-8")
        (results_dir / f"{name}-2.json").write_text(json.dumps(second), encoding="utf-8")


def test_compare_and_finalize_write_unsigned_manifest_and_lock(tmp_path):
    results = tmp_path / "results"
    _write_results(results)
    expected = release_manifest.compare_results(results)
    assert expected["images"]["control"]["ref"] == "ghcr.io/codemzt/ownmesh-control-plane"
    assert expected["images"]["egress"]["ref"] == "ghcr.io/codemzt/ownmesh-egress"
    assert expected["upstream"]["headscale"] == {
        "ref": "docker.io/headscale/headscale",
        "digest": "sha256:7df600913703726b2ff43ee36daf1d52d281623983469856666f7c001802c2ce",
    }
    commit = "a" * 40
    manifest = release_manifest.build_release_manifest(
        expected,
        commit=commit,
        short=commit[:12],
        epoch=1234567890,
        buildkit_version="v0.35.2",
        buildkit_image=(
            "moby/buildkit:v0.35.2@"
            "sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c"
        ),
        buildx_version="github.com/docker/buildx v0.39.1",
    )
    assert manifest["schema"] == 1
    assert manifest["status"] == "unsigned-m0.5"
    assert manifest["signed"] is False
    assert manifest["provenance"] is False
    assert manifest["sbom"] is False
    assert manifest["source_date_epoch"] == 1234567890
    assert manifest["platform"] == "linux/amd64"
    assert manifest["images"]["control"]["tag"] == "sha-aaaaaaaaaaaa"
    assert manifest["images"]["control"]["pushed_ref"] == "ghcr.io/codemzt/ownmesh-control-plane:sha-aaaaaaaaaaaa"
    assert manifest["images"]["control"]["manifest_digest"] == _digest("control:manifest")
    assert manifest["images"]["control"]["config_digest"] == _digest("control:config")
    assert manifest["images"]["control"]["matches"] is True
    assert manifest["internal_images"]["egress-core"]["pushed"] is False
    assert manifest["upstream"]["headscale"]["digest"].startswith("sha256:7df60091")

    lock_text = release_manifest.build_lock_text(expected)
    lock = tomllib.loads(lock_text)
    assert lock["schema"] == 1
    assert lock["status"] == "release-unsigned"
    assert lock["resolved"] is True
    assert lock["images"]["control"] == {
        "ref": "ghcr.io/codemzt/ownmesh-control-plane",
        "digest": _digest("control:manifest"),
    }
    assert lock["images"]["egress"]["ref"] == "ghcr.io/codemzt/ownmesh-egress"
    assert lock["images"]["headscale"]["ref"] == "docker.io/headscale/headscale"
    assert lock["images"]["headscale"]["digest"] == manifest["upstream"]["headscale"]["digest"]
    assert lock["images"]["overlay"]["ref"] == "ghcr.io/codemzt/ownmesh-overlay"


def test_compare_fails_when_two_builds_drift(tmp_path):
    results = tmp_path / "results"
    _write_results(results, mismatch=True)
    with pytest.raises(ValueError, match="different manifest digests"):
        release_manifest.compare_results(results)


def test_cli_compare_finalize_and_digest(tmp_path):
    results = tmp_path / "results"
    _write_results(results)
    expected = tmp_path / "expected.json"
    manifest = tmp_path / "release-manifest.json"
    lock = tmp_path / "images.lock.toml"
    commit = "b" * 40
    run = lambda *args: subprocess.run(  # noqa: E731
        [sys.executable, str(TOOLS / "release_manifest.py"), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    proc = run("compare", "--results-dir", str(results), "--out", str(expected))
    assert proc.returncode == 0, proc.stderr
    proc = run(
        "finalize",
        "--expected",
        str(expected),
        "--manifest",
        str(manifest),
        "--lock",
        str(lock),
        "--commit",
        commit,
        "--short",
        commit[:12],
        "--epoch",
        "1234567890",
        "--buildkit-version",
        "v0.35.2",
        "--buildkit-image",
        "moby/buildkit:v0.35.2@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c",
        "--buildx-version",
        "buildx v0.39.1",
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(manifest.read_text(encoding="utf-8"))
    assert data["commit"] == commit
    assert tomllib.loads(lock.read_text(encoding="utf-8"))["status"] == "release-unsigned"
    proc = run("digest", "--expected", str(expected), "--image", "caddy")
    assert proc.returncode == 0 and proc.stdout.strip() == _digest("caddy:manifest")
    proc = run("ref", "--image", "overlay")
    assert proc.returncode == 0 and proc.stdout.strip() == "ghcr.io/codemzt/ownmesh-overlay"


def _write_oci_layout(root: Path) -> None:
    blobs = root / "blobs" / "sha256"
    blobs.mkdir(parents=True)
    config = b'{"architecture":"amd64","os":"linux"}'
    config_digest = hashlib.sha256(config).hexdigest()
    (blobs / config_digest).write_bytes(config)
    manifest = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": f"sha256:{config_digest}",
                "size": len(config),
            },
            "layers": [],
        },
        separators=(",", ":"),
    ).encode()
    manifest_digest = hashlib.sha256(manifest).hexdigest()
    (blobs / manifest_digest).write_bytes(manifest)
    index = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": f"sha256:{manifest_digest}",
                    "size": len(manifest),
                    "platform": {"os": "linux", "architecture": "amd64"},
                }
            ],
        },
        separators=(",", ":"),
    ).encode()
    (root / "index.json").write_bytes(index)
    (root / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}\n', encoding="utf-8")


def test_release_utils_normalize_metadata_and_oci_layout(tmp_path):
    meta = tmp_path / "meta.json"
    meta.write_text(
        json.dumps(
            {
                "containerimage.digest": _digest("manifest"),
                "containerimage.config.digest": _digest("config"),
            }
        ),
        encoding="utf-8",
    )
    assert release_utils.normalize_metadata(meta) == {
        "manifest_digest": _digest("manifest"),
        "config_digest": _digest("config"),
    }
    layout = tmp_path / "layout"
    _write_oci_layout(layout)
    digests = release_utils.oci_layout_digests(layout)
    assert digests["config_digest"] == "sha256:" + hashlib.sha256(b'{"architecture":"amd64","os":"linux"}').hexdigest()
    assert digests["manifest_digest"].startswith("sha256:")

    tar_path = tmp_path / "layout.tar"
    with tarfile.open(tar_path, "w") as tf:
        for path in sorted(layout.rglob("*")):
            if path.is_file():
                tf.add(path, arcname=path.relative_to(layout).as_posix())
    assert release_utils.oci_layout_digests(tar_path) == digests


def test_rebuild_and_r9_compare_scripts_help():
    for script in ("rebuild-compare.py", "r9-compare.py"):
        proc = subprocess.run(
            [sys.executable, str(TOOLS / script), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr


def test_release_dockerfiles_disable_vcs_and_accept_source_date_epoch():
    for rel in (
        "deploy/images/control-plane/Dockerfile",
        "deploy/images/caddy/Dockerfile",
        "deploy/images/egress/Dockerfile",
        "deploy/images/egress/Dockerfile.dataplane",
        "deploy/images/overlay-client/Dockerfile",
    ):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "ARG SOURCE_DATE_EPOCH" in text, rel
    caddy = (ROOT / "deploy/images/caddy/Dockerfile").read_text(encoding="utf-8")
    assert "go build -trimpath -buildvcs=false" in caddy
    egress = (ROOT / "deploy/images/egress/Dockerfile").read_text(encoding="utf-8")
    assert egress.count("-buildvcs=false") == 2
