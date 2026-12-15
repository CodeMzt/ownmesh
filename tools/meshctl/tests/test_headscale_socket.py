"""Headscale runtime socket lifecycle tests (synthetic config and temp directories only)."""

from __future__ import annotations

import os
import socket
import stat
from pathlib import PurePosixPath

import pytest
import yaml
from meshctl.compose_render import compose_files
from meshctl.render import render_all
from meshctl.restore_publish import validate_restore_tree_links
from meshctl.services import render_headscale_config, render_headscale_yaml
from meshctl.util import MeshctlError

SOCKET_PATH = "/tmp/ownmesh-headscale.sock"
PERSISTENT_DIR = PurePosixPath("/var/lib/headscale")


def _volume_parts(spec: str) -> tuple[str, str, str]:
    parts = spec.split(":")
    if len(parts) == 2:
        return parts[0], parts[1], ""
    if len(parts) == 3:
        return parts[0], parts[1], parts[2]
    raise AssertionError(f"unexpected volume syntax: {spec!r}")


def test_rendered_headscale_socket_is_runtime_tmpfs_only(example_dep):
    config = render_headscale_config(example_dep)
    socket_path = config["unix_socket"]
    assert socket_path == SOCKET_PATH
    assert config["unix_socket_permission"] == "0770"
    posix_socket = PurePosixPath(socket_path)
    assert posix_socket.parent == PurePosixPath("/tmp")
    assert posix_socket.name == "ownmesh-headscale.sock"
    assert not posix_socket.is_relative_to(PERSISTENT_DIR)
    for key in ("database", "noise"):
        blob = str(config[key])
        assert SOCKET_PATH not in blob
        assert "headscale.sock" not in blob
    database_path = config["database"]["sqlite"]["path"]
    assert database_path == "/var/lib/headscale/state.sqlite"
    assert PurePosixPath(database_path).is_relative_to(PERSISTENT_DIR)

    rendered_yaml = render_headscale_yaml(example_dep)
    parsed = yaml.safe_load(rendered_yaml)
    assert parsed["unix_socket"] == SOCKET_PATH
    assert parsed["unix_socket_permission"] == "0770"


def test_headscale_compose_lifecycle_keeps_socket_on_tmpfs_and_cli_reads_config(example_dep):
    rendered = render_all(example_dep, profile="single-host")
    parsed_config = yaml.safe_load(rendered.files["headscale/config.yaml"])
    socket_path = PurePosixPath(parsed_config["unix_socket"])
    assert socket_path == PurePosixPath(SOCKET_PATH)

    projects = {
        name: yaml.safe_load(text)
        for name, text in compose_files().items()
        if name in ("compose.single-host.yml", "compose.split-control.yml")
    }
    assert set(projects) == {"compose.single-host.yml", "compose.split-control.yml"}
    for name, project in projects.items():
        service = project["services"]["headscale"]
        assert service["read_only"] is True
        tmpfs = service.get("tmpfs") or []
        assert any(str(entry) == "/tmp" or str(entry).startswith("/tmp:") for entry in tmpfs), name
        assert service["command"] == ["--config", "/etc/headscale/config.yaml", "serve"]
        healthcheck = service["healthcheck"]["test"]
        assert healthcheck == ["CMD", "/ko-app/headscale", "health"]
        assert not service.get("environment"), name
        mounts = [_volume_parts(str(entry)) for entry in service.get("volumes", [])]
        targets = {target for _, target, _ in mounts}
        assert "/var/lib/headscale" in targets, name
        assert all(not PurePosixPath(target).is_relative_to("/tmp") for target in targets), name
        config_mounts = [
            (source, mode)
            for source, target, mode in mounts
            if target == "/etc/headscale"
        ]
        assert config_mounts == [("${MESH_STATE_ROOT}/config/headscale", "ro")], name
        persistent_mounts = [
            source
            for source, target, _ in mounts
            if target == "/var/lib/headscale"
        ]
        assert persistent_mounts == ["headscale-data"], name


def test_persistent_headscale_tree_never_carries_socket_across_restart_and_restore(tmp_path):
    config = render_headscale_config({})
    socket_path = PurePosixPath(config["unix_socket"])
    assert socket_path == PurePosixPath(SOCKET_PATH)
    data_dir = tmp_path / "headscale-data"
    data_dir.mkdir()
    durable = {
        "state.sqlite": b"synthetic sqlite placeholder",
        "noise_private.key": b"synthetic noise key",
        "derp_server_private.key": b"synthetic derp key",
    }
    for name, payload in durable.items():
        (data_dir / name).write_bytes(payload)

    runtime_tmpfs = tmp_path / "tmpfs"
    runtime_tmpfs.mkdir()
    socket_relative = socket_path.relative_to("/tmp")
    runtime_socket = runtime_tmpfs / socket_relative
    runtime_socket.write_text("runtime socket placeholder", encoding="utf-8")
    assert runtime_socket.exists()
    assert sorted(path.name for path in data_dir.iterdir()) == sorted(durable)

    # Container stop/recreate clears the per-container tmpfs; the durable volume
    # must still be free of runtime socket artifacts before backup/restore.
    runtime_socket.unlink()
    runtime_tmpfs.rmdir()
    assert not any(path.name.endswith(".sock") for path in data_dir.rglob("*"))

    restored = tmp_path / "restored"
    restored_headscale = restored / "headscale"
    restored_headscale.mkdir(parents=True)
    for name, payload in durable.items():
        (restored_headscale / name).write_bytes(payload)
    validate_restore_tree_links(restored)


@pytest.mark.skipif(os.name == "nt" or not hasattr(socket, "AF_UNIX"), reason="requires POSIX Unix sockets")
def test_restore_validation_still_rejects_runtime_socket_non_regular_entry(tmp_path):
    restored = tmp_path / "restored"
    headscale = restored / "headscale"
    headscale.mkdir(parents=True)
    (headscale / "state.sqlite").write_bytes(b"synthetic sqlite placeholder")
    validate_restore_tree_links(restored)

    # A pre-fix or unexpected socket in the persistent tree must remain a hard
    # restore failure; validation must not be relaxed to accept non-regular files.
    stale_socket = headscale / "headscale.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(str(stale_socket))
        assert stat.S_ISSOCK(stale_socket.lstat().st_mode)
    with pytest.raises(MeshctlError) as exc:
        validate_restore_tree_links(restored)
    assert exc.value.code == "BAK076"
    assert "non-regular" in exc.value.message
    assert str(stale_socket).endswith("headscale/headscale.sock")
