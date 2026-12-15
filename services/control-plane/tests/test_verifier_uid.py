"""Real UID/GID 10001 + read-only-rootfs admin verifier migration checks.

Run this module only inside a disposable Linux sandbox where the pytest process
itself runs as real UID/GID 10001:10001, the root filesystem is mounted read-only,
and only a minimal tmpfs scratch directory is writable.  Normal test runs skip the
module; OWNMESH_VERIFIER_UID_REQUIRED=1 turns missing sandbox preconditions into a
hard collection failure so the dedicated CI step cannot silently skip.
"""

from __future__ import annotations

import base64
import contextlib
import errno
import hashlib
import json
import os
import secrets as stdlib_secrets
import shutil
import stat
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.app import create_app
from app.config import make_test_config
from app.db import migrate, schema
from app.domain.password import legacy_scrypt_hash, verify_password
from app.domain.totp import current_step, decode_totp_seed, totp_code
from app.runtime import Runtime
from app.services.store import now_s

REQUIRED_UID = 10001
REQUIRED_GID = 10001
REQUIRED_ENV = "OWNMESH_VERIFIER_UID_REQUIRED"

# Disposable synthetic credentials only; never real secrets.
ADMIN_PASSWORD = "synthetic-uid10001-admin-password"
TOTP_SEED = base64.b32encode(bytes(range(1, 21))).decode("ascii").rstrip("=")
ADMIN_ORIGIN = "https://admin.example.test"
SOURCE_IP = "100.64.0.10"


def _mount_record(mountpoint: str) -> tuple[set[str], str, set[str]] | None:
    try:
        raw = Path("/proc/self/mountinfo").read_text(encoding="utf-8")
    except OSError:
        return None
    found: tuple[set[str], str, set[str]] | None = None
    for line in raw.splitlines():
        left, sep, right = line.partition(" - ")
        if not sep:
            continue
        parts = left.split()
        if len(parts) < 6 or parts[4] != mountpoint:
            continue
        right_parts = right.split()
        fstype = right_parts[0] if right_parts else ""
        super_options = set(right_parts[2].split(",")) if len(right_parts) > 2 else set()
        found = (set(parts[5].split(",")), fstype, super_options)
    return found


def _real_uid_ready() -> bool:
    if os.name != "posix" or not hasattr(os, "geteuid"):
        return False
    return (
        os.getuid() == REQUIRED_UID
        and os.geteuid() == REQUIRED_UID
        and os.getgid() == REQUIRED_GID
        and os.getegid() == REQUIRED_GID
    )


def _sandbox_preconditions_ready() -> bool:
    if not _real_uid_ready():
        return False
    root = _mount_record("/")
    if root is None:
        return False
    root_options, _, root_super_options = root
    if "ro" not in root_options and "ro" not in root_super_options:
        return False
    tmp = Path(os.environ.get("TMPDIR", "/tmp")).resolve()
    tmp_record = _mount_record(str(tmp))
    if tmp_record is None:
        return False
    tmp_options, fstype, tmp_super_options = tmp_record
    if fstype != "tmpfs":
        return False
    return "rw" in tmp_options or "rw" in tmp_super_options


_SANDBOX_READY = _sandbox_preconditions_ready()
if not _SANDBOX_READY and os.environ.get(REQUIRED_ENV) == "1":
    raise RuntimeError(
        "verifier UID sandbox preconditions failed: require real UID/GID 10001:10001, "
        "read-only / mount, and writable tmpfs TMPDIR"
    )
pytestmark = pytest.mark.skipif(
    not _SANDBOX_READY,
    reason="requires real UID:GID 10001:10001 on a read-only rootfs with writable tmpfs TMPDIR",
)


def _assert_owner_mode(path: Path, *, mode: int, kind: str) -> None:
    info = os.lstat(path)
    assert not stat.S_ISLNK(info.st_mode), path
    if kind == "dir":
        assert stat.S_ISDIR(info.st_mode), path
    else:
        assert stat.S_ISREG(info.st_mode), path
    assert stat.S_IMODE(info.st_mode) == mode, (path, oct(stat.S_IMODE(info.st_mode)))
    assert info.st_uid == REQUIRED_UID and info.st_gid == REQUIRED_GID, (path, info.st_uid, info.st_gid)


def _cleanup_tree(root: Path) -> None:
    if not root.exists():
        return
    for dirpath, _dirnames, _filenames in os.walk(root, topdown=True):
        try:
            os.chmod(dirpath, 0o700)
        except OSError:
            pass
    for dirpath, _dirnames, filenames in os.walk(root, topdown=False):
        for name in filenames:
            try:
                os.chmod(Path(dirpath) / name, 0o600)
            except OSError:
                pass
    shutil.rmtree(root, ignore_errors=True)


@pytest.fixture(autouse=True)
def _assert_real_sandbox() -> Iterator[None]:
    assert os.getuid() == REQUIRED_UID and os.geteuid() == REQUIRED_UID
    assert os.getgid() == REQUIRED_GID and os.getegid() == REQUIRED_GID
    root_record = _mount_record("/")
    assert root_record is not None
    root_options, _, root_super_options = root_record
    assert "ro" in root_options or "ro" in root_super_options, "root filesystem must be read-only"
    tmp = Path(os.environ.get("TMPDIR", "/tmp")).resolve()
    tmp_record = _mount_record(str(tmp))
    assert tmp_record is not None
    tmp_options, fstype, tmp_super_options = tmp_record
    assert fstype == "tmpfs", f"TMPDIR must be a tmpfs, got {fstype!r}"
    assert "rw" in tmp_options or "rw" in tmp_super_options, "tmpfs TMPDIR must be writable"
    probe = Path("/.ownmesh-verifier-uid-readonly-probe")
    try:
        fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as exc:
        assert exc.errno in (errno.EROFS, errno.EACCES)
    else:
        os.close(fd)
        probe.unlink(missing_ok=True)
        pytest.fail("root filesystem accepted a write; read-only rootfs is required")
    yield


@contextlib.contextmanager
def _synthetic_root() -> Iterator[Path]:
    tmp_base = Path(os.environ.get("TMPDIR", "/tmp")).resolve()
    root = Path(tempfile.mkdtemp(prefix="om-verifier-uid-", dir=str(tmp_base)))
    old_umask = os.umask(0o077)
    try:
        os.chmod(root, 0o700)
        _assert_owner_mode(root, mode=0o700, kind="dir")
        yield root
    finally:
        os.umask(old_umask)
        _cleanup_tree(root)


def _assert_secret_modes(settings) -> None:
    secrets_dir = Path(settings.secrets.dir)
    state_dir = Path(settings.secrets.state_dir)
    signing_dir = secrets_dir / "signing"
    for directory in (secrets_dir, state_dir, signing_dir):
        _assert_owner_mode(directory, mode=0o700, kind="dir")
    assert sorted(path.name for path in state_dir.iterdir()) == ["admin.totp", "admin.verifier"]
    assert sorted(path.name for path in secrets_dir.iterdir() if path.name != "signing") == [
        "egress.metrics_token",
        "egress.service_token",
        "master.key",
        "ops.token",
    ]
    signing_files = list(signing_dir.iterdir())
    assert len(signing_files) == 4 and all(path.name.endswith(".key") for path in signing_files)
    for path in [*state_dir.iterdir(), *secrets_dir.iterdir(), *signing_files]:
        if path.name == "signing":
            continue
        _assert_owner_mode(path, mode=0o400, kind="file")
    data_dir = Path(settings.db.path).parent
    _assert_owner_mode(data_dir, mode=0o700, kind="dir")


def _start_runtime(root: Path) -> tuple[object, Runtime]:
    settings = make_test_config(root)
    for directory in (
        Path(settings.secrets.dir),
        Path(settings.secrets.state_dir),
        Path(settings.secrets.dir) / "signing",
        Path(settings.db.path).parent,
    ):
        directory.mkdir(mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)
        _assert_owner_mode(directory, mode=0o700, kind="dir")
    migrate.upgrade(Path(settings.db.path))
    runtime = Runtime.open(
        settings,
        initialize=True,
        admin_password=ADMIN_PASSWORD,
        totp_secret=TOTP_SEED,
    )
    return settings, runtime


def _replace_secret(path: Path, content: str) -> None:
    tmp = path.parent / f".uid-test-{os.getpid()}-{stdlib_secrets.token_hex(8)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(content.encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o400)
        os.replace(tmp, path)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        tmp.unlink(missing_ok=True)
        raise
    _assert_owner_mode(path, mode=0o400, kind="file")


def _seed_source(runtime: Runtime) -> None:
    ts = now_s()
    with runtime.db.write() as conn:
        conn.execute(
            schema.devices.insert().values(
                id="dev_uid10001_source",
                name="uid10001-source",
                kind="client",
                platform="uid-test",
                status="active",
                ipv4=SOURCE_IP,
                ipv6=None,
                address_conflict=None,
                headscale_user=None,
                headscale_node_id=None,
                headscale_preauth_id=None,
                preauth_expires_at=None,
                egress_pref="hy2",
                display_title=None,
                display_model=None,
                display_order=0,
                created_at=ts,
                updated_at=ts,
                disabled_at=None,
                revoked_at=None,
                purge_after=None,
            )
        )


def _admin_client(runtime: Runtime) -> TestClient:
    return TestClient(create_app(runtime, "uds"), base_url=ADMIN_ORIGIN)


def _setting(runtime: Runtime, key: str, default=None):
    with runtime.db.read() as conn:
        raw = conn.execute(select(schema.settings.c.value).where(schema.settings.c.key == key)).scalar()
    return default if raw is None else json.loads(raw)


def _session_rows(runtime: Runtime) -> list[dict]:
    with runtime.db.read() as conn:
        return [
            dict(row._mapping)
            for row in conn.execute(select(schema.sessions).order_by(schema.sessions.c.created_at)).all()
        ]


def _audit_count(runtime: Runtime, action: str) -> int:
    with runtime.db.read() as conn:
        value = conn.scalar(
            select(func.count()).select_from(schema.audit_log).where(schema.audit_log.c.action == action)
        )
    return int(value or 0)


def _totp_for_login(runtime: Runtime) -> str:
    raw_last = _setting(runtime, "totp_last_step", None)
    step = current_step(time.time())
    if isinstance(raw_last, int) and not isinstance(raw_last, bool):
        step = max(step, raw_last + 1)
    return totp_code(decode_totp_seed(TOTP_SEED), step)


def _login(runtime: Runtime, client: TestClient, *, password: str = ADMIN_PASSWORD):
    return client.post(
        "/api/v1/session",
        json={"password": password, "code": _totp_for_login(runtime)},
        headers={"X-Forwarded-For": SOURCE_IP},
    )


def _cookie_pair(response) -> str:
    return response.headers["set-cookie"].split(";", 1)[0]


def test_real_uid_10001_scrypt_to_argon2_migration_survives_restart() -> None:
    with _synthetic_root() as root:
        settings, runtime = _start_runtime(root)
        try:
            _seed_source(runtime)
            _assert_secret_modes(settings)
            verifier_path = runtime.secrets.verifier_path
            assert runtime.secrets.read_verifier().startswith("$argon2id$")
            rev_before = _setting(runtime, "verifier_rev")
            assert isinstance(rev_before, int)

            legacy = legacy_scrypt_hash(ADMIN_PASSWORD)
            _replace_secret(verifier_path, legacy + "\n")
            assert verifier_path.read_text(encoding="utf-8").strip() == legacy
            _assert_owner_mode(verifier_path, mode=0o400, kind="file")

            client = _admin_client(runtime)
            response = _login(runtime, client)
            assert response.status_code == 200, response.text
            login_doc = response.json()
            assert login_doc["authenticated"] is True and login_doc["fresh"] is True
            assert "set-cookie" in {key.lower() for key in response.headers}

            upgraded_text = verifier_path.read_text(encoding="utf-8")
            upgraded = upgraded_text.strip()
            assert upgraded.startswith("$argon2id$") and upgraded != legacy
            ok, _ = verify_password(upgraded, ADMIN_PASSWORD)
            assert ok is True
            _assert_secret_modes(settings)
            _assert_owner_mode(verifier_path, mode=0o400, kind="file")

            rev_after = _setting(runtime, "verifier_rev")
            digest_after = _setting(runtime, "verifier_digest")
            assert rev_after == rev_before + 1
            assert digest_after == hashlib.sha256(verifier_path.read_bytes()).hexdigest()
            sessions = _session_rows(runtime)
            assert len(sessions) == 1
            assert sessions[0]["auth_method"] == "password_totp"
            assert sessions[0]["verifier_rev"] == rev_after
            assert _audit_count(runtime, "verifier-upgrade") == 1
            cookie = _cookie_pair(response)
            csrf = login_doc["csrf"]
            assert cookie.startswith("mesh_admin_session=")

            runtime.close()
            runtime = Runtime.open(settings, initialize=False)
            _assert_secret_modes(settings)
            assert verifier_path.read_text(encoding="utf-8") == upgraded_text
            assert _setting(runtime, "verifier_rev") == rev_after
            assert _setting(runtime, "verifier_digest") == digest_after
            assert _audit_count(runtime, "verifier-upgrade") == 1

            restarted = _admin_client(runtime)
            old_session = restarted.get(
                "/api/v1/session",
                headers={"X-Forwarded-For": SOURCE_IP, "Cookie": cookie},
            )
            assert old_session.status_code == 200, old_session.text
            old_doc = old_session.json()
            assert old_doc["authenticated"] is True and old_doc["fresh"] is True
            assert old_doc["csrf"] == csrf

            second = _admin_client(runtime)
            second_response = _login(runtime, second)
            assert second_response.status_code == 200, second_response.text
            assert _setting(runtime, "verifier_rev") == rev_after
            assert verifier_path.read_text(encoding="utf-8") == upgraded_text
            assert _audit_count(runtime, "verifier-upgrade") == 1
            assert len(_session_rows(runtime)) == 2
            _assert_secret_modes(settings)
        finally:
            runtime.close()


def test_real_uid_10001_failed_upgrade_returns_503_without_session() -> None:
    with _synthetic_root() as root:
        settings, runtime = _start_runtime(root)
        try:
            _seed_source(runtime)
            _assert_secret_modes(settings)
            verifier_path = runtime.secrets.verifier_path
            state_dir = runtime.secrets.state_dir
            rev_before = _setting(runtime, "verifier_rev")
            digest_before = _setting(runtime, "verifier_digest")
            legacy = legacy_scrypt_hash(ADMIN_PASSWORD)
            _replace_secret(verifier_path, legacy + "\n")
            entries_before = sorted(path.name for path in state_dir.iterdir())

            os.chmod(state_dir, 0o500)
            try:
                _assert_owner_mode(state_dir, mode=0o500, kind="dir")
                client = _admin_client(runtime)
                response = _login(runtime, client)
                assert response.status_code == 503, response.text
                assert response.headers["content-type"].startswith("application/problem+json")
                assert response.json()["code"] == "verifier_upgrade_failed"
                assert "set-cookie" not in {key.lower() for key in response.headers}
                assert _session_rows(runtime) == []
                assert verifier_path.read_text(encoding="utf-8").strip() == legacy
                _assert_owner_mode(verifier_path, mode=0o400, kind="file")
                assert _setting(runtime, "verifier_rev") == rev_before
                assert _setting(runtime, "verifier_digest") == digest_before
                assert _setting(runtime, "totp_last_step", None) is None
                assert _audit_count(runtime, "verifier-upgrade") == 0
                assert sorted(path.name for path in state_dir.iterdir()) == entries_before
                current = client.get("/api/v1/session", headers={"X-Forwarded-For": SOURCE_IP})
                assert current.status_code == 200 and current.json()["authenticated"] is False

                retry = _login(runtime, _admin_client(runtime))
                assert retry.status_code == 503, retry.text
                assert retry.json()["code"] == "verifier_upgrade_failed"
                assert _session_rows(runtime) == []
                assert verifier_path.read_text(encoding="utf-8").strip() == legacy
                assert _setting(runtime, "verifier_rev") == rev_before
                assert _setting(runtime, "verifier_digest") == digest_before
                assert sorted(path.name for path in state_dir.iterdir()) == entries_before
            finally:
                os.chmod(state_dir, 0o700)

            _assert_secret_modes(settings)
            restored = _admin_client(runtime)
            response = _login(runtime, restored)
            assert response.status_code == 200, response.text
            upgraded = verifier_path.read_text(encoding="utf-8").strip()
            assert upgraded.startswith("$argon2id$") and upgraded != legacy
            _assert_secret_modes(settings)
            assert _setting(runtime, "verifier_rev") == rev_before + 1
            assert _setting(runtime, "verifier_digest") == hashlib.sha256(verifier_path.read_bytes()).hexdigest()
            sessions = _session_rows(runtime)
            assert len(sessions) == 1 and sessions[0]["verifier_rev"] == rev_before + 1
            assert _audit_count(runtime, "verifier-upgrade") == 1
        finally:
            runtime.close()
