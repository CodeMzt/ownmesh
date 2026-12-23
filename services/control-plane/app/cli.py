"""``ownmesh-control`` / ``python -m app.cli`` operator helper.

Commands cover M0.5 operations that do not need a running HTTP server:
database migration, first-time secret initialization, signing-key rotation,
restore quarantine status/entry/reconciliation, and serving one listener.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import os
import sys
from collections.abc import Sequence
from contextlib import contextmanager

from app.config import ConfigError, Settings, load_config
from app.db import migrate
from app.db.database import Database
from app.logging import configure_logging, reset_logging
from app.services import keys as keys_service
from app.services import ops as ops_service
from app.services.secrets import SecretsError
from app.services.store import get_revisions, now_s


def _load(args) -> Settings:
    if not args.config:
        raise ConfigError("--config <control.toml> is required")
    return load_config(args.config, env=os.environ)


def _open_runtime(settings: Settings, *, initialize: bool = False, admin_password: str | None = None,
                  totp_secret: str | None = None):
    from app.runtime import Runtime

    return Runtime.open(settings, initialize=initialize, admin_password=admin_password, totp_secret=totp_secret)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def _cmd_db_upgrade(args) -> int:
    settings = _load(args)
    migrate.upgrade(settings.db.path, "head")
    if args.bootstrap_keys:
        from app.services.bootstrap_keys import import_bootstrap_keys
        from app.services.secrets import SecretStore

        db = Database(settings.db.path)
        try:
            import_bootstrap_keys(db, SecretStore(settings))
        finally:
            db.dispose()
    print(json.dumps({"ok": True, "db": settings.db.path, "revision": migrate.current_revision(settings.db.path)}))
    return 0


def _cmd_db_current(args) -> int:
    settings = _load(args)
    print(json.dumps({"db": settings.db.path, "revision": migrate.current_revision(settings.db.path), "head": migrate.head_revision()}))
    return 0


def _cmd_init(args) -> int:
    settings = _load(args)
    password = args.admin_password or os.environ.get("OWNMESH_ADMIN_PASSWORD")
    if password is None and not args.no_admin:
        if sys.stdin.isatty():
            first = getpass.getpass("New admin password: ")
            second = getpass.getpass("Repeat admin password: ")
            if first != second:
                print("passwords do not match", file=sys.stderr)
                return 2
            password = first
        else:
            password = sys.stdin.readline().strip() or None
    totp_seed = args.totp_seed or os.environ.get("OWNMESH_TOTP_SEED")
    runtime = _open_runtime(settings, initialize=True, admin_password=password, totp_secret=totp_seed)
    with runtime.db.read() as conn:
        revs = get_revisions(conn)
        instance_id = runtime.instance_id
    summary = {
        "ok": True,
        "instance_id": instance_id,
        "secrets_dir": str(runtime.secrets.dir),
        "state_dir": str(runtime.secrets.state_dir),
        "admin_verifier": runtime.secrets.read_verifier() is not None,
        "admin_totp": runtime.secrets.read_totp_text() is not None,
        "revisions": revs,
    }
    runtime.close()
    print(json.dumps(summary))
    return 0


def _cmd_first_device(args) -> int:
    """Private pipe to meshctl. Never print a credential at a terminal."""
    from app.errors import ProblemError
    from app.first_device import issue_first_device
    from app.runtime import Runtime

    if sys.stdout.isatty():
        print("Use meshctl device add --bundle-out FILE", file=sys.stderr)
        return 2
    try:
        settings = _load(args)
        if settings.development.fake_headscale or not settings.headscale.base_url:
            raise ProblemError("headscale_unavailable")
        runtime = Runtime.open(settings, service_start=False)
        try:
            raw = asyncio.run(issue_first_device(runtime, args.name, args.platform))
        finally:
            runtime.close()
        sys.stdout.buffer.write(raw)
        sys.stdout.buffer.flush()
        return 0
    except ProblemError as exc:
        print(exc.code, file=sys.stderr)
    except Exception:
        print("first_device_failed", file=sys.stderr)
    return 1


def _cmd_key(args) -> int:
    settings = _load(args)
    runtime = _open_runtime(settings)
    try:
        action = args.key_action
        now = now_s()
        if action == "list":
            with runtime.db.read() as conn:
                rows = runtime.keys.rows(conn, args.purpose) if args.purpose else [
                    r for purpose in ("target_certificate", "host_policy", "password_ticket", "audit_archive")
                    for r in runtime.keys.rows(conn, purpose)
                ]
            out = [{"kid": r["kid"], "purpose": r["purpose"], "status": r["status"]} for r in rows]
            print(json.dumps({"keys": out}))
            return 0
        if action == "announce-next-authority":
            kid = keys_service.announce_next_authority(runtime.db, runtime.secrets, now)
            print(json.dumps({"ok": True, "kid": kid, "status": "next"}))
            return 0
        if action == "promote-authority":
            keys_service.promote_authority(runtime.db, runtime.secrets, args.kid, now)
            print(json.dumps({"ok": True, "kid": args.kid, "status": "active"}))
            return 0
        if action == "transition-authority":
            keys_service.transition_authority(runtime.db, runtime.secrets, args.kid, args.to_status, now)
            print(json.dumps({"ok": True, "kid": args.kid, "status": args.to_status}))
            return 0
        if action == "add-host-key":
            kid = keys_service.add_host_key(runtime.db, runtime.secrets, args.purpose, now)
            print(json.dumps({"ok": True, "kid": kid, "purpose": args.purpose, "status": "pending"}))
            return 0
        if action == "activate-host-key":
            keys_service.activate_host_key(runtime.db, runtime.secrets, args.purpose, args.kid, now)
            print(json.dumps({"ok": True, "kid": args.kid, "purpose": args.purpose, "status": "active"}))
            return 0
        if action == "retire-host-key":
            keys_service.retire_host_key(runtime.db, runtime.secrets, args.purpose, args.kid, now)
            print(json.dumps({"ok": True, "kid": args.kid, "purpose": args.purpose, "status": "retired"}))
            return 0
    finally:
        runtime.close()
    print(f"unknown key action {args.key_action}", file=sys.stderr)
    return 2


def _cmd_restore(args) -> int:
    settings = _load(args)
    if args.restore_action == "status":
        db = Database(settings.db.path)
        try:
            print(json.dumps(ops_service.restore_status(db)))
        finally:
            db.dispose()
        return 0
    if args.restore_action == "enter-quarantine":
        db = Database(settings.db.path)
        try:
            print(json.dumps(ops_service.enter_quarantine(db, backup_id=args.backup_id or ("backup_" + os.urandom(8).hex()))))
        finally:
            db.dispose()
        return 0
    if args.restore_action == "clear-quarantine":
        if not args.confirm:
            print("refusing to clear quarantine without --confirm", file=sys.stderr)
            return 2
        runtime = _open_runtime(settings)
        try:
            print(json.dumps(ops_service.clear_quarantine(runtime)))
        finally:
            runtime.close()
        return 0
    return 2


@contextmanager
def _control_socket(path: str):
    """Bind before serving so Uvicorn cannot expose the default mode 0666."""
    import socket
    import stat
    from pathlib import Path

    target = Path(path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        try:
            previous = target.lstat()
        except FileNotFoundError:
            previous = None
        if previous:
            if not stat.S_ISSOCK(previous.st_mode) or previous.st_uid != os.geteuid():
                raise RuntimeError("unexpected file at control socket path")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                probe.settimeout(1)
                try:
                    probe.connect(path)
                except ConnectionRefusedError:
                    target.unlink()
                else:
                    raise RuntimeError("control socket is already in use")
        sock.bind(path)
        inode = target.lstat().st_ino
        try:
            os.chown(target, -1, target.parent.stat().st_gid)
            target.chmod(0o660)
            yield sock
        finally:
            try:
                if target.lstat().st_ino == inode:
                    target.unlink()
            except FileNotFoundError:
                pass


def _cmd_serve(args) -> int:
    import asyncio

    import uvicorn

    settings = _load(args)
    configure_logging(settings.logging)
    runtime = None
    try:
        runtime = _open_runtime(settings)
        from app.app import create_app

        if args.listener == "all":
            # One control-plane process serving all three roles: the Caddy-facing
            # Unix socket, the loopback egress-service listener, and the loopback
            # ops listener. Used by the container entrypoint; each listener still
            # gets its own listener gate and Host/vhost policy.
            uds_app = create_app(runtime, "uds")
            egress_app = create_app(runtime, "egress")
            ops_app = create_app(runtime, "ops")

            def _split(bind: str) -> tuple[str, int]:
                host, port_s = bind.rsplit(":", 1)
                return host.strip("[]"), int(port_s)

            egress_host, egress_port = _split(settings.server.egress_auth_bind)
            ops_host, ops_port = _split(settings.server.ops_bind)
            configs = [
                uvicorn.Config(
                    uds_app,
                    uds=settings.server.socket_path,
                    log_level=settings.logging.level,
                    log_config=None,
                    lifespan="on",
                    access_log=False,  # Safe access logs come from app.logging.
                    timeout_graceful_shutdown=settings.server.shutdown_grace_s,
                ),
                uvicorn.Config(
                    egress_app,
                    host=egress_host,
                    port=egress_port,
                    log_level=settings.logging.level,
                    log_config=None,
                    lifespan="on",
                    access_log=False,  # Safe access logs come from app.logging.
                    timeout_graceful_shutdown=settings.server.shutdown_grace_s,
                ),
                uvicorn.Config(
                    ops_app,
                    host=ops_host,
                    port=ops_port,
                    log_level=settings.logging.level,
                    log_config=None,
                    lifespan="on",
                    access_log=False,  # Safe access logs come from app.logging.
                    timeout_graceful_shutdown=settings.server.shutdown_grace_s,
                ),
            ]

            class Listener(uvicorn.Server):
                def handle_exit(self, sig, frame):
                    runtime.hub.shutdown()
                    for listener in servers:
                        listener.should_exit = True

            servers = [Listener(c) for c in configs]

            async def _run_all() -> None:
                # Only the UDS lifespan owns the shared runtime workers.
                for c in configs[1:]:
                    c.lifespan = "off"
                with _control_socket(settings.server.socket_path) as sock:
                    await asyncio.gather(servers[0].serve(sockets=[sock]), *(s.serve() for s in servers[1:]))

            asyncio.run(_run_all())
            return 0

        app = create_app(runtime, args.listener)
        if args.listener == "uds":
            with _control_socket(settings.server.socket_path) as sock:
                class UDSListener(uvicorn.Server):
                    def handle_exit(self, sig, frame):
                        runtime.hub.shutdown()
                        super().handle_exit(sig, frame)

                UDSListener(uvicorn.Config(
                    app,
                    log_level=settings.logging.level,
                    log_config=None,
                    access_log=False,
                    timeout_graceful_shutdown=settings.server.shutdown_grace_s,
                )).run(sockets=[sock])
        else:
            bind = settings.server.ops_bind if args.listener == "ops" else settings.server.egress_auth_bind
            host, port_s = bind.rsplit(":", 1)
            uvicorn.run(
                app,
                host=host.strip("[]"),
                port=int(port_s),
                log_level=settings.logging.level,
                log_config=None,
                access_log=False,
            )
        return 0
    finally:
        if runtime is not None:
            runtime.close()
        reset_logging()


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ownmesh-control", description="OwnMesh control-plane helper (M0.5)")
    parser.add_argument("--config", help="path to control.toml")
    sub = parser.add_subparsers(dest="command", required=True)

    db = sub.add_parser("db", help="database migrations")
    db_sub = db.add_subparsers(dest="db_action", required=True)
    db_sub.add_parser("upgrade").add_argument(
        "--bootstrap-keys", action="store_true", help="import initial public keys from meshctl's mounted manifest"
    )
    db_sub.add_parser("current")

    init = sub.add_parser("init", help="initialize secrets, keys and the admin verifier")
    init.add_argument("--admin-password", help="admin password (prefer stdin or OWNMESH_ADMIN_PASSWORD)")
    init.add_argument("--totp-seed", help="Base32 TOTP seed (prefer OWNMESH_TOTP_SEED)")
    init.add_argument("--no-admin", action="store_true", help="do not set an admin verifier")

    first = sub.add_parser("first-device", help="local handoff to meshctl device add")
    first.add_argument("--name", required=True)
    first.add_argument("--platform", required=True)

    key = sub.add_parser("key", help="signing-key lifecycle")
    key_sub = key.add_subparsers(dest="key_action", required=True)
    klist = key_sub.add_parser("list")
    klist.add_argument("--purpose", choices=["target_certificate", "host_policy", "password_ticket", "audit_archive"])
    key_sub.add_parser("announce-next-authority")
    promote = key_sub.add_parser("promote-authority")
    promote.add_argument("kid")
    trans = key_sub.add_parser("transition-authority")
    trans.add_argument("kid")
    trans.add_argument("to_status", choices=["verify_only", "retired"])
    for name in ("add-host-key", "activate-host-key", "retire-host-key"):
        p = key_sub.add_parser(name)
        p.add_argument("purpose", choices=["host_policy", "password_ticket"])
        if name != "add-host-key":
            p.add_argument("kid")

    restore = sub.add_parser("restore", help="restore quarantine helpers")
    restore_sub = restore.add_subparsers(dest="restore_action", required=True)
    restore_sub.add_parser("status")
    enter = restore_sub.add_parser("enter-quarantine")
    enter.add_argument("--backup-id")
    clear = restore_sub.add_parser("clear-quarantine")
    clear.add_argument("--confirm", action="store_true")

    serve = sub.add_parser("serve", help="serve one listener (uds, egress, ops) or all")
    serve.add_argument("--listener", choices=["uds", "egress", "ops", "all"], default="uds")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "db":
            return _cmd_db_upgrade(args) if args.db_action == "upgrade" else _cmd_db_current(args)
        if args.command == "init":
            return _cmd_init(args)
        if args.command == "first-device":
            return _cmd_first_device(args)
        if args.command == "key":
            return _cmd_key(args)
        if args.command == "restore":
            return _cmd_restore(args)
        if args.command == "serve":
            return _cmd_serve(args)
    except (ConfigError, SecretsError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
