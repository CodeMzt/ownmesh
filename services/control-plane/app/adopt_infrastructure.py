"""Local operator CLI: adopt a verified Headscale infrastructure node.

Run inside the selected control-plane container:

    python -m app.adopt_infrastructure --config /etc/ownmesh/control.toml \
        --role control|egress --node-id N --ipv4 IP [--ipv6 IP]

The command only persists a fixed active infrastructure device row
(``dev_control``/``om-dev-control`` or ``dev_egress``/``om-dev-egress``) after
the real Headscale client verifies the node identity, ownership, address set,
prefixes and expiry.  It never accepts secrets on argv, invokes a shell, opens
an HTTP route, or prints raw exception text.  Success writes exactly one compact
JSON object to stdout; failures write one fixed error code to stderr and exit
non-zero.
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import os
import re
import sys
from collections.abc import Sequence
from typing import Any

from sqlalchemy import select

from app.adapters.headscale import HeadscaleClient
from app.config import Settings, load_config
from app.db import schema
from app.errors import ProblemError
from app.runtime import FakeHeadscale, Runtime
from app.services import devices, ops
from app.services.store import append_audit, bump_rev, now_s

ERR_USAGE = "ADOPT_INFRA_USAGE"
ERR_CONFIG = "ADOPT_INFRA_CONFIG"
ERR_RUNTIME = "ADOPT_INFRA_RUNTIME"
ERR_FAKE_RUNTIME = "ADOPT_INFRA_FAKE_RUNTIME"
ERR_ROLE = "ADOPT_INFRA_ROLE"
ERR_NODE_ID = "ADOPT_INFRA_NODE_ID"
ERR_IPV4 = "ADOPT_INFRA_IPV4"
ERR_IPV6 = "ADOPT_INFRA_IPV6"
ERR_PREFIX = "ADOPT_INFRA_PREFIX"
ERR_NODE = "ADOPT_INFRA_NODE"
ERR_HEADSCALE = "ADOPT_INFRA_HEADSCALE"
ERR_IDENTITY = "ADOPT_INFRA_IDENTITY"
ERR_ADDRESS = "ADOPT_INFRA_ADDRESS"
ERR_CONFLICT = "ADOPT_INFRA_CONFLICT"
ERR_QUARANTINED = "ADOPT_INFRA_QUARANTINED"
ERR_FROZEN = "ADOPT_INFRA_FROZEN"
ERR_DEVICE_DISABLED = "ADOPT_INFRA_DEVICE_DISABLED"
ERR_DEVICE_REVOKED = "ADOPT_INFRA_DEVICE_REVOKED"
ERR_DEVICE_STATE = "ADOPT_INFRA_DEVICE_STATE"
ERR_INTERNAL = "ADOPT_INFRA_INTERNAL"

ROLE_SPECS = {
    "control": ("dev_control", "om-dev-control", "dev-control"),
    "egress": ("dev_egress", "om-dev-egress", "dev-egress"),
}
AUDIT_ACTION = "infrastructure-adopt"
_NODE_ID_RE = re.compile(r"^[1-9][0-9]{0,19}$")


class AdoptError(Exception):
    """Fixed-code failure with no raw detail rendered to the operator."""

    def __init__(self, code: str, exit_code: int = 1):
        self.code = code
        self.exit_code = exit_code
        super().__init__(code)


def _validate_role(raw: Any) -> str:
    if not isinstance(raw, str) or raw not in ROLE_SPECS:
        raise AdoptError(ERR_ROLE, 2)
    return raw


def _validate_node_id(raw: Any) -> str:
    if not isinstance(raw, str) or not _NODE_ID_RE.fullmatch(raw) or int(raw) >= 2**64:
        raise AdoptError(ERR_NODE_ID, 2)
    return raw


def _validate_ip(raw: Any, *, version: int, error_code: str) -> str:
    if not isinstance(raw, str) or not raw:
        raise AdoptError(error_code, 2)
    try:
        parsed = ipaddress.IPv4Address(raw) if version == 4 else ipaddress.IPv6Address(raw)
    except ValueError:
        raise AdoptError(error_code, 2) from None
    if str(parsed) != raw:
        raise AdoptError(error_code, 2)
    return str(parsed)


def _mesh_prefixes(settings: Settings) -> tuple[ipaddress.IPv4Network, ipaddress.IPv6Network | None]:
    cidrs = settings.mesh.cidrs
    if not isinstance(cidrs, list) or not cidrs:
        raise AdoptError(ERR_PREFIX)
    try:
        v4 = ipaddress.ip_network(cidrs[0], strict=True)
        v6 = ipaddress.ip_network(cidrs[1], strict=True) if len(cidrs) > 1 else None
    except (TypeError, ValueError):
        raise AdoptError(ERR_PREFIX) from None
    if not isinstance(v4, ipaddress.IPv4Network):
        raise AdoptError(ERR_PREFIX)
    if v6 is not None and not isinstance(v6, ipaddress.IPv6Network):
        raise AdoptError(ERR_PREFIX)
    return v4, v6


def _validate_declared_prefixes(settings: Settings, ipv4: str, ipv6: str | None) -> None:
    v4_net, v6_net = _mesh_prefixes(settings)
    if ipaddress.IPv4Address(ipv4) not in v4_net:
        raise AdoptError(ERR_PREFIX)
    if ipv6 is not None:
        if v6_net is None or ipaddress.IPv6Address(ipv6) not in v6_net:
            raise AdoptError(ERR_PREFIX)


def _is_fake_runtime(runtime: Runtime) -> bool:
    if runtime.settings.development.fake_headscale:
        return True
    if isinstance(runtime.headscale, FakeHeadscale):
        return True
    if not isinstance(runtime.headscale, HeadscaleClient):
        return True
    return getattr(runtime.headscale, "status", None) == "fake"


def _quarantined_conn(runtime: Runtime, conn) -> bool:
    if runtime.restore_env:
        return True
    row = conn.execute(
        select(schema.restore_state.c.quarantined).where(schema.restore_state.c.id == 1)
    ).first()
    return bool(row and row[0] == 1)


def _freeze_active_conn(conn, ts: int) -> bool:
    row = conn.execute(
        select(schema.maintenance.c.freeze_id, schema.maintenance.c.expires_at)
        .where(schema.maintenance.c.id == 1)
    ).first()
    return bool(row is not None and row[0] and row[1] is not None and int(row[1]) > ts)


def _device_row(conn, device_id: str) -> dict[str, Any] | None:
    row = conn.execute(select(schema.devices).where(schema.devices.c.id == device_id)).first()
    return dict(row._mapping) if row is not None else None


def _read_device(runtime: Runtime, device_id: str) -> dict[str, Any] | None:
    with runtime.db.read() as conn:
        return _device_row(conn, device_id)


def _validate_existing(
    existing: dict[str, Any] | None,
    *,
    expected_user: str,
    node_id: str,
    ipv4: str,
    ipv6: str | None,
) -> bool:
    if existing is None:
        return False
    if existing.get("status") == "revoked" or existing.get("revoked_at") is not None:
        raise AdoptError(ERR_DEVICE_REVOKED)
    if existing.get("status") == "disabled" or existing.get("disabled_at") is not None:
        raise AdoptError(ERR_DEVICE_DISABLED)
    if existing.get("status") != "active":
        raise AdoptError(ERR_DEVICE_STATE)
    if existing.get("kind") != "infrastructure":
        raise AdoptError(ERR_CONFLICT)
    if (
        existing.get("headscale_user") != expected_user
        or existing.get("headscale_node_id") != node_id
        or existing.get("ipv4") != ipv4
        or existing.get("ipv6") != ipv6
        or existing.get("address_conflict") is not None
    ):
        raise AdoptError(ERR_CONFLICT)
    return True


async def _verified_node(
    runtime: Runtime,
    *,
    expected_user: str,
    device_id: str,
    node_id: str,
) -> dict[str, Any]:
    lookup_device = {
        "id": device_id,
        "kind": "infrastructure",
        "status": "active",
        "headscale_user": expected_user,
        "headscale_node_id": node_id,
    }
    try:
        node = await devices._node_for(runtime, lookup_device)
    except ProblemError as exc:
        if exc.code == "headscale_conflict":
            raise AdoptError(ERR_IDENTITY) from None
        raise AdoptError(ERR_HEADSCALE) from None
    if node is None or not isinstance(node, dict):
        raise AdoptError(ERR_NODE)
    returned_id = node.get("id")
    if not isinstance(returned_id, str) or returned_id != node_id:
        raise AdoptError(ERR_IDENTITY)
    if node.get("user") != expected_user:
        raise AdoptError(ERR_IDENTITY)
    user_id = node.get("user_id")
    if (
        not isinstance(user_id, str)
        or not _NODE_ID_RE.fullmatch(user_id)
        or int(user_id) >= 2**64
    ):
        raise AdoptError(ERR_IDENTITY)
    addresses = node.get("addresses")
    if not isinstance(addresses, list) or not addresses:
        raise AdoptError(ERR_ADDRESS)
    return node


def _validate_node_addresses(
    runtime: Runtime,
    conn,
    *,
    device_id: str,
    node: dict[str, Any],
    ipv4: str,
    ipv6: str | None,
) -> None:
    valid, node_ipv4, node_ipv6, reason = devices.validate_node_addresses(
        runtime,
        conn,
        {"id": device_id},
        node,
    )
    if not valid:
        if reason == "outside_prefix":
            raise AdoptError(ERR_PREFIX)
        if reason == "address_conflict":
            raise AdoptError(ERR_CONFLICT)
        raise AdoptError(ERR_ADDRESS)
    if (node_ipv4, node_ipv6) != (ipv4, ipv6):
        raise AdoptError(ERR_ADDRESS)


def _check_other_conflicts(
    conn,
    *,
    device_id: str,
    name: str,
    expected_user: str,
    node_id: str,
    creating: bool,
) -> None:
    other_user = conn.execute(
        select(schema.devices.c.id).where(
            schema.devices.c.id != device_id,
            schema.devices.c.headscale_user == expected_user,
        )
    ).first()
    if other_user is not None:
        raise AdoptError(ERR_CONFLICT)
    other_node = conn.execute(
        select(schema.devices.c.id).where(
            schema.devices.c.id != device_id,
            schema.devices.c.headscale_node_id == node_id,
        )
    ).first()
    if other_node is not None:
        raise AdoptError(ERR_CONFLICT)
    if creating:
        other_name = conn.execute(
            select(schema.devices.c.id).where(
                schema.devices.c.id != device_id,
                schema.devices.c.name == name,
                schema.devices.c.status != "revoked",
            )
        ).first()
        if other_name is not None:
            raise AdoptError(ERR_CONFLICT)


async def adopt_infrastructure(
    runtime: Runtime,
    *,
    role: str,
    node_id: str,
    ipv4: str,
    ipv6: str | None = None,
    now: int | None = None,
) -> dict[str, str]:
    """Verify a Headscale infrastructure node and persist its active device row."""

    try:
        role = _validate_role(role)
        device_id, expected_user, fixed_name = ROLE_SPECS[role]
        node_id = _validate_node_id(node_id)
        ipv4 = _validate_ip(ipv4, version=4, error_code=ERR_IPV4)
        ipv6 = _validate_ip(ipv6, version=6, error_code=ERR_IPV6) if ipv6 is not None else None
        if _is_fake_runtime(runtime):
            raise AdoptError(ERR_FAKE_RUNTIME)
        ts = now_s() if now is None else int(now)
        if runtime.is_quarantined():
            raise AdoptError(ERR_QUARANTINED)
        if ops.active_freeze(runtime, ts) is not None:
            raise AdoptError(ERR_FROZEN)
        _validate_declared_prefixes(runtime.settings, ipv4, ipv6)
        existing_initial = _read_device(runtime, device_id)
        _validate_existing(
            existing_initial,
            expected_user=expected_user,
            node_id=node_id,
            ipv4=ipv4,
            ipv6=ipv6,
        )
        node = await _verified_node(
            runtime,
            expected_user=expected_user,
            device_id=device_id,
            node_id=node_id,
        )
        with runtime.db.write() as conn:
            if _quarantined_conn(runtime, conn):
                raise AdoptError(ERR_QUARANTINED)
            if _freeze_active_conn(conn, ts):
                raise AdoptError(ERR_FROZEN)
            current = _device_row(conn, device_id)
            matched = _validate_existing(
                current,
                expected_user=expected_user,
                node_id=node_id,
                ipv4=ipv4,
                ipv6=ipv6,
            )
            _check_other_conflicts(
                conn,
                device_id=device_id,
                name=fixed_name,
                expected_user=expected_user,
                node_id=node_id,
                creating=current is None,
            )
            _validate_node_addresses(
                runtime,
                conn,
                device_id=device_id,
                node=node,
                ipv4=ipv4,
                ipv6=ipv6,
            )
            if matched:
                return {"status": "unchanged", "device_id": device_id, "node_id": node_id}
            conn.execute(
                schema.devices.insert().values(
                    id=device_id,
                    name=fixed_name,
                    kind="infrastructure",
                    platform="linux",
                    status="active",
                    ipv4=ipv4,
                    ipv6=ipv6,
                    address_conflict=None,
                    headscale_user=expected_user,
                    headscale_node_id=node_id,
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
            append_audit(
                conn,
                actor_type="admin",
                actor_id="operator",
                action=AUDIT_ACTION,
                target=device_id,
                result="ok",
                detail={
                    "role": role,
                    "headscale_user": expected_user,
                    "node_id": node_id,
                    "ipv4": ipv4,
                    "ipv6": ipv6,
                },
                now=ts,
            )
            bump_rev(conn, "subscription_rev", ts)
            return {"status": "adopted", "device_id": device_id, "node_id": node_id}
    except AdoptError:
        raise
    except ProblemError:
        raise AdoptError(ERR_HEADSCALE) from None
    except Exception:
        raise AdoptError(ERR_INTERNAL) from None


def _open_runtime(settings: Settings) -> Runtime:
    return Runtime.open(settings, initialize=False)


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise AdoptError(ERR_USAGE, 2)

    def exit(self, status: int = 0, message: str | None = None) -> None:
        raise AdoptError(ERR_USAGE, 2)


def _build_parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(
        prog="python -m app.adopt_infrastructure",
        add_help=False,
        allow_abbrev=False,
    )
    parser.add_argument("--config", required=True)
    parser.add_argument("--role", required=True)
    parser.add_argument("--node-id", dest="node_id", required=True)
    parser.add_argument("--ipv4", required=True)
    parser.add_argument("--ipv6", dest="ipv6", default=None)
    return parser


def _emit_error(code: str, exit_code: int) -> int:
    try:
        sys.stderr.write(code + "\n")
        sys.stderr.flush()
    except Exception:
        pass
    return exit_code


def main(argv: Sequence[str] | None = None) -> int:
    runtime: Runtime | None = None
    try:
        args = _build_parser().parse_args(argv)
        role = _validate_role(args.role)
        node_id = _validate_node_id(args.node_id)
        ipv4 = _validate_ip(args.ipv4, version=4, error_code=ERR_IPV4)
        ipv6 = _validate_ip(args.ipv6, version=6, error_code=ERR_IPV6) if args.ipv6 is not None else None
        try:
            settings = load_config(args.config, env=os.environ)
        except Exception:
            raise AdoptError(ERR_CONFIG, 2) from None
        if settings.development.fake_headscale:
            raise AdoptError(ERR_FAKE_RUNTIME)
        try:
            runtime = _open_runtime(settings)
        except AdoptError:
            raise
        except Exception:
            raise AdoptError(ERR_RUNTIME) from None
        if _is_fake_runtime(runtime):
            raise AdoptError(ERR_FAKE_RUNTIME)
        result = asyncio.run(
            adopt_infrastructure(
                runtime,
                role=role,
                node_id=node_id,
                ipv4=ipv4,
                ipv6=ipv6,
            )
        )
        try:
            sys.stdout.write(json.dumps(result, separators=(",", ":")) + "\n")
            sys.stdout.flush()
        except Exception:
            pass
        return 0
    except AdoptError as exc:
        return _emit_error(exc.code, exc.exit_code)
    except BaseException:
        return _emit_error(ERR_INTERNAL, 1)
    finally:
        if runtime is not None:
            try:
                runtime.close()
            except Exception:
                pass


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
