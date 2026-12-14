"""OwnMesh optional egress guards (docs/design/15-guards.md, WS9/M5).

Guards are optional, administrator-installed egress safety rails. Nothing in this
package installs, enables or modifies host firewall state unless the operator runs an
explicit ``--apply`` command with administrator/root privileges on the matching platform.
"""

from __future__ import annotations

__all__ = ["__version__", "GRANT_PREFIX", "GUARD_TABLE", "PLAN_SCHEMA"]

__version__ = "1.0.0"

#: Domain-separation prefix registered in docs/design/04-security-trust-model.md 3.3.
GRANT_PREFIX = b"OwnMesh guard recovery v1\n"

#: The single nftables table owned by the guard (never a global ruleset flush).
GUARD_TABLE = "ownmesh_guard"

#: Schema string embedded in every generated plan document.
PLAN_SCHEMA = "ownmesh.guard.plan.v1"
