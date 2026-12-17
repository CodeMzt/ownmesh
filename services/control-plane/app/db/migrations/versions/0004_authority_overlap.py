"""Backfill mandatory 30-day overlap start times for retiring authority keys.

``0003_host_key_overlap`` backfilled ``retiring_since`` only for host-policy
and password-ticket keys.  A ``target_certificate`` row already in
``retiring`` with ``retiring_since IS NULL`` could otherwise bypass the
>=30-day target-authority overlap (and its active-certificate precondition)
when moving to ``verify_only``.  Conservative backfill starts the clock at
migration time, never from ``created_at``.  When any row is backfilled,
``inventory_rev`` is bumped so cached signed inventory documents cannot hide
the key-state change; ``policy_rev`` is never touched.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0004_authority_overlap"
down_revision = "0003_host_key_overlap"
branch_labels = None
depends_on = None


def _columns(conn) -> set[str]:
    return {column["name"] for column in sa.inspect(conn).get_columns("signing_keys")}


def upgrade() -> None:
    conn = op.get_bind()
    columns = _columns(conn)
    if "retiring_since" not in columns:
        op.add_column("signing_keys", sa.Column("retiring_since", sa.Integer, nullable=True))

    migration_ts = int(
        conn.exec_driver_sql("SELECT CAST(strftime('%s','now') AS INTEGER)").scalar()
    )
    # Never infer the overlap start from created_at: legacy retiring authority
    # rows have no trustworthy transition timestamp.  Require a full fresh
    # 30-day overlap from migration time.
    retiring = conn.exec_driver_sql(
        """
        UPDATE signing_keys SET retiring_since = ?
        WHERE status = 'retiring'
          AND purpose = 'target_certificate'
          AND retiring_since IS NULL
        """,
        (migration_ts,),
    )
    if int(retiring.rowcount or 0):
        conn.exec_driver_sql(
            """
            UPDATE settings
            SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT), updated_at = ?
            WHERE key = 'inventory_rev'
            """,
            (migration_ts,),
        )


def downgrade() -> None:
    # Data-only conservative backfill: the filled timestamps remain valid at
    # 0003 and cannot be safely distinguished from genuinely recorded overlap
    # starts, so downgrade intentionally leaves them unchanged.
    pass
