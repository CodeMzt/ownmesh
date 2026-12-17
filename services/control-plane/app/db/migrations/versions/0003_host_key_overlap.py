"""Track explicit host-key announcement and retirement-overlap start times (G1-11).

Legacy pending/retiring host-policy and password-ticket rows have no reliable
announcement/overlap timestamp: ``created_at`` is only row creation and may
predate any announcement.  Conservative backfill starts both mandatory 7-day
windows at migration time (never from ``created_at``).  Because legacy pending
rows become announced in signed inventory documents after this migration (and
the announcement set changes), ``inventory_rev`` is bumped whenever rows are
backfilled so cached 304 inventory documents cannot hide the new announcements.
Key-set changes never bump ``policy_rev``.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0003_host_key_overlap"
down_revision = "0002_traffic"
branch_labels = None
depends_on = None


def _columns(conn) -> set[str]:
    return {column["name"] for column in sa.inspect(conn).get_columns("signing_keys")}


def upgrade() -> None:
    conn = op.get_bind()
    columns = _columns(conn)
    if "pending_announced_at" not in columns:
        op.add_column("signing_keys", sa.Column("pending_announced_at", sa.Integer, nullable=True))
    if "retiring_since" not in columns:
        op.add_column("signing_keys", sa.Column("retiring_since", sa.Integer, nullable=True))

    migration_ts = int(
        conn.exec_driver_sql("SELECT CAST(strftime('%s','now') AS INTEGER)").scalar()
    )
    # Never infer the windows from created_at: legacy rows may never have been
    # announced (pending) or may have become retiring long ago without an
    # overlap record.  Start both clocks conservatively at migration time.
    pending = conn.exec_driver_sql(
        """
        UPDATE signing_keys SET pending_announced_at = ?
        WHERE status = 'pending'
          AND purpose IN ('host_policy', 'password_ticket')
          AND pending_announced_at IS NULL
        """,
        (migration_ts,),
    )
    retiring = conn.exec_driver_sql(
        """
        UPDATE signing_keys SET retiring_since = ?
        WHERE status = 'retiring'
          AND purpose IN ('host_policy', 'password_ticket')
          AND retiring_since IS NULL
        """,
        (migration_ts,),
    )
    if int(pending.rowcount or 0) or int(retiring.rowcount or 0):
        conn.exec_driver_sql(
            """
            UPDATE settings
            SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT), updated_at = ?
            WHERE key = 'inventory_rev'
            """,
            (migration_ts,),
        )


def downgrade() -> None:
    conn = op.get_bind()
    columns = _columns(conn)
    if "retiring_since" in columns:
        op.drop_column("signing_keys", "retiring_since")
    if "pending_announced_at" in columns:
        op.drop_column("signing_keys", "pending_announced_at")
