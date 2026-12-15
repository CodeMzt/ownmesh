"""Initial control-plane schema (M0.5): devices, targets, grants, trusted keys,
sessions, sealed bootstrap store, signed inventory, egress, ops and audit.

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-14
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from app.db import schema

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    initial = [table for table in schema.TABLES
               if table.name not in {"egress_registration", "traffic_samples", "traffic_collector_state"}]
    schema.metadata.create_all(bind=bind, tables=initial, checkfirst=True)
    # Preserve the old registration layout even when current metadata changes.
    if not sa.inspect(bind).has_table("egress_registration"):
        op.create_table(
            "egress_registration",
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("phase", sa.Text, nullable=False, server_default="pending"),
            sa.Column("node_id", sa.Text),
            sa.Column("addresses_json", sa.Text, nullable=False, server_default="[]"),
            sa.Column("metrics_port", sa.Integer),
            sa.Column("metrics_url", sa.Text),
            sa.Column("spki_sha256", sa.Text),
            sa.Column("pin_set_json", sa.Text, nullable=False, server_default="[]"),
            sa.Column("certificate_not_after", sa.Integer),
            sa.Column("transport", sa.Text),
            sa.Column("registered_at", sa.Integer),
            sa.Column("updated_at", sa.Integer, nullable=False),
            sa.Column("last_health_at", sa.Integer),
            sa.Column("last_error", sa.Text),
            sa.CheckConstraint("id = 1", name="egress_registration_single"),
            sa.CheckConstraint("phase IN ('pending','active','degraded')", name="egress_registration_phase"),
            sa.CheckConstraint("json_valid(addresses_json)", name="egress_registration_addresses_json"),
            sa.CheckConstraint("json_valid(pin_set_json)", name="egress_registration_pins_json"),
            sa.CheckConstraint("metrics_port IS NULL OR metrics_port BETWEEN 1 AND 65535", name="egress_registration_port"),
            sa.CheckConstraint(
                "phase <> 'active' OR (node_id IS NOT NULL AND metrics_url IS NOT NULL AND spki_sha256 IS NOT NULL AND pin_set_json <> '[]')",
                name="egress_registration_active_fields",
            ),
        )
    schema.install_triggers(bind)
    schema.seed_initial_rows(bind)


def downgrade() -> None:
    bind = op.get_bind()
    schema.drop_schema(bind)
