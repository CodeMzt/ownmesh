"""Initial control-plane schema (M0.5): devices, targets, grants, trusted keys,
sessions, sealed bootstrap store, signed inventory, egress, ops and audit.

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-14
"""

from __future__ import annotations

from alembic import op

from app.db import schema

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    schema.metadata.create_all(bind=bind, checkfirst=True)
    schema.install_triggers(bind)
    schema.seed_initial_rows(bind)


def downgrade() -> None:
    bind = op.get_bind()
    schema.drop_schema(bind)
