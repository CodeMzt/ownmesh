"""Add traffic rollups and baseline state. Bind metrics to its registration pin."""

import base64
import json
import re

import sqlalchemy as sa
from alembic import op

from app.db import schema

revision = "0002_traffic"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def _valid_pin(pin):
    return (
        isinstance(pin, str) and re.fullmatch("[A-Za-z0-9_-]{43}", pin)
        and base64.urlsafe_b64encode(base64.urlsafe_b64decode(pin + "=")).decode("ascii").rstrip("=") == pin
    )


def upgrade() -> None:
    conn = op.get_bind()
    for table in (schema.traffic_samples, schema.traffic_collector_state):
        table.create(conn, checkfirst=True)
    op.add_column("egress_registration", sa.Column("metrics_spki_sha256", sa.Text()))
    reg = conn.exec_driver_sql("SELECT * FROM egress_registration WHERE id=1").first()
    # Only the most recent successful registration can establish the metrics
    # key. A legacy subscription pin could be HY2 and is never sufficient.
    event = conn.exec_driver_sql("""
        SELECT seq, target, at, json_extract(detail_json,'$.spki_sha256') AS pin,
               json_extract(detail_json,'$.metrics_url') AS url
          FROM audit_log WHERE action='egress-register' AND result='ok'
           AND actor_type='service' AND actor_id='egress-ctl' ORDER BY seq DESC LIMIT 1
    """).first()
    confirmed = (
        reg and reg.phase in ("active", "degraded") and event and event.target == reg.node_id
        and event.at == reg.registered_at and event.url == reg.metrics_url
        and _valid_pin(event.pin)
    )
    if confirmed:
        conn.exec_driver_sql("UPDATE egress_registration SET metrics_spki_sha256=?", (event.pin,))
    elif reg and reg.phase != "pending":
        conn.exec_driver_sql("""
            UPDATE egress_registration SET phase='pending', node_id=NULL, metrics_url=NULL,
                metrics_port=NULL, addresses_json='[]', registered_at=NULL, certificate_not_after=NULL,
                last_health_at=NULL, last_error='metrics_registration_required'
        """)
        conn.exec_driver_sql("DELETE FROM traffic_latest")
    with op.batch_alter_table("egress_registration") as batch:
        batch.drop_constraint("egress_registration_active_fields", type_="check")
        batch.create_check_constraint("egress_registration_active_fields",
            "phase <> 'active' OR (node_id IS NOT NULL AND metrics_url IS NOT NULL AND metrics_spki_sha256 IS NOT NULL)")

    # Preserve only HY2 keys proven to have been staged for this registration.
    pins = []
    if confirmed:
        pins = list(conn.exec_driver_sql("""
            SELECT p.spki_sha256 FROM egress_tls_pins p
            WHERE p.spki_sha256<>? AND p.status IN ('active','staged','retiring')
              AND p.spki_sha256 IN (SELECT value FROM json_each(?) WHERE type='text')
              AND EXISTS (SELECT 1 FROM audit_log a WHERE a.seq>? AND a.target=p.spki_sha256
                AND a.action='egress-tls-stage' AND a.actor_id='egress-ctl' AND a.actor_type='service'
                AND a.result='ok') ORDER BY p.staged_at,p.spki_sha256
        """, (event.pin, reg.pin_set_json, event.seq)).scalars())
    pins = [pin for pin in pins if _valid_pin(pin)]
    if len(pins) > 2:
        # No reliable order among legacy staged keys. Keep a positively
        # identified active key only. Otherwise the next ctl stage of the
        # deployed HY2 certificate restores egress from overlay-only mode.
        active = reg.spki_sha256 in pins and conn.exec_driver_sql(
            "SELECT status FROM egress_tls_pins WHERE spki_sha256=?", (reg.spki_sha256,)
        ).scalar() == "active"
        pins = [reg.spki_sha256] if active else []
    selected = reg.spki_sha256 if reg and reg.spki_sha256 in pins else next(iter(pins), None)
    conn.exec_driver_sql("UPDATE egress_registration SET spki_sha256=?,pin_set_json=?", (selected, json.dumps(pins)))
    conn.exec_driver_sql("""
        UPDATE egress_tls_pins SET status='retired', retired_at=updated_at
        WHERE status<>'retired' AND spki_sha256 NOT IN (SELECT value FROM json_each(?))
    """, (json.dumps(pins),))
    if selected:
        conn.exec_driver_sql("""
            UPDATE egress_tls_pins SET status='active', activated_at=coalesce(activated_at, staged_at)
            WHERE spki_sha256=?
        """, (selected,))
    if reg and reg.phase != "pending":
        conn.exec_driver_sql("UPDATE settings SET value=CAST(value+1 AS TEXT) WHERE key='subscription_rev'")


def downgrade() -> None:
    conn = op.get_bind()
    for table in (schema.traffic_samples, schema.traffic_collector_state):
        table.drop(conn, checkfirst=True)
    # A metrics-only endpoint cannot satisfy the old active subscription
    # invariant. Keep it pending instead of exporting its metrics key.
    conn.exec_driver_sql("""
        UPDATE egress_registration SET phase='pending'
        WHERE spki_sha256 IS NULL OR pin_set_json='[]'
    """)
    with op.batch_alter_table("egress_registration") as batch:
        batch.drop_constraint("egress_registration_active_fields", type_="check")
        batch.drop_column("metrics_spki_sha256")
        batch.create_check_constraint("egress_registration_active_fields",
            "phase <> 'active' OR (node_id IS NOT NULL AND metrics_url IS NOT NULL AND spki_sha256 IS NOT NULL AND pin_set_json <> '[]')")
