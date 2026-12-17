"""SQLAlchemy 2 Core schema for the OwnMesh control plane (02 §5.2/§5.3).

All statements use the SQLite dialect. Tables, CHECK constraints, partial
unique indexes and audit triggers mirror the DDL fragments of 02 §5.3.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import sqlalchemy as sa
from sqlalchemy import (
    CheckConstraint,
    Column,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    MetaData,
    Table,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.engine import Connection

metadata = MetaData()

HEX32 = "length({col}) = 32 AND {col} NOT GLOB '*[^0-9a-f]*'"
NOW = lambda: int(datetime.now(UTC).timestamp())  # noqa: E731


def _now() -> int:
    return int(datetime.now(UTC).timestamp())


def _default_now() -> Any:
    return sa.text("(strftime('%s','now'))")


# ---------------------------------------------------------------------------
# Settings and revisions
# ---------------------------------------------------------------------------

settings = Table(
    "settings",
    metadata,
    Column("key", Text, primary_key=True),
    Column("value", Text, nullable=False),
    Column("updated_at", Integer, nullable=False),
)

# ---------------------------------------------------------------------------
# Devices / targets / access
# ---------------------------------------------------------------------------

DEVICE_KINDS = ("client", "target", "infrastructure", "proxy_only")
DEVICE_STATUSES = ("pending", "active", "disabled", "revoked")

devices = Table(
    "devices",
    metadata,
    Column("id", Text, primary_key=True),
    Column("name", Text, nullable=False),
    Column("kind", Text, nullable=False),
    Column("platform", Text, nullable=False, server_default=""),
    Column("status", Text, nullable=False),
    Column("ipv4", Text),
    Column("ipv6", Text),
    Column("address_conflict", Text),
    Column("headscale_user", Text),
    Column("headscale_node_id", Text),
    Column("headscale_preauth_id", Text),
    Column("preauth_expires_at", Integer),
    Column("egress_pref", Text, nullable=False, server_default="hy2"),
    Column("display_title", Text),
    Column("display_model", Text),
    Column("display_order", Integer, nullable=False, server_default="0"),
    Column("created_at", Integer, nullable=False),
    Column("updated_at", Integer, nullable=False),
    Column("disabled_at", Integer),
    Column("revoked_at", Integer),
    Column("purge_after", Integer),
    CheckConstraint("kind IN ('client','target','infrastructure','proxy_only')", name="devices_kind"),
    CheckConstraint("status IN ('pending','active','disabled','revoked')", name="devices_status"),
    CheckConstraint("egress_pref IN ('hy2','mesh-socks')", name="devices_egress_pref"),
)
Index("devices_name_active", devices.c.name, unique=True, sqlite_where=text("status <> 'revoked'"))
Index("devices_ipv4_unique", devices.c.ipv4, unique=True, sqlite_where=text("ipv4 IS NOT NULL"))
Index("devices_ipv6_unique", devices.c.ipv6, unique=True, sqlite_where=text("ipv6 IS NOT NULL"))
Index("devices_headscale_user_unique", devices.c.headscale_user, unique=True, sqlite_where=text("headscale_user IS NOT NULL"))

targets = Table(
    "targets",
    metadata,
    Column("device_id", Text, ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True),
    Column("transport", Text, nullable=False),
    Column("ssh_host_fingerprint", Text, nullable=False),
    Column("certificate_revision", Integer, nullable=False, server_default="0"),
    Column("updated_at", Integer, nullable=False),
    CheckConstraint("transport IN ('exchange','linux-ssh')", name="targets_transport"),
    CheckConstraint("certificate_revision >= 0", name="targets_cert_rev"),
)

access_rules = Table(
    "access_rules",
    metadata,
    Column("source_id", Text, ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True),
    Column("target_id", Text, ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True),
    Column("remote", Text, nullable=False),
    Column("files", Text, nullable=False),
    Column("clipboard", Integer, nullable=False),
    Column("updated_at", Integer, nullable=False),
    Column("updated_by", Text, nullable=False),
    CheckConstraint("remote IN ('deny','view','control')", name="access_remote"),
    CheckConstraint("files IN ('deny','read','write')", name="access_files"),
    CheckConstraint("clipboard IN (0,1)", name="access_clipboard"),
    CheckConstraint("source_id <> target_id", name="access_self"),
    CheckConstraint("remote = 'control' OR clipboard = 0", name="access_clipboard_control"),
    sqlite_with_rowid=False,
)
Index("access_rules_target", access_rules.c.target_id)

# ---------------------------------------------------------------------------
# Trusted device keys, pairing challenges, sessions
# ---------------------------------------------------------------------------

device_keys = Table(
    "device_keys",
    metadata,
    Column("id", Text, primary_key=True),
    Column("device_id", Text, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False),
    Column("kind", Text, nullable=False),
    Column("public_point", LargeBinary, nullable=False),
    Column("label", Text),
    Column("created_at", Integer, nullable=False),
    Column("last_used_at", Integer),
    Column("revoked_at", Integer),
    CheckConstraint("kind IN ('admin_login','ssh_access')", name="device_keys_kind"),
    CheckConstraint("length(public_point) = 65", name="device_keys_point_len"),
)
Index(
    "device_keys_unique_active",
    device_keys.c.device_id,
    device_keys.c.public_point,
    unique=True,
    sqlite_where=text("revoked_at IS NULL"),
)
Index("device_keys_device", device_keys.c.device_id)

pairing_challenges = Table(
    "pairing_challenges",
    metadata,
    Column("nonce_hash", LargeBinary, primary_key=True),
    Column("device_id", Text, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False),
    Column("purpose", Text, nullable=False),
    Column("origin", Text, nullable=False),
    Column("created_at", Integer, nullable=False),
    Column("expires_at", Integer, nullable=False),
    Column("consumed_at", Integer),
    CheckConstraint("purpose IN ('login','register','desktop-password')", name="pairing_purpose"),
    CheckConstraint("length(nonce_hash) = 32", name="pairing_nonce_len"),
    sqlite_with_rowid=False,
)
Index("pairing_challenges_expires", pairing_challenges.c.expires_at)

sessions = Table(
    "sessions",
    metadata,
    Column("id", Text, primary_key=True),
    Column("token_hash", LargeBinary, nullable=False, unique=True),
    Column("device_id", Text, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False),
    Column("key_id", Text, ForeignKey("device_keys.id", ondelete="SET NULL")),
    Column("auth_method", Text, nullable=False),
    Column("source_addr", Text),
    Column("verifier_rev", Integer, nullable=False, server_default="0"),
    Column("created_at", Integer, nullable=False),
    Column("last_used_at", Integer, nullable=False),
    Column("fresh_until", Integer),
    Column("expires_at", Integer, nullable=False),
    Column("revoked_at", Integer),
    CheckConstraint("auth_method IN ('password_totp','trusted_key')", name="sessions_auth_method"),
    CheckConstraint("length(token_hash) = 32", name="sessions_token_len"),
)
Index("sessions_expires", sessions.c.expires_at)
Index("sessions_device", sessions.c.device_id)
Index("sessions_key", sessions.c.key_id)

# ---------------------------------------------------------------------------
# Subscription tokens / bootstrap bundles
# ---------------------------------------------------------------------------

subscription_tokens = Table(
    "subscription_tokens",
    metadata,
    Column("id", Text, primary_key=True),
    Column("device_id", Text, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False),
    Column("token_hash", LargeBinary, nullable=False, unique=True),
    Column("label", Text),
    Column("created_at", Integer, nullable=False),
    Column("last_used_at", Integer),
    Column("activated_at", Integer),
    Column("revoked_at", Integer),
    Column("expires_at", Integer),
    CheckConstraint("length(token_hash) = 32", name="subscription_tokens_len"),
)
Index(
    "subscription_tokens_one_active",
    subscription_tokens.c.device_id,
    unique=True,
    sqlite_where=text("revoked_at IS NULL"),
)

bootstrap_bundles = Table(
    "bootstrap_bundles",
    metadata,
    Column("bootstrap_id", Text, primary_key=True),
    Column("device_id", Text, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False),
    Column("purpose", Text, nullable=False),
    Column("status", Text, nullable=False),
    Column("issued_at", Integer, nullable=False),
    Column("expires_at", Integer, nullable=False),
    Column("consumed_at", Integer),
    Column("consumed_request_id", Text),
    Column("payload_hash", LargeBinary, nullable=False),
    Column("membership_key_enc", LargeBinary),
    Column("bundle_ciphertext", LargeBinary),
    Column("bundle_nonce", LargeBinary),
    Column("bundle_aead", Text, nullable=False, server_default="aes-256-gcm"),
    Column("bundle_key_epoch", Integer, nullable=False),
    Column("bundle_sha256", LargeBinary, nullable=False),
    Column("bundle_bytes", Integer, nullable=False),
    Column("erased_at", Text),
    CheckConstraint("length(bootstrap_id) = 32 AND bootstrap_id NOT GLOB '*[^0-9a-f]*'", name="bootstrap_id_hex"),
    CheckConstraint("purpose IN ('enroll','reauth')", name="bootstrap_purpose"),
    CheckConstraint("status IN ('issued','consumed','superseded','expired')", name="bootstrap_status"),
    CheckConstraint("expires_at > issued_at", name="bootstrap_expiry"),
    CheckConstraint("length(payload_hash) = 32", name="bootstrap_payload_hash_len"),
    CheckConstraint("bundle_nonce IS NULL OR length(bundle_nonce) = 12", name="bootstrap_nonce_len"),
    CheckConstraint("bundle_aead = 'aes-256-gcm'", name="bootstrap_aead"),
    CheckConstraint("length(bundle_sha256) = 32", name="bootstrap_sha_len"),
    CheckConstraint("bundle_bytes <= 8192", name="bootstrap_bytes_cap"),
    CheckConstraint("(status = 'consumed') = (consumed_at IS NOT NULL)", name="bootstrap_consumed_at"),
    CheckConstraint(
        "erased_at IS NOT NULL OR (bundle_ciphertext IS NOT NULL AND bundle_nonce IS NOT NULL)",
        name="bootstrap_live_blob",
    ),
    CheckConstraint(
        "status <> 'issued' OR (erased_at IS NULL AND bundle_ciphertext IS NOT NULL AND bundle_nonce IS NOT NULL)",
        name="bootstrap_issued_live",
    ),
    CheckConstraint("erased_at IS NULL OR bundle_ciphertext IS NULL", name="bootstrap_erased_ciphertext"),
    CheckConstraint("erased_at IS NULL OR bundle_nonce IS NULL", name="bootstrap_erased_nonce"),
    CheckConstraint("erased_at IS NULL OR membership_key_enc IS NULL", name="bootstrap_erased_membership"),
)
Index(
    "bootstrap_bundles_one_issued",
    bootstrap_bundles.c.device_id,
    unique=True,
    sqlite_where=text("status = 'issued'"),
)
Index("bootstrap_bundles_expires", bootstrap_bundles.c.expires_at)

# ---------------------------------------------------------------------------
# Egress state
# ---------------------------------------------------------------------------

egress_credentials = Table(
    "egress_credentials",
    metadata,
    Column("device_id", Text, ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True),
    Column("epoch", Integer, primary_key=True),
    Column("algorithm", Text, nullable=False),
    Column("status", Text, nullable=False),
    Column("created_at", Integer, nullable=False),
    Column("retired_at", Integer),
    CheckConstraint("epoch > 0", name="egress_cred_epoch"),
    CheckConstraint("algorithm IN ('hkdf-sha256-v1')", name="egress_cred_algo"),
    CheckConstraint("status IN ('active','retired','revoked')", name="egress_cred_status"),
    sqlite_with_rowid=False,
)
Index("egress_credentials_active", egress_credentials.c.device_id, unique=True, sqlite_where=text("status = 'active'"))

egress_registration = Table(
    "egress_registration",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("phase", Text, nullable=False, server_default="pending"),
    Column("node_id", Text),
    Column("addresses_json", Text, nullable=False, server_default="[]"),
    Column("metrics_port", Integer),
    Column("metrics_url", Text),
    Column("metrics_spki_sha256", Text),
    Column("spki_sha256", Text),
    Column("pin_set_json", Text, nullable=False, server_default="[]"),
    Column("certificate_not_after", Integer),
    Column("transport", Text),
    Column("registered_at", Integer),
    Column("updated_at", Integer, nullable=False),
    Column("last_health_at", Integer),
    Column("last_error", Text),
    CheckConstraint("id = 1", name="egress_registration_single"),
    CheckConstraint("phase IN ('pending','active','degraded')", name="egress_registration_phase"),
    CheckConstraint("json_valid(addresses_json)", name="egress_registration_addresses_json"),
    CheckConstraint("json_valid(pin_set_json)", name="egress_registration_pins_json"),
    CheckConstraint("metrics_port IS NULL OR metrics_port BETWEEN 1 AND 65535", name="egress_registration_port"),
    CheckConstraint(
        "phase <> 'active' OR (node_id IS NOT NULL AND metrics_url IS NOT NULL AND metrics_spki_sha256 IS NOT NULL)",
        name="egress_registration_active_fields",
    ),
)

egress_join_tokens = Table(
    "egress_join_tokens",
    metadata,
    Column("token_hash", LargeBinary, primary_key=True),
    Column("created_at", Integer, nullable=False),
    Column("expires_at", Integer, nullable=False),
    Column("consumed_at", Integer),
    Column("consumed_request_id", Text),
    CheckConstraint("length(token_hash) = 32", name="egress_join_tokens_len"),
    CheckConstraint("expires_at > created_at", name="egress_join_tokens_expiry"),
    sqlite_with_rowid=False,
)

egress_tls_pins = Table(
    "egress_tls_pins",
    metadata,
    Column("spki_sha256", Text, primary_key=True),
    Column("status", Text, nullable=False),
    Column("staged_at", Integer, nullable=False),
    Column("activated_at", Integer),
    Column("retired_at", Integer),
    Column("updated_at", Integer, nullable=False),
    CheckConstraint("status IN ('staged','active','retiring','retired')", name="egress_tls_pins_status"),
)

maintenance = Table(
    "maintenance",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("freeze_id", Text),
    Column("expires_at", Integer),
    Column("created_at", Integer),
    Column("updated_at", Integer, nullable=False),
    CheckConstraint("id = 1", name="maintenance_single"),
)

# ---------------------------------------------------------------------------
# Signing keys / host policy / tickets / certificates
# ---------------------------------------------------------------------------

signing_keys = Table(
    "signing_keys",
    metadata,
    Column("kid", Text, primary_key=True),
    Column("purpose", Text, nullable=False),
    Column("public_key", LargeBinary, nullable=False),
    Column("status", Text, nullable=False),
    Column("not_before", Integer, nullable=False),
    Column("not_after", Integer, nullable=False),
    # Key rotation timing (G1-11, G2-01/G2-03). Pending host-policy/password-
    # ticket keys are announced at creation; a legacy pending row's clock
    # starts at migration time, never from created_at. retiring_since is set
    # when an active key is demoted to retiring and anchors the mandatory
    # 7-day host overlap or 30-day target-authority overlap.
    Column("pending_announced_at", Integer),
    Column("retiring_since", Integer),
    Column("retired_at", Integer),
    Column("created_at", Integer, nullable=False),
    CheckConstraint(
        "purpose IN ('host_policy','password_ticket','target_certificate','audit_archive','backup')",
        name="signing_keys_purpose",
    ),
    CheckConstraint(
        "status IN ('pending','next','active','retiring','verify_only','retired')",
        name="signing_keys_status",
    ),
    CheckConstraint("length(public_key) = 32", name="signing_keys_pub_len"),
    CheckConstraint("not_after > not_before", name="signing_keys_validity"),
)
Index(
    "signing_keys_one_active",
    signing_keys.c.purpose,
    unique=True,
    sqlite_where=text("status = 'active'"),
)

host_policies = Table(
    "host_policies",
    metadata,
    Column("nonce_hash", LargeBinary, primary_key=True),
    Column("target_id", Text, ForeignKey("targets.device_id", ondelete="CASCADE"), nullable=False),
    Column("policy_revision", Integer, nullable=False),
    Column("grants_digest", LargeBinary, nullable=False),
    Column("signing_kids", Text, nullable=False),
    Column("issued_at", Integer, nullable=False),
    Column("expires_at", Integer, nullable=False),
    CheckConstraint("length(nonce_hash) = 32", name="host_policies_nonce_len"),
    CheckConstraint("length(grants_digest) = 32", name="host_policies_digest_len"),
    sqlite_with_rowid=False,
)
Index("host_policies_target_expires", host_policies.c.target_id, host_policies.c.expires_at)

target_certificates = Table(
    "target_certificates",
    metadata,
    Column("id", Text, primary_key=True),
    Column("target_id", Text, ForeignKey("targets.device_id", ondelete="CASCADE"), nullable=False),
    Column("revision", Integer, nullable=False),
    Column("certificate_id", Text, nullable=False, unique=True),
    Column("descriptor_json", Text, nullable=False),
    Column("signature", LargeBinary, nullable=False),
    Column("kid", Text, ForeignKey("signing_keys.kid"), nullable=False),
    Column("not_before", Integer, nullable=False),
    Column("not_after", Integer, nullable=False),
    Column("revoked_at", Integer),
    Column("created_at", Integer, nullable=False),
    UniqueConstraint("target_id", "revision", name="target_certificates_target_revision"),
    CheckConstraint("revision BETWEEN 1 AND 9007199254740991", name="target_certificates_revision"),
    CheckConstraint("length(certificate_id) = 32 AND certificate_id NOT GLOB '*[^0-9a-f]*'", name="target_certificates_cid"),
    CheckConstraint("json_valid(descriptor_json)", name="target_certificates_descriptor_json"),
    CheckConstraint("length(signature) = 64", name="target_certificates_sig_len"),
    CheckConstraint("not_after > not_before", name="target_certificates_validity"),
)
Index(
    "target_certificates_one_active",
    target_certificates.c.target_id,
    unique=True,
    sqlite_where=text("revoked_at IS NULL"),
)

password_tickets = Table(
    "password_tickets",
    metadata,
    Column("id", Text, primary_key=True),
    Column("target_id", Text, ForeignKey("targets.device_id", ondelete="CASCADE"), nullable=False),
    Column("source_id", Text, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False),
    Column("key_id", Text, ForeignKey("device_keys.id", ondelete="SET NULL")),
    Column("challenge_hash", LargeBinary, nullable=False),
    Column("payload_json", Text, nullable=False),
    Column("signatures_json", Text, nullable=False),
    Column("issued_at", Integer, nullable=False),
    Column("expires_at", Integer, nullable=False),
    UniqueConstraint("target_id", "challenge_hash", name="password_tickets_target_challenge"),
    CheckConstraint("length(challenge_hash) = 32", name="password_tickets_challenge_len"),
    CheckConstraint("json_valid(payload_json)", name="password_tickets_payload_json"),
    CheckConstraint("json_valid(signatures_json)", name="password_tickets_signatures_json"),
    CheckConstraint("expires_at > issued_at", name="password_tickets_expiry"),
)

# ---------------------------------------------------------------------------
# Signed inventory persistence
# ---------------------------------------------------------------------------

subject_inventory_state = Table(
    "subject_inventory_state",
    metadata,
    Column("subject_device_id", Text, ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True),
    Column("last_sequence", Integer, nullable=False, server_default="0"),
    Column("last_revision", Integer, nullable=False, server_default="0"),
    Column("last_issued_at", Integer),
    Column("updated_at", Integer, nullable=False),
    CheckConstraint("last_sequence >= 0", name="subject_inventory_sequence"),
    CheckConstraint("last_revision >= 0", name="subject_inventory_revision"),
    sqlite_with_rowid=False,
)

inventory_documents = Table(
    "inventory_documents",
    metadata,
    Column("subject_device_id", Text, ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True),
    Column("sequence", Integer, primary_key=True),
    Column("revision", Integer, nullable=False),
    Column("document_json", Text, nullable=False),
    Column("signatures_json", Text, nullable=False),
    Column("issued_at", Integer, nullable=False),
    Column("expires_at", Integer, nullable=False),
    CheckConstraint("sequence >= 1", name="inventory_documents_sequence"),
    CheckConstraint("revision >= 0", name="inventory_documents_revision"),
    CheckConstraint("json_valid(document_json)", name="inventory_documents_json"),
    CheckConstraint("json_valid(signatures_json)", name="inventory_documents_signatures_json"),
    CheckConstraint("expires_at > issued_at", name="inventory_documents_expiry"),
    sqlite_with_rowid=False,
)
Index("inventory_documents_latest", inventory_documents.c.subject_device_id, inventory_documents.c.sequence.desc())
Index("inventory_documents_expires", inventory_documents.c.expires_at)

# ---------------------------------------------------------------------------
# Audit (append-only, hash-chained)
# ---------------------------------------------------------------------------

audit_archives = Table(
    "audit_archives",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("from_seq", Integer, nullable=False),
    Column("to_seq", Integer, nullable=False),
    Column("row_count", Integer, nullable=False),
    Column("first_hash", LargeBinary, nullable=False),
    Column("last_hash", LargeBinary, nullable=False),
    Column("archive_path", Text, nullable=False),
    Column("archive_sha256", LargeBinary, nullable=False),
    Column("signature", LargeBinary, nullable=False),
    Column("kid", Text, nullable=False),
    Column("created_at", Integer, nullable=False),
    Column("verified_at", Integer, nullable=False),
    UniqueConstraint("from_seq", "to_seq", name="audit_archives_range_unique"),
    CheckConstraint("from_seq >= 1", name="audit_archives_from"),
    CheckConstraint("to_seq >= from_seq", name="audit_archives_to"),
    CheckConstraint("row_count > 0", name="audit_archives_count"),
    CheckConstraint("length(first_hash) = 32", name="audit_archives_first_len"),
    CheckConstraint("length(last_hash) = 32", name="audit_archives_last_len"),
    CheckConstraint("length(archive_sha256) = 32", name="audit_archives_sha_len"),
    CheckConstraint("length(signature) = 64", name="audit_archives_sig_len"),
)

audit_log = Table(
    "audit_log",
    metadata,
    Column("event_id", Text, primary_key=True),
    Column("seq", Integer, nullable=False, unique=True),
    Column("at", Integer, nullable=False),
    Column("request_id", Text, nullable=False, server_default=""),
    Column("actor_type", Text, nullable=False),
    Column("actor_id", Text),
    Column("action", Text, nullable=False),
    Column("target", Text),
    Column("result", Text, nullable=False),
    Column("source_addr", Text),
    Column("detail_json", Text, nullable=False, server_default="{}"),
    Column("prev_hash", LargeBinary, nullable=False),
    Column("hash", LargeBinary, nullable=False),
    CheckConstraint("seq >= 1", name="audit_log_seq"),
    CheckConstraint("actor_type IN ('admin','device','service','system','legacy','outbox')", name="audit_log_actor_type"),
    CheckConstraint("json_valid(detail_json)", name="audit_log_detail_json"),
    CheckConstraint("length(prev_hash) = 32", name="audit_log_prev_len"),
    CheckConstraint("length(hash) = 32", name="audit_log_hash_len"),
)
Index("audit_log_at", audit_log.c.at)
Index("audit_log_actor", audit_log.c.actor_id, audit_log.c.at)
Index("audit_log_target", audit_log.c.target, audit_log.c.at)
Index("audit_log_action", audit_log.c.action, audit_log.c.at)

# ---------------------------------------------------------------------------
# Rate limits, idempotency, outbox, restore, traffic
# ---------------------------------------------------------------------------

rate_limit_counters = Table(
    "rate_limit_counters",
    metadata,
    Column("scope_key", Text, primary_key=True),
    Column("window_start", Integer, primary_key=True),
    Column("count", Integer, nullable=False, server_default="0"),
    Column("blocked_until", Integer),
)
Index("rate_limit_counters_window", rate_limit_counters.c.window_start)

idempotency_keys = Table(
    "idempotency_keys",
    metadata,
    Column("scope_key", Text, primary_key=True),
    Column("key", Text, primary_key=True),
    Column("request_hash", LargeBinary, nullable=False),
    Column("state", Text, nullable=False),
    Column("status_code", Integer),
    Column("response_json", Text),
    Column("created_at", Integer, nullable=False),
    Column("expires_at", Integer, nullable=False),
    CheckConstraint("length(request_hash) = 32", name="idempotency_hash_len"),
)
Index("idempotency_keys_expires", idempotency_keys.c.expires_at)

outbox_jobs = Table(
    "outbox_jobs",
    metadata,
    Column("id", Text, primary_key=True),
    Column("kind", Text, nullable=False),
    Column("device_id", Text),
    Column("payload_json", Text, nullable=False),
    Column("state", Text, nullable=False),
    Column("attempts", Integer, nullable=False, server_default="0"),
    Column("next_attempt_at", Integer),
    Column("last_error", Text),
    Column("created_at", Integer, nullable=False),
    Column("updated_at", Integer, nullable=False),
    CheckConstraint(
        "kind IN ('headscale_delete_node','headscale_expire','egress_kick','cert_revoke','host_revoke')",
        name="outbox_kind",
    ),
    CheckConstraint("json_valid(payload_json)", name="outbox_payload_json"),
)
Index("outbox_jobs_pending", outbox_jobs.c.state, outbox_jobs.c.next_attempt_at)

restore_state = Table(
    "restore_state",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("restore_id", Text, nullable=False),
    Column("backup_id", Text, nullable=False),
    Column("manifest_json", Text, nullable=False),
    Column("schema_version", Text, nullable=False),
    Column("inventory_rev", Integer, nullable=False),
    Column("quarantined", Integer, nullable=False),
    Column("restored_at", Integer, nullable=False),
    Column("reconciled_at", Integer),
    Column("reconciliation_json", Text),
    CheckConstraint("id = 1", name="restore_state_single"),
    CheckConstraint("quarantined IN (0,1)", name="restore_state_quarantined"),
    CheckConstraint("json_valid(manifest_json)", name="restore_state_manifest_json"),
)

traffic_samples = Table(
    "traffic_samples",
    metadata,
    Column("width", Integer, primary_key=True),
    Column("at", Integer, primary_key=True),
    Column("device_id", Text, primary_key=True),
    Column("source", Text, primary_key=True),
    Column("up_bytes", Integer, nullable=False),
    Column("down_bytes", Integer, nullable=False),
    Column("elapsed_ms", Integer, nullable=False),
    Column("covered_ms", Integer, nullable=False),
    Column("samples", Integer, nullable=False, server_default="1"),
    CheckConstraint("width IN (2,60,3600) AND at % width = 0", name="traffic_bucket"),
    CheckConstraint("source IN ('hy2','socks')", name="traffic_source"),
    CheckConstraint("typeof(up_bytes)='integer' AND up_bytes>=0", name="traffic_up"),
    CheckConstraint("typeof(down_bytes)='integer' AND down_bytes>=0", name="traffic_down"),
    # A missing member still participates in the bucket's coverage test. A
    # zero-sample marker must never be counted as a measured zero-byte delta.
    CheckConstraint(
        "(elapsed_ms>0 AND covered_ms BETWEEN 0 AND elapsed_ms AND samples>0) OR "
        "(elapsed_ms=0 AND covered_ms=0 AND samples=0 AND up_bytes=0 AND down_bytes=0)",
        name="traffic_coverage",
    ),
    sqlite_with_rowid=False,
)

traffic_collector_state = Table(
    "traffic_collector_state",
    metadata,
    Column("source", Text, primary_key=True),
    Column("generation", Text, nullable=False),
    Column("clock", sa.Float, nullable=False),
    Column("counters_json", Text, nullable=False),
    Column("last_at", Integer, nullable=False),
    Column("updated_at", Integer, nullable=False),
    CheckConstraint("source IN ('hy2','socks')", name="traffic_state_source"),
    CheckConstraint("json_valid(counters_json)", name="traffic_state_json"),
    sqlite_with_rowid=False,
)

traffic_latest = Table(
    "traffic_latest",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("at", Integer, nullable=False),
    Column("received_at", Integer, nullable=False),
    Column("body", Text, nullable=False),
    CheckConstraint("id = 1", name="traffic_latest_single"),
    CheckConstraint("json_valid(body)", name="traffic_latest_body_json"),
)

TABLES = list(metadata.sorted_tables)

# ---------------------------------------------------------------------------
# Triggers and DDL helpers
# ---------------------------------------------------------------------------

TRIGGER_STATEMENTS: list[str] = [
    """
    CREATE TRIGGER IF NOT EXISTS audit_archives_no_update BEFORE UPDATE ON audit_archives
    BEGIN SELECT RAISE(ABORT, 'audit_archives is append-only'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS audit_archives_no_delete BEFORE DELETE ON audit_archives
    BEGIN SELECT RAISE(ABORT, 'audit_archives is append-only'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS audit_log_chain BEFORE INSERT ON audit_log
    BEGIN
      SELECT RAISE(ABORT, 'audit_log chain broken')
      WHERE NEW.seq <> COALESCE((SELECT MAX(seq) + 1 FROM audit_log), 1)
         OR NEW.prev_hash <> COALESCE((SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1), zeroblob(32));
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
    WHEN NOT EXISTS (
      SELECT 1 FROM audit_archives
      WHERE OLD.seq BETWEEN from_seq AND to_seq
    )
    BEGIN SELECT RAISE(ABORT, 'audit_log rows require a verified archive'); END
    """,
]

TRIGGER_NAMES = [
    "audit_archives_no_update",
    "audit_archives_no_delete",
    "audit_log_chain",
    "audit_log_no_update",
    "audit_log_no_delete",
]


def install_triggers(conn: Connection) -> None:
    for statement in TRIGGER_STATEMENTS:
        conn.exec_driver_sql(statement)


def drop_triggers(conn: Connection) -> None:
    for name in TRIGGER_NAMES:
        conn.exec_driver_sql(f"DROP TRIGGER IF EXISTS {name}")


def seed_initial_rows(conn: Connection) -> None:
    """Seed revision counters, the single egress row, and the maintenance row."""

    now = _now()
    import json

    defaults: dict[str, Any] = {
        "inventory_rev": 0,
        "access_rev": 0,
        "policy_rev": 0,
        "subscription_rev": 0,
        "target_rev": 0,
        "config_rev": 0,
        "verifier_rev": 0,
        "master_key_epoch": 1,
    }
    existing = {row[0] for row in conn.exec_driver_sql("SELECT key FROM settings").fetchall()}
    for key, value in defaults.items():
        if key not in existing:
            conn.execute(
                settings.insert().values(key=key, value=json.dumps(value), updated_at=now)
            )
    has_egress = conn.exec_driver_sql("SELECT 1 FROM egress_registration WHERE id = 1").first()
    if not has_egress:
        conn.execute(
            egress_registration.insert().values(
                id=1,
                phase="pending",
                addresses_json="[]",
                pin_set_json="[]",
                updated_at=now,
            )
        )
    has_maint = conn.exec_driver_sql("SELECT 1 FROM maintenance WHERE id = 1").first()
    if not has_maint:
        conn.execute(maintenance.insert().values(id=1, updated_at=now))


def create_schema(conn: Connection) -> None:
    """Create all tables, triggers and seed rows (used by tests and migration)."""

    metadata.create_all(bind=conn, checkfirst=True)
    install_triggers(conn)
    seed_initial_rows(conn)


def drop_schema(conn: Connection) -> None:
    drop_triggers(conn)
    metadata.drop_all(bind=conn, checkfirst=True)
