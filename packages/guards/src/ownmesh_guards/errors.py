"""Stable error codes for the guards package.

Every operator-facing failure is a :class:`GuardError` carrying a stable machine code,
a short message, an optional non-secret remediation hint, and a process exit code.
"""

from __future__ import annotations

from typing import Any


class GuardError(Exception):
    """A fail-closed guards error with a stable machine-readable code."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        hint: str = "",
        exit_code: int = 1,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint
        self.exit_code = exit_code
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.hint:
            out["hint"] = self.hint
        if self.details:
            out["details"] = self.details
        return out

    def __str__(self) -> str:
        return f"error[{self.code}]: {self.message}"


# --- policy / configuration ---------------------------------------------------------
POLICY_IO_ERROR = "policy_io_error"
POLICY_INVALID = "policy_invalid"
POLICY_DUPLICATE_KEY = "policy_duplicate_key"
POLICY_UNKNOWN_KEY = "policy_unknown_key"
PLATFORM_MISMATCH = "platform_mismatch"
POLICY_FINGERPRINT_MISMATCH = "policy_fingerprint_mismatch"

# --- grants / recovery --------------------------------------------------------------
GRANT_IO_ERROR = "grant_io_error"
GRANT_INVALID_JSON = "grant_invalid_json"
GRANT_DUPLICATE_KEY = "grant_duplicate_key"
GRANT_UNKNOWN_FIELD = "grant_unknown_field"
GRANT_MISSING_FIELD = "grant_missing_field"
GRANT_INVALID_FIELD = "grant_invalid_field"
GRANT_WRONG_VERSION = "grant_wrong_version"
GRANT_PLATFORM_MISMATCH = "grant_platform_mismatch"
GRANT_DEVICE_MISMATCH = "grant_device_mismatch"
GRANT_POLICY_MISMATCH = "grant_policy_mismatch"
GRANT_SUBJECT_MISMATCH = "grant_subject_mismatch"
GRANT_ENDPOINT_MISMATCH = "grant_endpoint_mismatch"
GRANT_PORT_NOT_ALLOWED = "grant_port_not_allowed"
GRANT_DIRECTION_NOT_ALLOWED = "grant_direction_not_allowed"
GRANT_VALIDITY_TOO_LONG = "grant_validity_too_long"
GRANT_TIME_INVALID = "grant_time_invalid"
GRANT_NOT_YET_VALID = "grant_not_yet_valid"
GRANT_EXPIRED = "grant_expired"
GRANT_NONCE_INVALID = "grant_nonce_invalid"
GRANT_SIGNATURE_INVALID = "grant_signature_invalid"
GRANT_SIGNATURE_MALFORMED = "grant_signature_malformed"
GRANT_KEY_NOT_ACTIVE = "grant_key_not_active"
GRANT_KID_MISMATCH = "grant_kid_mismatch"
GRANT_SIGNING_KEY_MISMATCH = "grant_signing_key_mismatch"
GRANT_OUTPUT_EXISTS = "grant_output_exists"
KEY_INVALID = "key_invalid"
KEY_EXISTS = "key_exists"
SIGN_REQUEST_INVALID = "sign_request_invalid"

# --- nonce / recovery state ---------------------------------------------------------
NONCE_REPLAYED = "nonce_replayed"
NONCE_STORE_CORRUPT = "nonce_store_corrupt"
NONCE_STORE_ERROR = "nonce_store_error"
NONCE_LOCK_TIMEOUT = "nonce_lock_timeout"
RECOVERY_ALREADY_ACTIVE = "recovery_already_active"
RECOVERY_WINDOW_TOO_SHORT = "recovery_window_too_short"
RECOVERY_NOT_ACTIVE = "recovery_not_active"
RECOVERY_TEARDOWN_FAILED = "recovery_teardown_failed"
USAGE_ERROR = "usage_error"

# --- platform application -----------------------------------------------------------
PRIVILEGE_REQUIRED = "privilege_required"
INTERFACE_MISSING = "interface_missing"
POLICY_FILE_MISSING = "policy_file_missing"
NFT_UNAVAILABLE = "nft_unavailable"
NFT_CHECK_FAILED = "nft_check_failed"
NFT_APPLY_FAILED = "nft_apply_failed"
CONNTRACK_UNAVAILABLE = "conntrack_unavailable"
CONNTRACK_DELETE_FAILED = "conntrack_delete_failed"
WFP_NATIVE_APPLY_UNVERIFIED = "wfp_native_apply_unverified"
WFP_NATIVE_RECOVERY_UNVERIFIED = "wfp_native_recovery_unverified"
WFP_PREFLIGHT_FAILED = "wfp_preflight_failed"
AUDIT_UNAVAILABLE = "audit_unavailable"
COMMAND_FAILED = "command_failed"
UNSUPPORTED_PLATFORM = "unsupported_platform"

# --- ruleset structure --------------------------------------------------------------
RULESET_INVALID = "ruleset_invalid"
