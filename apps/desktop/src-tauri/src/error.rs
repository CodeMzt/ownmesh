//! Structured command errors (08 §9.3/§9.4).
//!
//! Every Tauri command returns `Result<T, CommandError>`. Errors carry a stable machine
//! `code`, a curated non-sensitive `message`, a `retryable` flag and optional `details`.
//! Raw error strings (which may contain OS paths, URLs with tokens, or peer payloads) are
//! never copied into `message`; only validated reason codes, field names and `kid`s may
//! appear in `details`.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};

use ownmesh_journal::JournalError;
use ownmesh_rfb::RfbError;
use ownmesh_ssh::SshError;
use ownmesh_trust::TrustError;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CommandError {
    pub code: String,
    pub message: String,
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<JsonValue>,
}

impl CommandError {
    pub fn new(code: &str, message: &str, retryable: bool) -> Self {
        CommandError {
            code: code.to_string(),
            message: message.to_string(),
            retryable,
            details: None,
        }
    }

    pub fn coded(code: &str, retryable: bool) -> Self {
        CommandError::new(code, message_for_code(code), retryable)
    }

    pub fn with_details(mut self, details: JsonValue) -> Self {
        self.details = Some(details);
        self
    }

    /// Invalid caller input. `reason` must be a short static/curated description that never
    /// echoes secret values or raw payload text.
    pub fn invalid_input(field: &str, reason: &str) -> Self {
        CommandError::new(
            "INVALID_INPUT",
            &format!("Invalid input for `{field}`: {reason}"),
            false,
        )
        .with_details(json!({ "field": field, "reason": reason }))
    }

    pub fn too_large(field: &str, max_bytes: usize) -> Self {
        CommandError::new(
            "INPUT_TOO_LARGE",
            "The request exceeds the allowed size.",
            false,
        )
        .with_details(json!({ "field": field, "max_bytes": max_bytes }))
    }

    pub fn not_implemented(feature: &str) -> Self {
        CommandError::new(
            "NOT_IMPLEMENTED",
            "This operation is not implemented in this milestone.",
            false,
        )
        .with_details(json!({ "feature": feature }))
    }

    pub fn internal() -> Self {
        CommandError::coded("INTERNAL_ERROR", false)
    }

    pub fn vault_unavailable() -> Self {
        CommandError::coded("VAULT_UNAVAILABLE", false)
    }

    pub fn not_configured() -> Self {
        CommandError::coded("NOT_CONFIGURED", false)
    }

    pub fn from_trust(err: &TrustError) -> Self {
        let code = err.stable_code().as_str();
        let mut details = json!({ "reason": err.reason_code() });
        if let Some(kid) = err.offending_kid() {
            details["kid"] = json!(kid);
        }
        if let Some(field) = err.offending_field() {
            details["field"] = json!(field);
        }
        CommandError::coded(code, false).with_details(details)
    }

    pub fn from_ssh(err: &SshError) -> Self {
        let (code, retryable) = match err {
            SshError::HostKeyMismatch => ("HOST_KEY_MISMATCH", false),
            SshError::ConnectTimeout | SshError::Connect(_) | SshError::Transport(_) => {
                ("TRANSPORT_LOST", true)
            }
            SshError::AuthRejected => ("AUTH_REJECTED", false),
            SshError::ChannelRejected(_) | SshError::ForbiddenChannel(_) => ("GRANT_DENIED", false),
            SshError::GrantDenied(_) | SshError::GrantKeyMismatch => ("GRANT_DENIED", false),
            SshError::Signer(_) => ("SIGNER_ERROR", false),
            SshError::VaultUnavailable(_) => ("VAULT_UNAVAILABLE", false),
            SshError::InvalidInput(_) => ("INVALID_INPUT", false),
        };
        CommandError::coded(code, retryable).with_details(json!({ "reason": err.code() }))
    }

    pub fn from_rfb(err: &RfbError) -> Self {
        let (code, retryable) = match err {
            RfbError::AuthRejected | RfbError::TooManyAuthFailures => ("AUTH_REJECTED", false),
            RfbError::InvalidPassphrase(_) | RfbError::InvalidPeerId => ("INVALID_INPUT", false),
            RfbError::Transport(_) => ("TRANSPORT_LOST", true),
            RfbError::BridgeConfig(_) => ("INTERNAL_ERROR", false),
            RfbError::ProtocolError(_)
            | RfbError::UnsupportedPixelFormat(_)
            | RfbError::UnsupportedEncoding(_)
            | RfbError::UnsupportedMessage(_)
            | RfbError::ForbiddenContinuousUpdates
            | RfbError::PolicyViolation(_)
            | RfbError::NeedMoreData => ("RFB_PROTOCOL_ERROR", false),
        };
        CommandError::coded(code, retryable).with_details(json!({ "reason": err.code() }))
    }

    pub fn from_journal(err: &JournalError) -> Self {
        let code = err.code();
        let retryable = matches!(code, "IO_ERROR");
        CommandError::coded(code, retryable)
    }
}

impl std::fmt::Display for CommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for CommandError {}

/// Curated, non-sensitive messages keyed by stable error code.
pub fn message_for_code(code: &str) -> &'static str {
    match code {
        "CANCELLED" => "Reconnection was cancelled.",
        "INVENTORY_UNAVAILABLE" => "The device list is temporarily unavailable.",
        "BUNDLE_INVALID" => "The bootstrap bundle or locator is invalid.",
        "BUNDLE_FETCH_FAILED" => {
            "The bootstrap bundle could not be fetched; it may be unavailable or expired."
        }
        "BUNDLE_CONSUMED" => "The bootstrap bundle was already used; ask the operator for a new one.",
        "TRUST_ROLLBACK" => "A signed document attempted to roll back trusted state.",
        "TRUST_EQUIVOCATION" => {
            "A signed document conflicted with previously trusted keys or state."
        }
        "TRUST_KEY_UNKNOWN" => {
            "A signed document was not authenticated by a pre-existing trusted key."
        }
        "TRUST_ANCHOR_MISMATCH" => "The document does not match the trusted instance anchor.",
        "TRUST_FAIL_CLOSED" => {
            "Server trust changed or the instance was restored; import a new bundle."
        }
        "CERT_REVISION_STALE" => "The target certificate revision is stale or conflicting.",
        "CERTIFICATE_INVALID" => "The target certificate is invalid.",
        "INVALID_DOCUMENT" => "The signed document is malformed.",
        "PIN_STATE_CORRUPT" => "Persisted host-policy key pins are corrupt; refusing to continue.",
        "PIN_STATE_MISSING" => "Host-policy key pins are missing or uninitialized.",
        "LEASE_EXPIRED" => "The authorization lease has expired.",
        "NONCE_MISMATCH" => "The response nonce does not match the request.",
        "POLICY_INVALID" => "The signed host policy is invalid.",
        "TICKET_INVALID" => "The password ticket is invalid.",
        "AUTH_REJECTED" => "Authentication was rejected.",
        "GRANT_DENIED" => "The verified policy does not allow this action.",
        "JOURNAL_RESELECT_REQUIRED" => {
            "The local folder must be re-selected before resuming this transfer."
        }
        "JOURNAL_CORRUPT" => "The transfer journal is corrupt.",
        "JOURNAL_DECRYPT_FAILED" => "The transfer journal could not be decrypted.",
        "JOURNAL_NOT_FOUND" => "The transfer journal was not found.",
        "PATH_REJECTED" => "The selected path was rejected.",
        "HOST_KEY_MISMATCH" => {
            "The host key does not match the signed target certificate."
        }
        "SESSION_INVALID" => "The admin session is invalid or expired.",
        "STEP_UP_FAILED" => "Step-up verification failed. The session is still active.",
        "FRESH_LOGIN_REQUIRED" => "A fresh login is required for this action.",
        "DEVICE_STATE_INVALID" => "The device state does not allow this action.",
        "TRANSPORT_LOST" => "The connection was interrupted; try again.",
        "TRANSPORT_TIMEOUT" => "The service did not respond in time.",
        "NETWORK_SERVICE_RESPONSE_INVALID" => "The management service returned an unexpected response.",
        "UNAVAILABLE" => "The service is temporarily unavailable.",
        "TRANSFER_EXPIRED" => "The transfer session expired; restart the transfer.",
        "TRANSFER_FORBIDDEN" => "The transfer is not permitted.",
        "RATE_LIMITED" => "Too many attempts; try again later.",
        "RESTORE_QUARANTINE" => "The instance is in restore quarantine.",
        "MAINTENANCE_IN_PROGRESS" => "The instance is under maintenance.",
        "CREDENTIAL_REQUIRED" => {
            "No stored desktop credential is available for this target."
        }
        "VAULT_UNAVAILABLE" => "The OS secret vault is unavailable; no secret was stored.",
        "DEVICE_KEY_MISSING" => "No device signing key is provisioned in the OS vault.",
        "SIGNER_ERROR" => "The device signing key could not produce a signature.",
        "NOT_CONFIGURED" => "No OwnMesh instance is configured.",
        "NOT_FOUND" => "The requested item was not found.",
        "NOT_IMPLEMENTED" => "This operation is not implemented in this milestone.",
        "INVALID_INPUT" => "The request parameters are invalid.",
        "INPUT_TOO_LARGE" => "The request exceeds the allowed size.",
        "INTERNAL_ERROR" => "Internal error.",
        "IO_ERROR" => "A local storage operation failed.",
        "TLS_PIN_MISMATCH" => "The TLS certificate did not match the configured pin.",
        "POLICY_VIOLATION" => "The request was rejected by policy.",
        "RFB_PROTOCOL_ERROR" => "The remote desktop protocol exchange failed.",
        "SESSION_ACTIVE" => "A remote desktop session is already active.",
        "FILES_BUSY" => "A file session or folder selection is already active.",
        "SESSION_NOT_FOUND" => "The remote desktop session does not exist.",
        "BRIDGE_ALREADY_STARTED" => {
            "The loopback RFB bridge is already running for this session."
        }
        "INVENTORY_REQUIRED" => "A verified signed inventory is required before connecting.",
        "INVENTORY_EXPIRED" => "The verified signed inventory has expired; refresh it first.",
        "INVENTORY_FETCH_FAILED" => "The signed inventory could not be fetched.",
        "HOST_POLICY_FETCH_FAILED" => "The host policy could not be fetched.",
        "HOST_POLICY_INVALID" => "The signed host policy is invalid.",
        "INSTANCE_ALREADY_CONFIGURED" => {
            "An instance is already configured; explicit replacement confirmation is required."
        }
        "INVALID_RESPONSE" => "The server response was invalid.",
        "RFB_CHANNEL_UNAVAILABLE" => {
            "The RFB channel is no longer available; disconnect and reconnect."
        }
        "JOURNAL_KEY_MISSING" => "The journal encryption key is not provisioned in the OS vault.",
        "JOURNAL_KEY_INVALID" => "The journal encryption key in the OS vault is invalid.",
        "RESPONSE_TOO_LARGE" => "The server response exceeds the allowed size.",
        "TLS_UNAVAILABLE" => "TLS could not be initialised with the system trust store.",
        "CONFIRMATION_REQUIRED" => "This operation requires explicit confirmation.",
        "UNSUPPORTED" => "The operation is not supported for this target or instance.",
        _ => "Operation failed.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_errors_map_to_stable_codes_without_raw_detail() {
        let err = TrustError::SequenceRollback { got: 3, highest: 5 };
        let mapped = CommandError::from_trust(&err);
        assert_eq!(mapped.code, "TRUST_ROLLBACK");
        assert_eq!(mapped.details.as_ref().unwrap()["reason"], "sequence_rollback");
        assert!(!mapped.message.contains('3'));
        assert!(!mapped.message.contains('5'));

        let err = TrustError::BundleExpired;
        let mapped = CommandError::from_trust(&err);
        assert_eq!(mapped.code, "BUNDLE_INVALID");
        assert_eq!(mapped.details.as_ref().unwrap()["reason"], "bundle_expired");
    }

    #[test]
    fn ssh_and_rfb_errors_map_to_structured_codes() {
        assert_eq!(CommandError::from_ssh(&SshError::HostKeyMismatch).code, "HOST_KEY_MISMATCH");
        let e = CommandError::from_ssh(&SshError::AuthRejected);
        assert_eq!(e.code, "AUTH_REJECTED");
        assert!(!e.retryable);
        assert!(CommandError::from_ssh(&SshError::Connect("secret-ish detail".into())).retryable);
        let e = CommandError::from_rfb(&RfbError::AuthRejected);
        assert_eq!(e.code, "AUTH_REJECTED");
        let e = CommandError::from_rfb(&RfbError::ForbiddenContinuousUpdates);
        assert_eq!(e.code, "RFB_PROTOCOL_ERROR");
        assert_eq!(e.details.as_ref().unwrap()["reason"], "forbidden_continuous_updates");
    }
}
