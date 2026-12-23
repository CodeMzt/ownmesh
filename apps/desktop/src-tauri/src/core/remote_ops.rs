//! Remote session operations: explicit manual clipboard relay (`ownmesh-clipboard-v1`),
//! input-capture state tracking, and fail-closed password reset (`ownmesh-rotate-v1`).
//!
//! Security invariants:
//! * clipboard text is strictly UTF-8, non-empty, NUL-free, <= 65,536 bytes, zeroized on
//!   drop, never logged, and never polled automatically;
//! * clipboard and capture are allowed ONLY on active `control` sessions (clipboard also
//!   requires `grant.clipboard == true` in the current verified inventory);
//! * `remote_reset_password` fails closed explicitly when the ticket proof endpoint or
//!   host rotation helper is unavailable — zero fake success.

use serde::Serialize;
use serde_json::json;
use zeroize::Zeroizing;

use ownmesh_ssh::channels::FixedExec;
use ownmesh_trust::inventory::RemoteAccess;

use super::{lock, AppCore};
use crate::error::CommandError;
use crate::remote::{
    build_clipboard_get_request, build_clipboard_set_request, validate_clipboard_text,
    CaptureOutcome, MAX_EXEC_RESPONSE_BYTES,
};
use crate::validate::{require_device_id, require_path_segment};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ClipboardSendOutcome {
    pub session_id: String,
    pub bytes: usize,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ClipboardReadOutcome {
    pub session_id: String,
    pub text: Zeroizing<String>,
}

impl std::fmt::Debug for ClipboardReadOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClipboardReadOutcome")
            .field("session_id", &self.session_id)
            .field("bytes", &self.text.len())
            .field("text", &"[REDACTED]")
            .finish()
    }
}

impl Serialize for ClipboardReadOutcome {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut s = serializer.serialize_struct("ClipboardReadOutcome", 2)?;
        s.serialize_field("session_id", &self.session_id)?;
        s.serialize_field("text", self.text.as_str())?;
        s.end()
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ResetPasswordOutcome {
    pub target_id: String,
    pub rotated: bool,
    pub source_id: String,
    pub authenticated_kids: Vec<String>,
}

impl AppCore {
    fn ensure_active_clipboard_grant(&self, session_id: &str) -> Result<String, CommandError> {
        let policy = self
            .remotes
            .session_policy(session_id)
            .ok_or_else(|| CommandError::coded("SESSION_NOT_FOUND", false))?;
        if policy.effective_remote != RemoteAccess::Control || !policy.clipboard {
            return Err(CommandError::coded("GRANT_DENIED", false)
                .with_details(json!({ "reason": "clipboard_not_granted" })));
        }
        let rt = lock(&self.runtime);
        let (target, _, _, _) = Self::verified_target(&rt, self.now(), &policy.target_id)?;
        if target.grant.remote != RemoteAccess::Control || !target.grant.clipboard {
            return Err(CommandError::coded("GRANT_DENIED", false)
                .with_details(json!({ "reason": "clipboard_not_granted" })));
        }
        Ok(policy.target_id)
    }

    /// Explicitly send UTF-8 clipboard text to the host via `ownmesh-clipboard-v1`.
    pub async fn remote_send_clipboard(
        &self,
        session_id: &str,
        text: &str,
    ) -> Result<ClipboardSendOutcome, CommandError> {
        require_path_segment("session_id", session_id, 64)?;
        let text = Zeroizing::new(text.to_string());
        let byte_len = validate_clipboard_text(text.as_str())?;
        self.ensure_active_clipboard_grant(session_id)?;
        let payload = build_clipboard_set_request(text.as_str())?;
        let result = self
            .remotes
            .exec_fixed_json(
                session_id,
                FixedExec::ClipboardStdio,
                &payload,
                MAX_EXEC_RESPONSE_BYTES,
            )
            .await?;
        let reported = result
            .get("bytes")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| CommandError::coded("INVALID_RESPONSE", false))?;
        if reported as usize != byte_len {
            return Err(CommandError::coded("INVALID_RESPONSE", false));
        }
        Ok(ClipboardSendOutcome {
            session_id: session_id.to_string(),
            bytes: byte_len,
        })
    }

    /// Explicitly read UTF-8 clipboard text from the host via `ownmesh-clipboard-v1`.
    pub async fn remote_read_clipboard(
        &self,
        session_id: &str,
    ) -> Result<ClipboardReadOutcome, CommandError> {
        require_path_segment("session_id", session_id, 64)?;
        self.ensure_active_clipboard_grant(session_id)?;
        let payload = build_clipboard_get_request();
        let result = self
            .remotes
            .exec_fixed_json(
                session_id,
                FixedExec::ClipboardStdio,
                &payload,
                MAX_EXEC_RESPONSE_BYTES,
            )
            .await?;
        let raw_text = result
            .get("text")
            .and_then(|v| v.as_str())
            .ok_or_else(|| CommandError::coded("INVALID_RESPONSE", false))?;
        let text = Zeroizing::new(raw_text.to_string());
        validate_clipboard_text(text.as_str())?;
        Ok(ClipboardReadOutcome {
            session_id: session_id.to_string(),
            text,
        })
    }

    /// Track input-capture state for an active session; rejects `captured: true` on `view`.
    pub fn remote_set_capture(
        &self,
        session_id: &str,
        captured: bool,
    ) -> Result<CaptureOutcome, CommandError> {
        require_path_segment("session_id", session_id, 64)?;
        if captured {
            let policy = self
                .remotes
                .session_policy(session_id)
                .ok_or_else(|| CommandError::coded("SESSION_NOT_FOUND", false))?;
            if policy.effective_remote != RemoteAccess::Control {
                return Err(CommandError::coded("GRANT_DENIED", false)
                    .with_details(json!({ "reason": "capture_requires_control" })));
            }
            let rt = lock(&self.runtime);
            let (target, _, _, _) = Self::verified_target(&rt, self.now(), &policy.target_id)?;
            if target.grant.remote != RemoteAccess::Control {
                return Err(CommandError::coded("GRANT_DENIED", false)
                    .with_details(json!({ "reason": "capture_requires_control" })));
            }
        }
        self.remotes.set_capture(session_id, captured)
    }

    /// Password-ticket rotation (`ownmesh-rotate-v1`).
    ///
    /// Fails closed without issuing or burning single-use host challenges until the
    /// raw P-256 desktop-password ticket proof flow (`POST /api/v1/pairing/challenge` +
    /// `POST /api/v1/desktop-password/authorize`) and host rotation helper are wired.
    pub async fn remote_reset_password(
        &self,
        target_id: &str,
    ) -> Result<ResetPasswordOutcome, CommandError> {
        require_device_id("target_id", target_id)?;
        {
            let rt = lock(&self.runtime);
            let (target, _, _, _) = Self::verified_target(&rt, self.now(), target_id)?;
            if target.grant.remote != RemoteAccess::Control {
                return Err(CommandError::coded("GRANT_DENIED", false)
                    .with_details(json!({ "reason": "control_required" })));
            }
            if rt.session.is_none() {
                return Err(CommandError::coded("SESSION_INVALID", false));
            }
        }
        let session = self
            .remotes
            .session_policy_for_target(target_id)
            .ok_or_else(|| {
                CommandError::coded("SESSION_NOT_FOUND", false)
                    .with_details(json!({ "reason": "control_session_required" }))
            })?;
        if session.effective_remote != RemoteAccess::Control {
            return Err(CommandError::coded("GRANT_DENIED", false)
                .with_details(json!({ "reason": "control_required" })));
        }
        Err(CommandError::coded("UNSUPPORTED", false).with_details(json!({
            "reason": "password_ticket_endpoint_unavailable",
        })))
    }
}
