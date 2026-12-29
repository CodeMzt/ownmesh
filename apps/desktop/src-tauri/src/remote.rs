//! Remote desktop session manager: in-process SSH to the host agent, Rust-terminated
//! VncAuth, and the loopback-only WebSocket RFB bridge for the patched noVNC (ADR-0009).
//!
//! Credential flow invariants:
//! * the desktop password / 8-byte VNC credential is resolved inside Rust from the OS
//!   vault (or an explicitly injected test provider) and zeroized after the handshake;
//! * `remote_start_rfb` returns only the ephemeral `ws://127.0.0.1:<port>/rfb?token=...`
//!   URL to the WebView (the single-use token is the only capability that crosses IPC);
//! * logs never include the bridge URL, its token, the passphrase or the credential;
//! * the bridge validates `Host`/`Origin`, admits one client, and is closed together with
//!   the SSH connection on disconnect, logout, trust change or relevant policy change.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{watch, Mutex as AsyncMutex};
use tokio::time::timeout;
use zeroize::Zeroizing;

use ownmesh_rfb::auth::negotiate_upstream_rfb;
use ownmesh_rfb::bridge::{start_bridge, BridgeConfig, BridgeSession, CloseReason, RfbStream};
use ownmesh_rfb::credential::{derive_credential, Credential};
use ownmesh_rfb::protocol::{QualityPreset, RfbPolicy};
use ownmesh_ssh::channels::{FixedExec, HOST_AGENT_SSH_PORT, SUBSYSTEM_OWNMESH_RFB};
use ownmesh_ssh::client::{connect_via, LocalBridge, SshClientConfig, SshConnection};
use ownmesh_ssh::signer::SharedSigner;
use ownmesh_trust::inventory::{FileAccess, RemoteAccess};
use ownmesh_trust::target_cert::TargetCertificate;

use crate::error::CommandError;
use crate::vault::{vnc_credential_vault_key, SecretVault};

pub const DEFAULT_RFB_TOKEN_TTL_SECS: u64 = 30;
pub const MAX_CLIPBOARD_TEXT_BYTES: usize = 65_536;
pub const MAX_EXEC_REQUEST_BYTES: usize = 256 * 1024;
pub const MAX_EXEC_RESPONSE_BYTES: usize = 256 * 1024;
pub const DEFAULT_EXEC_TIMEOUT: Duration = Duration::from_secs(12);
// The signed authorization expiry and one-use password lifetime remain independent.
// Only a successful SSH authentication starts the channel-open budget.
const SSH_AUTH_TIMEOUT: Duration = Duration::from_secs(12);
const RFB_SETUP_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RemoteMode {
    View,
    Control,
}

impl RemoteMode {
    pub fn parse(s: &str) -> Result<Self, CommandError> {
        match s {
            "view" => Ok(RemoteMode::View),
            "control" => Ok(RemoteMode::Control),
            _ => Err(CommandError::invalid_input("mode", "must be view or control")),
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            RemoteMode::View => "view",
            RemoteMode::Control => "control",
        }
    }
}

/// Verified plan for opening a host-agent RFB channel (built by `AppCore` from the verified
/// signed inventory grant and target certificate).
#[derive(Clone)]
pub struct ConnectPlan {
    pub via: Option<LocalBridge>,
    pub target_id: String,
    pub source_device_id: String,
    pub host: String,
    pub certificate: TargetCertificate,
    pub requested_mode: RemoteMode,
    pub effective_remote: RemoteAccess,
    pub clipboard: bool,
    pub files: FileAccess,
}

impl std::fmt::Debug for ConnectPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectPlan")
            .field("target_id", &self.target_id)
            .field("source_device_id", &self.source_device_id)
            .field("mode", &self.requested_mode)
            .field("effective_remote", &self.effective_remote)
            .field("clipboard", &self.clipboard)
            .field("cert_revision", &self.certificate.revision)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectOutcome {
    pub session_id: String,
    pub target_id: String,
    /// Mode requested by the user (`view` or `control`).
    pub mode: String,
    /// Effective mode enforced by the bridge (`view` when requested view, or `control`).
    pub effective_mode: String,
    pub control_allowed: bool,
    pub clipboard_allowed: bool,
    pub host_key_verified: bool,
    pub certificate_revision: u64,
    pub certificate_id: String,
    pub policy: PolicyView,
    pub transport: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyView {
    pub remote: String,
    pub files: String,
    pub clipboard: bool,
}

/// Start-RFB result. `ws_url` carries the single-use token and must never be logged.
#[derive(Clone, Serialize, Deserialize)]
pub struct StartRfbOutcome {
    pub session_id: String,
    pub ws_url: String,
    pub port: u16,
    pub token_ttl_seconds: u64,
    pub single_use: bool,
    pub continuous_updates: bool,
}

impl std::fmt::Debug for StartRfbOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartRfbOutcome")
            .field("session_id", &self.session_id)
            .field("ws_url", &"[REDACTED]")
            .field("port", &self.port)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QualityOutcome {
    pub session_id: String,
    pub preset: String,
    pub requested_updates_per_s: u32,
    pub interval_ms: f64,
    pub continuous_updates: bool,
    /// Pacing is performed by the bundled patched noVNC client; the Rust bridge validates
    /// every client RFB message and the host-agent guard remains authoritative.
    pub enforced_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SessionSummary {
    pub session_id: String,
    pub target_id: String,
    pub mode: String,
    pub effective_mode: String,
    pub quality: String,
    pub bridge_running: bool,
    pub bridge_port: Option<u16>,
    pub certificate_revision: u64,
    pub certificate_id: String,
    pub host_key_verified: bool,
    pub created_at: i64,
}

/// Binding needed to look up the stored VNC credential for a session.
#[derive(Debug, Clone)]
pub struct CredentialBinding {
    pub target_id: String,
    pub ssh_host_fingerprint: String,
    pub signer_public_b64url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DisconnectOutcome {
    pub session_id: String,
    pub disconnected: bool,
    pub bridge_closed: bool,
    pub transport_lost: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SessionEnded {
    pub session_id: String,
    pub target_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaptureOutcome {
    pub session_id: String,
    pub captured: bool,
    pub effective_mode: String,
}

#[derive(Debug, Clone)]
pub struct SessionPolicySnapshot {
    pub session_id: String,
    pub target_id: String,
    pub effective_remote: RemoteAccess,
    pub clipboard: bool,
    pub captured: bool,
}

/// Validate clipboard bytes strictly against `execops/clipboard.go`:
/// non-empty, <= 65,536 bytes, valid UTF-8, no NUL bytes.
pub fn validate_clipboard_bytes(bytes: &[u8]) -> Result<&str, CommandError> {
    if bytes.is_empty() {
        return Err(CommandError::invalid_input("text", "clipboard text must not be empty")
            .with_details(json!({ "field": "text", "reason": "empty" })));
    }
    if bytes.len() > MAX_CLIPBOARD_TEXT_BYTES {
        return Err(CommandError::too_large("text", MAX_CLIPBOARD_TEXT_BYTES));
    }
    if bytes.contains(&0) {
        return Err(CommandError::invalid_input("text", "clipboard text must not contain NUL bytes")
            .with_details(json!({ "field": "text", "reason": "contains_nul" })));
    }
    std::str::from_utf8(bytes).map_err(|_| {
        CommandError::invalid_input("text", "clipboard text must be valid UTF-8")
            .with_details(json!({ "field": "text", "reason": "invalid_utf8" }))
    })
}

/// Validate UTF-8 clipboard text and return its byte length without logging contents.
pub fn validate_clipboard_text(text: &str) -> Result<usize, CommandError> {
    Ok(validate_clipboard_bytes(text.as_bytes())?.len())
}

pub fn build_clipboard_set_request(text: &str) -> Result<Zeroizing<Vec<u8>>, CommandError> {
    validate_clipboard_text(text)?;
    let bytes = serde_json::to_vec(&json!({ "op": "set", "text": text }))
        .map_err(|_| CommandError::internal())?;
    if bytes.len() > MAX_EXEC_REQUEST_BYTES {
        return Err(CommandError::too_large("text", MAX_EXEC_REQUEST_BYTES));
    }
    Ok(Zeroizing::new(bytes))
}

pub fn build_clipboard_get_request() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(br#"{"op":"get"}"#.to_vec())
}

/// Map host-agent fixed-exec error codes without echoing raw remote messages.
pub fn map_exec_error_code(code: &str) -> CommandError {
    let (mapped, reason) = match code {
        "unauthorized" | "policy_revoked" | "capability_denied" => ("GRANT_DENIED", code),
        "invalid_clipboard" | "invalid_params" | "invalid_request" => ("INVALID_INPUT", code),
        "clipboard_too_large" => ("INPUT_TOO_LARGE", "clipboard_too_large"),
        "clipboard_unavailable" | "rotate_failed" | "no_pins" => ("UNSUPPORTED", code),
        "replay_rejected" | "challenge_mismatch" | "invalid_ticket" | "ticket_expired"
        | "source_mismatch" | "target_mismatch" | "expires_mismatch" | "no_pinned_signature"
        | "signature_verification_failed" | "duplicate_kid" | "unknown_field" => {
            ("TICKET_INVALID", code)
        }
        _ => ("INTERNAL_ERROR", "exec_failed"),
    };
    CommandError::coded(mapped, false).with_details(json!({ "reason": reason }))
}

/// Parse a canonical `{ ok, result?, error? }` fixed-exec JSON response.
/// Remote error messages and payload text are never copied into errors or logs.
pub fn parse_exec_response(bytes: &[u8]) -> Result<JsonValue, CommandError> {
    if bytes.is_empty() || bytes.len() > MAX_EXEC_RESPONSE_BYTES {
        return Err(CommandError::coded("INVALID_RESPONSE", false));
    }
    let trimmed = {
        let mut end = bytes.len();
        while end > 0 && matches!(bytes[end - 1], b'\n' | b'\r' | b' ' | b'\t') {
            end -= 1;
        }
        &bytes[..end]
    };
    let value: JsonValue = serde_json::from_slice(trimmed)
        .map_err(|_| CommandError::coded("INVALID_RESPONSE", false))?;
    let obj = value
        .as_object()
        .ok_or_else(|| CommandError::coded("INVALID_RESPONSE", false))?;
    match obj.get("ok").and_then(JsonValue::as_bool) {
        Some(true) => Ok(obj.get("result").cloned().unwrap_or_else(|| json!({}))),
        Some(false) => {
            let code = obj
                .get("error")
                .and_then(JsonValue::as_object)
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str)
                .unwrap_or("exec_failed");
            Err(map_exec_error_code(code))
        }
        None => Err(CommandError::coded("INVALID_RESPONSE", false)),
    }
}

struct RemoteSession {
    session_id: String,
    target_id: String,
    requested_mode: RemoteMode,
    effective_remote: RemoteAccess,
    clipboard: bool,
    captured: bool,
    certificate_revision: u64,
    certificate_id: String,
    ssh_host_fingerprint: String,
    signer_public_b64url: String,
    quality: QualityPreset,
    created_at: i64,
    conn: Arc<AsyncMutex<Option<SshConnection>>>,
    rfb_stream: Option<Box<dyn RfbStream>>,
    bridge: Option<BridgeSession>,
}

impl RemoteSession {
    async fn close(&mut self) -> bool {
        self.captured = false;
        // BridgeSession::drop closes the listener and aborts the accept task.
        let bridge_closed = self.bridge.take().is_some();
        self.rfb_stream.take();
        // Bound both lock contention and sending SSH disconnect to a stalled peer.
        let connection = &self.conn;
        let _ = timeout(Duration::from_secs(5), async {
            let conn = connection.lock().await.take();
            if let Some(conn) = conn {
                let _ = conn.disconnect().await;
            }
        })
        .await;
        bridge_closed
    }
}

/// Manages the at-most-one active remote desktop session in this desktop process.
pub struct RemoteManager {
    bridge_origins: Vec<String>,
    ssh_port_override: Option<u16>,
    connect_timeout: Option<Duration>,
    sessions: Mutex<BTreeMap<String, RemoteSession>>,
    connecting: watch::Sender<()>,
}

// A consumed RFB channel cannot be reused. Dropping a failed or cancelled handshake
// must release its SSH handle and the single-session slot, even without another IPC.
struct PendingRfb<'a> {
    manager: &'a RemoteManager,
    session_id: Option<&'a str>,
}

impl Drop for PendingRfb<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.session_id {
            self.manager.lock().remove(id);
        }
    }
}

impl RemoteManager {
    pub fn new(
        bridge_origins: Vec<String>,
        ssh_port_override: Option<u16>,
        connect_timeout: Option<Duration>,
    ) -> Self {
        RemoteManager {
            bridge_origins,
            ssh_port_override,
            connect_timeout,
            sessions: Mutex::new(BTreeMap::new()),
            connecting: watch::channel(()).0,
        }
    }

    fn bridge_config(&self) -> BridgeConfig {
        // Origins come from our own config; fall back to the compiled Tauri allowlist if the
        // configured list is somehow invalid (never wildcard / never relaxed).
        BridgeConfig::new(self.bridge_origins.clone()).unwrap_or_else(|_| BridgeConfig::for_tauri())
    }

    /// Binding used to resolve the stored VNC credential for an active session.
    pub fn credential_binding(&self, session_id: &str) -> Option<CredentialBinding> {
        let guard = self.lock();
        let s = guard.get(session_id)?;
        Some(CredentialBinding {
            target_id: s.target_id.clone(),
            ssh_host_fingerprint: s.ssh_host_fingerprint.clone(),
            signer_public_b64url: s.signer_public_b64url.clone(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, RemoteSession>> {
        self.sessions.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn active_count(&self) -> usize {
        self.lock().len()
    }

    pub fn summaries(&self) -> Vec<SessionSummary> {
        self.lock()
            .values()
            .map(|s| SessionSummary {
                session_id: s.session_id.clone(),
                target_id: s.target_id.clone(),
                mode: s.requested_mode.as_str().to_string(),
                effective_mode: s.effective_remote.as_str().to_string(),
                quality: s.quality.name().to_string(),
                bridge_running: s.bridge.is_some(),
                bridge_port: s.bridge.as_ref().map(|b| b.port()),
                certificate_revision: s.certificate_revision,
                certificate_id: s.certificate_id.clone(),
                host_key_verified: true,
                created_at: s.created_at,
            })
            .collect()
    }

    pub fn active_target_ids(&self) -> Vec<(String, String)> {
        self.lock()
            .values()
            .map(|s| (s.session_id.clone(), s.target_id.clone()))
            .collect()
    }

    pub fn find_by_target(&self, target_id: &str) -> Option<SessionSummary> {
        self.summaries().into_iter().find(|s| s.target_id == target_id)
    }

    // A cancelled viewer has no session id until remote_connect returns. A
    // replacement must supersede the pending dial before it can claim the slot.
    fn begin_connect(&self) -> Result<watch::Receiver<()>, CommandError> {
        let sessions = self.lock();
        if !sessions.is_empty() {
            return Err(CommandError::coded("SESSION_ACTIVE", false));
        }
        self.connecting.send_replace(());
        Ok(self.connecting.subscribe())
    }

    /// Open the in-process SSH connection (pinned host key, publickey-only) and request the
    /// allowlisted `ownmesh-rfb` subsystem channel. At most one session is active.
    pub async fn connect(
        &self,
        plan: &ConnectPlan,
        signer: SharedSigner,
        now: i64,
    ) -> Result<ConnectOutcome, CommandError> {
        let mut superseded = self.begin_connect()?;
        let mut cfg = SshClientConfig::from_target_certificate(
            plan.host.clone(),
            plan.source_device_id.clone(),
            &plan.certificate,
        )
        .map_err(|e| CommandError::from_ssh(&e))?;
        cfg.port = self.ssh_port_override.unwrap_or(HOST_AGENT_SSH_PORT);
        if let Some(timeout) = self.connect_timeout {
            cfg.connect_timeout = timeout;
            cfg.request_timeout = timeout;
        }
        let signer_public_b64url = signer.public_key_b64url();
        // A static desktop can legitimately send no RFB frames. Probe SSH only
        // during inbound silence. Even an older host's negative reply proves life.
        cfg.keepalive_interval = Some(Duration::from_secs(6));
        let dial = async {
            let mut conn = timeout(SSH_AUTH_TIMEOUT, connect_via(&cfg, signer, plan.via.as_ref()))
                .await
                .map_err(|_| CommandError::coded("TRANSPORT_LOST", true))?
                .map_err(|e| CommandError::from_ssh(&e))?;
            // Include channel_open_session, not just the subsystem acknowledgement.
            let channel = timeout(cfg.request_timeout, conn.open_ownmesh_rfb())
                .await
                .map_err(|_| CommandError::coded("TRANSPORT_LOST", true))?
                .map_err(|e| CommandError::from_ssh(&e))?;
            Ok::<_, CommandError>((conn, channel))
        };
        let (conn, channel) = tokio::select! {
            biased;
            _ = superseded.changed() => return Err(CommandError::coded("SESSION_NOT_FOUND", false)),
            result = dial => result?,
        };
        debug_assert_eq!(SUBSYSTEM_OWNMESH_RFB, "ownmesh-rfb");
        let stream: Box<dyn RfbStream> = Box::new(channel.into_stream());

        let session_id = new_session_id()?;
        let clipboard_allowed =
            plan.effective_remote == RemoteAccess::Control && plan.clipboard;
        let session = RemoteSession {
            session_id: session_id.clone(),
            target_id: plan.target_id.clone(),
            requested_mode: plan.requested_mode,
            effective_remote: plan.effective_remote.clone(),
            clipboard: clipboard_allowed,
            captured: false,
            certificate_revision: plan.certificate.revision,
            certificate_id: plan.certificate.certificate_id.clone(),
            ssh_host_fingerprint: plan.certificate.ssh_host_fingerprint.clone(),
            signer_public_b64url,
            quality: QualityPreset::Balanced,
            conn: Arc::new(AsyncMutex::new(Some(conn))),
            rfb_stream: Some(stream),
            bridge: None,
            created_at: now,
        };
        let outcome = ConnectOutcome {
            session_id: session_id.clone(),
            target_id: plan.target_id.clone(),
            mode: plan.requested_mode.as_str().to_string(),
            effective_mode: plan.effective_remote.as_str().to_string(),
            control_allowed: plan.effective_remote == RemoteAccess::Control,
            clipboard_allowed,
            host_key_verified: true,
            certificate_revision: plan.certificate.revision,
            certificate_id: plan.certificate.certificate_id.clone(),
            policy: PolicyView {
                remote: plan.effective_remote.as_str().to_string(),
                files: plan.files.as_str().to_string(),
                clipboard: clipboard_allowed,
            },
            transport: "russh/ownmesh-rfb/127.0.0.1".to_string(),
        };
        let mut guard = self.lock();
        // Recheck under the same lock as begin_connect / disconnect_all.
        if superseded.has_changed().unwrap_or(true) {
            return Err(CommandError::coded("SESSION_NOT_FOUND", false));
        }
        guard.insert(session_id, session);
        Ok(outcome)
    }

    /// Terminate VncAuth in Rust with `credential` and start the loopback WebSocket RFB
    /// bridge. Returns the ephemeral bridge URL (including the single-use token).
    pub async fn start_rfb(
        &self,
        session_id: &str,
        credential: &Credential,
    ) -> Result<StartRfbOutcome, CommandError> {
        self.start_rfb_with_timeout(session_id, credential, RFB_SETUP_TIMEOUT)
            .await
    }

    async fn start_rfb_with_timeout(
        &self,
        session_id: &str,
        credential: &Credential,
        limit: Duration,
    ) -> Result<StartRfbOutcome, CommandError> {
        let (stream, policy) = {
            let mut guard = self.lock();
            let session = guard
                .get_mut(session_id)
                .ok_or_else(|| CommandError::coded("SESSION_NOT_FOUND", false))?;
            if session.bridge.is_some() {
                return Err(CommandError::coded("BRIDGE_ALREADY_STARTED", false));
            }
            let stream = session
                .rfb_stream
                .take()
                .ok_or_else(|| CommandError::coded("RFB_CHANNEL_UNAVAILABLE", false))?;
            // Effective policy: never broader than the session's accepted mode, even if the
            // signed grant allows control and the user opened a view-only session.
            // Extended clipboard is enabled STRICTLY when effective_remote == Control && clipboard.
            let clipboard_allowed =
                session.effective_remote == RemoteAccess::Control && session.clipboard;
            let mut policy = RfbPolicy::new(
                session.effective_remote.clone(),
                clipboard_allowed,
                0,
                0,
            );
            policy.allow_extended_clipboard = clipboard_allowed;
            (stream, policy)
        };
        let mut pending = PendingRfb {
            manager: self,
            session_id: Some(session_id),
        };
        let bridge = timeout(limit, async {
            let auth = negotiate_upstream_rfb(stream, credential).await?;
            start_bridge(self.bridge_config(), auth, policy).await
        })
        .await
        .map_err(|_| CommandError::coded("TRANSPORT_LOST", true))?
        .map_err(|e| CommandError::from_rfb(&e))?;
        pending.session_id = None;
        let outcome = StartRfbOutcome {
            session_id: session_id.to_string(),
            ws_url: bridge.url().expose().to_string(),
            port: bridge.port(),
            token_ttl_seconds: DEFAULT_RFB_TOKEN_TTL_SECS,
            single_use: true,
            continuous_updates: false,
        };
        let mut guard = self.lock();
        match guard.get_mut(session_id) {
            Some(session) => {
                // If the session was disconnected while the handshake was in flight, close
                // the freshly created bridge immediately.
                if session.bridge.is_some() {
                    bridge.close();
                    return Err(CommandError::coded("SESSION_NOT_FOUND", false));
                }
                session.bridge = Some(bridge);
                Ok(outcome)
            }
            None => {
                bridge.close();
                Err(CommandError::coded("SESSION_NOT_FOUND", false))
            }
        }
    }

    /// Update the requested update cadence (Smooth 60/s, Balanced 30/s, Low 15/s).
    pub fn set_quality(&self, session_id: &str, preset_name: &str) -> Result<QualityOutcome, CommandError> {
        let preset = QualityPreset::from_name(preset_name).ok_or_else(|| {
            CommandError::invalid_input(
                "preset",
                "must be smooth, balanced or low (Auto is resolved by the client)",
            )
        })?;
        let mut guard = self.lock();
        let session = guard
            .get_mut(session_id)
            .ok_or_else(|| CommandError::coded("SESSION_NOT_FOUND", false))?;
        session.quality = preset;
        Ok(QualityOutcome {
            session_id: session_id.to_string(),
            preset: preset.name().to_string(),
            requested_updates_per_s: preset.requested_updates_per_s(),
            interval_ms: preset.interval_ms(),
            continuous_updates: false,
            enforced_by: "patched noVNC request pacing; Rust bridge validation; host-agent guard authoritative".to_string(),
        })
    }

    /// Snapshot the active session's effective remote/clipboard/capture policy.
    pub fn session_policy(&self, session_id: &str) -> Option<SessionPolicySnapshot> {
        let guard = self.lock();
        let s = guard.get(session_id)?;
        let clipboard = s.effective_remote == RemoteAccess::Control && s.clipboard;
        Some(SessionPolicySnapshot {
            session_id: s.session_id.clone(),
            target_id: s.target_id.clone(),
            effective_remote: s.effective_remote.clone(),
            clipboard,
            captured: s.captured,
        })
    }

    pub fn session_policy_for_target(&self, target_id: &str) -> Option<SessionPolicySnapshot> {
        let guard = self.lock();
        let s = guard.values().find(|s| s.target_id == target_id)?;
        let clipboard = s.effective_remote == RemoteAccess::Control && s.clipboard;
        Some(SessionPolicySnapshot {
            session_id: s.session_id.clone(),
            target_id: s.target_id.clone(),
            effective_remote: s.effective_remote.clone(),
            clipboard,
            captured: s.captured,
        })
    }

    pub fn is_captured(&self, session_id: &str) -> Option<bool> {
        let guard = self.lock();
        guard.get(session_id).map(|s| s.captured)
    }

    /// Track input capture for an active session. Rejects `captured: true` on `view` sessions.
    pub fn set_capture(
        &self,
        session_id: &str,
        captured: bool,
    ) -> Result<CaptureOutcome, CommandError> {
        let mut guard = self.lock();
        let session = guard
            .get_mut(session_id)
            .ok_or_else(|| CommandError::coded("SESSION_NOT_FOUND", false))?;
        if captured && session.effective_remote != RemoteAccess::Control {
            session.captured = false;
            return Err(CommandError::coded("GRANT_DENIED", false)
                .with_details(json!({ "reason": "capture_requires_control" })));
        }
        session.captured = captured;
        Ok(CaptureOutcome {
            session_id: session_id.to_string(),
            captured: session.captured,
            effective_mode: session.effective_remote.as_str().to_string(),
        })
    }

    fn check_exec_policy(session: &RemoteSession, exec: FixedExec) -> Result<(), CommandError> {
        match exec {
            FixedExec::ClipboardStdio => {
                if session.effective_remote != RemoteAccess::Control || !session.clipboard {
                    return Err(CommandError::coded("GRANT_DENIED", false)
                        .with_details(json!({ "reason": "clipboard_not_granted" })));
                }
                Ok(())
            }
            FixedExec::RotatePassword => {
                if session.effective_remote != RemoteAccess::Control {
                    return Err(CommandError::coded("GRANT_DENIED", false)
                        .with_details(json!({ "reason": "control_required" })));
                }
                Ok(())
            }
            FixedExec::FileOp => Err(CommandError::coded("GRANT_DENIED", false)
                .with_details(json!({ "reason": "unsupported_remote_exec" }))),
        }
    }

    /// Run a fixed exec channel (`ownmesh-clipboard-v1` or `ownmesh-rotate-v1`) on the
    /// active session's authenticated `SshConnection`. Serialized by the session's async
    /// mutex so `conn` is never taken out, lost, or raced across concurrent calls or
    /// disconnects. Request and response payloads are zeroized and never logged.
    pub async fn exec_fixed_json(
        &self,
        session_id: &str,
        exec: FixedExec,
        request_json: &[u8],
        max_response_bytes: usize,
    ) -> Result<JsonValue, CommandError> {
        if request_json.len() > MAX_EXEC_REQUEST_BYTES {
            return Err(CommandError::too_large("request", MAX_EXEC_REQUEST_BYTES));
        }
        let max_resp = max_response_bytes.min(MAX_EXEC_RESPONSE_BYTES);
        let conn_arc = {
            let guard = self.lock();
            let session = guard
                .get(session_id)
                .ok_or_else(|| CommandError::coded("SESSION_NOT_FOUND", false))?;
            Self::check_exec_policy(session, exec)?;
            session.conn.clone()
        };
        let mut conn_guard = conn_arc.lock().await;
        // Re-verify the session is still registered and authorized after acquiring the lock.
        {
            let guard = self.lock();
            let session = guard
                .get(session_id)
                .ok_or_else(|| CommandError::coded("SESSION_NOT_FOUND", false))?;
            Self::check_exec_policy(session, exec)?;
        }
        let conn = conn_guard
            .as_mut()
            .ok_or_else(|| CommandError::coded("SESSION_NOT_FOUND", false))?;
        let raw_response = timeout(DEFAULT_EXEC_TIMEOUT, async {
            let channel = conn.exec_fixed(exec).await.map_err(|e| CommandError::from_ssh(&e))?;
            let mut stream = channel.into_stream();
            if !request_json.is_empty() {
                stream
                    .write_all(request_json)
                    .await
                    .map_err(|_| CommandError::coded("TRANSPORT_LOST", true))?;
            }
            stream
                .flush()
                .await
                .map_err(|_| CommandError::coded("TRANSPORT_LOST", true))?;
            // ChannelStream::poll_shutdown sends SSH EOF (not channel close), so the host
            // agent finishes reading stdin and writes its canonical JSON reply.
            stream
                .shutdown()
                .await
                .map_err(|_| CommandError::coded("TRANSPORT_LOST", true))?;
            let mut buf = Zeroizing::new(Vec::new());
            let mut chunk = Zeroizing::new([0u8; 4096]);
            loop {
                let n = stream
                    .read(&mut chunk[..])
                    .await
                    .map_err(|_| CommandError::coded("TRANSPORT_LOST", true))?;
                if n == 0 {
                    break;
                }
                if buf.len().saturating_add(n) > max_resp {
                    return Err(CommandError::coded("RESPONSE_TOO_LARGE", false));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Ok::<Zeroizing<Vec<u8>>, CommandError>(buf)
        })
        .await
        .map_err(|_| CommandError::coded("TRANSPORT_LOST", true))??;
        parse_exec_response(&raw_response)
    }

    /// Disconnect one session: closes the bridge (if running), clears capture state, drops
    /// the RFB channel and gracefully disconnects SSH.
    pub async fn disconnect(&self, session_id: &str) -> Result<DisconnectOutcome, CommandError> {
        let session = {
            let mut guard = self.lock();
            guard.remove(session_id)
        };
        let Some(mut session) = session else {
            return Err(CommandError::coded("SESSION_NOT_FOUND", false));
        };
        // Observe before initiating teardown. Policy revocation, VNC EOF, or a
        // busy/unknown connection alone must never suggest a reconnect.
        let transport_lost = session.bridge.as_ref().and_then(BridgeSession::close_reason)
            == Some(CloseReason::UpstreamClosed)
            && session.conn.try_lock().is_ok_and(|conn| {
                conn.as_ref().is_some_and(SshConnection::transport_closed)
            });
        let bridge_closed = session.close().await;
        Ok(DisconnectOutcome {
            session_id: session_id.to_string(),
            disconnected: true,
            bridge_closed,
            transport_lost,
        })
    }

    /// Close every active session (logout, trust fail-closed, trust reset, app exit).
    pub async fn disconnect_all(&self, reason: &str) -> Vec<SessionEnded> {
        let sessions: Vec<RemoteSession> = {
            let mut guard = self.lock();
            self.connecting.send_replace(());
            std::mem::take(&mut *guard).into_values().collect()
        };
        let mut ended = Vec::with_capacity(sessions.len());
        for mut session in sessions {
            session.close().await;
            ended.push(SessionEnded {
                session_id: session.session_id,
                target_id: session.target_id,
                reason: reason.to_string(),
            });
        }
        ended
    }

    /// Close only the listed sessions (relevant inventory/policy change).
    pub async fn disconnect_many(&self, session_ids: &[String], reason: &str) -> Vec<SessionEnded> {
        let mut ended = Vec::new();
        for session_id in session_ids {
            let meta = {
                let guard = self.lock();
                guard
                    .get(session_id)
                    .map(|s| (s.session_id.clone(), s.target_id.clone()))
            };
            if let Some((sid, target_id)) = meta {
                if self.disconnect(session_id).await.is_ok() {
                    ended.push(SessionEnded {
                        session_id: sid,
                        target_id,
                        reason: reason.to_string(),
                    });
                }
            }
        }
        ended
    }
}

fn new_session_id() -> Result<String, CommandError> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| CommandError::internal())?;
    Ok(format!("sess_{}", ownmesh_trust::encoding::hex_lower(&bytes)))
}

// ---------------------------------------------------------------------------------------
// Credential providers
// ---------------------------------------------------------------------------------------

pub struct CredentialContext<'a> {
    pub target_id: &'a str,
    pub host_key_fingerprint: &'a str,
    pub signer_public_b64url: &'a str,
}

/// Resolves the desktop VNC credential inside Rust. The WebView never supplies, sends or
/// receives a password, passphrase or derived credential (ADR-0009).
pub trait CredentialProvider: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn credential_for(&self, ctx: &CredentialContext<'_>) -> Result<Credential, CommandError>;
}

/// Production provider: reads the stored VNC credential (or passphrase) for the exact
/// target/host-key/client-key binding from the OS vault. Without a stored credential it
/// fails with `CREDENTIAL_REQUIRED`. The user can then provision the binding via
/// `remote_store_password` in a native dialog, outside the WebView.
pub struct VaultCredentialProvider {
    vault: Arc<dyn SecretVault>,
}

impl VaultCredentialProvider {
    pub fn new(vault: Arc<dyn SecretVault>) -> Self {
        VaultCredentialProvider { vault }
    }
}

impl CredentialProvider for VaultCredentialProvider {
    fn backend_name(&self) -> &'static str {
        "os-vault-stored-credential"
    }

    fn credential_for(&self, ctx: &CredentialContext<'_>) -> Result<Credential, CommandError> {
        let key = vnc_credential_vault_key(
            ctx.target_id,
            ctx.host_key_fingerprint,
            ctx.signer_public_b64url,
        );
        match self.vault.get(&key) {
            Ok(Some(secret)) => {
                derive_credential(secret.as_str(), ctx.target_id).map_err(|e| CommandError::from_rfb(&e))
            }
            Ok(None) => Err(CommandError::coded("CREDENTIAL_REQUIRED", false)),
            Err(_) => Err(CommandError::vault_unavailable()),
        }
    }
}

/// Explicit test provider deriving the credential from a fixed passphrase. Never wired in
/// production.
pub struct TestPassphraseCredentialProvider {
    passphrase: Zeroizing<String>,
}

impl TestPassphraseCredentialProvider {
    pub fn new(passphrase: impl Into<String>) -> Self {
        TestPassphraseCredentialProvider {
            passphrase: Zeroizing::new(passphrase.into()),
        }
    }
}

impl CredentialProvider for TestPassphraseCredentialProvider {
    fn backend_name(&self) -> &'static str {
        "test-passphrase-provider"
    }

    fn credential_for(&self, ctx: &CredentialContext<'_>) -> Result<Credential, CommandError> {
        derive_credential(self.passphrase.as_str(), ctx.target_id).map_err(|e| CommandError::from_rfb(&e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pending_dial_cannot_publish_after_replacement_or_logout() {
        let manager = RemoteManager::new(Vec::new(), None, None);
        let old = manager.begin_connect().unwrap();
        let current = manager.begin_connect().unwrap();
        assert!(old.has_changed().unwrap());
        assert!(!current.has_changed().unwrap());
        manager.disconnect_all("logout").await;
        assert!(current.has_changed().unwrap());
    }

    #[tokio::test]
    async fn stalled_rfb_releases_stream_and_session_on_timeout_or_cancellation() {
        let manager = RemoteManager::new(Vec::new(), None, None);
        let credential = derive_credential("testonly", "target").unwrap();
        for cancel in [false, true] {
            let (stream, mut peer) = tokio::io::duplex(64);
            let id = "session";
            manager.lock().insert(
                id.into(),
                RemoteSession {
                    session_id: id.into(),
                    target_id: "target".into(),
                    requested_mode: RemoteMode::View,
                    effective_remote: RemoteAccess::View,
                    clipboard: false,
                    captured: false,
                    certificate_revision: 1,
                    certificate_id: String::new(),
                    ssh_host_fingerprint: String::new(),
                    signer_public_b64url: String::new(),
                    quality: QualityPreset::Balanced,
                    created_at: 0,
                    conn: Arc::new(AsyncMutex::new(None)),
                    rfb_stream: Some(Box::new(stream)),
                    bridge: None,
                },
            );
            assert_eq!(manager.begin_connect().unwrap_err().code, "SESSION_ACTIVE");
            // The peer never sends its RFB version banner.
            if cancel {
                let start = manager.start_rfb(id, &credential);
                assert!(timeout(Duration::ZERO, start).await.is_err());
            } else {
                let err = manager
                    .start_rfb_with_timeout(id, &credential, Duration::ZERO)
                    .await
                    .unwrap_err();
                assert_eq!(err.code, "TRANSPORT_LOST");
                assert!(err.retryable);
            }
            assert_eq!(manager.active_count(), 0);
            assert!(peer.write_all(b"x").await.is_err());
        }
    }

    #[test]
    fn clipboard_validation_matches_host_execops_rules() {
        assert_eq!(validate_clipboard_text("abc").unwrap(), 3);
        let multi = "你好";
        assert_eq!(validate_clipboard_text(multi).unwrap(), multi.len());
        let max = "a".repeat(MAX_CLIPBOARD_TEXT_BYTES);
        assert_eq!(validate_clipboard_text(&max).unwrap(), MAX_CLIPBOARD_TEXT_BYTES);
        let over = "a".repeat(MAX_CLIPBOARD_TEXT_BYTES + 1);
        assert_eq!(validate_clipboard_text(&over).unwrap_err().code, "INPUT_TOO_LARGE");
        assert_eq!(validate_clipboard_text("").unwrap_err().code, "INVALID_INPUT");
        assert_eq!(validate_clipboard_text("x\0y").unwrap_err().code, "INVALID_INPUT");
        assert_eq!(validate_clipboard_bytes(&[0xff, 0xfe]).unwrap_err().code, "INVALID_INPUT");
        let req = build_clipboard_set_request("hello").unwrap();
        let parsed: JsonValue = serde_json::from_slice(&req).unwrap();
        assert_eq!(parsed, json!({ "op": "set", "text": "hello" }));
    }

    #[test]
    fn exec_response_parser_redacts_messages_and_maps_error_codes() {
        let ok = parse_exec_response(br#"{"ok":true,"result":{"bytes":5}}"#).unwrap();
        assert_eq!(ok["bytes"].as_u64(), Some(5));
        let err = parse_exec_response(
            br#"{"ok":false,"error":{"code":"clipboard_unavailable","message":"SECRET_BODY"}}"#,
        )
        .unwrap_err();
        assert_eq!(err.code, "UNSUPPORTED");
        assert!(!format!("{err:?}").contains("SECRET_BODY"));
        assert_eq!(map_exec_error_code("unauthorized").code, "GRANT_DENIED");
        assert_eq!(map_exec_error_code("clipboard_too_large").code, "INPUT_TOO_LARGE");
        assert_eq!(map_exec_error_code("replay_rejected").code, "TICKET_INVALID");
        assert_eq!(parse_exec_response(b"not json").unwrap_err().code, "INVALID_RESPONSE");
    }

    #[test]
    fn rfb_policy_extended_clipboard_strictly_requires_control_and_clipboard() {
        let mut view = RfbPolicy::new(RemoteAccess::View, false, 640, 480);
        assert!(!view.allow_extended_clipboard_encoding());
        view.allow_extended_clipboard = true;
        view.clipboard = true;
        assert!(!view.allow_extended_clipboard_encoding());
        let mut ctrl_no_clip = RfbPolicy::new(RemoteAccess::Control, false, 640, 480);
        ctrl_no_clip.allow_extended_clipboard = true;
        assert!(!ctrl_no_clip.allow_extended_clipboard_encoding());
        let mut ctrl_clip = RfbPolicy::new(RemoteAccess::Control, true, 640, 480);
        ctrl_clip.allow_extended_clipboard = true;
        assert!(ctrl_clip.allow_extended_clipboard_encoding());
    }
}
