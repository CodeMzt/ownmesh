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
use zeroize::Zeroizing;

use ownmesh_rfb::auth::negotiate_upstream_rfb;
use ownmesh_rfb::bridge::{start_bridge, BridgeConfig, BridgeSession, RfbStream};
use ownmesh_rfb::credential::{derive_credential, Credential};
use ownmesh_rfb::protocol::{QualityPreset, RfbPolicy};
use ownmesh_ssh::channels::{HOST_AGENT_SSH_PORT, SUBSYSTEM_OWNMESH_RFB};
use ownmesh_ssh::client::{connect_with_signer, SshClientConfig, SshConnection};
use ownmesh_ssh::signer::SharedSigner;
use ownmesh_trust::inventory::{FileAccess, RemoteAccess};
use ownmesh_trust::target_cert::TargetCertificate;

use crate::error::CommandError;
use crate::vault::{vnc_credential_vault_key, SecretVault};

pub const DEFAULT_RFB_TOKEN_TTL_SECS: u64 = 30;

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
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SessionEnded {
    pub session_id: String,
    pub target_id: String,
    pub reason: String,
}

struct RemoteSession {
    session_id: String,
    target_id: String,
    requested_mode: RemoteMode,
    effective_remote: RemoteAccess,
    clipboard: bool,
    certificate_revision: u64,
    certificate_id: String,
    ssh_host_fingerprint: String,
    signer_public_b64url: String,
    quality: QualityPreset,
    created_at: i64,
    conn: Option<SshConnection>,
    rfb_stream: Option<Box<dyn RfbStream>>,
    bridge: Option<BridgeSession>,
}

/// Manages the at-most-one active remote desktop session in this desktop process.
pub struct RemoteManager {
    bridge_origins: Vec<String>,
    ssh_port_override: Option<u16>,
    connect_timeout: Option<Duration>,
    sessions: Mutex<BTreeMap<String, RemoteSession>>,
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

    /// Open the in-process SSH connection (pinned host key, publickey-only) and request the
    /// allowlisted `ownmesh-rfb` subsystem channel. At most one session is active.
    pub async fn connect(
        &self,
        plan: &ConnectPlan,
        signer: SharedSigner,
        now: i64,
    ) -> Result<ConnectOutcome, CommandError> {
        {
            let guard = self.lock();
            if !guard.is_empty() {
                return Err(CommandError::coded("SESSION_ACTIVE", false));
            }
        }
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
        let mut conn = connect_with_signer(&cfg, signer)
            .await
            .map_err(|e| CommandError::from_ssh(&e))?;
        let channel = match conn.open_ownmesh_rfb().await {
            Ok(ch) => ch,
            Err(e) => {
                let _ = conn.disconnect().await;
                return Err(CommandError::from_ssh(&e));
            }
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
            certificate_revision: plan.certificate.revision,
            certificate_id: plan.certificate.certificate_id.clone(),
            ssh_host_fingerprint: plan.certificate.ssh_host_fingerprint.clone(),
            signer_public_b64url,
            quality: QualityPreset::Balanced,
            conn: Some(conn),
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
        if !guard.is_empty() {
            // A concurrent connect won the race; drop this session (closes channel + SSH).
            drop(guard);
            return Err(CommandError::coded("SESSION_ACTIVE", false));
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
            let policy = RfbPolicy::new(
                session.effective_remote.clone(),
                session.clipboard,
                0,
                0,
            );
            (stream, policy)
        };
        let auth = negotiate_upstream_rfb(stream, credential)
            .await
            .map_err(|e| CommandError::from_rfb(&e))?;
        let bridge = start_bridge(self.bridge_config(), auth, policy)
            .await
            .map_err(|e| CommandError::from_rfb(&e))?;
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
                if session.bridge.is_some() || session.conn.is_none() {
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

    /// Disconnect one session: closes the bridge (if running), drops the RFB channel and
    /// gracefully disconnects SSH.
    pub async fn disconnect(&self, session_id: &str) -> Result<DisconnectOutcome, CommandError> {
        let session = {
            let mut guard = self.lock();
            guard.remove(session_id)
        };
        let Some(mut session) = session else {
            return Err(CommandError::coded("SESSION_NOT_FOUND", false));
        };
        let bridge_closed = match session.bridge.take() {
            Some(bridge) => {
                bridge.close();
                true
            }
            None => false,
        };
        // Dropping the RFB stream closes the channel.
        session.rfb_stream.take();
        if let Some(conn) = session.conn.take() {
            let _ = conn.disconnect().await;
        }
        Ok(DisconnectOutcome {
            session_id: session_id.to_string(),
            disconnected: true,
            bridge_closed,
        })
    }

    /// Close every active session (logout, trust fail-closed, trust reset, app exit).
    pub async fn disconnect_all(&self, reason: &str) -> Vec<SessionEnded> {
        let sessions: Vec<RemoteSession> = {
            let mut guard = self.lock();
            std::mem::take(&mut *guard).into_values().collect()
        };
        let mut ended = Vec::with_capacity(sessions.len());
        for mut session in sessions {
            if let Some(bridge) = session.bridge.take() {
                bridge.close();
            }
            session.rfb_stream.take();
            if let Some(conn) = session.conn.take() {
                let _ = conn.disconnect().await;
            }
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
/// fails with `CREDENTIAL_REQUIRED`; the Tauri-owned native password prompt that would
/// provision it is a tracked M3 gap (no WebView credential field exists).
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
