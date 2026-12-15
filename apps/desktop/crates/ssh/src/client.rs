//! In-process SSH client to the host agent's overlay `:22380` endpoint (`G1-15`, `03` §2.3,
//! `04` §4.7/§5.6). Uses `russh`; never invokes system OpenSSH, never opens a shell, never
//! forwards ports/agents/X11, and never writes key files.
//!
//! Security properties:
//! * the server host key is pinned to the target certificate's `ssh_host_fingerprint`
//!   (SHA-256 of the SSH public-key blob); any mismatch hard-fails with `HOST_KEY_MISMATCH`;
//! * authentication is publickey-only through a `DeviceSigner` trait object;
//! * only allowlisted subsystems (`ownmesh-rfb`, `sftp`, `ownmesh-transfer`) and fixed exec
//!   requests (`file-op`, `clipboard-stdio`, `rotate-password`) can be requested;
//! * `authorize_grant` binds the verified signed host-policy grant to the signer's P-256 key.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use russh::client::{self, Handle};
use russh::keys::PublicKey;
use russh::{Channel, ChannelMsg};
use sha2::{Digest, Sha256};
use tokio::time::timeout;

use ownmesh_trust::host_policy::VerifiedHostPolicy;
use ownmesh_trust::inventory::{FileAccess, RemoteAccess};
use ownmesh_trust::target_cert::{ssh_fingerprint_digest, TargetCertificate};

use crate::channels::{ChannelRequest, FixedExec, HOST_AGENT_SSH_PORT};
use crate::signer::{DeviceSigner, SharedSigner};
use crate::SshError;

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Expected SSH host-key fingerprint from a verified target certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedHostKeyVerifier {
    expected_digest: [u8; 32],
}

impl PinnedHostKeyVerifier {
    /// Build from a `SHA256:<base64>` host fingerprint (the value signed in target certs).
    pub fn from_fingerprint(fingerprint: &str) -> Result<Self, SshError> {
        let expected_digest = ssh_fingerprint_digest(fingerprint)
            .ok_or_else(|| SshError::InvalidInput("invalid ssh_host_fingerprint".into()))?;
        Ok(PinnedHostKeyVerifier { expected_digest })
    }

    pub fn from_target_certificate(cert: &TargetCertificate) -> Self {
        PinnedHostKeyVerifier {
            expected_digest: cert.ssh_host_digest(),
        }
    }

    /// Compute OpenSSH `SHA256:<base64>` of a server public key blob and compare digests.
    pub fn matches_public_key(&self, key: &PublicKey) -> bool {
        let Ok(blob) = key.to_bytes() else {
            return false;
        };
        let digest: [u8; 32] = Sha256::digest(&blob).into();
        // Constant-time comparison of public digests (cheap hygiene).
        let mut diff = 0u8;
        for (a, b) in digest.iter().zip(self.expected_digest.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }

    pub fn expected_digest(&self) -> [u8; 32] {
        self.expected_digest
    }
}

/// Client configuration. `host` is the target's adopted overlay address from the verified
/// inventory; `host_key_fingerprint` comes from the signed target certificate.
#[derive(Clone, Debug)]
pub struct SshClientConfig {
    pub host: String,
    pub port: u16,
    /// SSH principal: the source device id from the verified host-policy grant.
    pub username: String,
    pub host_key_fingerprint: String,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub inactivity_timeout: Option<Duration>,
}

impl SshClientConfig {
    pub fn new(
        host: impl Into<String>,
        username: impl Into<String>,
        host_key_fingerprint: impl Into<String>,
    ) -> Self {
        SshClientConfig {
            host: host.into(),
            port: HOST_AGENT_SSH_PORT,
            username: username.into(),
            host_key_fingerprint: host_key_fingerprint.into(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            inactivity_timeout: None,
        }
    }

    /// Build from a verified target certificate; the host must be one of the signed
    /// certificate addresses (no unverified destination is ever dialed).
    pub fn from_target_certificate(
        host: impl Into<String>,
        username: impl Into<String>,
        cert: &TargetCertificate,
    ) -> Result<Self, SshError> {
        let host = host.into();
        if !cert.addresses.iter().any(|a| a == &host) {
            return Err(SshError::InvalidInput(format!(
                "host {host} is not among the target certificate addresses"
            )));
        }
        Ok(Self::new(host, username, cert.ssh_host_fingerprint.clone()))
    }
}

struct ClientHandler {
    verifier: Arc<PinnedHostKeyVerifier>,
    seen: Arc<AtomicBool>,
    mismatch: Arc<AtomicBool>,
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> Result<bool, Self::Error> {
        // Strict pinning: no TOFU, no known_hosts fallback, no prompt. A mismatch or an
        // in-band host key change during KEX terminates the connection.
        let ok = self.verifier.matches_public_key(server_public_key);
        if ok {
            self.seen.store(true, Ordering::SeqCst);
        } else {
            self.mismatch.store(true, Ordering::SeqCst);
        }
        Ok(ok)
    }
}

/// Bridges our `DeviceSigner` into `russh`'s publickey auth signer hook. The returned data
/// is the SSH signature blob `string(alg) || string(sig)`.
struct RusshAuthSigner {
    signer: SharedSigner,
}

impl russh::Signer for RusshAuthSigner {
    type Error = SshError;

    async fn auth_publickey_sign(
        &mut self,
        _key: &PublicKey,
        _hash_alg: Option<russh::keys::HashAlg>,
        to_sign: russh::CryptoVec,
    ) -> Result<russh::CryptoVec, Self::Error> {
        // russh passes the bytes to sign (session id || userauth request prefix) and expects
        // the signer to return that buffer **extended with** the SSH `string signature`
        // field: a u32 big-endian length followed by the signature blob
        // (`string(alg) || string(sig)`). The outer length is required by RFC 4252 §7.
        let blob = self.signer.sign_ssh(&to_sign[..])?;
        let mut out = Vec::with_capacity(to_sign.len() + 4 + blob.len());
        out.extend_from_slice(&to_sign[..]);
        out.extend_from_slice(&(blob.len() as u32).to_be_bytes());
        out.extend_from_slice(&blob);
        Ok(russh::CryptoVec::from(out))
    }
}

/// Active SSH connection to a host agent.
pub struct SshConnection {
    handle: Handle<ClientHandler>,
    username: String,
    request_timeout: Duration,
    host_key_digest: [u8; 32],
}

impl std::fmt::Debug for SshConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshConnection")
            .field("username", &self.username)
            .field("host_key_verified", &true)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

impl SshConnection {
    /// Authenticated SSH principal (source device id).
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Digest of the verified server host key (matches the target certificate pin).
    pub fn verified_host_key_digest(&self) -> [u8; 32] {
        self.host_key_digest
    }

    /// Open a session channel and request one allowlisted subsystem or fixed exec. The
    /// request is sent with `want_reply = true`; server failure/timeout closes the channel
    /// and returns an error. No PTY, shell, environment, or forwarding request is possible.
    pub async fn open_channel(
        &mut self,
        request: ChannelRequest,
    ) -> Result<Channel<client::Msg>, SshError> {
        // Defense in depth: re-validate the wire name against the fixed allowlist.
        match request {
            ChannelRequest::Subsystem(s) => {
                ChannelRequest::parse_wire(crate::channels::ChannelRequestKind::Subsystem, s.as_str())?;
            }
            ChannelRequest::FixedExec(e) => {
                ChannelRequest::parse_wire(crate::channels::ChannelRequestKind::FixedExec, e.command())?;
            }
        }
        let channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|e| SshError::Transport(format!("channel_open_session: {e}")))?;
        match request {
            ChannelRequest::Subsystem(s) => {
                channel
                    .request_subsystem(true, s.as_str())
                    .await
                    .map_err(|e| SshError::Transport(format!("request_subsystem: {e}")))?;
            }
            ChannelRequest::FixedExec(e) => {
                // Fixed command name only; fixed_arguments() is always empty and callers
                // cannot supply extra arguments.
                debug_assert!(e.fixed_arguments().is_empty());
                channel
                    .exec(true, e.command())
                    .await
                    .map_err(|e| SshError::Transport(format!("exec: {e}")))?;
            }
        }
        let mut channel = channel;
        let reply = timeout(self.request_timeout, async {
            loop {
                match channel.wait().await {
                    Some(ChannelMsg::Success) => return Ok(()),
                    Some(ChannelMsg::Failure) => {
                        return Err(SshError::ChannelRejected(request.wire_name().to_string()))
                    }
                    Some(ChannelMsg::Close) | None => {
                        return Err(SshError::ChannelRejected(format!(
                            "{} (channel closed)",
                            request.wire_name()
                        )))
                    }
                    Some(_) => continue,
                }
            }
        })
        .await;
        match reply {
            Ok(Ok(())) => Ok(channel),
            Ok(Err(e)) => {
                let _ = channel.close().await;
                Err(e)
            }
            Err(_) => {
                let _ = channel.close().await;
                Err(SshError::Transport(format!(
                    "channel request {} timed out",
                    request.wire_name()
                )))
            }
        }
    }

    pub async fn open_ownmesh_rfb(&mut self) -> Result<Channel<client::Msg>, SshError> {
        self.open_channel(ChannelRequest::rfb()).await
    }

    pub async fn open_sftp(&mut self) -> Result<Channel<client::Msg>, SshError> {
        self.open_channel(ChannelRequest::sftp()).await
    }

    pub async fn open_ownmesh_transfer(&mut self) -> Result<Channel<client::Msg>, SshError> {
        self.open_channel(ChannelRequest::transfer()).await
    }

    pub async fn exec_fixed(&mut self, exec: FixedExec) -> Result<Channel<client::Msg>, SshError> {
        self.open_channel(ChannelRequest::exec(exec)).await
    }

    /// Cleanly disconnect (session end / revocation). Consumes the connection.
    pub async fn disconnect(self) -> Result<(), SshError> {
        self.handle
            .disconnect(russh::Disconnect::ByApplication, "session end", "en")
            .await
            .map_err(|e| SshError::Transport(format!("disconnect: {e}")))
    }
}

/// Connect to the host agent over TCP (overlay address), verify the pinned host key,
/// authenticate with publickey via `signer`, and return the authenticated connection.
pub async fn connect_with_signer(
    config: &SshClientConfig,
    signer: SharedSigner,
) -> Result<SshConnection, SshError> {
    if config.host.is_empty() || config.username.is_empty() {
        return Err(SshError::InvalidInput("host and username are required".into()));
    }
    let verifier = Arc::new(PinnedHostKeyVerifier::from_fingerprint(&config.host_key_fingerprint)?);
    let seen = Arc::new(AtomicBool::new(false));
    let mismatch = Arc::new(AtomicBool::new(false));
    let handler = ClientHandler {
        verifier: verifier.clone(),
        seen: seen.clone(),
        mismatch: mismatch.clone(),
    };
    let ssh_config = Arc::new(client::Config {
        inactivity_timeout: config.inactivity_timeout,
        ..Default::default()
    });
    let connect_fut = client::connect(ssh_config, (config.host.as_str(), config.port), handler);
    let mut handle = match timeout(config.connect_timeout, connect_fut).await {
        Err(_) => return Err(SshError::ConnectTimeout),
        Ok(Err(e)) => {
            if mismatch.load(Ordering::SeqCst) {
                return Err(SshError::HostKeyMismatch);
            }
            return Err(SshError::Connect(e.to_string()));
        }
        Ok(Ok(handle)) => handle,
    };
    if !seen.load(Ordering::SeqCst) || mismatch.load(Ordering::SeqCst) {
        return Err(SshError::HostKeyMismatch);
    }
    let public_key = PublicKey::from_openssh(&signer.public_key_openssh())
        .map_err(|e| SshError::Signer(format!("invalid signer public key: {e}")))?;
    let mut auth_signer = RusshAuthSigner {
        signer: signer.clone(),
    };
    let auth_result = handle
        .authenticate_publickey_with(
            config.username.clone(),
            public_key,
            None,
            &mut auth_signer,
        )
        .await?;
    if !auth_result.success() {
        let _ = handle
            .disconnect(russh::Disconnect::ByApplication, "authentication failed", "en")
            .await;
        return Err(SshError::AuthRejected);
    }
    Ok(SshConnection {
        handle,
        username: config.username.clone(),
        request_timeout: config.request_timeout,
        host_key_digest: verifier.expected_digest(),
    })
}

/// Grant authorized by a verified signed host-policy document for one source device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedGrant {
    pub source_id: String,
    pub target_id: String,
    pub policy_revision: u64,
    pub remote: RemoteAccess,
    pub files: FileAccess,
    pub clipboard: bool,
    pub public_key: String,
}

/// Match a persisted-grant announcement against the local device signer. The grant must be
/// present in the verified policy payload and its P-256 `public_key` must equal the
/// signer's public key; otherwise channel requests are denied.
pub fn authorize_grant(
    policy: &VerifiedHostPolicy,
    source_id: &str,
    signer: &dyn DeviceSigner,
) -> Result<AuthorizedGrant, SshError> {
    let grant = policy
        .payload
        .grant_for(source_id)
        .ok_or_else(|| SshError::GrantDenied(format!("no grant for source {source_id}")))?;
    let local_key = signer.public_key_b64url();
    // The desktop signer is P-256. Never interpret a legacy 32-byte
    // Ed25519 grant as a fingerprint or truncated P-256 point.
    if local_key.len() != 87 || grant.public_key != local_key {
        return Err(SshError::GrantKeyMismatch);
    }
    Ok(AuthorizedGrant {
        source_id: grant.source_id.clone(),
        target_id: policy.payload.target_id.clone(),
        policy_revision: policy.payload.policy_revision,
        remote: grant.remote.clone(),
        files: grant.files.clone(),
        clipboard: grant.clipboard && grant.remote == RemoteAccess::Control,
        public_key: grant.public_key.clone(),
    })
}

impl AuthorizedGrant {
    /// Input (keyboard/pointer) requires remote=control.
    pub fn input_allowed(&self) -> bool {
        self.remote == RemoteAccess::Control
    }

    pub fn rfb_allowed(&self) -> bool {
        matches!(self.remote, RemoteAccess::View | RemoteAccess::Control)
    }

    pub fn clipboard_allowed(&self) -> bool {
        self.remote == RemoteAccess::Control && self.clipboard
    }

    pub fn files_read_allowed(&self) -> bool {
        matches!(self.files, FileAccess::Read | FileAccess::Write)
    }

    pub fn files_write_allowed(&self) -> bool {
        self.files == FileAccess::Write
    }
}
