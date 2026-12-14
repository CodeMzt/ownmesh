//! OwnMesh desktop in-process SSH client (`ownmesh-ssh`).
//!
//! `russh`-based client to the managed host agent's overlay `:22380` endpoint:
//! * host key pinned to the signed target certificate `ssh_host_fingerprint`
//!   (`HOST_KEY_MISMATCH` on any difference, including in-band KEX key changes);
//! * publickey-only authentication via the `DeviceSigner` trait (software P-256 test
//!   signer; OS vault/CNG/Secret Service backend traits in `platform`);
//! * allowlisted subsystems (`ownmesh-rfb`, `sftp`, `ownmesh-transfer`) and fixed exec
//!   requests (`file-op`, `clipboard-stdio`, `rotate-password`) only — no shell, PTY,
//!   arbitrary exec, agent/X11/remote forwarding, or direct-tcpip;
//! * verified signed host-policy grant key matching and grant helpers.

pub mod channels;
pub mod client;
pub mod platform;
pub mod signer;

pub use channels::{
    is_allowed_channel_request, ChannelRequest, ChannelRequestKind, FixedExec, OwnmeshSubsystem,
    EXEC_CLIPBOARD_STDIO, EXEC_FILE_OP, EXEC_ROTATE_PASSWORD, HOST_AGENT_SSH_PORT,
    SUBSYSTEM_OWNMESH_RFB, SUBSYSTEM_OWNMESH_TRANSFER, SUBSYSTEM_SFTP,
};
pub use client::{
    authorize_grant, connect_with_signer, AuthorizedGrant, PinnedHostKeyVerifier, SshClientConfig,
    SshConnection, DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT,
};
pub use platform::{
    platform_vault_backend_name, MemoryVaultBackend, OsVaultSigner, VaultSignerBackend,
};
pub use signer::{
    encode_ecdsa_p256_signature_blob, p256_public_key_blob, ssh_write_mpint, ssh_write_string,
    DeviceSigner, SharedSigner, SoftwareP256Signer, SshKeyAlgorithm, SSH_ECDSA_P256_ALGORITHM,
    SSH_ECDSA_P256_CURVE,
};

use thiserror::Error;

/// SSH client error taxonomy with desktop-facing stable codes.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SshError {
    #[error("HOST_KEY_MISMATCH: server host key differs from the signed target certificate pin")]
    HostKeyMismatch,
    #[error("connect timeout")]
    ConnectTimeout,
    #[error("connect failed: {0}")]
    Connect(String),
    #[error("AUTH_REJECTED: publickey authentication failed")]
    AuthRejected,
    #[error("channel request rejected: {0}")]
    ChannelRejected(String),
    #[error("forbidden channel request: {0}")]
    ForbiddenChannel(String),
    #[error("GRANT_DENIED: {0}")]
    GrantDenied(String),
    #[error("GRANT_KEY_MISMATCH: granted device key does not match local signer")]
    GrantKeyMismatch,
    #[error("signer error: {0}")]
    Signer(String),
    #[error("OS vault unavailable: {0}")]
    VaultUnavailable(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

impl SshError {
    pub fn code(&self) -> &'static str {
        match self {
            SshError::HostKeyMismatch => "HOST_KEY_MISMATCH",
            SshError::ConnectTimeout => "CONNECT_TIMEOUT",
            SshError::Connect(_) => "CONNECT_FAILED",
            SshError::AuthRejected => "AUTH_REJECTED",
            SshError::ChannelRejected(_) => "CHANNEL_REJECTED",
            SshError::ForbiddenChannel(_) => "CHANNEL_FORBIDDEN",
            SshError::GrantDenied(_) => "GRANT_DENIED",
            SshError::GrantKeyMismatch => "GRANT_KEY_MISMATCH",
            SshError::Signer(_) => "SIGNER_ERROR",
            SshError::VaultUnavailable(_) => "VAULT_UNAVAILABLE",
            SshError::Transport(_) => "TRANSPORT_ERROR",
            SshError::InvalidInput(_) => "INVALID_INPUT",
        }
    }
}

impl From<russh::SendError> for SshError {
    fn from(_: russh::SendError) -> Self {
        SshError::Transport("russh send error".into())
    }
}

impl From<russh::Error> for SshError {
    fn from(e: russh::Error) -> Self {
        SshError::Transport(format!("russh: {e}"))
    }
}
