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

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use russh::client::{self, Handle};
use russh::keys::PublicKey;
use russh::{Channel, ChannelMsg};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout, timeout_at, Instant};
use zeroize::Zeroizing;

use ownmesh_trust::host_policy::VerifiedHostPolicy;
use ownmesh_trust::inventory::{FileAccess, RemoteAccess};
use ownmesh_trust::target_cert::{ssh_fingerprint_digest, TargetCertificate};

use crate::channels::{ChannelRequest, FixedExec, HOST_AGENT_SSH_PORT};
use crate::signer::{DeviceSigner, SharedSigner};
use crate::SshError;

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONNECT_HEADER_BYTES: usize = 8192;

/// Local in-app mesh helper endpoint (`127.0.0.1:<port>`) protected by a
/// short-lived per-helper password. Never reads environment proxy settings and
/// never exposes credentials in `Debug`, logs, or errors.
#[derive(Clone)]
pub struct LocalBridge {
    port: u16,
    password: Zeroizing<String>,
}

impl std::fmt::Debug for LocalBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalBridge")
            .field("port", &self.port)
            .field("password", &"[redacted]")
            .finish()
    }
}

impl LocalBridge {
    pub fn new(port: u16, password: Zeroizing<String>) -> Self {
        Self { port, password }
    }
}

fn is_overlay_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 100 && (64..=127).contains(&o[1])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0
        }
    }
}

fn validate_overlay_authority(host: &str, port: u16) -> Result<String, SshError> {
    if port != HOST_AGENT_SSH_PORT {
        return Err(SshError::InvalidInput("bridge target port must be 22380".into()));
    }
    let ip: IpAddr = host
        .parse()
        .map_err(|_| SshError::InvalidInput("bridge target host must be a literal overlay IP".into()))?;
    if !is_overlay_ip(ip) {
        return Err(SshError::InvalidInput("bridge target host must be in the overlay network".into()));
    }
    Ok(match ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    })
}

fn is_http_200_status_line(line: &str) -> bool {
    match line.split_once(' ') {
        Some((version, rest)) => {
            (version == "HTTP/1.1" || version == "HTTP/1.0")
                && (rest == "200" || rest.starts_with("200 "))
        }
        None => false,
    }
}

async fn dial_local_bridge(
    authority: &str,
    via: &LocalBridge,
    deadline: Instant,
) -> Result<TcpStream, SshError> {
    if via.port == 0 {
        return Err(SshError::InvalidInput("local bridge port must be non-zero".into()));
    }
    if via.password.is_empty()
        || via.password.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
    {
        return Err(SshError::InvalidInput("invalid local bridge credential".into()));
    }
    let mut userpass = Zeroizing::new(String::with_capacity(8 + via.password.len()));
    userpass.push_str("ownmesh:");
    userpass.push_str(via.password.as_str());
    let auth_b64 = Zeroizing::new(STANDARD.encode(userpass.as_bytes()));
    drop(userpass);
    let req = Zeroizing::new(format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic {}\r\n\r\n",
        auth_b64.as_str()
    ));
    drop(auth_b64);

    let proxy_addr = SocketAddr::from(([127, 0, 0, 1], via.port));
    timeout_at(deadline, async move {
        let mut stream = TcpStream::connect(proxy_addr)
            .await
            .map_err(|_| SshError::Connect("local bridge connection failed".into()))?;
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|_| SshError::Connect("local bridge write failed".into()))?;
        stream
            .flush()
            .await
            .map_err(|_| SshError::Connect("local bridge write failed".into()))?;
        drop(req);

        // Read strictly one byte at a time so no bytes of the SSH banner
        // immediately following `\r\n\r\n` are ever consumed.
        let mut headers = Vec::with_capacity(256);
        let mut byte = [0u8; 1];
        loop {
            if headers.len() >= MAX_CONNECT_HEADER_BYTES {
                return Err(SshError::Connect("local bridge response headers too large".into()));
            }
            let n = stream
                .read(&mut byte)
                .await
                .map_err(|_| SshError::Connect("local bridge read failed".into()))?;
            if n == 0 {
                return Err(SshError::Connect("local bridge closed before CONNECT completed".into()));
            }
            headers.push(byte[0]);
            if headers.len() >= 4 && &headers[headers.len() - 4..] == b"\r\n\r\n" {
                break;
            }
        }
        let header_text = std::str::from_utf8(&headers)
            .map_err(|_| SshError::Connect("local bridge returned invalid headers".into()))?;
        let status_line = header_text
            .split("\r\n")
            .next()
            .unwrap_or("");
        if !is_http_200_status_line(status_line) {
            return Err(SshError::Connect("local bridge rejected CONNECT request".into()));
        }
        Ok(stream)
    })
    .await
    .map_err(|_| SshError::ConnectTimeout)?
}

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
    pub keepalive_interval: Option<Duration>,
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
            keepalive_interval: None,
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

    /// A revoked subsystem can reach EOF while its SSH connection stays open.
    pub fn transport_closed(&self) -> bool {
        self.handle.is_closed()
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

async fn authenticate_connected(
    config: &SshClientConfig,
    verifier: Arc<PinnedHostKeyVerifier>,
    seen: Arc<AtomicBool>,
    mismatch: Arc<AtomicBool>,
    mut handle: Handle<ClientHandler>,
    signer: SharedSigner,
) -> Result<SshConnection, SshError> {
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

/// Connect to the host agent directly when `via` is `None`, or through the
/// loopback in-app mesh helper (`127.0.0.1:<port>`) via HTTP/1.1 `CONNECT`
/// when `via` is `Some`. Never reads environment proxies and never falls back
/// to a direct connection if the bridge fails.
pub async fn connect_via(
    config: &SshClientConfig,
    signer: SharedSigner,
    via: Option<&LocalBridge>,
) -> Result<SshConnection, SshError> {
    let Some(bridge) = via else {
        return connect_with_signer(config, signer).await;
    };
    if config.host.is_empty() || config.username.is_empty() {
        return Err(SshError::InvalidInput("host and username are required".into()));
    }
    let authority = validate_overlay_authority(&config.host, config.port)?;
    let verifier = Arc::new(PinnedHostKeyVerifier::from_fingerprint(&config.host_key_fingerprint)?);
    let deadline = Instant::now() + config.connect_timeout;
    let stream = dial_local_bridge(&authority, bridge, deadline).await?;
    let seen = Arc::new(AtomicBool::new(false));
    let mismatch = Arc::new(AtomicBool::new(false));
    let handler = ClientHandler {
        verifier: verifier.clone(),
        seen: seen.clone(),
        mismatch: mismatch.clone(),
    };
    let ssh_config = Arc::new(client::Config {
        inactivity_timeout: config.inactivity_timeout,
        keepalive_interval: config.keepalive_interval,
        ..Default::default()
    });
    let handle = match timeout_at(deadline, client::connect_stream(ssh_config, stream, handler)).await {
        Err(_) => return Err(SshError::ConnectTimeout),
        Ok(Err(e)) => {
            if mismatch.load(Ordering::SeqCst) {
                return Err(SshError::HostKeyMismatch);
            }
            return Err(SshError::Connect(e.to_string()));
        }
        Ok(Ok(handle)) => handle,
    };
    authenticate_connected(config, verifier, seen, mismatch, handle, signer).await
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
        keepalive_interval: config.keepalive_interval,
        ..Default::default()
    });
    let connect_fut = client::connect(ssh_config, (config.host.as_str(), config.port), handler);
    let handle = match timeout(config.connect_timeout, connect_fut).await {
        Err(_) => return Err(SshError::ConnectTimeout),
        Ok(Err(e)) => {
            if mismatch.load(Ordering::SeqCst) {
                return Err(SshError::HostKeyMismatch);
            }
            return Err(SshError::Connect(e.to_string()));
        }
        Ok(Ok(handle)) => handle,
    };
    authenticate_connected(config, verifier, seen, mismatch, handle, signer).await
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signer::SoftwareP256Signer;
    use tokio::net::TcpListener;

    #[test]
    fn overlay_authority_and_debug_redaction() {
        assert_eq!(validate_overlay_authority("100.64.0.10", 22380).unwrap(), "100.64.0.10:22380");
        assert_eq!(validate_overlay_authority("100.127.255.254", 22380).unwrap(), "100.127.255.254:22380");
        assert_eq!(
            validate_overlay_authority("fd7a:115c:a1e0::10", 22380).unwrap(),
            "[fd7a:115c:a1e0::10]:22380"
        );
        for (host, port) in [
            ("example.com", 22380),
            ("100.64.0.10", 22),
            ("100.64.0.10", 0),
            ("100.64.0.10", 22381),
            ("127.0.0.1", 22380),
            ("10.0.0.1", 22380),
            ("100.63.255.255", 22380),
            ("100.128.0.0", 22380),
            ("::1", 22380),
            ("fd7a:115c:a1e1::1", 22380),
            ("::ffff:100.64.0.1", 22380),
            ("[fd7a:115c:a1e0::10]", 22380),
        ] {
            assert!(
                validate_overlay_authority(host, port).is_err(),
                "expected reject for {host}:{port}"
            );
        }
        assert!(is_http_200_status_line("HTTP/1.1 200 Connection Established"));
        assert!(is_http_200_status_line("HTTP/1.0 200 OK"));
        assert!(is_http_200_status_line("HTTP/1.1 200"));
        for bad in ["HTTP/1.1 2000 OK", "HTTP/1.1 201 OK", "HTTP/1.1 407 Denied", "HTTP/2 200 OK", "HTTP/1.1  200"] {
            assert!(!is_http_200_status_line(bad), "unexpected accept: {bad}");
        }

        let secret = "super-secret-bridge-pw";
        let bridge = LocalBridge::new(12345, Zeroizing::new(secret.to_string()));
        let dbg = format!("{bridge:?}");
        assert!(!dbg.contains(secret) && dbg.contains("[redacted]"));
    }

    #[tokio::test]
    async fn local_bridge_connect_preserves_ssh_banner_and_rejects_bad_responses() {
        let secret = "unit-test-pw-99";
        let expected_auth = format!("Proxy-Authorization: Basic {}", STANDARD.encode(format!("ownmesh:{secret}")));
        let banner = b"SSH-2.0-OwnMeshTest\r\n";

        // Happy path: IPv4 and IPv6 CONNECT + banner immediately after header terminator.
        for authority in ["100.64.0.10:22380", "[fd7a:115c:a1e0::10]:22380"] {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let expected_head = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{expected_auth}\r\n\r\n");
            let server = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; expected_head.len()];
                sock.read_exact(&mut buf).await.unwrap();
                assert_eq!(String::from_utf8(buf).unwrap(), expected_head);
                let mut resp = b"HTTP/1.1 200 Connection Established\r\n\r\n".to_vec();
                resp.extend_from_slice(banner);
                sock.write_all(&resp).await.unwrap();
            });
            let bridge = LocalBridge::new(port, Zeroizing::new(secret.to_string()));
            let mut stream = dial_local_bridge(authority, &bridge, Instant::now() + Duration::from_secs(2))
                .await
                .unwrap();
            let mut got = [0u8; 21];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, banner);
            server.await.unwrap();
        }

        // Invalid bridge inputs never leak password.
        for bridge in [
            LocalBridge::new(0, Zeroizing::new(secret.to_string())),
            LocalBridge::new(1234, Zeroizing::new(String::new())),
            LocalBridge::new(1234, Zeroizing::new("bad\r\npw".to_string())),
        ] {
            let err = dial_local_bridge("100.64.0.10:22380", &bridge, Instant::now() + Duration::from_secs(1))
                .await
                .unwrap_err();
            assert!(!err.to_string().contains(secret));
        }

        // Non-200 status, oversized header, premature EOF, and timeout all fail closed.
        for case in ["status407", "oversized", "eof", "timeout"] {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                let mut req = [0u8; 512];
                let _ = sock.read(&mut req).await;
                match case {
                    "status407" => {
                        let _ = sock.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n").await;
                    }
                    "oversized" => {
                        let mut big = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
                        big.extend(std::iter::repeat(b'A').take(MAX_CONNECT_HEADER_BYTES + 16));
                        big.extend_from_slice(b"\r\n\r\n");
                        let _ = sock.write_all(&big).await;
                    }
                    "eof" => {
                        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n").await;
                    }
                    "timeout" => {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                    _ => unreachable!(),
                }
            });
            let bridge = LocalBridge::new(port, Zeroizing::new(secret.to_string()));
            let dur = if case == "timeout" { Duration::from_millis(50) } else { Duration::from_secs(2) };
            let err = dial_local_bridge("100.64.0.10:22380", &bridge, Instant::now() + dur)
                .await
                .unwrap_err();
            let msg = err.to_string();
            assert!(!msg.contains(secret) && !msg.contains("Basic "), "leaked secret: {msg}");
            if case == "timeout" {
                assert!(matches!(err, SshError::ConnectTimeout), "got {err:?}");
            }
            server.abort();
        }

        // connect_via with a rejecting bridge never falls back to direct connect.
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 512];
            let _ = sock.read(&mut req).await;
            let _ = sock.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
        });
        let fp = format!("SHA256:{}", STANDARD.encode([0u8; 32]));
        let cfg = SshClientConfig::new("100.64.0.10", "dev_phone_a", fp);
        let bridge = LocalBridge::new(port, Zeroizing::new(secret.to_string()));
        let signer: SharedSigner = Arc::new(SoftwareP256Signer::from_seed([7u8; 32]).unwrap());
        let err = connect_via(&cfg, signer, Some(&bridge)).await.unwrap_err();
        assert!(matches!(err, SshError::Connect(_)), "got {err:?}");
        assert!(!err.to_string().contains(secret));
        server.await.unwrap();
    }
}
