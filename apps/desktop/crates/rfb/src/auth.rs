//! RFB 3.8 / VncAuth handshake terminated in Rust (`03` §6.1/§6.7, ADR-0009, `04` §4.7).
//!
//! The trusted core speaks RFB 3.8 to the real server through the host-agent
//! `ownmesh-rfb` relay: it echoes the server version, selects only VncAuth (type 2; a
//! `None`-only offer is rejected), answers the 16-byte challenge with DES, requires
//! `SecurityResult == 0`, sends `ClientInit(shared=0)`, and validates `ServerInit`.
//! Downstream, the loopback bridge speaks `None` security to the packaged patched noVNC.

use std::future::Future;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::credential::{vnc_auth_response, Credential};
use crate::protocol::{
    encode_server_init, parse_server_init, PixelFormat, ServerInit, RFB_VERSION_38,
    SECURITY_TYPE_NONE, SECURITY_TYPE_VNC_AUTH,
};
use crate::RfbError;

// Bound each expected reply, rather than each TCP fragment. The desktop
// also caps the whole negotiation so byte trickles cannot extend it forever.
const REPLY_TIMEOUT: Duration = Duration::from_secs(8);

async fn receive<T>(read: impl Future<Output = std::io::Result<T>>, field: &str) -> Result<T, RfbError> {
    tokio::time::timeout(REPLY_TIMEOUT, read)
        .await
        .map_err(|_| RfbError::Transport(format!("waiting for {field} timed out")))?
        .map_err(|e| RfbError::Transport(format!("reading {field}: {e}")))
}

const MAX_SECURITY_TYPES: usize = 64;
const MAX_REFUSAL_REASON: usize = 1024;

/// Authenticated upstream RFB stream ready for post-auth relay.
pub struct AuthenticatedRfb<S> {
    pub stream: S,
    pub server_init: ServerInit,
    pub server_init_bytes: Vec<u8>,
}

/// Drive the complete upstream VncAuth handshake over an async stream. After success the
/// stream has completed `ClientInit(shared=0)` and the server's `ServerInit` has been
/// consumed/validated; all subsequent bytes are post-auth RFB.
pub async fn negotiate_upstream_rfb<S>(
    mut stream: S,
    credential: &Credential,
) -> Result<AuthenticatedRfb<S>, RfbError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // 1. Protocol version: server must send exactly RFB 003.008; client echoes the same.
    let mut version = [0u8; 12];
    receive(stream.read_exact(&mut version), "server version").await?;
    if &version != RFB_VERSION_38 {
        return Err(RfbError::ProtocolError(format!(
            "unsupported server RFB version {:?}; only RFB 003.008 is accepted",
            String::from_utf8_lossy(&version)
        )));
    }
    stream
        .write_all(RFB_VERSION_38)
        .await
        .map_err(|e| RfbError::Transport(format!("writing client version: {e}")))?;

    // 2. Security types.
    let count = receive(stream.read_u8(), "security type count").await?;
    if count == 0 {
        let reason_len = receive(stream.read_u32(), "refusal length").await? as usize;
        if reason_len > MAX_REFUSAL_REASON {
            return Err(RfbError::ProtocolError("server refusal reason too long".into()));
        }
        let mut reason = vec![0u8; reason_len];
        receive(stream.read_exact(&mut reason), "refusal reason").await?;
        return Err(RfbError::ProtocolError(format!(
            "server refused connection: {}",
            String::from_utf8_lossy(&reason)
        )));
    }
    let count_usize = count as usize;
    if count_usize > MAX_SECURITY_TYPES {
        return Err(RfbError::ProtocolError("too many security types".into()));
    }
    let mut types = vec![0u8; count_usize];
    receive(stream.read_exact(&mut types), "security types").await?;
    // Only VncAuth (2) may be selected. Type 1 (None) is never selected even when offered.
    if !types.contains(&SECURITY_TYPE_VNC_AUTH) {
        return Err(RfbError::ProtocolError(
            "server does not offer VncAuth (type 2); refusing None/other security".into(),
        ));
    }
    stream
        .write_all(&[SECURITY_TYPE_VNC_AUTH])
        .await
        .map_err(|e| RfbError::Transport(format!("writing security selection: {e}")))?;

    // 3. VncAuth challenge/response.
    let mut challenge = [0u8; 16];
    receive(stream.read_exact(&mut challenge), "VncAuth challenge").await?;
    let response = vnc_auth_response(credential, &challenge);
    stream
        .write_all(&response[..])
        .await
        .map_err(|e| RfbError::Transport(format!("writing VncAuth response: {e}")))?;

    // 4. SecurityResult: 0 = OK, 1 = failed, 2 = too many attempts.
    let result = receive(stream.read_u32(), "SecurityResult").await?;
    match result {
        0 => {}
        1 => return Err(RfbError::AuthRejected),
        2 => return Err(RfbError::TooManyAuthFailures),
        other => {
            return Err(RfbError::ProtocolError(format!(
                "unknown SecurityResult {other}"
            )))
        }
    }

    // 5. ClientInit: shared=0 (exclusive).
    stream
        .write_all(&[0u8])
        .await
        .map_err(|e| RfbError::Transport(format!("writing ClientInit: {e}")))?;

    // 6. ServerInit, read exactly and validate bounds before allocating the title.
    let mut fixed = [0u8; 24];
    receive(stream.read_exact(&mut fixed), "ServerInit").await?;
    let width = u16::from_be_bytes([fixed[0], fixed[1]]);
    let height = u16::from_be_bytes([fixed[2], fixed[3]]);
    let name_len = u32::from_be_bytes([fixed[20], fixed[21], fixed[22], fixed[23]]) as usize;
    // Validate the fixed part first so an oversized title never drives allocation.
    let mut probe = fixed.to_vec();
    let probe_header = parse_server_init(&probe).err();
    if width == 0
        || height == 0
        || width > crate::protocol::MAX_FRAMEBUFFER_DIMENSION
        || height > crate::protocol::MAX_FRAMEBUFFER_DIMENSION
        || (width as u32) * (height as u32) > crate::protocol::MAX_FRAMEBUFFER_PIXELS
    {
        return Err(RfbError::ProtocolError(format!(
            "invalid framebuffer dimensions {width}x{height}"
        )));
    }
    if name_len > crate::protocol::MAX_DESKTOP_NAME {
        return Err(RfbError::ProtocolError(format!(
            "desktop name length {name_len} exceeds bound"
        )));
    }
    let _ = probe_header;
    probe.resize(24 + name_len, 0);
    receive(stream.read_exact(&mut probe[24..]), "ServerInit name").await?;
    let (server_init, used) = parse_server_init(&probe)?;
    if used != probe.len() {
        return Err(RfbError::ProtocolError("ServerInit length mismatch".into()));
    }
    Ok(AuthenticatedRfb {
        stream,
        server_init,
        server_init_bytes: probe,
    })
}

/// Incremental downstream RFB server handshake (None security) used by the loopback
/// bridge. Pure state machine: no IO, deterministic for tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DownstreamState {
    WaitVersion,
    WaitSecurityChoice,
    WaitClientInit,
    Done,
}

#[derive(Clone, Debug)]
pub struct DownstreamHandshake {
    state: DownstreamState,
    server_init_bytes: Vec<u8>,
    buffer: Vec<u8>,
}

impl DownstreamHandshake {
    /// Create the handshake; the initial `RFB 003.008\n` server version is returned by
    /// `start()`.
    pub fn new(server_init: &ServerInit) -> Self {
        DownstreamHandshake {
            state: DownstreamState::WaitVersion,
            server_init_bytes: encode_server_init(server_init),
            buffer: Vec::new(),
        }
    }

    pub fn with_raw_server_init(server_init_bytes: Vec<u8>) -> Self {
        DownstreamHandshake {
            state: DownstreamState::WaitVersion,
            server_init_bytes,
            buffer: Vec::new(),
        }
    }

    /// Bytes the server (bridge) sends first.
    pub fn start(&self) -> Vec<u8> {
        RFB_VERSION_38.to_vec()
    }

    pub fn is_done(&self) -> bool {
        self.state == DownstreamState::Done
    }

    /// Feed downstream client bytes. Returns bytes to send to the client and whether the
    /// handshake is complete. After completion any leftover buffered bytes are available
    /// via `take_remaining()`.
    pub fn feed(&mut self, data: &[u8]) -> Result<(Vec<u8>, bool), RfbError> {
        if self.state == DownstreamState::Done {
            self.buffer.extend_from_slice(data);
            return Ok((Vec::new(), true));
        }
        if self.buffer.len() + data.len() > 1024 {
            return Err(RfbError::ProtocolError("downstream handshake input too large".into()));
        }
        self.buffer.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            match self.state {
                DownstreamState::WaitVersion => {
                    if self.buffer.len() < 12 {
                        return Ok((out, false));
                    }
                    if &self.buffer[..12] != RFB_VERSION_38 {
                        return Err(RfbError::ProtocolError(format!(
                            "client RFB version {:?} is not RFB 003.008",
                            String::from_utf8_lossy(&self.buffer[..12])
                        )));
                    }
                    self.buffer.drain(..12);
                    // Security types: one type, None (1).
                    out.extend_from_slice(&[1, SECURITY_TYPE_NONE]);
                    self.state = DownstreamState::WaitSecurityChoice;
                }
                DownstreamState::WaitSecurityChoice => {
                    if self.buffer.is_empty() {
                        return Ok((out, false));
                    }
                    let chosen = self.buffer.remove(0);
                    if chosen != SECURITY_TYPE_NONE {
                        return Err(RfbError::ProtocolError(format!(
                            "bridge offers only None security; client selected {chosen}"
                        )));
                    }
                    // SecurityResult: OK (u32 0).
                    out.extend_from_slice(&[0, 0, 0, 0]);
                    self.state = DownstreamState::WaitClientInit;
                }
                DownstreamState::WaitClientInit => {
                    if self.buffer.is_empty() {
                        return Ok((out, false));
                    }
                    let shared = self.buffer.remove(0);
                    if shared != 0 {
                        return Err(RfbError::ProtocolError(
                            "ClientInit shared flag must be 0 (exclusive session)".into(),
                        ));
                    }
                    out.extend_from_slice(&self.server_init_bytes);
                    self.state = DownstreamState::Done;
                    return Ok((out, true));
                }
                DownstreamState::Done => return Ok((out, true)),
            }
        }
    }

    /// Bytes received after the handshake completed (post-auth client messages).
    pub fn take_remaining(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buffer)
    }
}

/// Upstream handshake driver for an arbitrary non-async-free stream is provided by
/// `negotiate_upstream_rfb`; this pure helper documents and tests the wire bytes of a
/// successful server-side conversation.
pub fn expected_vnc_auth_version() -> &'static [u8; 12] {
    RFB_VERSION_38
}

/// Construct a ServerInit with the canonical pixel format (tests / synthesized init).
pub fn canonical_server_init(width: u16, height: u16, name: &str) -> ServerInit {
    ServerInit {
        width,
        height,
        pixel_format: PixelFormat::CANONICAL,
        name: name.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[test]
    fn downstream_handshake_drives_none_security_and_shared_zero() {
        let init = canonical_server_init(1024, 768, "work-pc");
        let mut hs = DownstreamHandshake::new(&init);
        assert_eq!(hs.start(), RFB_VERSION_38.to_vec());
        // Client sends version.
        let (out, done) = hs.feed(RFB_VERSION_38).unwrap();
        assert!(!done);
        assert_eq!(out, vec![1, 1]);
        // Client selects None.
        let (out, done) = hs.feed(&[1]).unwrap();
        assert!(!done);
        assert_eq!(out, vec![0, 0, 0, 0]);
        // Client sends ClientInit(shared=0) together with first post-auth byte.
        let (out, done) = hs.feed(&[0, 0xde, 0xad]).unwrap();
        assert!(done);
        assert_eq!(out, encode_server_init(&init));
        assert_eq!(hs.take_remaining(), vec![0xde, 0xad]);
    }

    #[test]
    fn downstream_handshake_rejects_bad_version_vncauth_and_shared() {
        let init = canonical_server_init(800, 600, "pc");
        let mut hs = DownstreamHandshake::new(&init);
        let err = hs.feed(b"RFB 003.007\n").unwrap_err();
        assert_eq!(err.code(), "protocol_error");

        let mut hs = DownstreamHandshake::new(&init);
        hs.feed(RFB_VERSION_38).unwrap();
        let err = hs.feed(&[2]).unwrap_err(); // VncAuth must never be used downstream
        assert_eq!(err.code(), "protocol_error");

        let mut hs = DownstreamHandshake::new(&init);
        hs.feed(RFB_VERSION_38).unwrap();
        hs.feed(&[1]).unwrap();
        let err = hs.feed(&[1]).unwrap_err(); // shared=1 rejected
        assert_eq!(err.code(), "protocol_error");
    }

    /// Real async handshake test over a tokio duplex stream with a fake VncAuth server.
    #[tokio::test(start_paused = true)]
    async fn upstream_vnc_auth_handshake_success_and_failures() {
        use crate::credential::derive_credential;

        let credential = derive_credential("Ab3!xyZ?", "dev_work_pc").unwrap();
        let challenge = [0x42u8; 16];
        let expected_response = vnc_auth_response(&credential, &challenge).to_vec();

        async fn fake_server(
            mut stream: tokio::io::DuplexStream,
            types: Vec<u8>,
            security_result: u32,
            challenge: [u8; 16],
            expected_response: Vec<u8>,
        ) {
            // Server version.
            stream.write_all(RFB_VERSION_38).await.unwrap();
            let mut ver = [0u8; 12];
            stream.read_exact(&mut ver).await.unwrap();
            assert_eq!(&ver, RFB_VERSION_38);
            // Security list.
            tokio::time::sleep(Duration::from_millis(3500)).await;
            stream.write_all(&[types.len() as u8]).await.unwrap();
            stream.write_all(&types).await.unwrap();
            let mut chosen = [0u8; 1];
            stream.read_exact(&mut chosen).await.unwrap();
            assert_eq!(chosen[0], SECURITY_TYPE_VNC_AUTH);
            // Challenge + response.
            tokio::time::sleep(Duration::from_millis(3500)).await;
            stream.write_all(&challenge).await.unwrap();
            let mut response = vec![0u8; 16];
            stream.read_exact(&mut response).await.unwrap();
            assert_eq!(response, expected_response);
            // SecurityResult.
            tokio::time::sleep(Duration::from_millis(3500)).await;
            stream.write_all(&security_result.to_be_bytes()).await.unwrap();
            if security_result != 0 {
                return;
            }
            // ClientInit.
            let mut client_init = [0xFFu8; 1];
            stream.read_exact(&mut client_init).await.unwrap();
            assert_eq!(client_init[0], 0, "client must send ClientInit shared=0");
            // ServerInit.
            tokio::time::sleep(Duration::from_millis(3500)).await;
            let init = canonical_server_init(1280, 720, "work-pc");
            stream.write_all(&encode_server_init(&init)).await.unwrap();
            // Keep stream open until client drops; then it will EOF.
            let mut sink = [0u8; 1];
            let _ = stream.read(&mut sink).await;
        }

        // Four healthy relay round trips total 14s, past the old 12s setup limit.
        let started = tokio::time::Instant::now();
        let (client, server) = duplex(4096);
        let exp = expected_response.clone();
        let server_task = tokio::spawn(fake_server(
            server,
            vec![1, 2],
            0,
            challenge,
            exp,
        ));
        let auth = negotiate_upstream_rfb(client, &credential).await.unwrap();
        assert!(started.elapsed() >= Duration::from_secs(14));
        assert_eq!(auth.server_init.width, 1280);
        assert_eq!(auth.server_init.height, 720);
        assert_eq!(auth.server_init.name, "work-pc");
        // The authenticated stream is post-auth; nothing else was consumed.
        assert_eq!(auth.server_init_bytes.len(), 24 + "work-pc".len());
        drop(auth);
        server_task.await.unwrap();

        // Partial bytes do not buy another reply window. A stall is a transport
        // error, never an authentication rejection that could erase the credential.
        let (client, mut server) = duplex(4096);
        server.write_all(b"RFB ").await.unwrap();
        let started = tokio::time::Instant::now();
        let err = negotiate_upstream_rfb(client, &credential).await.err().unwrap();
        assert!(matches!(err, RfbError::Transport(_)));
        assert!(started.elapsed() >= REPLY_TIMEOUT && started.elapsed() < REPLY_TIMEOUT + Duration::from_secs(1));

        // None-only server is rejected before any auth response.
        let (client, server) = duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut stream = server;
            stream.write_all(RFB_VERSION_38).await.unwrap();
            let mut ver = [0u8; 12];
            stream.read_exact(&mut ver).await.unwrap();
            stream.write_all(&[1, SECURITY_TYPE_NONE]).await.unwrap();
            // Client should close without selecting a security type.
            let mut b = [0u8; 1];
            let n = stream.read(&mut b).await.unwrap_or(0);
            assert_eq!(n, 0, "client must not send anything to a None-only server");
            // Drain any trailing bytes if the client half-closed.
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest).await;
        });
        let err = negotiate_upstream_rfb(client, &credential).await.err().unwrap();
        assert_eq!(err.code(), "protocol_error");
        assert!(err.to_string().contains("VncAuth"));
        server_task.await.unwrap();

        // SecurityResult failure -> AuthRejected.
        let (client, server) = duplex(4096);
        let exp = expected_response.clone();
        let server_task = tokio::spawn(fake_server(server, vec![2], 1, challenge, exp));
        let err = negotiate_upstream_rfb(client, &credential).await.err().unwrap();
        assert_eq!(err.code(), "auth_rejected");
        server_task.await.unwrap();

        // SecurityResult too-many -> separate stable error.
        let (client, server) = duplex(4096);
        let exp = expected_response.clone();
        let server_task = tokio::spawn(fake_server(server, vec![2], 2, challenge, exp));
        let err = negotiate_upstream_rfb(client, &credential).await.err().unwrap();
        assert_eq!(err.code(), "too_many_auth_failures");
        server_task.await.unwrap();

        // Wrong RFB version -> protocol_error.
        let (client, server) = duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut stream = server;
            stream.write_all(b"RFB 003.007\n").await.unwrap();
            let mut buf = Vec::new();
            let _ = stream.read_to_end(&mut buf).await;
            assert!(buf.is_empty(), "client must not echo a 3.7 downgrade");
        });
        let err = negotiate_upstream_rfb(client, &credential).await.err().unwrap();
        assert_eq!(err.code(), "protocol_error");
        server_task.await.unwrap();
    }
}
