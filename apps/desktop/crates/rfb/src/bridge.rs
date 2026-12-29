//! Loopback-only WebSocket RFB bridge (`04` §4.7, ADR-0009, `08` §9.4, G1-16).
//!
//! After Rust terminates VncAuth with the real server over SSH, this bridge exposes an
//! ephemeral `127.0.0.1:<port>` WebSocket endpoint to the packaged patched noVNC:
//! * binds only `127.0.0.1` port 0 (ephemeral);
//! * requires a single-use 256-bit random token with a 30 s redemption window, compared in
//!   constant time, consumed atomically, and redacted from logs/errors;
//! * validates `Host` == `127.0.0.1:<port>` and `Origin` against an exact allowlist (never
//!   `*`) before the upgrade; missing/foreign headers are rejected without consuming the
//!   token;
//! * accepts exactly one client and drops the listener immediately after admission;
//! * speaks RFB 3.8 with `None` security, requires `ClientInit(shared=0)`, sends the
//!   upstream `ServerInit`, then relays post-auth RFB frames: client→server messages are
//!   strictly validated (canonical `SetPixelFormat`, allowlisted encodings, grant-gated
//!   input/clipboard, no Continuous Updates); server→client bytes are forwarded unchanged;
//! * closes immediately on client disconnect, server EOF, policy error, or `close()`.

use std::borrow::Cow;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use zeroize::Zeroizing;

use crate::auth::AuthenticatedRfb;
use crate::protocol::{RfbClientValidator, RfbPolicy};
use crate::RfbError;

pub const BRIDGE_PATH: &str = "/rfb";
pub const DEFAULT_REDEMPTION_WINDOW: Duration = Duration::from_secs(30);
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Stream abstraction for the authenticated upstream RFB backend (russh channel in
/// production, `tokio::io::DuplexStream` in tests).
pub trait RfbStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> RfbStream for T {}

/// Why the bridge was closed (diagnostics; never contains tokens or credentials).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseReason {
    ClientDisconnected,
    UpstreamClosed,
    PolicyViolation,
    SessionClosed,
    HandshakeFailed,
    ConnectionError,
}

impl CloseReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            CloseReason::ClientDisconnected => "client_disconnected",
            CloseReason::UpstreamClosed => "upstream_closed",
            CloseReason::PolicyViolation => "policy_violation",
            CloseReason::SessionClosed => "session_closed",
            CloseReason::HandshakeFailed => "handshake_failed",
            CloseReason::ConnectionError => "connection_error",
        }
    }
}

/// Exact Tauri WebView origins used when no explicit allowlist is configured.
pub fn default_tauri_origins() -> Vec<String> {
    vec![
        "http://tauri.localhost".to_string(),
        "https://tauri.localhost".to_string(),
        "tauri://localhost".to_string(),
    ]
}

/// Bridge configuration. `allowed_origins` is an exact allowlist; wildcards are rejected.
#[derive(Clone, Debug)]
pub struct BridgeConfig {
    pub allowed_origins: Vec<String>,
    pub token_ttl: Duration,
    pub handshake_timeout: Duration,
}

impl BridgeConfig {
    pub fn new(allowed_origins: Vec<String>) -> Result<Self, RfbError> {
        validate_origins(&allowed_origins)?;
        Ok(BridgeConfig {
            allowed_origins,
            token_ttl: DEFAULT_REDEMPTION_WINDOW,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        })
    }

    pub fn for_tauri() -> Self {
        BridgeConfig {
            allowed_origins: default_tauri_origins(),
            token_ttl: DEFAULT_REDEMPTION_WINDOW,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }

    pub fn with_token_ttl(mut self, ttl: Duration) -> Self {
        self.token_ttl = ttl;
        self
    }

    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }
}

fn validate_origins(origins: &[String]) -> Result<(), RfbError> {
    if origins.is_empty() {
        return Err(RfbError::BridgeConfig("origin allowlist is empty".into()));
    }
    for o in origins {
        let trimmed = o.trim();
        let Some((scheme, rest)) = o.split_once("://") else {
            return Err(RfbError::BridgeConfig(format!(
                "invalid origin allowlist entry {o:?}: missing scheme://"
            )));
        };
        if o.is_empty()
            || o != trimmed
            || o.contains('*')
            || scheme.is_empty()
            || !scheme.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
            || rest.is_empty()
            || rest.contains('/')
            || rest.contains('*')
            || o.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(RfbError::BridgeConfig(format!(
                "invalid origin allowlist entry {o:?} (wildcards and paths are forbidden)"
            )));
        }
    }
    Ok(())
}

/// Bridge URL holder: never prints the token via `Debug`/`Display`; callers must call
/// `expose()` explicitly to obtain the URL for the WebView command payload.
#[derive(Clone)]
pub struct BridgeUrl {
    full: Zeroizing<String>,
    port: u16,
}

impl BridgeUrl {
    /// Explicitly expose the full `ws://127.0.0.1:<port>/rfb?token=<token>` URL.
    pub fn expose(&self) -> &str {
        &self.full
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// URL with the token redacted, suitable for logs/diagnostics.
    pub fn redacted(&self) -> String {
        format!("ws://127.0.0.1:{}{}?token=[REDACTED]", self.port, BRIDGE_PATH)
    }
}

impl fmt::Debug for BridgeUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redacted())
    }
}

impl fmt::Display for BridgeUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redacted())
    }
}

/// Redact `token=...` query values and any occurrence of `known_token` from diagnostics.
pub fn redact_bridge_tokens(text: &str, known_token: Option<&str>) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"token=") {
            out.push_str("token=[REDACTED]");
            i += 6;
            while i < bytes.len() {
                let b = bytes[i];
                if b == b'&'
                    || b == b' '
                    || b == b'"'
                    || b == b'\''
                    || b == b'\n'
                    || b == b'\r'
                    || b == b'\t'
                    || b == b')'
                    || b == b'#'
                {
                    break;
                }
                i += 1;
            }
            continue;
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    if let Some(tok) = known_token {
        if !tok.is_empty() {
            out = out.replace(tok, "[REDACTED]");
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GateStatus {
    Open,
    Admitted,
    Closed,
}

struct Gate {
    status: GateStatus,
    token: Zeroizing<String>,
    token_bytes: Zeroizing<[u8; 32]>,
    expires_at: Instant,
    host: String,
    allowed_origins: Vec<String>,
    rejections: u32,
    close_reason: Option<CloseReason>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Reject {
    Closed,
    AlreadyUsed,
    BadHost,
    BadOrigin,
    BadPath,
    BadToken,
    Expired,
}

impl Gate {
    fn try_admit(&mut self, req: &Request, now: Instant) -> Result<(), Reject> {
        match self.status {
            GateStatus::Closed => return Err(Reject::Closed),
            GateStatus::Admitted => return Err(Reject::AlreadyUsed),
            GateStatus::Open => {}
        }
        // 1. Host header must be exactly 127.0.0.1:<port>, exactly once.
        let host_count = req.headers().get_all("host").iter().count();
        let host_values: Vec<&str> = req
            .headers()
            .get_all("host")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        if host_count != 1 || host_values.first() != Some(&self.host.as_str()) {
            self.rejections += 1;
            return Err(Reject::BadHost);
        }
        // 2. Origin must be present exactly once and be in the exact allowlist.
        let origin_count = req.headers().get_all("origin").iter().count();
        let origin_values: Vec<&str> = req
            .headers()
            .get_all("origin")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        if origin_count != 1
            || origin_values.is_empty()
            || !self.allowed_origins.iter().any(|o| o == origin_values[0])
        {
            self.rejections += 1;
            return Err(Reject::BadOrigin);
        }
        // 3. Path and exact query (`token=<43 base64url chars>`).
        if req.uri().path() != BRIDGE_PATH {
            self.rejections += 1;
            return Err(Reject::BadPath);
        }
        let Some(query) = req.uri().query() else {
            self.rejections += 1;
            return Err(Reject::BadPath);
        };
        let Some(candidate) = query.strip_prefix("token=") else {
            self.rejections += 1;
            return Err(Reject::BadPath);
        };
        if candidate.len() != 43
            || candidate.contains('&')
            || candidate.contains('=')
            || !candidate
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            self.rejections += 1;
            return Err(Reject::BadToken);
        }
        // 4. Token expiry and constant-time comparison against the 256-bit secret.
        if now >= self.expires_at {
            self.rejections += 1;
            return Err(Reject::Expired);
        }
        let Ok(decoded) = URL_SAFE_NO_PAD.decode(candidate.as_bytes()) else {
            self.rejections += 1;
            return Err(Reject::BadToken);
        };
        if decoded.len() != 32 {
            self.rejections += 1;
            return Err(Reject::BadToken);
        }
        let ct_ok: bool = decoded.as_slice().ct_eq(&self.token_bytes[..]).into();
        // Also require canonical encoding (defeats non-canonical trailing bits).
        let canonical_ok = URL_SAFE_NO_PAD.encode(&decoded) == *self.token;
        if !(ct_ok && canonical_ok) {
            self.rejections += 1;
            return Err(Reject::BadToken);
        }
        // All checks passed: atomically consume the single-use token.
        self.status = GateStatus::Admitted;
        Ok(())
    }
}

struct Shared {
    gate: Mutex<Gate>,
    admitted: Notify,
    closed_tx: watch::Sender<bool>,
    finished_tx: watch::Sender<bool>,
}

fn forbidden_response() -> ErrorResponse {
    tokio_tungstenite::tungstenite::http::Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header("Content-Type", "text/plain; charset=utf-8")
        .header("Cache-Control", "no-store")
        .header("Connection", "close")
        .body(Some("Forbidden".to_string()))
        .expect("static response")
}

/// Live bridge session handle. Call `close()` on session end, policy change, revocation,
/// authorization-lease expiry, or WebView navigation.
pub struct BridgeSession {
    url: BridgeUrl,
    shared: Arc<Shared>,
    finished_rx: watch::Receiver<bool>,
    accept_task: Option<JoinHandle<()>>,
    close_reason: Arc<Mutex<Option<CloseReason>>>,
}

impl fmt::Debug for BridgeSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BridgeSession")
            .field("url", &self.url)
            .field("finished", &*self.finished_rx.borrow())
            .finish()
    }
}

impl BridgeSession {
    pub fn url(&self) -> &BridgeUrl {
        &self.url
    }

    pub fn port(&self) -> u16 {
        self.url.port()
    }

    /// Number of rejected handshake attempts (diagnostics; no token material).
    pub fn rejected_handshakes(&self) -> u32 {
        self.shared.gate.lock().map(|g| g.rejections).unwrap_or(0)
    }

    /// Why the session ended, once known.
    pub fn close_reason(&self) -> Option<CloseReason> {
        self.close_reason.lock().ok().and_then(|g| *g)
    }

    /// Whether the single-use token has been admitted to a client.
    pub fn was_admitted(&self) -> bool {
        self.shared
            .gate
            .lock()
            .map(|g| g.status == GateStatus::Admitted || g.close_reason.is_some())
            .unwrap_or(false)
    }

    /// Immediately close the bridge: stop accepting, cancel any active relay (closing both
    /// the WebSocket and the upstream RFB stream). Idempotent.
    pub fn close(&self) {
        if let Ok(mut g) = self.shared.gate.lock() {
            g.close_reason.get_or_insert(CloseReason::SessionClosed);
            if g.status != GateStatus::Admitted {
                g.status = GateStatus::Closed;
            }
        }
        let _ = self.shared.closed_tx.send(true);
        self.shared.admitted.notify_waiters();
    }

    /// Wait until the bridge has fully terminated (client disconnect, error, or `close()`).
    pub async fn wait_closed(&mut self) {
        let mut rx = self.finished_rx.clone();
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }

    /// Wait until the single client is admitted (or the bridge closes) — tests/tooling.
    pub async fn wait_admitted_or_closed(&self) {
        loop {
            if let Ok(g) = self.shared.gate.lock() {
                if g.status == GateStatus::Admitted || g.status == GateStatus::Closed {
                    return;
                }
            }
            if *self.shared.closed_tx.borrow() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
}

impl Drop for BridgeSession {
    fn drop(&mut self) {
        self.close();
        let _ = self.shared.admitted.notify_waiters();
        if let Some(task) = self.accept_task.take() {
            // Dropping the server task closes the listener and upstream stream.
            task.abort();
        }
    }
}

/// Start the loopback WebSocket RFB bridge for a single authenticated upstream stream.
/// `policy` supplies the grant class; framebuffer bounds come from the validated upstream
/// `ServerInit`.
pub async fn start_bridge<S>(
    config: BridgeConfig,
    upstream: AuthenticatedRfb<S>,
    policy: RfbPolicy,
) -> Result<BridgeSession, RfbError>
where
    S: RfbStream + 'static,
{
    validate_origins(&config.allowed_origins)?;
    if config.token_ttl.is_zero() {
        return Err(RfbError::BridgeConfig("token ttl must be positive".into()));
    }
    let mut token_bytes = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut token_bytes[..])
        .map_err(|e| RfbError::Transport(format!("CSPRNG unavailable: {e}")))?;
    let token = Zeroizing::new(URL_SAFE_NO_PAD.encode(&token_bytes[..]));
    debug_assert_eq!(token.len(), 43);

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| RfbError::Transport(format!("bind 127.0.0.1:0: {e}")))?;
    let addr: SocketAddr = listener
        .local_addr()
        .map_err(|e| RfbError::Transport(format!("local_addr: {e}")))?;
    if !addr.ip().is_loopback() {
        return Err(RfbError::BridgeConfig("bridge bound to non-loopback address".into()));
    }
    let port = addr.port();
    let url = BridgeUrl {
        full: Zeroizing::new(format!(
            "ws://127.0.0.1:{port}{BRIDGE_PATH}?token={}",
            &token[..]
        )),
        port,
    };
    let (closed_tx, _) = watch::channel(false);
    let (finished_tx, finished_rx) = watch::channel(false);
    let shared = Arc::new(Shared {
        gate: Mutex::new(Gate {
            status: GateStatus::Open,
            token,
            token_bytes,
            expires_at: Instant::now() + config.token_ttl,
            host: format!("127.0.0.1:{port}"),
            allowed_origins: config.allowed_origins.clone(),
            rejections: 0,
            close_reason: None,
        }),
        admitted: Notify::new(),
        closed_tx,
        finished_tx,
    });
    let close_reason: Arc<Mutex<Option<CloseReason>>> = Arc::new(Mutex::new(None));
    let mut effective_policy = policy;
    effective_policy.framebuffer_width = upstream.server_init.width;
    effective_policy.framebuffer_height = upstream.server_init.height;

    let task_shared = shared.clone();
    let task_reason = close_reason.clone();
    let handshake_timeout = config.handshake_timeout;
    let accept_task = tokio::spawn(async move {
        let reason = run_bridge_server(
            listener,
            task_shared.clone(),
            upstream,
            effective_policy,
            handshake_timeout,
        )
        .await;
        let mut slot = task_reason.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_none() {
            *slot = Some(reason);
        }
        let final_reason = (*slot).unwrap_or(reason);
        if let Ok(mut g) = task_shared.gate.lock() {
            g.close_reason.get_or_insert(final_reason);
            g.status = GateStatus::Closed;
        }
        let _ = task_shared.closed_tx.send(true);
        let _ = task_shared.finished_tx.send(true);
    });

    Ok(BridgeSession {
        url,
        shared,
        finished_rx,
        accept_task: Some(accept_task),
        close_reason,
    })
}

async fn run_bridge_server<S>(
    listener: TcpListener,
    shared: Arc<Shared>,
    upstream: AuthenticatedRfb<S>,
    policy: RfbPolicy,
    handshake_timeout: Duration,
) -> CloseReason
where
    S: RfbStream + 'static,
{
    let mut closed_rx = shared.closed_tx.subscribe();
    if *closed_rx.borrow() {
        return CloseReason::SessionClosed;
    }
    loop {
        let tcp = tokio::select! {
            biased;
            changed = closed_rx.changed() => {
                if changed.is_err() || *closed_rx.borrow() {
                    return CloseReason::SessionClosed;
                }
                continue;
            }
            accepted = listener.accept() => match accepted {
                Ok((tcp, _peer)) => tcp,
                Err(_) => return CloseReason::ConnectionError,
            }
        };
        // WebSocket upgrade with strict Host/Origin/token checks in the callback.
        let cb_shared = shared.clone();
        let callback = move |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
            let mut gate = match cb_shared.gate.lock() {
                Ok(g) => g,
                Err(_) => return Err(forbidden_response()),
            };
            match gate.try_admit(req, Instant::now()) {
                Ok(()) => Ok(resp),
                Err(_) => Err(forbidden_response()),
            }
        };
        let ws_result = tokio::select! {
            biased;
            changed = closed_rx.changed() => {
                if changed.is_err() || *closed_rx.borrow() {
                    return CloseReason::SessionClosed;
                }
                continue;
            }
            res = tokio::time::timeout(handshake_timeout, tokio_tungstenite::accept_hdr_async(tcp, callback)) => res,
        };
        match ws_result {
            Ok(Ok(ws)) => {
                // Admitted: stop accepting immediately (listener dropped before relay).
                drop(listener);
                shared.admitted.notify_waiters();
                return relay(ws, upstream, policy, closed_rx).await;
            }
            Ok(Err(_)) => {
                // Rejected upgrade (bad Host/Origin/token or non-WebSocket request). If the
                // callback already consumed the single-use token, the session ends.
                let admitted = shared
                    .gate
                    .lock()
                    .map(|g| g.status == GateStatus::Admitted)
                    .unwrap_or(false);
                if admitted {
                    // Consume the upstream with a normal shutdown and end the bridge.
                    let mut stream = upstream.stream;
                    let _ = stream.shutdown().await;
                    return CloseReason::HandshakeFailed;
                }
                continue;
            }
            Err(_) => {
                // Handshake timeout; token remains unused unless callback admitted.
                let admitted = shared
                    .gate
                    .lock()
                    .map(|g| g.status == GateStatus::Admitted)
                    .unwrap_or(false);
                if admitted {
                    let mut stream = upstream.stream;
                    let _ = stream.shutdown().await;
                    return CloseReason::HandshakeFailed;
                }
                continue;
            }
        }
    }
}

async fn send_ws_close<T: RfbStream>(
    ws_sink: &mut futures_util::stream::SplitSink<WebSocketStream<T>, Message>,
    code: CloseCode,
    reason: &'static str,
) {
    let frame = CloseFrame {
        code,
        reason: Cow::Borrowed(reason).into(),
    };
    let _ = ws_sink.send(Message::Close(Some(frame))).await;
}

fn validate_remaining(
    validator: &mut RfbClientValidator,
    remaining: &[u8],
    out: &mut Vec<Vec<u8>>,
) -> Result<(), RfbError> {
    if remaining.is_empty() {
        return Ok(());
    }
    for (_, raw) in validator.feed(remaining)? {
        out.push(raw);
    }
    Ok(())
}

async fn relay<S, T: RfbStream>(
    ws: WebSocketStream<T>,
    upstream: AuthenticatedRfb<S>,
    policy: RfbPolicy,
    mut closed_rx: watch::Receiver<bool>,
) -> CloseReason
where
    S: RfbStream,
{
    let mut ws = ws;
    let mut upstream_stream = upstream.stream;
    // 1. Downstream RFB handshake (None security, shared=0) carrying the upstream ServerInit.
    let mut handshake = crate::auth::DownstreamHandshake::new(&upstream.server_init);
    let initial = handshake.start();
    if ws.send(Message::Binary(initial)).await.is_err() {
        let _ = upstream_stream.shutdown().await;
        return CloseReason::HandshakeFailed;
    }
    loop {
        let next = tokio::select! {
            biased;
            changed = closed_rx.changed() => {
                if changed.is_err() || *closed_rx.borrow() {
                    let _ = ws.send(Message::Close(Some(CloseFrame { code: CloseCode::Away, reason: Cow::Borrowed("session closed").into() }))).await;
                    let _ = upstream_stream.shutdown().await;
                    return CloseReason::SessionClosed;
                }
                continue;
            }
            msg = ws.next() => msg,
        };
        match next {
            Some(Ok(Message::Binary(data))) => match handshake.feed(&data) {
                Ok((out, done)) => {
                    if !out.is_empty() && ws.send(Message::Binary(out)).await.is_err() {
                        let _ = upstream_stream.shutdown().await;
                        return CloseReason::HandshakeFailed;
                    }
                    if done {
                        break;
                    }
                }
                Err(_) => {
                    let _ = ws
                        .send(Message::Close(Some(CloseFrame {
                            code: CloseCode::Policy,
                            reason: Cow::Borrowed("handshake rejected").into(),
                        })))
                        .await;
                    let _ = upstream_stream.shutdown().await;
                    return CloseReason::HandshakeFailed;
                }
            },
            Some(Ok(Message::Ping(p))) => {
                let _ = ws.send(Message::Pong(p)).await;
            }
            Some(Ok(Message::Pong(_))) | Some(Ok(Message::Frame(_))) => {}
            Some(Ok(Message::Text(_))) => {
                let _ = ws
                    .send(Message::Close(Some(CloseFrame {
                        code: CloseCode::Policy,
                        reason: Cow::Borrowed("binary RFB frames only").into(),
                    })))
                    .await;
                let _ = upstream_stream.shutdown().await;
                return CloseReason::PolicyViolation;
            }
            Some(Ok(Message::Close(_))) | None => {
                let _ = upstream_stream.shutdown().await;
                return CloseReason::ClientDisconnected;
            }
            Some(Err(_)) => {
                let _ = upstream_stream.shutdown().await;
                return CloseReason::ClientDisconnected;
            }
        }
    }

    // 2. Post-auth relay with strict client→server validation.
    let mut validator = RfbClientValidator::new(policy);
    let leftover = handshake.take_remaining();
    let mut initial_msgs = Vec::new();
    match validate_remaining(&mut validator, &leftover, &mut initial_msgs) {
        Ok(()) => {
            for raw in initial_msgs {
                if upstream_stream.write_all(&raw).await.is_err() || upstream_stream.flush().await.is_err() {
                    let _ = ws.close(None).await;
                    return CloseReason::UpstreamClosed;
                }
            }
        }
        Err(_) => {
            let _ = ws
                .send(Message::Close(Some(CloseFrame {
                    code: CloseCode::Policy,
                    reason: Cow::Borrowed("policy violation").into(),
                })))
                .await;
            let _ = upstream_stream.shutdown().await;
            return CloseReason::PolicyViolation;
        }
    }

    let (mut ws_sink, mut ws_rx) = ws.split();
    let (mut up_rd, mut up_wr) = tokio::io::split(upstream_stream);
    let mut up_buf = vec![0u8; 32 * 1024];
    // noVNC connects before the desktop sends any pixels. Watch only for
    // the first upstream data, never time a large frame or a static desktop.
    let first_data = tokio::time::sleep(Duration::from_secs(12));
    tokio::pin!(first_data);
    let mut awaiting_data = true;
    loop {
        tokio::select! {
            biased;
            changed = closed_rx.changed() => {
                if changed.is_err() || *closed_rx.borrow() {
                    send_ws_close(&mut ws_sink, CloseCode::Away, "session closed").await;
                    let _ = up_wr.shutdown().await;
                    return CloseReason::SessionClosed;
                }
            }
            _ = &mut first_data, if awaiting_data => {
                send_ws_close(&mut ws_sink, CloseCode::Away, "no desktop data").await;
                return CloseReason::UpstreamClosed;
            }
            incoming = ws_rx.next() => {
                match incoming {
                    Some(Ok(Message::Binary(data))) => {
                        match validator.feed(&data) {
                            Ok(msgs) => {
                                for (_msg, raw) in msgs {
                                    if up_wr.write_all(&raw).await.is_err() {
                                        send_ws_close(&mut ws_sink, CloseCode::Away, "upstream closed").await;
                                        return CloseReason::UpstreamClosed;
                                    }
                                }
                                if up_wr.flush().await.is_err() {
                                    send_ws_close(&mut ws_sink, CloseCode::Away, "upstream closed").await;
                                    return CloseReason::UpstreamClosed;
                                }
                            }
                            Err(err) => {
                                let (code, text, reason) = match &err {
                                    RfbError::PolicyViolation(_) => (CloseCode::Policy, "policy violation", CloseReason::PolicyViolation),
                                    RfbError::ForbiddenContinuousUpdates => (CloseCode::Policy, "continuous updates forbidden", CloseReason::PolicyViolation),
                                    RfbError::UnsupportedEncoding(_) => (CloseCode::Policy, "unsupported encoding", CloseReason::PolicyViolation),
                                    RfbError::UnsupportedPixelFormat(_) => (CloseCode::Policy, "unsupported pixel format", CloseReason::PolicyViolation),
                                    _ => (CloseCode::Protocol, "protocol error", CloseReason::HandshakeFailed),
                                };
                                send_ws_close(&mut ws_sink, code, text).await;
                                let _ = up_wr.shutdown().await;
                                return reason;
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        let _ = up_wr.shutdown().await;
                        return CloseReason::ClientDisconnected;
                    }
                    Some(Ok(Message::Ping(p))) => {
                        if ws_sink.send(Message::Pong(p)).await.is_err() {
                            let _ = up_wr.shutdown().await;
                            return CloseReason::ClientDisconnected;
                        }
                    }
                    Some(Ok(Message::Pong(_))) | Some(Ok(Message::Frame(_))) => {}
                    Some(Ok(Message::Text(_))) => {
                        send_ws_close(&mut ws_sink, CloseCode::Policy, "binary RFB frames only").await;
                        let _ = up_wr.shutdown().await;
                        return CloseReason::PolicyViolation;
                    }
                    Some(Err(_)) => {
                        let _ = up_wr.shutdown().await;
                        return CloseReason::ClientDisconnected;
                    }
                }
            }
            read = up_rd.read(&mut up_buf) => {
                match read {
                    Ok(0) => {
                        send_ws_close(&mut ws_sink, CloseCode::Normal, "upstream closed").await;
                        let _ = up_wr.shutdown().await;
                        return CloseReason::UpstreamClosed;
                    }
                    Ok(n) => {
                        awaiting_data = false;
                        if ws_sink.send(Message::Binary(up_buf[..n].to_vec())).await.is_err() {
                            let _ = up_wr.shutdown().await;
                            return CloseReason::ClientDisconnected;
                        }
                    }
                    Err(_) => {
                        send_ws_close(&mut ws_sink, CloseCode::Away, "upstream closed").await;
                        let _ = up_wr.shutdown().await;
                        return CloseReason::UpstreamClosed;
                    }
                }
            }
        }
    }
}

// Helper used by tests to check that the shared state finishes cleanly.
impl BridgeSession {
    /// Internal: wait until the server task reports finished, with timeout (tests).
    #[doc(hidden)]
    pub async fn wait_finished_with_timeout(&mut self, timeout: Duration) -> bool {
        matches!(
            tokio::time::timeout(timeout, self.wait_closed()).await,
            Ok(())
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ownmesh_trust::inventory::RemoteAccess;
    use tokio::io::duplex;
    use tokio_tungstenite::tungstenite::protocol::Role;

    #[tokio::test(start_paused = true)]
    async fn first_data_watchdog_distinguishes_silence_from_a_slow_frame() {
        for stalled in [true, false] {
            let (socket, peer) = duplex(4096);
            let socket = WebSocketStream::from_raw_socket(socket, Role::Server, None).await;
            let mut client = WebSocketStream::from_raw_socket(peer, Role::Client, None).await;
            let (stream, mut host) = duplex(4096);
            let server_init = crate::auth::canonical_server_init(64, 64, "test");
            let upstream = AuthenticatedRfb {
                stream,
                server_init_bytes: crate::protocol::encode_server_init(&server_init),
                server_init,
            };
            let policy = RfbPolicy::new(RemoteAccess::View, false, 64, 64);
            let (close, rx) = watch::channel(false);
            let task = tokio::spawn(relay(socket, upstream, policy, rx));
            let version = client.next().await.unwrap().unwrap().into_data();
            let mut hello = version;
            hello.extend_from_slice(&[1, 0]); // None security, exclusive ClientInit
            client.send(Message::Binary(hello)).await.unwrap();
            assert!(client.next().await.unwrap().unwrap().is_binary());
            if stalled {
                let ended = tokio::time::timeout(Duration::from_secs(13), task).await.unwrap();
                assert_eq!(ended.unwrap(), CloseReason::UpstreamClosed);
            } else {
                // The next bytes can arrive well after the first-response window.
                host.write_all(&[0]).await.unwrap();
                assert_eq!(client.next().await.unwrap().unwrap().into_data(), vec![0]);
                tokio::time::sleep(Duration::from_secs(16)).await;
                host.write_all(&[0, 0, 0]).await.unwrap();
                assert_eq!(client.next().await.unwrap().unwrap().into_data(), vec![0, 0, 0]);
                close.send(true).unwrap();
                assert_eq!(task.await.unwrap(), CloseReason::SessionClosed);
            }
        }
    }
}
