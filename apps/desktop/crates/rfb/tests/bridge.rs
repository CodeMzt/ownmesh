//! Loopback WebSocket RFB bridge integration tests: token single-use/expiry/redaction,
//! strict Host/Origin, second-client refusal, cleanup, upstream VncAuth termination, RFB
//! None-security downstream handshake, canonical pixel format/encodings validation, grant
//! gating, and closure on forbidden messages / policy close.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use ownmesh_rfb::auth::negotiate_upstream_rfb;
use ownmesh_rfb::bridge::{
    default_tauri_origins, redact_bridge_tokens, start_bridge, BridgeConfig, BridgeSession,
    CloseReason,
};
use ownmesh_rfb::credential::{derive_credential, vnc_auth_response, Credential};
use ownmesh_rfb::protocol::{
    allowed_encoding_offer, build_set_encodings_message, canonical_set_pixel_format_message,
    encode_server_init, parse_server_init, PixelFormat, RfbPolicy, ServerInit, RFB_VERSION_38,
};
use ownmesh_trust::inventory::RemoteAccess;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use tokio::net::TcpStream;

const TEST_ORIGIN: &str = "http://tauri.localhost";
const TEST_PASSWORD: &str = "Ab3!xyZ?";
const TEST_TARGET: &str = "dev_work_pc";
const FB_W: u16 = 640;
const FB_H: u16 = 480;

fn test_config() -> BridgeConfig {
    BridgeConfig::new(vec![
        "http://tauri.localhost".into(),
        "https://tauri.localhost".into(),
        "tauri://localhost".into(),
    ])
    .unwrap()
}

fn server_init() -> ServerInit {
    ServerInit {
        width: FB_W,
        height: FB_H,
        pixel_format: PixelFormat::CANONICAL,
        name: "test-pc".into(),
    }
}

/// Fake upstream host-agent `ownmesh-rfb` endpoint: requires VncAuth, then forwards all
/// post-auth bytes from the client to a channel and optionally sends canned server bytes.
struct FakeUpstream {
    /// Raw bytes received from the bridge after the RFB handshake.
    received_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    /// Signals when the fake server observes EOF/closure of the upstream stream.
    closed_rx: mpsc::UnboundedReceiver<()>,
}

async fn spawn_fake_upstream(mut stream: DuplexStream, credential: Credential) -> (JoinHandle<()>, FakeUpstream) {
    let (received_tx, received_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (closed_tx, closed_rx) = mpsc::unbounded_channel::<()>();
    let handle = tokio::spawn(async move {
        // Upstream RFB handshake (server side): version.
        stream.write_all(RFB_VERSION_38).await.unwrap();
        let mut ver = [0u8; 12];
        stream.read_exact(&mut ver).await.unwrap();
        assert_eq!(&ver, RFB_VERSION_38);
        // Offer None AND VncAuth: client must select VncAuth (2).
        stream.write_all(&[2, 1, 2]).await.unwrap();
        let mut chosen = [0u8; 1];
        stream.read_exact(&mut chosen).await.unwrap();
        assert_eq!(chosen[0], 2, "client must select VncAuth");
        // VncAuth challenge.
        let challenge: [u8; 16] = [0x5a; 16];
        stream.write_all(&challenge).await.unwrap();
        let mut response = [0u8; 16];
        stream.read_exact(&mut response).await.unwrap();
        let expected = vnc_auth_response(&credential, &challenge);
        assert_eq!(&response[..], &expected[..], "VncAuth response mismatch");
        // SecurityResult OK.
        stream.write_all(&0u32.to_be_bytes()).await.unwrap();
        // ClientInit shared=0.
        let mut shared = [0xFFu8; 1];
        stream.read_exact(&mut shared).await.unwrap();
        assert_eq!(shared[0], 0, "client must send shared=0");
        // ServerInit.
        stream.write_all(&encode_server_init(&server_init())).await.unwrap();
        // Post-auth: forward everything to the test channel until EOF.
        let mut buf = [0u8; 4096];
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if received_tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = closed_tx.send(());
    });
    (handle, FakeUpstream { received_rx, closed_rx })
}

struct TestBridge {
    session: BridgeSession,
    upstream_task: JoinHandle<()>,
    upstream: FakeUpstream,
}

async fn start_test_bridge(config: BridgeConfig, policy: RfbPolicy) -> TestBridge {
    let credential = derive_credential(TEST_PASSWORD, TEST_TARGET).unwrap();
    let (client_side, server_side) = tokio::io::duplex(256 * 1024);
    let (upstream_task, upstream) = spawn_fake_upstream(server_side, credential.clone()).await;
    // Wait for the fake server to finish its handshake by driving the real upstream client.
    let auth = negotiate_upstream_rfb(client_side, &credential).await.unwrap();
    assert_eq!(auth.server_init.width, FB_W);
    assert_eq!(auth.server_init.height, FB_H);
    let session = start_bridge(config, auth, policy).await.unwrap();
    TestBridge {
        session,
        upstream_task,
        upstream,
    }
}

fn token_of(url: &str) -> String {
    url.split("token=").nth(1).unwrap().to_string()
}

async fn connect_with(
    ws_url: &str,
    origin: Option<&str>,
    host_override: Option<&str>,
) -> Result<WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>, String> {
    let mut req = ws_url.into_client_request().map_err(|e| e.to_string())?;
    if let Some(origin) = origin {
        req.headers_mut()
            .insert("Origin", HeaderValue::from_str(origin).unwrap());
    } else {
        req.headers_mut().remove("Origin");
    }
    if let Some(host) = host_override {
        req.headers_mut()
            .insert("Host", HeaderValue::from_str(host).unwrap());
    }
    let fut = tokio_tungstenite::connect_async(req);
    match tokio::time::timeout(Duration::from_secs(3), fut).await {
        Ok(Ok((ws, resp))) => {
            assert_eq!(resp.status(), 101);
            Ok(ws)
        }
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("timeout".into()),
    }
}

async fn connect_valid(ws_url: &str) -> WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>> {
    connect_with(ws_url, Some(TEST_ORIGIN), None)
        .await
        .expect("valid handshake should succeed")
}

async fn ws_recv_one(ws: &mut WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>) -> Vec<u8> {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await
            .expect("timeout waiting for server bytes")
            .expect("stream ended")
            .expect("websocket error");
        match msg {
            Message::Binary(b) => return b,
            Message::Ping(_) | Message::Pong(_) => continue,
            other => panic!("expected binary RFB data, got {other:?}"),
        }
    }
}

/// Complete the downstream None-security RFB handshake (as the packaged noVNC does).
async fn downstream_handshake(ws: &mut WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>) -> ServerInit {
    // The bridge sends the server version, security-type list, SecurityResult, and
    // ServerInit as separate WebSocket binary messages.
    let version = ws_recv_one(ws).await;
    assert_eq!(version, RFB_VERSION_38);
    ws.send(Message::Binary(RFB_VERSION_38.to_vec())).await.unwrap();
    let types = ws_recv_one(ws).await;
    assert_eq!(types, vec![1, 1], "bridge offers only None security");
    ws.send(Message::Binary(vec![1])).await.unwrap();
    let result = ws_recv_one(ws).await;
    assert_eq!(result, vec![0, 0, 0, 0]);
    ws.send(Message::Binary(vec![0])).await.unwrap(); // ClientInit shared=0
    let init_bytes = ws_recv_one(ws).await;
    let (init, used) = parse_server_init(&init_bytes).unwrap();
    assert_eq!(used, init_bytes.len());
    init
}

async fn drain_until_closed(ws: &mut WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>) -> Option<u16> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut close_code = None;
    loop {
        match tokio::time::timeout_at(deadline, ws.next()).await {
            Err(_) => panic!("websocket did not close in time"),
            Ok(None) => break,
            Ok(Some(Ok(Message::Close(frame)))) => {
                if let Some(f) = frame {
                    close_code = Some(u16::from(f.code));
                }
                break;
            }
            Ok(Some(Ok(_))) => continue,
            Ok(Some(Err(_))) => break,
        }
    }
    close_code
}

#[tokio::test]
async fn bridge_binds_loopback_ephemeral_and_redacts_token() {
    let tb = start_test_bridge(test_config(), RfbPolicy::new(RemoteAccess::Control, true, 0, 0)).await;
    let url = tb.session.url();
    let full = url.expose().to_string();
    assert!(full.starts_with("ws://127.0.0.1:"), "unexpected URL {full}");
    assert!(full.contains("/rfb?token="), "unexpected URL shape {full}");
    assert!(url.port() != 0);
    let token = token_of(&full);
    assert_eq!(token.len(), 43, "256-bit token must be 43 base64url chars");
    assert!(!full.contains("0.0.0.0"));
    // Token never appears in Debug/Display/redacted URL.
    assert!(!format!("{:?}", tb.session).contains(&token));
    assert!(!format!("{:?}", url).contains(&token));
    assert!(!format!("{url}").contains(&token));
    assert!(url.redacted().contains("[REDACTED]"));
    assert!(!url.redacted().contains(&token));
    // Log redaction helper removes query tokens and the known token anywhere.
    let log_line = format!("connecting to {full} (token again: {token})");
    let redacted = redact_bridge_tokens(&log_line, Some(&token));
    assert!(!redacted.contains(&token), "redacted log leaked token: {redacted}");
    assert!(redacted.contains("token=[REDACTED]"));
    // Token differs between sessions (CSPRNG).
    let tb2 = start_test_bridge(test_config(), RfbPolicy::new(RemoteAccess::Control, false, 0, 0)).await;
    assert_ne!(token_of(tb2.session.url().expose()), token);
    // Wildcard origins are rejected.
    assert_eq!(
        BridgeConfig::new(vec!["*".into()]).unwrap_err().code(),
        "bridge_config_error"
    );
    assert_eq!(BridgeConfig::new(vec![]).unwrap_err().code(), "bridge_config_error");
    assert_eq!(
        BridgeConfig::new(vec!["http://tauri.localhost/path".into()]).unwrap_err().code(),
        "bridge_config_error"
    );
    assert_eq!(default_tauri_origins().len(), 3);
}

#[tokio::test]
async fn wrong_origin_host_token_and_path_are_rejected_without_consuming_token() {
    let mut tb = start_test_bridge(test_config(), RfbPolicy::new(RemoteAccess::Control, true, 0, 0)).await;
    let url = tb.session.url().expose().to_string();
    let port = tb.session.port();
    let token = token_of(&url);

    // Wrong Origin (foreign, suffix-confusion, missing).
    for origin in [Some("http://evil.example"), Some("http://tauri.localhost.evil.example"), Some("https://tauri.localhost:1"), None] {
        let err = connect_with(&url, origin, None).await.expect_err("bad origin must be rejected");
        assert!(err.contains("403"), "expected HTTP 403, got {err}");
    }
    // Wrong Host (localhost, different port, missing Host override).
    for host in [format!("localhost:{port}"), format!("127.0.0.1:{}", port.wrapping_add(1)), format!("127.0.0.1:{port}.evil")] {
        let err = connect_with(&url, Some(TEST_ORIGIN), Some(&host))
            .await
            .expect_err("bad host must be rejected");
        assert!(err.contains("403"), "expected HTTP 403 for host {host}, got {err}");
    }
    // Wrong token, padded token, extra query, wrong path.
    let bad_urls = [
        format!("ws://127.0.0.1:{port}/rfb?token={}", "A".repeat(43)),
        format!("ws://127.0.0.1:{port}/rfb?token={}=", &token[..42]),
        format!("ws://127.0.0.1:{port}/rfb?token={token}&extra=1"),
        format!("ws://127.0.0.1:{port}/rfb?token={token}&token={token}"),
        format!("ws://127.0.0.1:{port}/other?token={token}"),
        format!("ws://127.0.0.1:{port}/rfb"),
    ];
    for bad in &bad_urls {
        let err = connect_with(bad, Some(TEST_ORIGIN), None)
            .await
            .expect_err("bad URL must be rejected");
        assert!(err.contains("403"), "expected 403 for {bad}, got {err}");
    }
    assert!(!tb.session.was_admitted());
    // None of the rejected handshakes consumed the single-use token: the legitimate client
    // still connects and completes the RFB handshake.
    let mut ws = connect_valid(&url).await;
    let init = downstream_handshake(&mut ws).await;
    assert_eq!(init.width, FB_W);
    assert_eq!(init.height, FB_H);
    assert_eq!(init.name, "test-pc");
    assert!(tb.session.rejected_handshakes() >= 12);
    // Client disconnect closes the bridge and upstream cleanly.
    let _ = ws.close(None).await;
    drop(ws);
    assert!(tb.session.wait_finished_with_timeout(Duration::from_secs(3)).await);
    let _ = tokio::time::timeout(Duration::from_secs(3), tb.upstream.closed_rx.recv())
        .await
        .expect("upstream should close after client disconnect")
        .expect("closed signal");
    tb.upstream_task.await.unwrap();
}

#[tokio::test]
async fn token_expires_after_redemption_window() {
    let config = test_config().with_token_ttl(Duration::from_millis(60));
    let mut tb = start_test_bridge(config, RfbPolicy::new(RemoteAccess::Control, false, 0, 0)).await;
    let url = tb.session.url().expose().to_string();
    tokio::time::sleep(Duration::from_millis(120)).await;
    let err = connect_with(&url, Some(TEST_ORIGIN), None)
        .await
        .expect_err("expired token must be rejected");
    assert!(err.contains("403"), "expected 403, got {err}");
    assert!(!tb.session.was_admitted());
    // Expired token cannot be revived by another attempt.
    let err2 = connect_with(&url, Some(TEST_ORIGIN), None).await.unwrap_err();
    assert!(err2.contains("403"));
    // Closing the session tears down the listener.
    tb.session.close();
    assert!(tb.session.wait_finished_with_timeout(Duration::from_secs(3)).await);
    assert_eq!(tb.session.close_reason(), Some(CloseReason::SessionClosed));
    let _ = tokio::time::timeout(Duration::from_secs(3), tb.upstream.closed_rx.recv())
        .await
        .expect("upstream should close after session close")
        .expect("closed signal");
    tb.upstream_task.await.unwrap();
}

#[tokio::test]
async fn single_client_only_second_connection_refused() {
    let mut tb = start_test_bridge(test_config(), RfbPolicy::new(RemoteAccess::Control, true, 0, 0)).await;
    let url = tb.session.url().expose().to_string();
    let mut ws = connect_valid(&url).await;
    let _init = downstream_handshake(&mut ws).await;

    // A second client using the same URL (and even the same token) must be refused; the
    // listener is dropped immediately after the first admission.
    let second = connect_with(&url, Some(TEST_ORIGIN), None).await;
    match second {
        Ok(mut ws2) => {
            // If the OS accepted the TCP connection before the listener was dropped, the
            // protocol must still not admit a second WebSocket session.
            let res = tokio::time::timeout(Duration::from_secs(2), ws2.next()).await;
            let got_rfb = matches!(res, Ok(Some(Ok(Message::Binary(_)))));
            assert!(!got_rfb, "second client must never receive RFB data");
        }
        Err(_) => {}
    }
    // The first client is still functional: it can send a valid post-auth message that the
    // upstream receives.
    let msg = canonical_set_pixel_format_message().to_vec();
    ws.send(Message::Binary(msg.clone())).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(3), tb.upstream.received_rx.recv())
        .await
        .expect("timed out waiting for upstream bytes")
        .expect("upstream channel closed");
    assert_eq!(got, msg);
    drop(ws);
    assert!(tb.session.wait_finished_with_timeout(Duration::from_secs(3)).await);
    tb.upstream_task.await.unwrap();
}

#[tokio::test]
async fn full_relay_handshake_validate_forward_and_close_on_forbidden_message() {
    let mut tb = start_test_bridge(
        test_config(),
        RfbPolicy::new(RemoteAccess::Control, true, 0, 0),
    )
    .await;
    let url = tb.session.url().expose().to_string();
    let mut ws = connect_valid(&url).await;
    let init = downstream_handshake(&mut ws).await;
    assert_eq!(init.pixel_format, PixelFormat::CANONICAL);

    // 1. Canonical SetPixelFormat + allowlisted SetEncodings + first full FBUR in one frame.
    let pf = canonical_set_pixel_format_message().to_vec();
    let enc = build_set_encodings_message(&allowed_encoding_offer(false)).unwrap();
    let mut fbur = vec![3u8, 0];
    fbur.extend_from_slice(&0u16.to_be_bytes());
    fbur.extend_from_slice(&0u16.to_be_bytes());
    fbur.extend_from_slice(&FB_W.to_be_bytes());
    fbur.extend_from_slice(&FB_H.to_be_bytes());
    let mut combined = Vec::new();
    combined.extend_from_slice(&pf);
    combined.extend_from_slice(&enc);
    combined.extend_from_slice(&fbur);
    ws.send(Message::Binary(combined.clone())).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(3), tb.upstream.received_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, combined, "upstream must receive the exact validated bytes");

    // 2. Server鈫抍lient bytes are relayed unchanged (a colored 1x1 Raw rect pixel BGRX).
    let server_bytes = vec![
        0u8, 0, 0, // FramebufferUpdate, padding
        0, 1, // one rectangle
        0, 0, 0, 0, 0, 10, 0, 10, // x,y,w,h
        0, 0, 0, 0, // encoding Raw
        0x33, 0x22, 0x11, 0xff, // B,G,R,X (red at shift 16)
    ];
    // Fake upstream does not send by itself; emulate the VNC server by writing through the
    // test channel is not possible, so this test uses a second bridge variant below for
    // server鈫抍lient relay. Here we at least assert the connection is open and validated
    // input semantics: send KeyEvent + PointerEvent + ClientCutText (gated clipboard).
    let key = [4u8, 1, 0, 0, 0, 0, 0, 0x61];
    let ptr = [5u8, 1, 0x00, 0x10, 0x00, 0x20];
    let mut cut = vec![6u8, 0, 0, 0];
    cut.extend_from_slice(&5u32.to_be_bytes());
    cut.extend_from_slice(b"hello");
    let fence = [248u8, 0, 0, 0, 0, 0, 0, 1, 2, 9, 8];
    let mut more = Vec::new();
    more.extend_from_slice(&key);
    more.extend_from_slice(&ptr);
    more.extend_from_slice(&cut);
    more.extend_from_slice(&fence);
    ws.send(Message::Binary(more.clone())).await.unwrap();
    let got2 = tokio::time::timeout(Duration::from_secs(3), tb.upstream.received_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got2, more);
    let _ = server_bytes;

    // 3. Forbidden EnableContinuousUpdates closes the relay (WebSocket policy close) and
    //    tears down the upstream stream.
    let ecu = [150u8, 1, 0, 0, 0, 0, 0, 0, 0x03, 0x20, 0x04, 0x38];
    // It may arrive bundled with valid bytes; the bridge must close without forwarding the
    // forbidden message as a valid frame.
    ws.send(Message::Binary(ecu.to_vec())).await.unwrap();
    let code = drain_until_closed(&mut ws).await;
    assert_eq!(code, Some(1008), "policy violation close code expected");
    assert!(tb.session.wait_finished_with_timeout(Duration::from_secs(3)).await);
    assert_eq!(tb.session.close_reason(), Some(CloseReason::PolicyViolation));
    let _ = tokio::time::timeout(Duration::from_secs(3), tb.upstream.closed_rx.recv())
        .await
        .expect("upstream should be closed")
        .expect("closed signal");
    // The forbidden message must not have been forwarded upstream.
    let forwarded_forbidden = tb.upstream.received_rx.try_recv().is_ok();
    assert!(!forwarded_forbidden, "forbidden message leaked upstream");
    tb.upstream_task.await.unwrap();
}

#[tokio::test]
async fn non_canonical_pixel_format_and_view_only_input_close_bridge() {
    // (a) Non-canonical SetPixelFormat (upstream noVNC shifts 0/8/16) closes the relay.
    let mut tb = start_test_bridge(test_config(), RfbPolicy::new(RemoteAccess::Control, true, 0, 0)).await;
    let url = tb.session.url().expose().to_string();
    let mut ws = connect_valid(&url).await;
    let _ = downstream_handshake(&mut ws).await;
    let mut bad_pf = canonical_set_pixel_format_message();
    bad_pf[14] = 0; // red shift 0 instead of 16
    bad_pf[16] = 16; // blue shift 16 instead of 0
    ws.send(Message::Binary(bad_pf.to_vec())).await.unwrap();
    let code = drain_until_closed(&mut ws).await;
    assert_eq!(code, Some(1008));
    assert!(tb.session.wait_finished_with_timeout(Duration::from_secs(3)).await);
    assert_eq!(tb.session.close_reason(), Some(CloseReason::PolicyViolation));
    let _ = tokio::time::timeout(Duration::from_secs(3), tb.upstream.closed_rx.recv()).await.unwrap().unwrap();
    assert!(tb.upstream.received_rx.try_recv().is_err(), "bad pixel format leaked upstream");
    tb.upstream_task.await.unwrap();

    // (b) View-only grant: SetPixelFormat/FBUR allowed, KeyEvent closes and is not forwarded.
    let view_policy = RfbPolicy::new(RemoteAccess::View, false, 0, 0);
    let mut tb = start_test_bridge(test_config(), view_policy).await;
    let url = tb.session.url().expose().to_string();
    let mut ws = connect_valid(&url).await;
    let _ = downstream_handshake(&mut ws).await;
    // Valid view-only traffic reaches upstream.
    let pf = canonical_set_pixel_format_message().to_vec();
    ws.send(Message::Binary(pf.clone())).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(3), tb.upstream.received_rx.recv()).await.unwrap().unwrap();
    assert_eq!(got, pf);
    // KeyEvent is rejected and closes the relay without being forwarded.
    ws.send(Message::Binary(vec![4u8, 1, 0, 0, 0, 0, 0, 0x61])).await.unwrap();
    let code = drain_until_closed(&mut ws).await;
    assert_eq!(code, Some(1008));
    assert!(tb.session.wait_finished_with_timeout(Duration::from_secs(3)).await);
    assert_eq!(tb.session.close_reason(), Some(CloseReason::PolicyViolation));
    assert!(tb.upstream.received_rx.try_recv().is_err(), "view-only KeyEvent leaked upstream");
    let _ = tokio::time::timeout(Duration::from_secs(3), tb.upstream.closed_rx.recv()).await.unwrap().unwrap();
    tb.upstream_task.await.unwrap();
}

#[tokio::test]
async fn close_handle_cancels_active_session_and_upstream_immediately() {
    let mut tb = start_test_bridge(test_config(), RfbPolicy::new(RemoteAccess::Control, true, 0, 0)).await;
    let url = tb.session.url().expose().to_string();
    let mut ws = connect_valid(&url).await;
    let _ = downstream_handshake(&mut ws).await;
    // Policy change / lease expiry / session end: caller calls close().
    tb.session.close();
    let code = drain_until_closed(&mut ws).await;
    // Either an Away/GoingAway close (1001) or transport EOF is acceptable; no more RFB data.
    assert!(code.is_none() || code == Some(1001) || code == Some(1000), "unexpected close code {code:?}");
    assert!(tb.session.wait_finished_with_timeout(Duration::from_secs(3)).await);
    assert_eq!(tb.session.close_reason(), Some(CloseReason::SessionClosed));
    let _ = tokio::time::timeout(Duration::from_secs(3), tb.upstream.closed_rx.recv())
        .await
        .expect("upstream should close on session close")
        .expect("closed signal");
    tb.upstream_task.await.unwrap();
}

#[tokio::test]
async fn server_bytes_are_relayed_to_client_and_colour_pixel_is_preserved() {
    // Custom fake upstream that sends a colored first frame after the first FBUR.
    let credential = derive_credential(TEST_PASSWORD, TEST_TARGET).unwrap();
    let server_credential = credential.clone();
    let (client_side, mut server_side) = tokio::io::duplex(256 * 1024);
    let server_task = tokio::spawn(async move {
        let credential = server_credential;
        server_side.write_all(RFB_VERSION_38).await.unwrap();
        let mut ver = [0u8; 12];
        server_side.read_exact(&mut ver).await.unwrap();
        server_side.write_all(&[1, 2]).await.unwrap(); // count=1, VncAuth
        let mut chosen = [0u8; 1];
        server_side.read_exact(&mut chosen).await.unwrap();
        assert_eq!(chosen[0], 2);
        let challenge = [0x77u8; 16];
        server_side.write_all(&challenge).await.unwrap();
        let mut response = [0u8; 16];
        server_side.read_exact(&mut response).await.unwrap();
        assert_eq!(&response[..], &vnc_auth_response(&credential, &challenge)[..]);
        server_side.write_all(&0u32.to_be_bytes()).await.unwrap();
        let mut shared = [0u8; 1];
        server_side.read_exact(&mut shared).await.unwrap();
        assert_eq!(shared[0], 0);
        server_side.write_all(&encode_server_init(&server_init())).await.unwrap();
        // Wait for SetPixelFormat + SetEncodings + FBUR (20 + 32 + 10 = 62 bytes).
        let mut req = vec![0u8; 62];
        server_side.read_exact(&mut req).await.unwrap();
        // FramebufferUpdate with a colored 1x1 Raw rectangle: blue 0x11, green 0x22,
        // red 0x33, pad 0xff (little-endian 32bpp, shifts R=16 G=8 B=0 => bytes B,G,R,X).
        let fbu: Vec<u8> = vec![
            0, 0, 0, 1, // message-type 0, padding, 1 rectangle
            0, 0, 0, 0, 0, 10, 0, 10, // x,y,w,h
            0, 0, 0, 0, // Raw encoding
            0x11, 0x22, 0x33, 0xff, // B,G,R,X
        ];
        server_side.write_all(&fbu).await.unwrap();
        // Wait until the client/bridge closes the stream.
        let mut sink = [0u8; 1];
        let _ = server_side.read(&mut sink).await;
    });
    let auth = negotiate_upstream_rfb(client_side, &credential).await.unwrap();
    let mut session = start_bridge(
        test_config(),
        auth,
        RfbPolicy::new(RemoteAccess::Control, true, 0, 0),
    )
    .await
    .unwrap();
    let url = session.url().expose().to_string();
    let mut ws = connect_valid(&url).await;
    let _ = downstream_handshake(&mut ws).await;
    let mut req = canonical_set_pixel_format_message().to_vec();
    req.extend_from_slice(&build_set_encodings_message(&allowed_encoding_offer(false)).unwrap());
    req.extend_from_slice(&[3u8, 0, 0, 0, 0, 0, 0x02, 0x80, 0x01, 0xE0]);
    assert_eq!(req.len(), 62);
    ws.send(Message::Binary(req)).await.unwrap();
    // Client receives the exact server bytes.
    let mut got = Vec::new();
    while got.len() < 20 {
        let msg = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let Message::Binary(b) = msg {
            got.extend_from_slice(&b);
        }
    }
    let expected: Vec<u8> = vec![
        0, 0, 0, 1, // FramebufferUpdate, 1 rectangle
        0, 0, 0, 0, 0, 10, 0, 10, // x,y,w,h
        0, 0, 0, 0, // Raw encoding
        0x11, 0x22, 0x33, 0xff, // B,G,R,X
    ];
    assert_eq!(&got[..20], &expected[..20]);
    // Pixel interpretation with the canonical format: red at shift 16 = 0x33, green 0x22, blue 0x11.
    let pixel = u32::from_le_bytes([got[16], got[17], got[18], got[19]]);
    let pf = PixelFormat::CANONICAL;
    let red = (pixel >> pf.red_shift) & pf.red_max as u32;
    let green = (pixel >> pf.green_shift) & pf.green_max as u32;
    let blue = (pixel >> pf.blue_shift) & pf.blue_max as u32;
    assert_eq!((red, green, blue), (0x33, 0x22, 0x11));
    drop(ws);
    session.close();
    assert!(session.wait_finished_with_timeout(Duration::from_secs(3)).await);
    let _ = tokio::time::timeout(Duration::from_secs(3), server_task).await.unwrap().unwrap();
}

