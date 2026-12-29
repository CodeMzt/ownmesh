//! End-to-end remote desktop flow: verified inventory -> in-process SSH (russh) to a fake
//! host agent -> Rust-terminated VncAuth -> loopback WebSocket RFB bridge -> raw WS client
//! acting as the bundled patched noVNC. Also covers view-only enforcement, wrong
//! credentials, host-key pinning, cadence, session cleanup and policy-change closure.

mod common;
#[path = "common/go_loopback.rs"]
mod go_loopback;

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use common::*;
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use ownmesh_desktop_lib::core::TestHarness;
use ownmesh_desktop_lib::remote::{CredentialContext, CredentialProvider, VaultCredentialProvider};
use ownmesh_desktop_lib::vault::{vnc_credential_vault_key, MemoryVault, SecretVault};
use ownmesh_rfb::credential::derive_credential;
use ownmesh_rfb::protocol::{
    allowed_encoding_offer, build_set_encodings_message, canonical_set_pixel_format_message,
    RFB_VERSION_38,
};
use ownmesh_ssh::signer::SoftwareP256Signer;
use ownmesh_ssh::DeviceSigner;

const TAURI_ORIGIN: &str = "http://tauri.localhost";

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn ws_connect(url: &str, origin: Option<&str>) -> Result<Ws, String> {
    let mut req = url.into_client_request().map_err(|e| e.to_string())?;
    match origin {
        Some(o) => {
            req.headers_mut().insert("Origin", HeaderValue::from_str(o).unwrap());
        }
        None => {
            req.headers_mut().remove("Origin");
        }
    }
    tokio_tungstenite::connect_async(req)
        .await
        .map(|(ws, _)| ws)
        .map_err(|e| e.to_string())
}

struct WsRfb {
    ws: Ws,
    buf: Vec<u8>,
}

impl WsRfb {
    fn new(ws: Ws) -> Self {
        WsRfb { ws, buf: Vec::new() }
    }

    async fn read_exact(&mut self, n: usize) -> Result<Vec<u8>, String> {
        while self.buf.len() < n {
            match tokio::time::timeout(Duration::from_secs(4), self.ws.next()).await {
                Ok(Some(Ok(Message::Binary(data)))) => self.buf.extend_from_slice(&data),
                Ok(Some(Ok(Message::Close(frame)))) => {
                    return Err(format!("websocket closed: {frame:?}"))
                }
                Ok(Some(Ok(Message::Ping(_)))) | Ok(Some(Ok(Message::Pong(_)))) => continue,
                Ok(Some(Ok(other))) => return Err(format!("unexpected ws message: {other:?}")),
                Ok(Some(Err(e))) => return Err(format!("ws error: {e}")),
                Ok(None) => return Err("websocket ended".into()),
                Err(_) => return Err("timed out reading from websocket".into()),
            }
        }
        Ok(self.buf.drain(..n).collect())
    }

    async fn send(&mut self, data: &[u8]) -> Result<(), String> {
        self.ws
            .send(Message::Binary(data.to_vec()))
            .await
            .map_err(|e| e.to_string())
    }

    /// Returns true when the server closed the WebSocket (close frame, EOF or reset).
    async fn expect_closed(&mut self) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            match tokio::time::timeout(remaining, self.ws.next()).await {
                Ok(Some(Ok(Message::Close(_)))) | Ok(None) => return true,
                Ok(Some(Ok(Message::Binary(data)))) => {
                    self.buf.extend_from_slice(&data);
                    if self.buf.len() > 1_000_000 {
                        return false;
                    }
                }
                Ok(Some(Ok(_))) => continue,
                Ok(Some(Err(_))) => return true,
                Err(_) => return false,
            }
        }
    }
}

async fn ws_rfb_handshake(ws: Ws) -> WsRfb {
    let mut reader = WsRfb::new(ws);
    // Downstream version.
    let version = reader.read_exact(12).await.unwrap();
    assert_eq!(&version[..], RFB_VERSION_38);
    reader.send(RFB_VERSION_38).await.unwrap();
    // Security types: only None (1) is offered by the bridge after Rust terminated VncAuth.
    let sec = reader.read_exact(2).await.unwrap();
    assert_eq!(sec, vec![1, 1]);
    reader.send(&[1]).await.unwrap();
    let result = reader.read_exact(4).await.unwrap();
    assert_eq!(u32::from_be_bytes(result.try_into().unwrap()), 0);
    // ClientInit shared=0.
    reader.send(&[0]).await.unwrap();
    // ServerInit: 24-byte fixed prefix + name.
    let prefix = reader.read_exact(24).await.unwrap();
    let width = u16::from_be_bytes([prefix[0], prefix[1]]);
    let height = u16::from_be_bytes([prefix[2], prefix[3]]);
    let name_len = u32::from_be_bytes([prefix[20], prefix[21], prefix[22], prefix[23]]) as usize;
    let name = reader.read_exact(name_len).await.unwrap();
    assert_eq!((width, height), (640, 480));
    assert_eq!(String::from_utf8(name).unwrap(), "fake-vnc");
    reader
}

fn rfb_received_len(shared: &AgentShared) -> usize {
    shared.rfb_received.lock().unwrap().len()
}

async fn wait_for_new_bytes(shared: &AgentShared, baseline: usize, expected: &[u8]) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    loop {
        {
            let received = shared.rfb_received.lock().unwrap();
            if received.len() >= baseline + expected.len()
                && received[baseline..].windows(expected.len()).any(|w| w == expected)
            {
                return;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "fake host agent did not receive new expected RFB bytes after offset {baseline}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn fbe_request(incremental: bool) -> Vec<u8> {
    vec![
        3,
        u8::from(incremental),
        0,
        0,
        0,
        0,
        0x02,
        0x80,
        0x01,
        0xE0,
    ]
}

fn key_event(keysym: u32) -> Vec<u8> {
    let mut v = vec![4, 1, 0, 0];
    v.extend_from_slice(&keysym.to_be_bytes());
    v
}

struct Fixture {
    _dir: tempfile::TempDir,
    _admin: TestServer,
    _portal: TestServer,
    _internal: TestServer,
    agent: RunningAgent,
    base_spec: InventorySpec,
}

async fn fixture(passphrase: &str) -> (TestHarness, Fixture) {
    let dir = tempfile::tempdir().unwrap();
    let admin = TestServer::start(|_| TestResponse::empty(404)).await;
    let portal = TestServer::start(|_| TestResponse::empty(404)).await;
    let internal = TestServer::start(|_| TestResponse::empty(404)).await;
    let bundle = build_bundle(
        &admin.origin,
        &portal.origin,
        &internal.origin,
        DEVICE_ID,
        DEVICE_NAME,
        "target",
    );
    // Fake host agent expects the derived credential for the target and accepts our signer.
    let agent_credential = derive_credential(TEST_PASSPHRASE, TARGET_ID).unwrap();
    let signer = SoftwareP256Signer::from_seed(SIGNER_SEED).unwrap();
    let agent = RunningAgent::start(agent_credential, &signer).await;
    let harness = TestHarness::new(
        dir.path().to_path_buf(),
        now_s(),
        SIGNER_SEED,
        passphrase,
        true,
        Some(agent.port),
    );
    harness
        .core
        .bundle_apply_trust(&bundle, true, None, false)
        .await
        .unwrap();
    let base_spec = InventorySpec::base(&agent.host_key_fingerprint);
    (harness, Fixture { _dir: dir, _admin: admin, _portal: portal, _internal: internal, agent, base_spec })
}

#[tokio::test]
async fn remote_control_session_full_flow_and_policy_closure() {
    let (harness, fx) = fixture(TEST_PASSPHRASE).await;
    let core = &harness.core;
    let view = core.inventory_verify(&fx.base_spec.envelope()).await.unwrap();
    assert!(view.verified);

    // --- remote.connect: pinned host key + publickey auth + allowlisted subsystem ---
    let conn = core.remote_connect(TARGET_ID, "control").await.unwrap();
    assert_eq!(conn.mode, "control");
    assert_eq!(conn.effective_mode, "control");
    assert!(conn.control_allowed);
    assert!(conn.clipboard_allowed);
    assert!(conn.host_key_verified);
    assert_eq!(conn.certificate_revision, 1);
    assert_eq!(conn.certificate_id.len(), 32);
    assert_eq!(conn.policy.remote, "control");
    assert_eq!(conn.policy.files, "read");
    assert!(conn.policy.clipboard);
    assert_eq!(conn.transport, "russh/ownmesh-rfb/127.0.0.1");
    let session_id = conn.session_id.clone();
    assert_eq!(fx.agent.shared.auth_users.lock().unwrap().as_slice(), ["dev_home_pc".to_string()]);
    assert_eq!(
        fx.agent.shared.requests.lock().unwrap().as_slice(),
        [("subsystem".to_string(), "ownmesh-rfb".to_string())]
    );
    assert_eq!(fx.agent.shared.shell_requests.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(fx.agent.shared.pty_requests.load(std::sync::atomic::Ordering::SeqCst), 0);

    // Only one active session.
    let err = core.remote_connect(TARGET_ID, "view").await.unwrap_err();
    assert_eq!(err.code, "SESSION_ACTIVE");

    // --- remote.start_rfb: ephemeral loopback URL + single-use token ---
    let started = core.remote_start_rfb(&session_id).await.unwrap();
    assert!(started.ws_url.starts_with("ws://127.0.0.1:"));
    assert!(started.ws_url.contains("/rfb?token="));
    assert!(started.ws_url.starts_with(&format!("ws://127.0.0.1:{}/rfb?token=", started.port)));
    let token = started.ws_url.split("token=").nth(1).unwrap().to_string();
    assert_eq!(token.len(), 43);
    assert_eq!(started.token_ttl_seconds, 30);
    assert!(started.single_use);
    assert!(!started.continuous_updates);
    assert!(!format!("{started:?}").contains(&token), "Debug must redact the bridge token");
    assert!(!ownmesh_desktop_lib::logging::redact_text(&started.ws_url).contains(&token));

    // Starting twice is rejected.
    let err = core.remote_start_rfb(&session_id).await.unwrap_err();
    assert_eq!(err.code, "BRIDGE_ALREADY_STARTED");

    // Strict Origin: wrong and missing origins are rejected without consuming the token.
    assert!(ws_connect(&started.ws_url, Some("https://evil.example")).await.is_err());
    assert!(ws_connect(&started.ws_url, None).await.is_err());
    assert!(ws_connect(&started.ws_url, Some("http://tauri.localhost.evil.example")).await.is_err());

    // Correct Tauri origin + single-use token: downstream None-security RFB handshake.
    let ws = ws_connect(&started.ws_url, Some(TAURI_ORIGIN)).await.unwrap();
    assert!(fx.agent.shared.rfb_handshake_done.load(std::sync::atomic::Ordering::SeqCst));
    let mut reader = ws_rfb_handshake(ws).await;

    // Second client is refused (listener dropped after admission; token single-use).
    assert!(
        ws_connect(&started.ws_url, Some(TAURI_ORIGIN)).await.is_err(),
        "a second client must never be admitted"
    );

    // Canonical SetPixelFormat + allowlisted SetEncodings + incremental update request are
    // forwarded to the upstream RFB server unchanged.
    let spf = canonical_set_pixel_format_message();
    let enc = build_set_encodings_message(&allowed_encoding_offer(false)).unwrap();
    let fbe = fbe_request(false);
    let baseline = rfb_received_len(&fx.agent.shared);
    reader.send(&spf).await.unwrap();
    reader.send(&enc).await.unwrap();
    reader.send(&fbe).await.unwrap();
    let mut expected = Vec::new();
    expected.extend_from_slice(&spf);
    expected.extend_from_slice(&enc);
    expected.extend_from_slice(&fbe);
    wait_for_new_bytes(&fx.agent.shared, baseline, &expected).await;
    // Exact wire bytes: canonical pixel format shifts 16/8/0 are already asserted by the core
    // crate; here we assert the bridge forwarded the message without rewriting it.
    {
        let received = fx.agent.shared.rfb_received.lock().unwrap();
        let pos = received.windows(spf.len()).position(|w| w == spf.as_slice()).unwrap();
        assert_eq!(&received[pos..pos + 20], &spf[..]);
    }

    // Control session: KeyEvent is forwarded.
    let key = key_event(0x41);
    let baseline = rfb_received_len(&fx.agent.shared);
    reader.send(&key).await.unwrap();
    wait_for_new_bytes(&fx.agent.shared, baseline, &key).await;

    // --- remote.quality: requested cadence metadata only; no Continuous Updates ---
    let q = core.remote_quality(&session_id, "smooth").unwrap();
    assert_eq!(q.requested_updates_per_s, 60);
    assert_eq!(q.preset, "smooth");
    assert!(!q.continuous_updates);
    assert!((q.interval_ms - (1000.0 / 60.0)).abs() < 0.01);
    let q = core.remote_quality(&session_id, "low").unwrap();
    assert_eq!(q.requested_updates_per_s, 15);
    let q = core.remote_quality(&session_id, "balanced").unwrap();
    assert_eq!(q.requested_updates_per_s, 30);
    assert_eq!(core.remote_quality(&session_id, "auto").unwrap_err().code, "INVALID_INPUT");
    assert_eq!(core.remote_quality(&session_id, "ultra").unwrap_err().code, "INVALID_INPUT");
    assert_eq!(core.remote_quality("sess_missing", "low").unwrap_err().code, "SESSION_NOT_FOUND");

    // Session summary never exposes the ws URL/token.
    let state = core.session_state();
    assert_eq!(state.remote_sessions.len(), 1);
    let summary = &state.remote_sessions[0];
    assert_eq!(summary.session_id, session_id);
    assert_eq!(summary.target_id, TARGET_ID);
    assert_eq!(summary.effective_mode, "control");
    assert_eq!(summary.quality, "balanced");
    assert!(summary.bridge_running);
    assert_eq!(summary.bridge_port, Some(started.port));
    assert!(!serde_json::to_string(&state).unwrap().contains(&token));

    // --- unrelated inventory refresh (expiry-only, new sequence) keeps the session ---
    let mut refresh = fx.base_spec.clone();
    refresh.sequence = 2;
    refresh.issued_at = now_s();
    refresh.expires = now_s() + 86_400;
    let refreshed = core.inventory_verify(&refresh.envelope()).await.unwrap();
    assert_eq!(refreshed.revision, 1);
    assert_eq!(refreshed.sequence, 2);
    assert!(refreshed.sessions_ended.is_empty());
    assert_eq!(core.session_state().remote_sessions.len(), 1);
    assert_eq!(core.session_state().remote_sessions[0].session_id, session_id);
    // Bridge still relays after the unrelated refresh.
    let fbe2 = fbe_request(true);
    let baseline = rfb_received_len(&fx.agent.shared);
    reader.send(&fbe2).await.unwrap();
    wait_for_new_bytes(&fx.agent.shared, baseline, &fbe2).await;

    // --- another target's revocation keeps this session and relays new bytes ---
    // Use the same non-incremental FBE bytes as the initial request; the baseline
    // check ensures this is new traffic, not a hit in the earlier receive buffer.
    let mut other_revoked = fx.base_spec.clone();
    other_revoked.revision = 2;
    other_revoked.sequence = 3;
    other_revoked.issued_at = now_s();
    other_revoked.expires = now_s() + 86_400;
    other_revoked.revoked = vec!["dev_other".into()];
    let other_view = core.inventory_verify(&other_revoked.envelope()).await.unwrap();
    assert!(other_view.verified);
    assert_eq!(other_view.revoked_targets, vec!["dev_other".to_string()]);
    assert!(other_view.targets.iter().any(|t| t.target_id == TARGET_ID));
    assert!(other_view.sessions_ended.is_empty());
    assert_eq!(core.session_state().remote_sessions.len(), 1);
    assert_eq!(core.session_state().remote_sessions[0].session_id, session_id);
    let full_repaint = fbe_request(false);
    let baseline = rfb_received_len(&fx.agent.shared);
    reader.send(&full_repaint).await.unwrap();
    wait_for_new_bytes(&fx.agent.shared, baseline, &full_repaint).await;

    // --- wrong-subject inventory is rejected and must not disconnect the active session ---
    let mut wrong_subject = fx.base_spec.clone();
    wrong_subject.subject = "dev_other".into();
    wrong_subject.revision = 3;
    wrong_subject.sequence = 4;
    wrong_subject.issued_at = now_s();
    wrong_subject.expires = now_s() + 86_400;
    let err = core.inventory_verify(&wrong_subject.envelope()).await.unwrap_err();
    assert_eq!(err.code, "TRUST_ANCHOR_MISMATCH");
    let details = err.details.as_ref().unwrap();
    assert_eq!(details["reason"], "inventory_subject_mismatch");
    assert_eq!(details.as_object().unwrap().len(), 1);
    assert_eq!(core.session_state().remote_sessions.len(), 1);
    assert_eq!(core.session_state().remote_sessions[0].session_id, session_id);
    let baseline = rfb_received_len(&fx.agent.shared);
    reader.send(&full_repaint).await.unwrap();
    wait_for_new_bytes(&fx.agent.shared, baseline, &full_repaint).await;

    // --- relevant change (grant downgraded to view, clipboard removed) ends the session ---
    let mut changed = fx.base_spec.clone();
    changed.revision = 3;
    changed.sequence = 4;
    changed.issued_at = now_s();
    changed.expires = now_s() + 86_400;
    changed.grant_remote = "view".into();
    changed.grant_clipboard = false;
    let changed_view = core.inventory_verify(&changed.envelope()).await.unwrap();
    assert_eq!(changed_view.sessions_ended.len(), 1);
    assert_eq!(changed_view.sessions_ended[0].session_id, session_id);
    assert_eq!(changed_view.sessions_ended[0].reason, "policy_changed");
    assert!(core.session_state().remote_sessions.is_empty());
    assert!(reader.expect_closed().await, "bridge must close immediately on policy change");

    // Disconnecting the already-ended session reports SESSION_NOT_FOUND.
    let err = core.remote_disconnect(&session_id).await.unwrap_err();
    assert_eq!(err.code, "SESSION_NOT_FOUND");
}

#[tokio::test]
async fn remote_own_target_revocation_closes_existing_channel() {
    let (harness, fx) = fixture(TEST_PASSPHRASE).await;
    let core = &harness.core;
    let mut spec = fx.base_spec.clone();
    spec.grant_remote = "control".into();
    core.inventory_verify(&spec.envelope()).await.unwrap();

    let conn = core.remote_connect(TARGET_ID, "control").await.unwrap();
    let session_id = conn.session_id.clone();
    let started = core.remote_start_rfb(&session_id).await.unwrap();
    let ws = ws_connect(&started.ws_url, Some(TAURI_ORIGIN)).await.unwrap();
    let mut reader = ws_rfb_handshake(ws).await;
    let fbe = fbe_request(false);
    let baseline = rfb_received_len(&fx.agent.shared);
    reader.send(&fbe).await.unwrap();
    wait_for_new_bytes(&fx.agent.shared, baseline, &fbe).await;

    let mut revoked = fx.base_spec.clone();
    revoked.revision = 2;
    revoked.sequence = 2;
    revoked.issued_at = now_s();
    revoked.expires = now_s() + 86_400;
    revoked.revoked = vec![TARGET_ID.to_string()];
    let view = core.inventory_verify(&revoked.envelope()).await.unwrap();
    assert!(view.verified);
    assert!(view.targets.is_empty());
    assert_eq!(view.revoked_targets, vec![TARGET_ID.to_string()]);
    assert_eq!(view.sessions_ended.len(), 1);
    assert_eq!(view.sessions_ended[0].session_id, session_id);
    assert_eq!(view.sessions_ended[0].reason, "grant_removed");
    assert!(core.session_state().remote_sessions.is_empty());
    assert!(reader.expect_closed().await, "own-target revocation must close the bridge");
}

#[tokio::test]
async fn remote_distinguishes_lost_transport_from_channel_eof() {
    let (harness, fx) = fixture(TEST_PASSPHRASE).await;
    let core = &harness.core;
    core.inventory_verify(&fx.base_spec.envelope()).await.unwrap();
    for drop in [DropOnData::Channel, DropOnData::Connection] {
        let sid = core.remote_connect(TARGET_ID, "view").await.unwrap().session_id;
        let started = core.remote_start_rfb(&sid).await.unwrap();
        let ws = ws_connect(&started.ws_url, Some(TAURI_ORIGIN)).await.unwrap();
        let mut reader = ws_rfb_handshake(ws).await;
        *fx.agent.shared.drop_on_data.lock().unwrap() = Some(drop);
        reader.send(&canonical_set_pixel_format_message()).await.unwrap();
        assert!(reader.expect_closed().await);
        let out = core.remote_disconnect(&sid).await.unwrap();
        assert_eq!(out.transport_lost, matches!(drop, DropOnData::Connection));
    }
}

#[tokio::test]
async fn remote_view_session_never_allows_input_and_disconnect_cleans_up() {
    let (harness, fx) = fixture(TEST_PASSPHRASE).await;
    let core = &harness.core;
    let mut spec = fx.base_spec.clone();
    spec.grant_remote = "control".into();
    core.inventory_verify(&spec.envelope()).await.unwrap();

    // Request a view-only session even though the grant allows control.
    let conn = core.remote_connect(TARGET_ID, "view").await.unwrap();
    assert_eq!(conn.mode, "view");
    assert_eq!(conn.effective_mode, "view");
    assert!(!conn.control_allowed);
    assert!(!conn.clipboard_allowed);
    let session_id = conn.session_id.clone();

    let started = core.remote_start_rfb(&session_id).await.unwrap();
    let ws = ws_connect(&started.ws_url, Some(TAURI_ORIGIN)).await.unwrap();
    let mut reader = ws_rfb_handshake(ws).await;

    // Allowed: canonical SetPixelFormat and update requests.
    let spf = canonical_set_pixel_format_message();
    let baseline = rfb_received_len(&fx.agent.shared);
    reader.send(&spf).await.unwrap();
    wait_for_new_bytes(&fx.agent.shared, baseline, &spf).await;

    // Forbidden on a view-only session: KeyEvent closes the bridge.
    let key = key_event(0x42);
    let _ = reader.send(&key).await;
    assert!(reader.expect_closed().await, "view-only session must close on KeyEvent");
    let received = fx.agent.shared.rfb_received.lock().unwrap();
    assert!(
        !received.windows(key.len()).any(|w| w == key.as_slice()),
        "input must never reach the upstream server on a view-only session"
    );
    drop(received);

    // Explicit disconnect closes the bridge and the SSH connection.
    let out = core.remote_disconnect(&session_id).await.unwrap();
    assert!(out.disconnected);
    assert!(out.bridge_closed);
    assert!(!out.transport_lost, "a policy violation must stay disconnected");
    assert!(core.session_state().remote_sessions.is_empty());
    assert_eq!(core.remote_disconnect(&session_id).await.unwrap_err().code, "SESSION_NOT_FOUND");
}

#[tokio::test]
async fn remote_connect_survives_cached_poll_and_timely_renewal_during_ssh() {
    let (harness, mut fx) = fixture(TEST_PASSPHRASE).await;
    let core = &harness.core;
    let spec = &mut fx.base_spec;
    spec.expires = now_s() + 60;
    let cached = spec.envelope();
    core.inventory_verify(&cached).await.unwrap();
    let connecting = core.remote_connect(TARGET_ID, "view");
    tokio::pin!(connecting);
    tokio::select! {
        biased;
        _ = &mut connecting => panic!("SSH completed before refresh"),
        _ = std::future::ready(()) => {}
    }
    core.inventory_verify(&cached).await.unwrap();
    spec.sequence += 1;
    spec.issued_at = now_s();
    spec.expires = now_s() + 900;
    core.inventory_verify(&spec.envelope()).await.unwrap();
    harness.clock.advance(61);
    let conn = connecting.await.unwrap();
    assert_eq!(conn.effective_mode, "view");
    assert!(!conn.control_allowed && !conn.clipboard_allowed);
    core.remote_disconnect(&conn.session_id).await.unwrap();
}

#[tokio::test]
async fn remote_connect_rejects_late_renewal_and_revocation_during_ssh() {
    let (harness, mut fx) = fixture(TEST_PASSPHRASE).await;
    let core = &harness.core;
    let spec = &mut fx.base_spec;
    spec.expires = now_s() + 60;
    core.inventory_verify(&spec.envelope()).await.unwrap();
    for revoke in [false, true] {
        let connecting = core.remote_connect(TARGET_ID, "control");
        tokio::pin!(connecting);
        tokio::select! {
            biased;
            _ = &mut connecting => panic!("SSH completed before authorization changed"),
            _ = std::future::ready(()) => {}
        }
        if revoke {
            spec.revision += 1;
            spec.revoked.push(TARGET_ID.to_string());
        } else {
            // A later renewal of the same revision cannot bridge a gap in authorization.
            harness.clock.advance(61);
        }
        spec.sequence += 1;
        spec.issued_at = core.now();
        spec.expires = core.now() + 900;
        core.inventory_verify(&spec.envelope()).await.unwrap();
        assert_eq!(connecting.await.unwrap_err().code, "GRANT_DENIED");
        assert!(core.session_state().remote_sessions.is_empty());
    }
}

#[tokio::test]
async fn logout_during_ssh_authentication_does_not_publish_a_session() {
    let (harness, fx) = fixture(TEST_PASSPHRASE).await;
    let core = &harness.core;
    core.inventory_verify(&fx.base_spec.envelope()).await.unwrap();
    let connecting = core.remote_connect(TARGET_ID, "view");
    tokio::pin!(connecting);
    // Poll once so that the initial authorization has passed but SSH is pending.
    tokio::select! {
        biased;
        _ = &mut connecting => panic!("SSH completed before it could be cancelled"),
        _ = std::future::ready(()) => {}
    }
    core.auth_logout().await.unwrap();
    assert!(connecting.await.is_err());
    assert!(core.session_state().remote_sessions.is_empty());
    assert_eq!(core.remote_prepare(TARGET_ID, "view").unwrap_err().code, "INVENTORY_REQUIRED");
    assert!(core.inventory_verify_for_session(&fx.base_spec.envelope()).await.is_err());
}

#[tokio::test]
async fn verified_renewal_keeps_existing_remote_alive_until_the_replacement_expires() {
    let (harness, mut fx) = fixture(TEST_PASSPHRASE).await;
    let core = &harness.core;
    let spec = &mut fx.base_spec;
    spec.expires = now_s() + 2;
    core.inventory_verify(&spec.envelope()).await.unwrap();
    let session = core.remote_connect(TARGET_ID, "view").await.unwrap();
    spec.sequence += 1;
    spec.issued_at = now_s();
    spec.expires = now_s() + 60;
    core.inventory_verify(&spec.envelope()).await.unwrap();
    harness.clock.advance(2);
    tokio::time::sleep(Duration::from_millis(2200)).await;
    assert_eq!(core.session_state().remote_sessions[0].session_id, session.session_id);

    // A shorter, newer authorization takes effect even if the renderer stops
    // polling. Replaying it cannot extend its monotonic deadline.
    spec.sequence += 1;
    spec.issued_at = now_s() + 2;
    spec.expires = now_s() + 3;
    core.inventory_verify(&spec.envelope()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;
    core.inventory_verify(&spec.envelope()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(650)).await;
    assert!(core.session_state().remote_sessions.is_empty());
    assert_eq!(core.remote_prepare(TARGET_ID, "view").unwrap_err().code, "INVENTORY_EXPIRED");
}

#[tokio::test]
async fn native_expiry_closes_an_open_bridge_even_without_a_renderer_timer() {
    let (harness, mut fx) = fixture(TEST_PASSPHRASE).await;
    let core = &harness.core;
    fx.base_spec.expires = now_s() + 2;
    core.inventory_verify(&fx.base_spec.envelope()).await.unwrap();
    let session = core.remote_connect(TARGET_ID, "view").await.unwrap();
    let bridge = core.remote_start_rfb(&session.session_id).await.unwrap();
    let ws = ws_connect(&bridge.ws_url, Some(TAURI_ORIGIN)).await.unwrap();
    let mut reader = ws_rfb_handshake(ws).await;
    harness.clock.advance(2);
    assert!(core.remote_prepare(TARGET_ID, "view").is_err());
    assert!(reader.expect_closed().await);
    assert!(core.session_state().remote_sessions.is_empty());
}

#[tokio::test]
async fn remote_wrong_credential_is_auth_rejected_and_never_starts_bridge() {
    let (harness, fx) = fixture("wrong-passphrase-123").await;
    let core = &harness.core;
    core.inventory_verify(&fx.base_spec.envelope()).await.unwrap();
    let conn = core.remote_connect(TARGET_ID, "control").await.unwrap();
    let err = core.remote_start_rfb(&conn.session_id).await.unwrap_err();
    assert_eq!(err.code, "AUTH_REJECTED");
    assert_eq!(err.details.as_ref().unwrap()["reason"], "auth_rejected");
    // A failed handshake consumes the channel. Retry must work without a cleanup IPC.
    assert!(core.session_state().remote_sessions.is_empty());
    let retry = core.remote_connect(TARGET_ID, "control").await.unwrap();
    core.remote_disconnect(&retry.session_id).await.unwrap();
}

#[tokio::test]
async fn remote_connect_rejects_host_key_mismatch_before_authentication() {
    let (harness, fx) = fixture(TEST_PASSPHRASE).await;
    let core = &harness.core;
    let wrong_fp = format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD.encode([9u8; 32])
    );
    let mut spec = fx.base_spec.clone();
    spec.host_fingerprint = wrong_fp;
    spec.cert_revision = 2;
    spec.revision = 2;
    spec.sequence = 2;
    core.inventory_verify(&spec.envelope()).await.unwrap();
    let attempts_before = fx.agent.shared.auth_attempts.load(std::sync::atomic::Ordering::SeqCst);
    let err = core.remote_connect(TARGET_ID, "control").await.unwrap_err();
    assert_eq!(err.code, "HOST_KEY_MISMATCH");
    assert_eq!(
        fx.agent.shared.auth_attempts.load(std::sync::atomic::Ordering::SeqCst),
        attempts_before,
        "publickey authentication must not be attempted after host key mismatch"
    );
    assert!(core.session_state().remote_sessions.is_empty());
}

#[tokio::test]
async fn remote_prepare_and_vault_credential_provider_behaviour() {
    // Vault-backed credential provider: fails closed without a stored credential, derives
    // from the stored binding otherwise, and never exposes the credential in Debug.
    let vault = Arc::new(MemoryVault::new());
    let provider = VaultCredentialProvider::new(vault.clone());
    let ctx = CredentialContext {
        target_id: TARGET_ID,
        host_key_fingerprint: "SHA256:esqOr1izuomIuejyf9GUEWNgWTw1ZaxCHkV6uq39rIU=",
        signer_public_b64url: "test-signer-public",
    };
    let err = provider.credential_for(&ctx).err().unwrap();
    assert_eq!(err.code, "CREDENTIAL_REQUIRED");
    let key = vnc_credential_vault_key(
        TARGET_ID,
        "SHA256:esqOr1izuomIuejyf9GUEWNgWTw1ZaxCHkV6uq39rIU=",
        "test-signer-public",
    );
    vault.set(&key, "Ab3!xyZ?").unwrap();
    let cred = provider.credential_for(&ctx).ok().unwrap();
    assert_eq!(format!("{cred:?}"), "Credential([REDACTED])");
    let direct = derive_credential("Ab3!xyZ?", TARGET_ID).unwrap();
    assert_eq!(cred.as_bytes(), direct.as_bytes());

    // Inventory expiry blocks remote connection planning.
    let (harness, fx) = fixture(TEST_PASSPHRASE).await;
    let core = &harness.core;
    let mut spec = fx.base_spec.clone();
    spec.expires = ts("2026-01-01T00:10:00Z");
    core.inventory_verify(&spec.envelope()).await.unwrap();
    harness.clock.advance(301); // past expires at 00:10:00Z
    let err = core.remote_prepare(TARGET_ID, "view").unwrap_err();
    assert_eq!(err.code, "INVENTORY_EXPIRED");
    let err = core.remote_connect(TARGET_ID, "view").await.unwrap_err();
    assert_eq!(err.code, "INVENTORY_EXPIRED");

    // forget_password deletes the stored credential for the verified target binding.
    let (harness, fx) = fixture(TEST_PASSPHRASE).await;
    let core = &harness.core;
    core.inventory_verify(&fx.base_spec.envelope()).await.unwrap();
    let signer = SoftwareP256Signer::from_seed(SIGNER_SEED).unwrap();
    let key = vnc_credential_vault_key(
        TARGET_ID,
        &fx.agent.host_key_fingerprint,
        &signer.public_key_b64url(),
    );
    harness.vault.set(&key, "Ab3!xyZ?").unwrap();
    let out = core.remote_forget_password(TARGET_ID).unwrap();
    assert!(out.cleared);
    assert!(harness.vault.get(&key).unwrap().is_none());
    assert_eq!(
        core.remote_forget_password("dev_missing").unwrap_err().code,
        "NOT_FOUND"
    );
}
