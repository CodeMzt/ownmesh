//! Remote-ops integration tests (Wave 2 Workstream 2).
//!
//! Tests the live public `remote.rs` APIs (`RemoteManager`, `exec_fixed_json`,
//! `set_capture`, clipboard validation, exec response parsing, and `RfbPolicy`
//! extended-clipboard gating) without modifying `core.rs` or `commands.rs`.
//!
//! Once the integrator adds `pub mod remote_ops; pub mod system;` to `core.rs`,
//! AppCore-level tests for `remote_send_clipboard`, `remote_read_clipboard`,
//! `remote_set_capture`, `remote_reset_password`, `network_status`,
//! `network_refresh`, and `updater_check` can be enabled alongside these tests.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{self, Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelId, CryptoVec};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use ownmesh_desktop_lib::remote::{
    build_clipboard_get_request, build_clipboard_set_request, parse_exec_response,
    validate_clipboard_bytes, validate_clipboard_text, ConnectPlan, RemoteManager, RemoteMode,
    MAX_CLIPBOARD_TEXT_BYTES, MAX_EXEC_RESPONSE_BYTES,
};
use ownmesh_rfb::protocol::{
    build_set_encodings_message, validate_client_message, RfbPolicy,
    PSEUDO_ENCODING_EXTENDED_CLIPBOARD,
};
use ownmesh_ssh::channels::FixedExec;
use ownmesh_ssh::signer::SoftwareP256Signer;
use ownmesh_ssh::DeviceSigner;
use ownmesh_trust::inventory::{FileAccess, RemoteAccess};
use ownmesh_trust::target_cert::TargetCertificate;

#[derive(Default)]
struct ExecAgentShared {
    exec_commands: Mutex<Vec<String>>,
    last_stdin: Mutex<Vec<u8>>,
    clipboard: Mutex<String>,
    fail_code: Mutex<Option<String>>,
}

#[derive(Clone)]
struct ExecFakeAgent {
    allowed_key: PublicKey,
    shared: Arc<ExecAgentShared>,
    channel_cmd: Arc<Mutex<Option<String>>>,
    stdin_buf: Arc<Mutex<Vec<u8>>>,
}

impl server::Server for ExecFakeAgent {
    type Handler = ExecFakeAgent;
    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> Self {
        self.clone()
    }
    fn handle_session_error(&mut self, _error: <Self::Handler as server::Handler>::Error) {}
}

impl server::Handler for ExecFakeAgent {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        _public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        if public_key.to_bytes().ok() == self.allowed_key.to_bytes().ok() {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            })
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "ownmesh-rfb" {
            let _ = session.channel_success(channel);
        } else {
            let _ = session.channel_failure(channel);
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).into_owned();
        self.shared.exec_commands.lock().unwrap().push(cmd.clone());
        *self.channel_cmd.lock().unwrap() = Some(cmd);
        self.stdin_buf.lock().unwrap().clear();
        let _ = session.channel_success(channel);
        Ok(())
    }

    async fn data(
        &mut self,
        _channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.stdin_buf.lock().unwrap().extend_from_slice(data);
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = self.channel_cmd.lock().unwrap().take();
        if cmd.as_deref() != Some("ownmesh-clipboard-v1") {
            return Ok(());
        }
        let raw = self.stdin_buf.lock().unwrap().clone();
        *self.shared.last_stdin.lock().unwrap() = raw.clone();
        let reply = if let Some(code) = self.shared.fail_code.lock().unwrap().take() {
            serde_json::json!({
                "ok": false,
                "error": { "code": code, "message": "secret-host-detail-should-not-leak" }
            })
        } else {
            let req: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            match req["op"].as_str() {
                Some("set") => {
                    let text = req["text"].as_str().unwrap_or("").to_string();
                    let len = text.len();
                    *self.shared.clipboard.lock().unwrap() = text;
                    serde_json::json!({ "ok": true, "result": { "bytes": len } })
                }
                Some("get") => {
                    let text = self.shared.clipboard.lock().unwrap().clone();
                    serde_json::json!({ "ok": true, "result": { "text": text } })
                }
                _ => serde_json::json!({
                    "ok": false,
                    "error": { "code": "invalid_params", "message": "bad op" }
                }),
            }
        };
        let mut bytes = serde_json::to_vec(&reply).unwrap();
        bytes.push(b'\n');
        let _ = session.data(channel, CryptoVec::from(bytes));
        let _ = session.exit_status_request(channel, 0);
        let _ = session.eof(channel);
        let _ = session.close(channel);
        Ok(())
    }
}

struct RunningExecAgent {
    port: u16,
    fingerprint: String,
    shared: Arc<ExecAgentShared>,
    task: JoinHandle<()>,
}

impl Drop for RunningExecAgent {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_exec_agent(signer: &SoftwareP256Signer) -> RunningExecAgent {
    let host_key = PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519).unwrap();
    let blob = host_key.public_key().to_bytes().unwrap();
    let fingerprint = format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&blob))
    );
    let allowed_key = PublicKey::from_openssh(&signer.public_key_openssh()).unwrap();
    let shared = Arc::new(ExecAgentShared::default());
    let mut agent = ExecFakeAgent {
        allowed_key,
        shared: shared.clone(),
        channel_cmd: Arc::new(Mutex::new(None)),
        stdin_buf: Arc::new(Mutex::new(Vec::new())),
    };
    let config = Arc::new(server::Config {
        keys: vec![host_key],
        auth_rejection_time: Duration::from_millis(1),
        auth_rejection_time_initial: Some(Duration::ZERO),
        inactivity_timeout: Some(Duration::from_secs(30)),
        ..Default::default()
    });
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let _ = agent.run_on_socket(config, &listener).await;
    });
    RunningExecAgent {
        port,
        fingerprint,
        shared,
        task,
    }
}

fn plan(fingerprint: &str, mode: RemoteMode, effective: RemoteAccess, clipboard: bool) -> ConnectPlan {
    ConnectPlan {
        via: None,
        target_id: "dev_work_pc".into(),
        source_device_id: "dev_home_pc".into(),
        host: "127.0.0.1".into(),
        certificate: TargetCertificate {
            v: 1,
            target_id: "dev_work_pc".into(),
            addresses: vec!["127.0.0.1".into()],
            transport: "exchange".into(),
            ssh_host_fingerprint: fingerprint.into(),
            not_before: 0,
            not_after: i64::MAX,
            revision: 1,
            certificate_id: "0123456789abcdef0123456789abcdef".into(),
        },
        requested_mode: mode,
        effective_remote: effective,
        clipboard,
        files: FileAccess::Read,
    }
}

#[test]
fn clipboard_validation_and_exec_error_redaction() {
    assert_eq!(validate_clipboard_text("hello").unwrap(), 5);
    let exact = "x".repeat(MAX_CLIPBOARD_TEXT_BYTES);
    assert_eq!(validate_clipboard_text(&exact).unwrap(), MAX_CLIPBOARD_TEXT_BYTES);
    let too_big = "x".repeat(MAX_CLIPBOARD_TEXT_BYTES + 1);
    assert_eq!(validate_clipboard_text(&too_big).unwrap_err().code, "INPUT_TOO_LARGE");
    assert_eq!(validate_clipboard_text("").unwrap_err().code, "INVALID_INPUT");
    assert_eq!(validate_clipboard_text("a\0b").unwrap_err().code, "INVALID_INPUT");
    assert_eq!(
        validate_clipboard_bytes(&[0xff, 0xfe]).unwrap_err().code,
        "INVALID_INPUT"
    );

    let err = parse_exec_response(
        br#"{"ok":false,"error":{"code":"clipboard_unavailable","message":"SUPER_SECRET_TEXT"}}"#,
    )
    .unwrap_err();
    assert_eq!(err.code, "UNSUPPORTED");
    assert!(!err.message.contains("SUPER_SECRET_TEXT"));
    assert!(!format!("{err:?}").contains("SUPER_SECRET_TEXT"));

    let mut view_policy = RfbPolicy::new(RemoteAccess::View, false, 640, 480);
    view_policy.allow_extended_clipboard = false;
    let ext = build_set_encodings_message(&[PSEUDO_ENCODING_EXTENDED_CLIPBOARD]).unwrap();
    assert!(validate_client_message(&ext, &view_policy).is_err());

    let mut ctrl_policy = RfbPolicy::new(RemoteAccess::Control, true, 640, 480);
    ctrl_policy.allow_extended_clipboard = true;
    assert!(validate_client_message(&ext, &ctrl_policy).is_ok());
}

#[tokio::test]
async fn remote_manager_exec_channels_and_capture_state() {
    let signer = Arc::new(SoftwareP256Signer::from_seed([0x44; 32]).unwrap());
    let agent = start_exec_agent(&signer).await;
    let manager = RemoteManager::new(
        vec!["http://tauri.localhost".into()],
        Some(agent.port),
        Some(Duration::from_secs(5)),
    );

    // 1. View session rejects capture=true and clipboard exec even if plan.clipboard was true.
    let view_conn = manager
        .connect(&plan(&agent.fingerprint, RemoteMode::View, RemoteAccess::View, true), signer.clone(), 1)
        .await
        .unwrap();
    assert!(!view_conn.clipboard_allowed);
    assert_eq!(
        manager.set_capture(&view_conn.session_id, true).unwrap_err().code,
        "GRANT_DENIED"
    );
    assert_eq!(manager.is_captured(&view_conn.session_id), Some(false));
    let get_req = build_clipboard_get_request();
    assert_eq!(
        manager
            .exec_fixed_json(
                &view_conn.session_id,
                FixedExec::ClipboardStdio,
                &get_req,
                MAX_EXEC_RESPONSE_BYTES,
            )
            .await
            .unwrap_err()
            .code,
        "GRANT_DENIED"
    );
    assert!(agent.shared.exec_commands.lock().unwrap().is_empty());
    manager.disconnect(&view_conn.session_id).await.unwrap();

    // 2. Control + clipboard session serializes fixed exec without losing `conn`.
    let ctrl_conn = manager
        .connect(&plan(&agent.fingerprint, RemoteMode::Control, RemoteAccess::Control, true), signer.clone(), 2)
        .await
        .unwrap();
    assert!(ctrl_conn.clipboard_allowed);
    let cap = manager.set_capture(&ctrl_conn.session_id, true).unwrap();
    assert!(cap.captured);
    assert_eq!(manager.is_captured(&ctrl_conn.session_id), Some(true));

    let set_req = build_clipboard_set_request("hello-remote").unwrap();
    let set_res = manager
        .exec_fixed_json(
            &ctrl_conn.session_id,
            FixedExec::ClipboardStdio,
            &set_req,
            MAX_EXEC_RESPONSE_BYTES,
        )
        .await
        .unwrap();
    assert_eq!(set_res["bytes"].as_u64(), Some(12));

    let get_res = manager
        .exec_fixed_json(
            &ctrl_conn.session_id,
            FixedExec::ClipboardStdio,
            &get_req,
            MAX_EXEC_RESPONSE_BYTES,
        )
        .await
        .unwrap();
    assert_eq!(get_res["text"].as_str(), Some("hello-remote"));

    // Error responses redact remote messages and keep the SSH connection usable.
    *agent.shared.fail_code.lock().unwrap() = Some("clipboard_unavailable".into());
    let err = manager
        .exec_fixed_json(
            &ctrl_conn.session_id,
            FixedExec::ClipboardStdio,
            &get_req,
            MAX_EXEC_RESPONSE_BYTES,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, "UNSUPPORTED");
    assert!(!format!("{err:?}").contains("secret-host-detail-should-not-leak"));

    let get_res2 = manager
        .exec_fixed_json(
            &ctrl_conn.session_id,
            FixedExec::ClipboardStdio,
            &get_req,
            MAX_EXEC_RESPONSE_BYTES,
        )
        .await
        .unwrap();
    assert_eq!(get_res2["text"].as_str(), Some("hello-remote"));

    // Disconnect clears capture state and removes the session cleanly.
    manager.disconnect(&ctrl_conn.session_id).await.unwrap();
    assert_eq!(manager.is_captured(&ctrl_conn.session_id), None);
    assert_eq!(
        manager.set_capture(&ctrl_conn.session_id, false).unwrap_err().code,
        "SESSION_NOT_FOUND"
    );
}
