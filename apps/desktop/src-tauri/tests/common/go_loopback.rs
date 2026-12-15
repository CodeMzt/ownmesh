//! Opt-in cross-language tests using isolated policy and desktop fixtures.
//! The Linux variant uses a fresh, headless TigerVNC desktop.

use super::*;
use ownmesh_ssh::channels::FixedExec;
use ownmesh_ssh::client::{connect_with_signer, SshClientConfig};
use russh_sftp::client::RawSftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};

struct GoPeer {
    child: Child,
    output: BufReader<ChildStdout>,
}

impl GoPeer {
    fn start(dir: &Path, signer: &SoftwareP256Signer, tiger: bool) -> (Self, SshClientConfig) {
        let executable = dir.join(format!("host-test{}", std::env::consts::EXE_SUFFIX));
        let host = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../services/host-agent");
        assert!(Command::new("go")
            .current_dir(host)
            .args(["test", "-c", "-o"])
            .arg(&executable)
            .arg("./internal/agent")
            .status()
            .expect("Go toolchain is required for this test")
            .success());
        let mut child = Command::new(executable)
            .env("OWNMESH_DESKTOP_LOOPBACK", "1")
            .args(["-test.run=^TestDesktopLoopbackPeer$", "-test.timeout=45s"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut peer = Self { child, output };
        // Synthetic VncAuth fixture travels only through the anonymous pipe.
        let credential = derive_credential(TEST_PASSPHRASE, TARGET_ID).unwrap();
        let hello = peer.exchange(json!({
            "public": signer.public_key_b64url(),
            "credential": credential.as_bytes(),
            "tigerVNC": tiger,
        }));
        let fingerprint = hello["fingerprint"].as_str().unwrap();
        let mut cfg = SshClientConfig::new("127.0.0.1", DEVICE_ID, fingerprint);
        cfg.port = hello["port"].as_u64().unwrap().try_into().unwrap();
        (peer, cfg)
    }

    fn exchange(&mut self, request: Value) -> Value {
        writeln!(self.child.stdin.as_mut().unwrap(), "{request}").unwrap();
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        serde_json::from_str(&line).expect("loopback peer did not complete its step")
    }
}

impl Drop for GoPeer {
    fn drop(&mut self) {
        if let Some(mut input) = self.child.stdin.take() {
            let _ = writeln!(input, "\"quit\"");
        }
        let exited = self.child.wait();
        if !std::thread::panicking() {
            assert!(exited.unwrap().success(), "Go peer failed");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the Go host-agent toolchain and module cache"]
async fn go_host_agent_files_rfb_and_revocation() {
    run_flow(false).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Linux, Go, Xtigervnc and tigervncpasswd"]
async fn go_host_agent_tigervnc_loopback() {
    run_flow(true).await;
}

fn assert_update(update: &[u8], tiger: bool) {
    assert_eq!(
        &update[..16],
        &[0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 2, 0, 0, 0, 0]
    );
    if tiger {
        // X padding is deliberately unspecified in RFB's 32-bit BGRX format.
        for pixel in update[16..].chunks_exact(4) {
            assert_eq!(pixel[..3], [255; 3]);
        }
    } else {
        assert_eq!(update[16..], [16, 32, 48, 0].repeat(4));
    }
}

async fn request_full_repaint(reader: &mut WsRfb, peer: &mut GoPeer, tiger: bool) -> Vec<u8> {
    if tiger {
        // New non-incremental 2x2 repaint request; real Xtigervnc sends the frame.
        reader.send(&[3, 0, 0, 0, 0, 0, 0, 2, 0, 2]).await.unwrap();
    } else {
        // The fake backend's frame script consumes the full allowlisted negotiation.
        reader
            .send(&canonical_set_pixel_format_message())
            .await
            .unwrap();
        let encodings = build_set_encodings_message(&allowed_encoding_offer(false)).unwrap();
        reader.send(&encodings).await.unwrap();
        reader.send(&fbe_request(false)).await.unwrap();
        assert_eq!(peer.exchange(json!("frame")), true);
    }
    reader.read_exact(32).await.unwrap()
}

async fn run_flow(tiger: bool) {
    let dir = tempfile::tempdir().unwrap();
    let signer = Arc::new(SoftwareP256Signer::from_seed(SIGNER_SEED).unwrap());
    let (mut peer, cfg) = GoPeer::start(dir.path(), &signer, tiger);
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
    let harness = TestHarness::new(
        dir.path().to_path_buf(),
        now_s(),
        SIGNER_SEED,
        TEST_PASSPHRASE,
        true,
        Some(cfg.port),
    );
    let core = &harness.core;
    core.bundle_apply_trust(&bundle, true, None, false)
        .await
        .unwrap();
    let mut spec = InventorySpec::base(&cfg.host_key_fingerprint);
    spec.grant_remote = "deny".into();
    spec.grant_clipboard = false;
    assert!(
        core.inventory_verify(&spec.envelope())
            .await
            .unwrap()
            .verified
    );
    assert!(core.remote_prepare(TARGET_ID, "view").is_err());

    let first = core.files_connect(TARGET_ID).await.unwrap();
    assert!(first.read_only);
    assert!(core.files_connect(TARGET_ID).await.is_err());
    let id = &first.session_id;
    let root = &first.remote_root_id;
    for wrong_root in ["root_unapproved", "other-session"] {
        assert!(core.files_list(id, wrong_root, "").await.is_err());
    }
    for path in ["/", "../", ".ssh", "Documents/.ownmesh-trash"] {
        assert!(core.files_list(id, root, path).await.is_err());
    }
    let entries = core.files_list(id, root, "").await.unwrap();
    assert!(entries.iter().any(|e| e.name == "Documents" && e.directory));
    assert!(!entries.iter().any(|e| e.name.starts_with('.')));
    let entries = core.files_list(id, root, "Documents").await.unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries
        .iter()
        .any(|e| e.name == "hello.txt" && e.size_bytes.as_deref() == Some("11")));
    assert!(core.files_disconnect("other-session").is_err());
    core.files_disconnect(id).unwrap();
    assert!(core.files_list(id, root, "").await.is_err());
    let second = core.files_connect(TARGET_ID).await.unwrap();
    assert!(core.files_list(&second.session_id, root, "").await.is_err());
    core.auth_logout().await.unwrap();
    assert!(core
        .files_list(&second.session_id, &second.remote_root_id, "")
        .await
        .is_err());
    assert!(core.files_connect(TARGET_ID).await.is_err());
    assert!(core
        .inventory_verify_for_session(&spec.envelope())
        .await
        .is_err());
    core.inventory_verify(&spec.envelope()).await.unwrap();
    let third = core.files_connect(TARGET_ID).await.unwrap();
    spec.grant_files = "deny".into();
    spec.grant_remote = "view".into();
    spec.sequence += 1;
    spec.revision += 1;
    core.inventory_verify(&spec.envelope()).await.unwrap();
    assert!(core
        .files_list(&third.session_id, &third.remote_root_id, "")
        .await
        .is_err());
    assert_eq!(
        core.files_connect(TARGET_ID).await.unwrap_err().code,
        "GRANT_DENIED"
    );

    let wrong = Arc::new(SoftwareP256Signer::generate().unwrap());
    assert!(connect_with_signer(&cfg, wrong).await.is_err());
    let mut ssh = connect_with_signer(&cfg, signer.clone()).await.unwrap();
    assert!(ssh.open_ownmesh_rfb().await.is_err());
    assert!(ssh.open_ownmesh_transfer().await.is_err());
    for exec in FixedExec::ALL {
        assert!(ssh.exec_fixed(exec).await.is_err());
    }
    let sftp = RawSftpSession::new(ssh.open_sftp().await.unwrap().into_stream());
    sftp.set_timeout(3);
    assert_eq!(sftp.init().await.unwrap().version, 3);
    let path = "Documents/hello.txt";
    let handle = sftp
        .open(path, OpenFlags::READ, FileAttributes::default())
        .await
        .unwrap()
        .handle;
    assert_eq!(
        sftp.read(&handle, 0, 64).await.unwrap().data,
        b"hello sftp\n"
    );
    assert!(sftp
        .open(path, OpenFlags::WRITE, FileAttributes::default())
        .await
        .is_err());

    assert_eq!(peer.exchange(json!("remote")), true);
    assert!(
        sftp.read(&handle, 0, 64).await.is_err(),
        "in-flight SFTP session survived withdrawal"
    );
    assert!(ssh.open_sftp().await.is_err());
    assert!(ssh.exec_fixed(FixedExec::ClipboardStdio).await.is_err());
    spec.grant_remote = "control".into();
    spec.grant_files = "deny".into();
    spec.sequence += 1;
    spec.revision += 1;
    assert!(
        core.inventory_verify(&spec.envelope())
            .await
            .unwrap()
            .verified
    );
    let session = core.remote_connect(TARGET_ID, "control").await.unwrap();
    assert!(session.host_key_verified && !session.clipboard_allowed);
    let started = core.remote_start_rfb(&session.session_id).await.unwrap();
    let ws = ws_connect(&started.ws_url, Some(TAURI_ORIGIN))
        .await
        .unwrap();
    let mut reader = ws_rfb_handshake(ws).await;
    reader
        .send(&canonical_set_pixel_format_message())
        .await
        .unwrap();
    let offer = if tiger {
        vec![0] // Raw only. Request a small region of the white virtual root.
    } else {
        allowed_encoding_offer(false)
    };
    let encodings = build_set_encodings_message(&offer).unwrap();
    reader.send(&encodings).await.unwrap();
    if tiger {
        reader.send(&[3, 0, 0, 0, 0, 0, 0, 2, 0, 2]).await.unwrap();
    } else {
        reader.send(&fbe_request(false)).await.unwrap();
        assert_eq!(peer.exchange(json!("frame")), true);
    }
    let update = reader.read_exact(32).await.unwrap();
    assert_update(&update, tiger);

    // Higher-sequence expiry-only re-sign (same revision) keeps the session alive.
    spec.issued_at = now_s();
    spec.expires = now_s() + 86_400;
    spec.sequence += 1;
    let refreshed = core.inventory_verify(&spec.envelope()).await.unwrap();
    assert!(refreshed.verified);
    assert_eq!(refreshed.revision, 3);
    assert_eq!(refreshed.sequence, 4);
    assert!(refreshed.sessions_ended.is_empty());
    assert_eq!(core.session_state().remote_sessions.len(), 1);
    assert_eq!(
        core.session_state().remote_sessions[0].session_id,
        session.session_id
    );
    let update = request_full_repaint(&mut reader, &mut peer, tiger).await;
    assert_update(&update, tiger);

    // Another target's revocation bumps revision/sequence but leaves this session
    // and the real Go host-agent RFB channel open for a fresh non-incremental frame.
    let mut other_revoked = spec.clone();
    other_revoked.revision = 4;
    other_revoked.sequence = 5;
    other_revoked.issued_at = now_s();
    other_revoked.expires = now_s() + 86_400;
    other_revoked.revoked = vec!["dev_other".into()];
    let other = core.inventory_verify(&other_revoked.envelope()).await.unwrap();
    assert!(other.verified);
    assert_eq!(other.revoked_targets, vec!["dev_other".to_string()]);
    assert!(other.targets.iter().any(|t| t.target_id == TARGET_ID));
    assert!(other.sessions_ended.is_empty());
    assert_eq!(core.session_state().remote_sessions.len(), 1);
    assert_eq!(
        core.session_state().remote_sessions[0].session_id,
        session.session_id
    );
    let update = request_full_repaint(&mut reader, &mut peer, tiger).await;
    assert_update(&update, tiger);

    assert_eq!(peer.exchange(json!("revoke")), true);
    assert!(reader.expect_closed().await, "RFB was not revoked");
    assert!(ssh.open_ownmesh_rfb().await.is_err());
    assert!(connect_with_signer(&cfg, signer).await.is_err());
}
