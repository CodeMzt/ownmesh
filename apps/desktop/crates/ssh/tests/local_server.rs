//! Local in-process russh server integration tests for the desktop SSH client:
//! pinned host-key verification, publickey authentication with P-256 `DeviceSigner`
//! (software test signer and OS-vault architecture), fixed channel allowlist, data
//! round-trip, and signed host-policy grant key matching.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand_core::OsRng;
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{self, Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelId, CryptoVec};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

use ownmesh_ssh::channels::{
    is_allowed_channel_request, ChannelRequestKind, FixedExec, EXEC_CLIPBOARD_STDIO, EXEC_FILE_OP,
    EXEC_ROTATE_PASSWORD,
};
use ownmesh_ssh::client::{
    authorize_grant, connect_with_signer, SshClientConfig,
};
use ownmesh_ssh::platform::{MemoryVaultBackend, OsVaultSigner};
use ownmesh_ssh::signer::{DeviceSigner, SharedSigner, SoftwareP256Signer};
use ownmesh_ssh::{SshError, SshKeyAlgorithm};
use ownmesh_trust::bootstrap::BundleOptions;
use ownmesh_trust::crypto::{ed25519_public_key_b64, sign_prefixed_b64, HOST_POLICY_PREFIX};
use ownmesh_trust::host_policy::{verify_host_policy_value, HostPolicyContext, HOST_POLICY_TTL_MAX_S};
use ownmesh_trust::json::{parse_json, to_canonical_string, Value};
use ownmesh_trust::keys::{
    KeyBinding, PURPOSE_HOST_POLICY, PURPOSE_PASSWORD_TICKET,
};
use ownmesh_trust::pin_state::{PinSet, PinState};
use ownmesh_trust::target_cert::TargetCertificate;

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../../contracts/protocol/vectors")
}

fn fingerprint_of(key: &PublicKey) -> String {
    let blob = key.to_bytes().unwrap();
    format!("SHA256:{}", STANDARD.encode(Sha256::digest(&blob)))
}

#[derive(Default)]
struct ServerState {
    user: Mutex<Option<String>>,
    requests: Mutex<Vec<(String, String)>>,
    received: Mutex<Vec<Vec<u8>>>,
    shell_requests: AtomicUsize,
    pty_requests: AtomicUsize,
    offered: AtomicUsize,
    auth_calls: AtomicUsize,
}

#[derive(Clone)]
struct TestServer {
    state: Arc<ServerState>,
    allowed_public_key: PublicKey,
}

impl server::Server for TestServer {
    type Handler = TestServer;
    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> Self {
        self.clone()
    }
    fn handle_session_error(&mut self, error: <Self::Handler as server::Handler>::Error) {
        eprintln!("TEST SERVER SESSION ERROR: {error:?}");
    }
}

impl server::Handler for TestServer {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        _public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        self.state.offered.fetch_add(1, Ordering::SeqCst);
        Ok(Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        self.state.auth_calls.fetch_add(1, Ordering::SeqCst);
        *self.state.user.lock().unwrap() = Some(user.to_string());
        if public_key.to_bytes().ok() == self.allowed_public_key.to_bytes().ok() {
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

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.state.pty_requests.fetch_add(1, Ordering::SeqCst);
        let _ = session.channel_failure(channel);
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.state.shell_requests.fetch_add(1, Ordering::SeqCst);
        let _ = session.channel_failure(channel);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let name = String::from_utf8_lossy(data).to_string();
        self.state
            .requests
            .lock()
            .unwrap()
            .push(("exec".into(), name.clone()));
        if is_allowed_channel_request(ChannelRequestKind::FixedExec, &name) {
            let _ = session.channel_success(channel);
        } else {
            let _ = session.channel_failure(channel);
        }
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.state
            .requests
            .lock()
            .unwrap()
            .push(("subsystem".into(), name.to_string()));
        if is_allowed_channel_request(ChannelRequestKind::Subsystem, name) {
            let _ = session.channel_success(channel);
        } else {
            let _ = session.channel_failure(channel);
        }
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.state.received.lock().unwrap().push(data.to_vec());
        let mut reply = b"echo:".to_vec();
        reply.extend_from_slice(data);
        session.data(channel, CryptoVec::from(reply))?;
        Ok(())
    }
}

struct RunningTestServer {
    port: u16,
    state: Arc<ServerState>,
    host_key_fingerprint: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for RunningTestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_server(allowed_public_key: PublicKey) -> RunningTestServer {
    let host_key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let host_key_fingerprint = fingerprint_of(&host_key.public_key().clone());
    let config = Arc::new(server::Config {
        keys: vec![host_key],
        auth_rejection_time: Duration::from_millis(1),
        auth_rejection_time_initial: Some(Duration::ZERO),
        inactivity_timeout: Some(Duration::from_secs(30)),
        ..Default::default()
    });
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(ServerState::default());
    let mut server = TestServer {
        state: state.clone(),
        allowed_public_key,
    };
    let task = tokio::spawn(async move {
        let running = server.run_on_socket(config, &listener);
        let _ = running.await;
    });
    // Give the server task a moment to start polling.
    tokio::time::sleep(Duration::from_millis(20)).await;
    RunningTestServer {
        port,
        state,
        host_key_fingerprint,
        task,
    }
}

fn test_signer(seed: u8) -> Arc<SoftwareP256Signer> {
    Arc::new(SoftwareP256Signer::from_seed([seed; 32]).unwrap())
}

async fn wait_data(channel: &mut Channel<russh::client::Msg>) -> Vec<u8> {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), channel.wait())
            .await
            .expect("timed out waiting for channel data")
        {
            Some(russh::ChannelMsg::Data { data }) => return data.to_vec(),
            Some(russh::ChannelMsg::Success) => continue,
            Some(russh::ChannelMsg::Eof) | Some(russh::ChannelMsg::Close) | None => {
                panic!("channel closed before data arrived")
            }
            Some(_) => continue,
        }
    }
}

#[tokio::test]
async fn pinned_host_key_publickey_auth_and_allowlisted_channels() {
    let signer = test_signer(11);
    let signer_dyn: SharedSigner = signer.clone();
    let allowed = PublicKey::from_openssh(&signer.public_key_openssh()).unwrap();
    let server = start_server(allowed).await;
    let config = SshClientConfig::new("127.0.0.1", "dev_phone_a", server.host_key_fingerprint.clone());
    let mut config = config;
    config.port = server.port;

    let mut conn = connect_with_signer(&config, signer_dyn).await.unwrap();
    assert_eq!(server.state.offered.load(Ordering::SeqCst), 1);
    assert_eq!(server.state.auth_calls.load(Ordering::SeqCst), 1);
    assert_eq!(conn.username(), "dev_phone_a");
    assert_eq!(conn.verified_host_key_digest(), ownmesh_trust::target_cert::ssh_fingerprint_digest(&server.host_key_fingerprint).unwrap());
    assert_eq!(server.state.user.lock().unwrap().as_deref(), Some("dev_phone_a"));

    // Open every allowlisted channel kind and verify the host sees exact request names.
    let mut rfb = conn.open_ownmesh_rfb().await.unwrap();
    let _sftp = conn.open_sftp().await.unwrap();
    let _transfer = conn.open_ownmesh_transfer().await.unwrap();
    let _file_op = conn.exec_fixed(FixedExec::FileOp).await.unwrap();
    let _clipboard = conn.exec_fixed(FixedExec::ClipboardStdio).await.unwrap();
    let _rotate = conn.exec_fixed(FixedExec::RotatePassword).await.unwrap();

    let requests = server.state.requests.lock().unwrap().clone();
    assert_eq!(
        requests,
        vec![
            ("subsystem".to_string(), "ownmesh-rfb".to_string()),
            ("subsystem".to_string(), "sftp".to_string()),
            ("subsystem".to_string(), "ownmesh-transfer".to_string()),
            ("exec".to_string(), EXEC_FILE_OP.to_string()),
            ("exec".to_string(), EXEC_CLIPBOARD_STDIO.to_string()),
            ("exec".to_string(), EXEC_ROTATE_PASSWORD.to_string()),
        ]
    );

    // Data round-trip through a channel (the rfb subsystem in production).
    rfb.data(&b"hello-rfb"[..]).await.unwrap();
    let reply = wait_data(&mut rfb).await;
    assert_eq!(reply, b"echo:hello-rfb");
    assert_eq!(server.state.received.lock().unwrap()[0], b"hello-rfb");

    // The client API offers no shell/PTY/forwarding; the host never observed such requests.
    assert_eq!(server.state.shell_requests.load(Ordering::SeqCst), 0);
    assert_eq!(server.state.pty_requests.load(Ordering::SeqCst), 0);
    conn.disconnect().await.unwrap();
}

#[tokio::test]
async fn host_key_mismatch_is_rejected_before_authentication() {
    let signer = test_signer(12);
    let signer_dyn: SharedSigner = signer.clone();
    let allowed = PublicKey::from_openssh(&signer.public_key_openssh()).unwrap();
    let server = start_server(allowed).await;
    // Fingerprint of a different host key.
    let other_host = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let wrong_fp = fingerprint_of(&other_host.public_key().clone());
    assert_ne!(wrong_fp, server.host_key_fingerprint);

    let mut config = SshClientConfig::new("127.0.0.1", "dev_phone_a", wrong_fp);
    config.port = server.port;
    let err = connect_with_signer(&config, signer_dyn).await.unwrap_err();
    assert!(matches!(err, SshError::HostKeyMismatch), "got {err:?}");
    assert_eq!(err.code(), "HOST_KEY_MISMATCH");
    assert_eq!(err.to_string(), "HOST_KEY_MISMATCH: server host key differs from the signed target certificate pin");
    // Authentication was never attempted.
    assert!(server.state.user.lock().unwrap().is_none());
    assert!(server.state.requests.lock().unwrap().is_empty());

    // Malformed fingerprint input fails closed.
    let mut bad = SshClientConfig::new("127.0.0.1", "dev_phone_a", "md5:not-a-fingerprint");
    bad.port = server.port;
    assert!(matches!(
        connect_with_signer(&bad, test_signer(12)).await.unwrap_err(),
        SshError::InvalidInput(_)
    ));
}

#[tokio::test]
async fn wrong_device_key_is_rejected_by_host_agent() {
    let client_signer = test_signer(13);
    let other = test_signer(14);
    let allowed = PublicKey::from_openssh(&other.public_key_openssh()).unwrap();
    let server = start_server(allowed).await;
    let mut config = SshClientConfig::new("127.0.0.1", "dev_phone_a", server.host_key_fingerprint.clone());
    config.port = server.port;
    let err = connect_with_signer(&config, client_signer).await.unwrap_err();
    assert!(matches!(err, SshError::AuthRejected), "got {err:?}");
    assert_eq!(err.code(), "AUTH_REJECTED");
    assert!(server.state.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn os_vault_signer_architecture_authenticates_end_to_end() {
    let software = SoftwareP256Signer::from_seed([21; 32]).unwrap();
    let expected_public = software.public_key_openssh();
    let software = Arc::new(software);
    let mut backend = MemoryVaultBackend::new();
    backend.insert_software("device-1", software);
    let vault_signer = Arc::new(OsVaultSigner::open(backend, "device-1").unwrap());
    assert_eq!(vault_signer.algorithm(), SshKeyAlgorithm::EcdsaP256);
    assert_eq!(vault_signer.backend_name(), "memory-vault-test");
    assert_eq!(vault_signer.public_key_openssh(), expected_public);

    let allowed = PublicKey::from_openssh(&vault_signer.public_key_openssh()).unwrap();
    let server = start_server(allowed).await;
    let mut config = SshClientConfig::new("127.0.0.1", "dev_phone_b", server.host_key_fingerprint.clone());
    config.port = server.port;
    let mut conn = connect_with_signer(&config, vault_signer as SharedSigner).await.unwrap();
    let mut sftp = conn.open_sftp().await.unwrap();
    sftp.data(&b"vault-auth"[..]).await.unwrap();
    assert_eq!(wait_data(&mut sftp).await, b"echo:vault-auth");
    conn.disconnect().await.unwrap();
}

#[tokio::test]
async fn signed_host_policy_grant_key_must_match_local_signer() {
    // Build a local fake signed host policy (hp_test key) whose grant authorizes exactly
    // this device's P-256 public key.
    let signer = test_signer(31);
    let other_signer = test_signer(32);
    let hp_seed = [41u8; 32];
    let pt_seed = [42u8; 32];
    let hp_pub = ed25519_public_key_b64(&hp_seed);
    let pt_pub = ed25519_public_key_b64(&pt_seed);
    let not_before = "2025-01-01T00:00:00Z";
    let not_after = "2028-01-01T00:00:00Z";
    let payload_json = format!(
        r#"{{
          "v":1,"target_id":"dev_work_pc","target":"work-pc",
          "nonce":"0123456789abcdef0123456789abcdef",
          "issued_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-01T00:02:00Z",
          "policy_revision":5,
          "peers":[{{"id":"dev_phone_a","name":"phone-a","addresses":["100.64.0.10"]}}],
          "grants":[{{"source_id":"dev_phone_a","name":"phone-a","public_key":"{}","remote":"control","files":"read","clipboard":true}}],
          "host_policy_keys":[{},{}],
          "password_ticket_keys":[{},{}]
        }}"#,
        signer.public_key_b64url(),
        key_obj_json("hp_test", "host-policy", &hp_pub, not_before, not_after),
        key_obj_json("hp_old", "host-policy", &ed25519_public_key_b64(&[43u8; 32]), not_before, not_after),
        key_obj_json("pt_test", "password-ticket", &pt_pub, not_before, not_after),
        key_obj_json("pt_old", "password-ticket", &ed25519_public_key_b64(&[44u8; 32]), not_before, not_after),
    );
    let payload = parse_json(&payload_json).unwrap();
    let canonical = to_canonical_string(&payload);
    let sig = sign_prefixed_b64(&hp_seed, HOST_POLICY_PREFIX, &canonical);
    let envelope = Value::object([
        ("payload", payload.clone()),
        ("signatures", Value::Array(vec![Value::object([
            ("kid", Value::str("hp_test")),
            ("signature", Value::str(sig)),
        ])])),
    ]);
    // Pin only hp_test / pt_test.
    let hp_arr = match payload.get("host_policy_keys") {
        Some(Value::Array(a)) => a.clone(),
        _ => panic!("host_policy_keys"),
    };
    let pt_arr = match payload.get("password_ticket_keys") {
        Some(Value::Array(a)) => a.clone(),
        _ => panic!("password_ticket_keys"),
    };
    let pins = PinState {
        schema: 1,
        host_policy_keys: PinSet::from_bindings(vec![
            KeyBinding::parse(&hp_arr[0], PURPOSE_HOST_POLICY).unwrap()
        ])
        .unwrap(),
        password_ticket_keys: PinSet::from_bindings(vec![
            KeyBinding::parse(&pt_arr[0], PURPOSE_PASSWORD_TICKET).unwrap()
        ])
        .unwrap(),
        last_verified_policy_revision: None,
    };
    let ctx = HostPolicyContext {
        expected_nonce: Some("0123456789abcdef0123456789abcdef"),
        expected_target_id: Some("dev_work_pc"),
        now: Some(ownmesh_trust::parse_timestamp("2026-01-01T00:00:05Z").unwrap()),
        last_applied_policy_revision: None,
        ttl_max_s: HOST_POLICY_TTL_MAX_S,
    };
    let verified = verify_host_policy_value(&envelope, &pins, &ctx).unwrap();
    assert_eq!(verified.authenticated_kids, vec!["hp_test"]);
    assert!(verified.updated_pins.host_policy_keys.current("hp_old").is_some());

    let grant = authorize_grant(&verified, "dev_phone_a", signer.as_ref() as &dyn DeviceSigner).unwrap();
    assert_eq!(grant.source_id, "dev_phone_a");
    assert_eq!(grant.target_id, "dev_work_pc");
    assert_eq!(grant.policy_revision, 5);
    assert!(grant.input_allowed());
    assert!(grant.clipboard_allowed());
    assert!(grant.rfb_allowed());
    assert!(grant.files_read_allowed());
    assert!(!grant.files_write_allowed());

    // Wrong local key -> GRANT_KEY_MISMATCH; unknown source -> GRANT_DENIED.
    let err = authorize_grant(&verified, "dev_phone_a", other_signer.as_ref()).unwrap_err();
    assert!(matches!(err, SshError::GrantKeyMismatch));
    assert_eq!(err.code(), "GRANT_KEY_MISMATCH");
    let err = authorize_grant(&verified, "dev_other", signer.as_ref() as &dyn DeviceSigner).unwrap_err();
    assert!(matches!(err, SshError::GrantDenied(_)));
}

fn key_obj_json(kid: &str, purpose: &str, public_key: &str, not_before: &str, not_after: &str) -> String {
    format!(
        r#"{{"kid":"{kid}","purpose":"{purpose}","public_key":"{public_key}","not_before":"{not_before}","not_after":"{not_after}"}}"#
    )
}

#[test]
fn target_certificate_binds_dialed_host_and_host_key_fingerprint() {
    // Use the shared golden target-certificate vector as the signed source of truth.
    let path = vectors_dir().join("target-certificate.json");
    let text = std::fs::read_to_string(&path).unwrap();
    let file = parse_json(&text).unwrap();
    let doc = match file.get("vectors") {
        Some(Value::Array(v)) => v[0].get("document").unwrap().clone(),
        _ => panic!("vectors"),
    };
    let cert = TargetCertificate::parse(&doc).unwrap();
    let config = SshClientConfig::from_target_certificate("100.64.0.10", "dev_phone_a", &cert).unwrap();
    assert_eq!(config.host, "100.64.0.10");
    assert_eq!(config.port, 22380);
    assert_eq!(config.host_key_fingerprint, cert.ssh_host_fingerprint);
    assert_eq!(config.connect_timeout, Duration::from_secs(8));
    // A host not present in the signed certificate addresses is rejected (no arbitrary dial).
    let err = SshClientConfig::from_target_certificate("100.64.0.99", "dev_phone_a", &cert).unwrap_err();
    assert_eq!(err.code(), "INVALID_INPUT");
    // The bundle example parses too and initial pins for managed hosts are usable.
    let bundle_file = parse_json(&std::fs::read_to_string(vectors_dir().join("bootstrap.json")).unwrap()).unwrap();
    let bv = match bundle_file.get("vectors") {
        Some(Value::Array(v)) => v[0].get("canonical_signed_bundle").unwrap().as_str().unwrap().to_string(),
        _ => panic!(),
    };
    let verified_bundle = ownmesh_trust::bootstrap::verify_bundle(
        &bv,
        &BundleOptions {
            now: Some(ownmesh_trust::parse_timestamp("2026-01-01T00:05:00Z").unwrap()),
            allow_insecure_http: false,
            client_version: Some("1.0.0"),
        },
    )
    .unwrap();
    let initial = verified_bundle.initial_host_pins();
    let pins = PinState::from_initial_pins(&initial).unwrap();
    assert_eq!(pins.host_policy_keys.current_kids(), vec!["hp_k0"]);
    let _ = KeyBinding::parse(
        &parse_json(&key_obj_json("k", "host-policy", &ed25519_public_key_b64(&[1u8; 32]), "2025-01-01T00:00:00Z", "2027-01-01T00:00:00Z")).unwrap(),
        PURPOSE_HOST_POLICY,
    )
    .unwrap();
}
