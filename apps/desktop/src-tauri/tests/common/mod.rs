//! Shared integration-test fixtures: signed bootstrap bundles, signed inventory envelopes,
//! signed host-policy envelopes (using the contracts test-only Ed25519 keys), a tiny HTTP
//! test server, and an in-process fake host-agent SSH server that terminates a fake VNC
//! RFB/VncAuth backend over the allowlisted `ownmesh-rfb` subsystem.
#![allow(dead_code)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{self, Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelId, CryptoVec};
use serde_json::{json, Value as JsonValue};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

pub mod go_peer;

use ownmesh_desktop_lib::http::json_to_om;
use ownmesh_rfb::credential::{vnc_auth_response, Credential};
use ownmesh_rfb::protocol::{encode_server_init, PixelFormat, ServerInit, RFB_VERSION_38};
use ownmesh_ssh::signer::SoftwareP256Signer;
use ownmesh_ssh::DeviceSigner;
use ownmesh_trust::bootstrap::build_locator;
use ownmesh_trust::crypto::{
    ed25519_public_key_b64, sha256_hex, sign_prefixed_b64, HOST_POLICY_PREFIX, INVENTORY_PREFIX,
    TARGET_CERTIFICATE_PREFIX,
};
use ownmesh_trust::encoding::{format_timestamp, parse_timestamp};
use ownmesh_trust::json::to_canonical_string;

// Contracts test-only Ed25519 seeds (contracts/protocol/vectors/test-keys.json).
pub const TA_SEED: [u8; 32] = [0x10; 32];
pub const HP_SEED: [u8; 32] = [0x20; 32];
pub const PT_SEED: [u8; 32] = [0x30; 32];
pub const OTHER_SEED: [u8; 32] = [0x77; 32];
/// P-256 software signer seed for the test "home-pc" device.
pub const SIGNER_SEED: [u8; 32] = [0x55; 32];
pub const TEST_PASSPHRASE: &str = "Ab3!xyZ?";
pub const TEST_TOKEN: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
pub const TEST_MEMBERSHIP_KEY: &str = "membership-key-test-only-0001";

pub const DEVICE_ID: &str = "dev_home_pc";
pub const DEVICE_NAME: &str = "home-pc";
pub const TARGET_ID: &str = "dev_work_pc";
pub const TARGET_NAME: &str = "work-pc";

pub fn ts(s: &str) -> i64 {
    parse_timestamp(s).unwrap()
}

/// 2026-01-01T00:05:00Z (inside the bundle validity window of the golden test vectors).
pub fn now_s() -> i64 {
    ts("2026-01-01T00:05:00Z")
}

pub fn b64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn canonical(v: &JsonValue) -> String {
    to_canonical_string(&json_to_om(v).unwrap())
}

fn ta_key() -> JsonValue {
    json!({
        "kid": "ta_k0",
        "purpose": "target-authority",
        "public_key": ed25519_public_key_b64(&TA_SEED),
        "not_before": "2025-01-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z",
        "status": "active"
    })
}

fn hp_key() -> JsonValue {
    json!({
        "kid": "hp_k0",
        "purpose": "host-policy",
        "public_key": ed25519_public_key_b64(&HP_SEED),
        "not_before": "2025-01-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z"
    })
}

fn pt_key() -> JsonValue {
    json!({
        "kid": "pt_k0",
        "purpose": "password-ticket",
        "public_key": ed25519_public_key_b64(&PT_SEED),
        "not_before": "2025-01-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z"
    })
}

/// Build a canonical signed bootstrap bundle valid at 2026-01-01T00:05:00Z.
pub fn build_bundle(
    admin_origin: &str,
    portal_origin: &str,
    internal_origin: &str,
    device_id: &str,
    device_name: &str,
    kind: &str,
) -> String {
    build_bundle_with_signer(
        admin_origin,
        portal_origin,
        internal_origin,
        device_id,
        device_name,
        kind,
        &TA_SEED,
    )
}

pub fn build_bundle_with_signer(
    admin_origin: &str,
    portal_origin: &str,
    internal_origin: &str,
    device_id: &str,
    device_name: &str,
    kind: &str,
    seed: &[u8; 32],
) -> String {
    let membership_key = if kind == "proxy_only" { None } else { Some(TEST_MEMBERSHIP_KEY) };
    let mut bundle = json!({
        "v": 1,
        "purpose": "enroll",
        "instance_id": "inst_test_0001",
        "origin": admin_origin,
        "portal_origin": portal_origin,
        "internal_origin": internal_origin,
        "headscale_url": "https://hs.example.test",
        "subscription_url": format!("{portal_origin}/sub/{TEST_TOKEN}"),
        "token": TEST_TOKEN,
        "membership_key": membership_key,
        "device": { "id": device_id, "name": device_name, "kind": kind },
        "authority_keys": [ta_key()],
        "host_policy_keys": [hp_key()],
        "password_ticket_keys": [pt_key()],
        "bootstrap_id": "0123456789abcdef0123456789abcdef",
        "issued_at": "2026-01-01T00:00:00Z",
        "expires": "2026-01-01T00:10:00Z"
    });
    if membership_key.is_none() {
        bundle.as_object_mut().unwrap().remove("membership_key");
    }
    let signing_input = canonical(&bundle);
    let signature = sign_prefixed_b64(seed, "", &signing_input);
    bundle["signature"] = json!(signature);
    canonical(&bundle)
}

pub fn locator_for(bundle_json: &str) -> String {
    let v: JsonValue = serde_json::from_str(bundle_json).unwrap();
    let portal_origin = v["portal_origin"].as_str().unwrap();
    let bootstrap_id = v["bootstrap_id"].as_str().unwrap();
    let canonical_bundle = canonical(&v);
    let mut fp_input = b"OwnMesh bootstrap v1\n".to_vec();
    fp_input.extend_from_slice(canonical_bundle.as_bytes());
    let fingerprint = sha256_hex(&fp_input);
    build_locator(portal_origin, bootstrap_id, &fingerprint).unwrap()
}

/// Specification for a signed inventory envelope.
#[derive(Clone, Debug)]
pub struct InventorySpec {
    pub subject: String,
    pub target_id: String,
    pub target_name: String,
    pub target_addresses: Vec<String>,
    pub cert_addresses: Vec<String>,
    pub host_fingerprint: String,
    pub grant_remote: String,
    pub grant_files: String,
    pub grant_clipboard: bool,
    pub revision: u64,
    pub sequence: u64,
    pub issued_at: i64,
    pub expires: i64,
    pub cert_revision: u64,
    pub revoked: Vec<String>,
    pub signer_seed: [u8; 32],
    pub signer_kid: String,
}

impl InventorySpec {
    pub fn base(host_fingerprint: &str) -> Self {
        InventorySpec {
            subject: DEVICE_ID.to_string(),
            target_id: TARGET_ID.to_string(),
            target_name: TARGET_NAME.to_string(),
            target_addresses: vec!["127.0.0.1".to_string()],
            cert_addresses: vec!["127.0.0.1".to_string()],
            host_fingerprint: host_fingerprint.to_string(),
            grant_remote: "control".to_string(),
            grant_files: "read".to_string(),
            grant_clipboard: true,
            revision: 1,
            sequence: 1,
            issued_at: ts("2026-01-01T00:01:00Z"),
            expires: ts("2026-01-02T00:00:00Z"),
            cert_revision: 1,
            revoked: Vec::new(),
            signer_seed: TA_SEED,
            signer_kid: "ta_k0".to_string(),
        }
    }

    pub fn envelope(&self) -> String {
        let cert_id = format!("{:032x}", 0x1234_5678_9abc_def0u64.wrapping_add(self.cert_revision));
        let cert_doc = json!({
            "v": 1,
            "target_id": self.target_id,
            "addresses": self.cert_addresses,
            "transport": "exchange",
            "ssh_host_fingerprint": self.host_fingerprint,
            "not_before": "2025-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
            "revision": self.cert_revision,
            "certificate_id": cert_id
        });
        let cert_sig = sign_prefixed_b64(
            &TA_SEED,
            TARGET_CERTIFICATE_PREFIX,
            &canonical(&cert_doc),
        );
        // Match the real control plane: revoked targets appear only in the
        // {target_id, revoked_at} revocation list, never in active targets.
        let targets = if self.revoked.iter().any(|id| id == &self.target_id) {
            Vec::new()
        } else {
            vec![json!({
                "target_id": self.target_id,
                "name": self.target_name,
                "addresses": self.target_addresses,
                "transport": "exchange",
                "ssh_host_fingerprint": self.host_fingerprint,
                "certificate": { "document": cert_doc, "signature": cert_sig, "kid": "ta_k0" },
                "grant": {
                    "remote": self.grant_remote,
                    "files": self.grant_files,
                    "clipboard": self.grant_clipboard
                }
            })]
        };
        let revoked_targets: Vec<JsonValue> = self
            .revoked
            .iter()
            .map(|target_id| {
                json!({
                    "target_id": target_id,
                    "revoked_at": format_timestamp(self.issued_at),
                })
            })
            .collect();
        let payload = json!({
            "v": 1,
            "revision": self.revision,
            "sequence": self.sequence,
            "issued_at": format_timestamp(self.issued_at),
            "expires": format_timestamp(self.expires),
            "subject_device_id": self.subject,
            "targets": targets,
            "revoked_targets": revoked_targets,
            "authority_keys": [ta_key()],
            "host_policy_keys": [hp_key()],
            "password_ticket_keys": [pt_key()]
        });
        let sig = sign_prefixed_b64(&self.signer_seed, INVENTORY_PREFIX, &canonical(&payload));
        let envelope = json!({
            "payload": payload,
            "signatures": [{ "kid": self.signer_kid, "signature": sig }]
        });
        serde_json::to_string(&envelope).unwrap()
    }
}

/// Build a signed host-policy envelope for the desktop managed-host device.
pub fn build_host_policy_envelope(
    nonce: &str,
    target_id: &str,
    policy_revision: u64,
    issued_at: i64,
    expires_at: i64,
    signer_public_b64url: &str,
    signer_kid: &str,
    signer_seed: &[u8; 32],
) -> String {
    let payload = json!({
        "v": 1,
        "target_id": target_id,
        "target": "home-pc",
        "nonce": nonce,
        "issued_at": format_timestamp(issued_at),
        "expires_at": format_timestamp(expires_at),
        "policy_revision": policy_revision,
        "peers": [{ "id": "dev_phone_a", "name": "phone-a", "addresses": ["100.64.0.21"] }],
        "grants": [{
            "source_id": "dev_phone_a",
            "name": "phone-a",
            "public_key": signer_public_b64url,
            "remote": "control",
            "files": "read",
            "clipboard": true
        }],
        "host_policy_keys": [hp_key()],
        "password_ticket_keys": [pt_key()]
    });
    let sig = sign_prefixed_b64(signer_seed, HOST_POLICY_PREFIX, &canonical(&payload));
    serde_json::to_string(&json!({
        "payload": payload,
        "signatures": [{ "kid": signer_kid, "signature": sig }]
    }))
    .unwrap()
}

// ---------------------------------------------------------------------------------------
// Tiny HTTP/1.1 test server (one request per connection, Connection: close)
// ---------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct TestRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl TestRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == lower)
            .map(|(_, v)| v.as_str())
    }
    pub fn json_body(&self) -> Option<JsonValue> {
        serde_json::from_slice(&self.body).ok()
    }
}

#[derive(Clone, Debug)]
pub struct TestResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

impl TestResponse {
    pub fn json(status: u16, body: JsonValue) -> Self {
        TestResponse {
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: serde_json::to_vec(&body).unwrap(),
        }
    }
    pub fn problem(status: u16, code: &str, retryable: bool, retry_after: Option<u64>) -> Self {
        let mut body = json!({ "code": code, "status": status, "retryable": retryable });
        if let Some(r) = retry_after {
            body["retry_after_s"] = json!(r);
        }
        TestResponse {
            status,
            headers: vec![("Content-Type".into(), "application/problem+json".into())],
            body: serde_json::to_vec(&body).unwrap(),
        }
    }
    pub fn empty(status: u16) -> Self {
        TestResponse { status, headers: Vec::new(), body: Vec::new() }
    }
    pub fn text(status: u16, text: &str) -> Self {
        TestResponse {
            status,
            headers: vec![("Content-Type".into(), "text/plain".into())],
            body: text.as_bytes().to_vec(),
        }
    }
    pub fn with_header(mut self, k: &str, v: &str) -> Self {
        self.headers.push((k.to_string(), v.to_string()));
        self
    }
}

pub struct TestServer {
    pub origin: String,
    pub requests: Arc<Mutex<Vec<TestRequest>>>,
    task: JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

impl TestServer {
    pub async fn start<F>(handler: F) -> Self
    where
        F: Fn(&TestRequest) -> TestResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let handler = Arc::new(handler);
        let reqs = requests.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else { break };
                let handler = handler.clone();
                let reqs = reqs.clone();
                tokio::spawn(async move {
                    let mut buf: Vec<u8> = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                            break pos;
                        }
                        match tokio::time::timeout(Duration::from_secs(5), socket.read(&mut tmp)).await {
                            Ok(Ok(0)) | Err(_) => return,
                            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
                            Ok(Err(_)) => return,
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let mut lines = head.split("\r\n");
                    let req_line = lines.next().unwrap_or("");
                    let mut parts = req_line.split(' ');
                    let method = parts.next().unwrap_or("").to_string();
                    let path = parts.next().unwrap_or("").to_string();
                    let mut headers = Vec::new();
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
                        }
                    }
                    let clen = headers
                        .iter()
                        .find(|(k, _)| k == "content-length")
                        .and_then(|(_, v)| v.parse::<usize>().ok())
                        .unwrap_or(0);
                    let mut body = buf[header_end + 4..].to_vec();
                    while body.len() < clen {
                        match tokio::time::timeout(Duration::from_secs(5), socket.read(&mut tmp)).await {
                            Ok(Ok(0)) | Err(_) => break,
                            Ok(Ok(n)) => body.extend_from_slice(&tmp[..n]),
                            Ok(Err(_)) => break,
                        }
                    }
                    body.truncate(clen);
                    let req = TestRequest { method, path, headers, body };
                    let resp = handler(&req);
                    reqs.lock().unwrap().push(req);
                    let mut out = format!(
                        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                        resp.status,
                        reason_phrase(resp.status),
                        resp.body.len()
                    );
                    for (k, v) in &resp.headers {
                        out.push_str(&format!("{k}: {v}\r\n"));
                    }
                    out.push_str("\r\n");
                    let _ = socket.write_all(out.as_bytes()).await;
                    let _ = socket.write_all(&resp.body).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        TestServer {
            origin: format!("http://127.0.0.1:{port}"),
            requests,
            task,
        }
    }

    pub fn request_count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
    pub fn last_request(&self) -> Option<TestRequest> {
        self.requests.lock().unwrap().last().cloned()
    }
}

// ---------------------------------------------------------------------------------------
// Fake host-agent SSH server terminating a fake VNC RFB/VncAuth backend
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RfbStage {
    Version,
    Security,
    Response,
    ClientInit,
    PostAuth,
    Failed,
}

struct FakeRfb {
    active: bool,
    stage: RfbStage,
    buf: Vec<u8>,
    challenge: [u8; 16],
}

impl FakeRfb {
    fn new() -> Self {
        FakeRfb {
            active: true,
            stage: RfbStage::Version,
            buf: Vec::new(),
            challenge: [0x5a; 16],
        }
    }
}

#[derive(Debug, Copy, Clone)]
pub enum DropOnData {
    Channel,
    Connection,
}

#[derive(Default)]
pub struct AgentShared {
    pub drop_on_data: Mutex<Option<DropOnData>>,
    pub auth_users: Mutex<Vec<String>>,
    pub auth_attempts: AtomicUsize,
    pub requests: Mutex<Vec<(String, String)>>,
    pub rfb_received: Mutex<Vec<u8>>,
    pub rfb_handshake_done: AtomicBool,
    pub shell_requests: AtomicUsize,
    pub pty_requests: AtomicUsize,
}

#[derive(Clone)]
struct FakeAgent {
    allowed_public_key: PublicKey,
    credential: Credential,
    shared: Arc<AgentShared>,
    rfb: Arc<Mutex<FakeRfb>>,
}

impl server::Server for FakeAgent {
    type Handler = FakeAgent;
    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> Self {
        self.clone()
    }
    fn handle_session_error(&mut self, _error: <Self::Handler as server::Handler>::Error) {}
}

impl server::Handler for FakeAgent {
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
        user: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        self.shared.auth_attempts.fetch_add(1, Ordering::SeqCst);
        self.shared.auth_users.lock().unwrap().push(user.to_string());
        if public_key.to_bytes().ok() == self.allowed_public_key.to_bytes().ok() {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject { proceed_with_methods: None, partial_success: false })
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
        self.shared.pty_requests.fetch_add(1, Ordering::SeqCst);
        let _ = session.channel_failure(channel);
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shared.shell_requests.fetch_add(1, Ordering::SeqCst);
        let _ = session.channel_failure(channel);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_failure(channel);
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shared
            .requests
            .lock()
            .unwrap()
            .push(("subsystem".to_string(), name.to_string()));
        if name == "ownmesh-rfb" {
            let _ = session.channel_success(channel);
            *self.rfb.lock().unwrap() = FakeRfb::new();
            let _ = session.data(channel, CryptoVec::from(RFB_VERSION_38.to_vec()));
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
        match self.shared.drop_on_data.lock().unwrap().take() {
            Some(DropOnData::Connection) => return Err(russh::Error::Disconnect),
            Some(DropOnData::Channel) => return session.close(channel),
            None => {}
        }
        let mut out: Vec<u8> = Vec::new();
        {
            let mut rfb = self.rfb.lock().unwrap();
            if !rfb.active {
                return Ok(());
            }
            rfb.buf.extend_from_slice(data);
            loop {
                match rfb.stage {
                    RfbStage::Version => {
                        if rfb.buf.len() < 12 {
                            break;
                        }
                        let ver: Vec<u8> = rfb.buf.drain(..12).collect();
                        if ver != RFB_VERSION_38 {
                            rfb.stage = RfbStage::Failed;
                            rfb.active = false;
                            break;
                        }
                        // Offer None (1) and VncAuth (2): the client must select only VncAuth.
                        out.extend_from_slice(&[2, 1, 2]);
                        rfb.stage = RfbStage::Security;
                    }
                    RfbStage::Security => {
                        if rfb.buf.is_empty() {
                            break;
                        }
                        let sel = rfb.buf.remove(0);
                        if sel != 2 {
                            rfb.stage = RfbStage::Failed;
                            rfb.active = false;
                            break;
                        }
                        out.extend_from_slice(&rfb.challenge);
                        rfb.stage = RfbStage::Response;
                    }
                    RfbStage::Response => {
                        if rfb.buf.len() < 16 {
                            break;
                        }
                        let resp: Vec<u8> = rfb.buf.drain(..16).collect();
                        let expected = vnc_auth_response(&self.credential, &rfb.challenge);
                        if resp.as_slice() == &expected[..] {
                            out.extend_from_slice(&0u32.to_be_bytes());
                            rfb.stage = RfbStage::ClientInit;
                        } else {
                            out.extend_from_slice(&1u32.to_be_bytes());
                            rfb.stage = RfbStage::Failed;
                            rfb.active = false;
                        }
                    }
                    RfbStage::ClientInit => {
                        if rfb.buf.is_empty() {
                            break;
                        }
                        let shared = rfb.buf.remove(0);
                        if shared != 0 {
                            rfb.stage = RfbStage::Failed;
                            rfb.active = false;
                            break;
                        }
                        let init = encode_server_init(&ServerInit {
                            width: 640,
                            height: 480,
                            pixel_format: PixelFormat::CANONICAL,
                            name: "fake-vnc".to_string(),
                        });
                        out.extend_from_slice(&init);
                        rfb.stage = RfbStage::PostAuth;
                        self.shared.rfb_handshake_done.store(true, Ordering::SeqCst);
                    }
                    RfbStage::PostAuth => {
                        if !rfb.buf.is_empty() {
                            self.shared
                                .rfb_received
                                .lock()
                                .unwrap()
                                .extend_from_slice(&rfb.buf);
                            rfb.buf.clear();
                        }
                        break;
                    }
                    RfbStage::Failed => break,
                }
            }
        }
        if !out.is_empty() {
            let _ = session.data(channel, CryptoVec::from(out));
        }
        Ok(())
    }
}

pub struct RunningAgent {
    pub port: u16,
    pub host_key_fingerprint: String,
    pub shared: Arc<AgentShared>,
    task: JoinHandle<()>,
}

impl Drop for RunningAgent {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl RunningAgent {
    pub async fn start(credential: Credential, allowed_signer: &SoftwareP256Signer) -> Self {
        let host_key = PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519).unwrap();
        let blob = host_key.public_key().to_bytes().unwrap();
        let host_key_fingerprint = format!(
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&blob))
        );
        let allowed_public_key = PublicKey::from_openssh(&allowed_signer.public_key_openssh()).unwrap();
        let config = Arc::new(server::Config {
            keys: vec![host_key],
            auth_rejection_time: Duration::from_millis(1),
            auth_rejection_time_initial: Some(Duration::ZERO),
            inactivity_timeout: Some(Duration::from_secs(30)),
            ..Default::default()
        });
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let shared = Arc::new(AgentShared::default());
        let mut agent = FakeAgent {
            allowed_public_key,
            credential,
            shared: shared.clone(),
            rfb: Arc::new(Mutex::new(FakeRfb::new())),
        };
        let task = tokio::spawn(async move {
            let running = agent.run_on_socket(config, &listener);
            let _ = running.await;
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        RunningAgent {
            port,
            host_key_fingerprint,
            shared,
            task,
        }
    }
}
