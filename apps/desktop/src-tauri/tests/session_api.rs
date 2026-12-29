//! Admin session + allowlisted API proxy + inventory verification flows against a real
//! in-process HTTP server.

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::oneshot;

use common::*;
use ownmesh_desktop_lib::core::{ApiRequest, TestHarness};
use serde_json::{json, Value as JsonValue};

const SESSION_COOKIE: &str = "sess_tok_1";
const CSRF_TOKEN: &str = "csrf_tok_1";
const GOOD_PASSWORD: &str = "correct horse battery staple";

struct Sim {
    now: Mutex<i64>,
    inventory: Mutex<String>,
    next_inventory_error: Mutex<Option<TestResponse>>,
    force_401: AtomicBool,
    redirect: AtomicBool,
    totp_required: AtomicBool,
    legacy_session_shape: AtomicBool,
    login_includes_totp_required: AtomicBool,
    metadata_force_401: AtomicBool,
    metadata_unauthenticated: AtomicBool,
    session_get_gate: Mutex<Option<SessionGetGate>>,
    expected_origin: Mutex<String>,
}

struct SessionGetGate {
    entered: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

impl Sim {
    fn new(inventory: String) -> Arc<Self> {
        Arc::new(Sim {
            now: Mutex::new(now_s()),
            inventory: Mutex::new(inventory),
            next_inventory_error: Mutex::new(None),
            force_401: AtomicBool::new(false),
            redirect: AtomicBool::new(false),
            totp_required: AtomicBool::new(false),
            legacy_session_shape: AtomicBool::new(false),
            login_includes_totp_required: AtomicBool::new(false),
            metadata_force_401: AtomicBool::new(false),
            metadata_unauthenticated: AtomicBool::new(false),
            session_get_gate: Mutex::new(None),
            expected_origin: Mutex::new(String::new()),
        })
    }
    fn set_origin(&self, origin: &str) {
        *self.expected_origin.lock().unwrap() = origin.to_string();
    }
    fn arm_session_get_pause(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (entered, wait) = oneshot::channel();
        let (resume, release) = oneshot::channel();
        *self.session_get_gate.lock().unwrap() = Some(SessionGetGate { entered, release });
        (wait, resume)
    }
}

fn authed(req: &TestRequest, sim: &Sim) -> bool {
    let cookie_ok = req
        .header("cookie")
        .map(|c| c.contains(&format!("mesh_admin_session={SESSION_COOKIE}")))
        .unwrap_or(false);
    let csrf_ok = req.header("x-csrf-token") == Some(CSRF_TOKEN);
    let origin_ok = req.header("origin") == Some(sim.expected_origin.lock().unwrap().as_str());
    let ct_ok = req
        .header("content-type")
        .map(|c| c.starts_with("application/json"))
        .unwrap_or(false);
    cookie_ok && csrf_ok && origin_ok && ct_ok
}

fn last_request_to(admin: &TestServer, method: &str, path: &str) -> TestRequest {
    admin
        .requests
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|req| req.method == method && req.path == path)
        .cloned()
        .expect("expected request was not sent")
}

fn count_requests_to(admin: &TestServer, method: &str, path: &str) -> usize {
    admin
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|req| req.method == method && req.path == path)
        .count()
}

fn admin_handler(sim: Arc<Sim>) -> impl Fn(&TestRequest) -> TestResponse + Send + Sync + 'static {
    move |req| {
        let now = *sim.now.lock().unwrap();
        match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/api/v1/session") => {
                let body = req.json_body().unwrap_or(JsonValue::Null);
                let password = body["password"].as_str().unwrap_or("");
                if password == "rate-limit" {
                    return TestResponse::problem(429, "rate_limited", true, Some(30));
                }
                let totp_required = sim.totp_required.load(Ordering::SeqCst);
                let ok = password == GOOD_PASSWORD
                    && (!totp_required || body["code"].as_str() == Some("123456"))
                    && req.header("origin") == Some(sim.expected_origin.lock().unwrap().as_str());
                if !ok {
                    return TestResponse::problem(401, "invalid_credentials", false, None);
                }
                let mut result = json!({
                    "authenticated": true,
                    "csrf": CSRF_TOKEN,
                    "device": { "id": DEVICE_ID, "name": DEVICE_NAME, "kind": "client", "secret": "device-secret" },
                    "expires_at": ownmesh_trust::encoding::format_timestamp(now + 28800),
                    "fresh": true,
                    "fresh_until": ownmesh_trust::encoding::format_timestamp(now + 300),
                    "session_id": "sess_login_secret",
                    "access_token": "login-token-secret",
                    "cookie": "login-cookie-secret"
                });
                if sim.login_includes_totp_required.load(Ordering::SeqCst) {
                    result["totp_required"] = json!(totp_required);
                }
                TestResponse::json(
                    200,
                    result,
                )
                .with_header(
                    "Set-Cookie",
                    &format!("mesh_admin_session={SESSION_COOKIE}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800"),
                )
            }
            ("POST", "/api/v1/session/step-up") => {
                if !authed(req, &sim) {
                    return TestResponse::problem(401, "session_invalid", false, None);
                }
                let body = req.json_body().unwrap_or(JsonValue::Null);
                let password = body["password"].as_str().unwrap_or("");
                if password == "rate-limit" {
                    return TestResponse::problem(429, "rate_limited", true, Some(30));
                }
                if password != GOOD_PASSWORD {
                    return TestResponse::problem(403, "step_up_failed", false, None);
                }
                if sim.totp_required.load(Ordering::SeqCst) && body["code"].as_str() != Some("123456") {
                    return TestResponse::problem(403, "step_up_failed", false, None);
                }
                TestResponse::json(
                    200,
                    json!({
                        "fresh": true,
                        "fresh_until": ownmesh_trust::encoding::format_timestamp(now + 300),
                        "session_id": "sess_stepup_secret",
                        "csrf": "stepup-csrf-secret",
                        "access_token": "stepup-token-secret"
                    }),
                )
            }
            ("DELETE", "/api/v1/session") => {
                if !authed(req, &sim) {
                    return TestResponse::problem(401, "session_invalid", false, None);
                }
                TestResponse::empty(204)
            }
            ("GET", "/api/v1/session") => {
                let gate = sim.session_get_gate.lock().unwrap().take();
                if let Some(gate) = gate {
                    // Keep the runtime available for the concurrent logout or login.
                    // Dropping the test's sender also releases this handler on failure.
                    gate.entered.send(()).unwrap();
                    let _ = tokio::task::block_in_place(|| gate.release.blocking_recv());
                }
                if sim.metadata_force_401.load(Ordering::SeqCst) {
                    return TestResponse::problem(401, "session_invalid", false, None);
                }
                let totp_required = sim.totp_required.load(Ordering::SeqCst);
                if sim.metadata_unauthenticated.load(Ordering::SeqCst) {
                    return TestResponse::json(
                        200,
                        json!({
                            "authenticated": false,
                            "totp_required": totp_required,
                            "https": false,
                            "fresh": false,
                            "fresh_until": null
                        }),
                    );
                }
                let cookie_ok = req
                    .header("cookie")
                    .map(|c| c.contains(&format!("mesh_admin_session={SESSION_COOKIE}")))
                    .unwrap_or(false);
                if !cookie_ok {
                    return TestResponse::json(
                        200,
                        json!({
                            "authenticated": false,
                            "totp_required": totp_required,
                            "https": false,
                            "fresh": false,
                            "fresh_until": null
                        }),
                    );
                }
                if sim.legacy_session_shape.load(Ordering::SeqCst) {
                    return TestResponse::json(
                        200,
                        json!({
                            "authenticated": true,
                            "csrf": CSRF_TOKEN,
                            "device": { "id": DEVICE_ID, "name": DEVICE_NAME },
                            "expires_at": ownmesh_trust::encoding::format_timestamp(now + 28800),
                            "fresh": false,
                            "fresh_until": null,
                            "session_id": "sess_legacy_1"
                        }),
                    );
                }
                TestResponse::json(
                    200,
                    json!({
                        "authenticated": true,
                        "csrf": CSRF_TOKEN,
                        "device": { "id": DEVICE_ID, "name": DEVICE_NAME, "kind": "client", "secret": "device-secret" },
                        "totp_required": totp_required,
                        "https": false,
                        "fresh": false,
                        "fresh_until": null,
                        "session_id": "sess_legacy_secret",
                        "access_token": "get-token-secret",
                        "cookie": "get-cookie-secret",
                        "session": {
                            "id": "sess_harness_1",
                            "expires_at": ownmesh_trust::encoding::format_timestamp(now + 28800)
                        }
                    }),
                )
            }
            ("GET", "/api/v1/inventory") => {
                if let Some(response) = sim.next_inventory_error.lock().unwrap().take() {
                    return response;
                }
                if sim.force_401.load(Ordering::SeqCst) {
                    return TestResponse::problem(401, "session_invalid", false, None);
                }
                let cookie_ok = req
                    .header("cookie")
                    .map(|c| c.contains(&format!("mesh_admin_session={SESSION_COOKIE}")))
                    .unwrap_or(false);
                if !cookie_ok {
                    return TestResponse::problem(401, "session_invalid", false, None);
                }
                TestResponse {
                    status: 200,
                    headers: vec![("Content-Type".into(), "application/json".into())],
                    body: sim.inventory.lock().unwrap().as_bytes().to_vec(),
                }
            }
            ("GET", "/api/v1/overview") => {
                if sim.redirect.load(Ordering::SeqCst) {
                    return TestResponse {
                        status: 302,
                        headers: vec![("Location".into(), "https://evil.example/steal".into())],
                        body: Vec::new(),
                    };
                }
                if sim.force_401.load(Ordering::SeqCst) {
                    return TestResponse::problem(401, "session_invalid", false, None);
                }
                TestResponse::json(200, json!({ "collected_at": "2026-01-01T00:05:00Z", "services": [] }))
            }
            ("GET", "/api/v1/devices/dev_work_pc/host-agent-config?platform=linux&files_root=%2Fsrv%2FMy+Docs&resolve_internal=1") => {
                TestResponse::json(200, json!({
                    "target_id": "dev_work_pc",
                    "files_root": "/srv/My Docs",
                    "initial_pins": { "host_policy_keys": [], "password_ticket_keys": [] }
                }))
            }
            ("POST", "/api/v1/devices/dev_work_pc/actions") => {
                if !authed(req, &sim) {
                    return TestResponse::problem(401, "session_invalid", false, None);
                }
                if req.header("idempotency-key").is_none() {
                    return TestResponse::problem(400, "invalid_request", false, None);
                }
                let body = req.json_body().unwrap_or(JsonValue::Null);
                match body["action"].as_str().unwrap_or("") {
                    "recheck" => {
                        let mut response = TestResponse::json(200, json!({ "ok": true, "action": "recheck" }));
                        response.headers.push(("Idempotent-Replayed".into(), "true".into()));
                        response
                    }
                    "revoke" => TestResponse::problem(403, "fresh_login_required", false, None),
                    "disable" => TestResponse::problem(403, "step_up_failed", false, None),
                    "enable" => TestResponse::problem(429, "rate_limited", true, Some(12)),
                    "rename" => TestResponse::problem(409, "idempotency_in_progress", true, Some(1)),
                    "set-egress" => TestResponse::problem(409, "idempotency_conflict", false, None),
                    "rotate-host-key" => TestResponse::empty(200),
                    "issue-certificate" => TestResponse::empty(204),
                    "rotate-credential" => TestResponse::json(200, json!({})),
                    "enroll-target" => TestResponse::text(200, "not-json"),
                    _ => TestResponse::problem(400, "invalid_request", false, None),
                }
            }
            ("POST", "/api/v1/devices") => {
                if !authed(req, &sim) {
                    return TestResponse::problem(401, "session_invalid", false, None);
                }
                match req.header("idempotency-key") {
                    Some("idem-create-0001") => {
                        TestResponse::json(201, json!({ "id": "dev_new", "name": "pc", "kind": "client" }))
                            .with_header("Idempotent-Replayed", "true")
                            .with_header("Location", "/api/v1/devices/dev_new")
                    }
                    Some("idem-empty-create") => TestResponse::empty(200),
                    _ => TestResponse::problem(400, "invalid_request", false, None),
                }
            }
            ("DELETE", "/api/v1/devices/dev_work_pc") => {
                if !authed(req, &sim) {
                    return TestResponse::problem(401, "session_invalid", false, None);
                }
                if !req.body.is_empty() {
                    return TestResponse::problem(400, "invalid_request", false, None);
                }
                match req.header("idempotency-key") {
                    Some("idem-delete-0001") => {
                        TestResponse::json(202, json!({ "id": "dev_work_pc", "status": "revoked" }))
                            .with_header("Idempotent-Replayed", "true")
                    }
                    Some("idem-empty-delete") => TestResponse::empty(204),
                    _ => TestResponse::problem(400, "invalid_request", false, None),
                }
            }
            ("DELETE", "/api/v1/sessions/sess_done") => {
                if !authed(req, &sim) {
                    return TestResponse::problem(401, "session_invalid", false, None);
                }
                TestResponse::empty(204)
            }
            _ => TestResponse::problem(404, "not_found", false, None),
        }
    }
}

async fn setup(
    dir: &tempfile::TempDir,
) -> (
    TestHarness,
    Arc<Sim>,
    TestServer,
    TestServer,
    TestServer,
    String,
) {
    let inventory = InventorySpec::base("SHA256:esqOr1izuomIuejyf9GUEWNgWTw1ZaxCHkV6uq39rIU=").envelope();
    let sim = Sim::new(inventory);
    let admin = TestServer::start(admin_handler(sim.clone())).await;
    sim.set_origin(&admin.origin);
    let portal = TestServer::start(|_| TestResponse::problem(404, "not_found", false, None)).await;
    let internal = TestServer::start(|_| TestResponse::problem(404, "not_found", false, None)).await;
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
        None,
    );
    harness
        .core
        .bundle_apply_trust(&bundle, true, None, false)
        .await
        .unwrap();
    let locator = locator_for(&bundle);
    (harness, sim, admin, portal, internal, locator)
}

#[tokio::test]
async fn login_step_up_preserves_session_and_only_401_clears_it() {
    let dir = tempfile::tempdir().unwrap();
    let (harness, sim, admin, _portal, _internal, _locator) = setup(&dir).await;
    let core = &harness.core;

    // Unauthenticated state.
    let state = core.session_state();
    assert!(!state.session.authenticated);
    let err = core.inventory_fetch_verified().await.unwrap_err();
    assert_eq!(err.code, "SESSION_INVALID");
    let outcome = core
        .api_request(ApiRequest {
            method: "POST".into(),
            path: "/api/v1/devices/dev_work_pc/actions".into(),
            body: Some(json!({ "action": "recheck" })),
            idempotency_key: Some("idem-key-0001".into()),
        })
        .await
        .unwrap();
    assert_eq!(outcome.status, 401);
    assert_eq!(outcome.problem.unwrap().code, "session_invalid");
    assert!(!outcome.session_expired, "no session existed to expire");

    // Wrong password: structured 401 outcome, no session.
    let outcome = core.auth_login("wrong-pass", Some("123456")).await.unwrap();
    assert_eq!(outcome.status, 401);
    assert!(!outcome.ok);
    assert_eq!(outcome.problem.as_ref().unwrap().code, "invalid_credentials");
    assert!(!core.session_state().session.authenticated);

    // Correct password + TOTP.
    let outcome = core.auth_login(GOOD_PASSWORD, Some("123456")).await.unwrap();
    assert_eq!(outcome.status, 200);
    assert!(outcome.ok);
    let body = outcome.body.as_ref().unwrap();
    assert_eq!(body["fresh"], true);
    assert!(body.get("csrf").is_none(), "csrf must never be returned to the WebView");
    assert!(!serde_json::to_string(&outcome).unwrap().contains(CSRF_TOKEN));
    let login_req = last_request_to(&admin, "POST", "/api/v1/session");
    assert_eq!(login_req.method, "POST");
    assert_eq!(login_req.path, "/api/v1/session");
    assert_eq!(login_req.header("origin"), Some(admin.origin.as_str()));
    assert!(login_req.header("cookie").is_none());

    let state = core.session_state().session;
    assert!(state.authenticated);
    assert!(state.fresh);
    assert_eq!(state.auth_method.as_deref(), Some("password"));
    assert_eq!(
        state.fresh_until.as_deref(),
        Some(ownmesh_trust::encoding::format_timestamp(now_s() + 300).as_str())
    );

    // GET /api/v1/session through the proxy strips csrf from the body.
    let outcome = core
        .api_request(ApiRequest {
            method: "GET".into(),
            path: "/api/v1/session".into(),
            body: None,
            idempotency_key: None,
        })
        .await
        .unwrap();
    assert_eq!(outcome.status, 200);
    assert!(outcome.ok);
    assert!(outcome.body.as_ref().unwrap().get("csrf").is_none());

    let config_path = "/api/v1/devices/dev_work_pc/host-agent-config?platform=linux&files_root=%2Fsrv%2FMy+Docs&resolve_internal=1";
    let config = core
        .api_request(ApiRequest {
            method: "GET".into(),
            path: config_path.into(),
            body: None,
            idempotency_key: None,
        })
        .await
        .unwrap();
    assert!(config.ok);
    assert_eq!(config.body.unwrap()["files_root"], "/srv/My Docs");

    // --- API allowlist and input validation (never reach the server) ---
    let before = admin.request_count();
    let bad_requests: Vec<(ApiRequest, &str)> = vec![
        (
            ApiRequest { method: "GET".into(), path: format!("{config_path}&resolve_internal=1"), body: None, idempotency_key: None },
            "INVALID_INPUT",
        ),
        (
            ApiRequest { method: "GET".into(), path: config_path.replace("resolve_internal=1", "resolve_internal=2"), body: None, idempotency_key: None },
            "INVALID_INPUT",
        ),
        (
            ApiRequest { method: "GET".into(), path: format!("{config_path}&platform=windows"), body: None, idempotency_key: None },
            "INVALID_INPUT",
        ),
        (
            ApiRequest { method: "GET".into(), path: config_path.replace("dev_work_pc", ".."), body: None, idempotency_key: None },
            "INVALID_INPUT",
        ),
        (
            ApiRequest { method: "GET".into(), path: "/api/v1/inventory".into(), body: None, idempotency_key: None },
            "INVALID_INPUT",
        ),
        (
            ApiRequest { method: "GET".into(), path: "/api/v1/bootstrap/0123456789abcdef0123456789abcdef".into(), body: None, idempotency_key: None },
            "INVALID_INPUT",
        ),
        (
            ApiRequest { method: "GET".into(), path: "https://evil.example/api/v1/overview".into(), body: None, idempotency_key: None },
            "INVALID_INPUT",
        ),
        (
            ApiRequest { method: "GET".into(), path: "/api/v1/overview?x=1".into(), body: None, idempotency_key: None },
            "INVALID_INPUT",
        ),
        (
            ApiRequest { method: "GET".into(), path: "/api/v1/devices/..%2f..%2fetc".into(), body: None, idempotency_key: None },
            "INVALID_INPUT",
        ),
        (
            ApiRequest { method: "GET".into(), path: "/api/v1/devices/../../etc".into(), body: None, idempotency_key: None },
            "INVALID_INPUT",
        ),
        (
            ApiRequest { method: "TRACE".into(), path: "/api/v1/overview".into(), body: None, idempotency_key: None },
            "INVALID_INPUT",
        ),
        (
            ApiRequest { method: "GET".into(), path: "/api/v1/overview".into(), body: Some(json!({})), idempotency_key: None },
            "INVALID_INPUT",
        ),
        (
            ApiRequest { method: "POST".into(), path: "/api/v1/devices/dev_work_pc/actions".into(), body: None, idempotency_key: None },
            "INVALID_INPUT",
        ),
        (
            ApiRequest { method: "POST".into(), path: "/api/v1/devices/dev_work_pc/actions".into(), body: Some(json!({})), idempotency_key: None },
            "INVALID_INPUT",
        ),
        (
            ApiRequest { method: "POST".into(), path: "/api/v1/devices/dev_work_pc/actions".into(), body: Some(json!({"action": "pwn"})), idempotency_key: None },
            "INVALID_INPUT",
        ),
        (
            ApiRequest { method: "POST".into(), path: "/api/v1/devices/dev_work_pc/actions".into(), body: Some(json!({"action": "recheck"})), idempotency_key: Some("short".into()) },
            "INVALID_INPUT",
        ),
        (
            ApiRequest { method: "GET".into(), path: "/api/v1/overview".into(), body: None, idempotency_key: Some("idem-key-0001".into()) },
            "INVALID_INPUT",
        ),
        (
            ApiRequest { method: "DELETE".into(), path: "/api/v1/sessions/sess_other".into(), body: None, idempotency_key: Some("idem-key-0001".into()) },
            "INVALID_INPUT",
        ),
        (
            ApiRequest { method: "DELETE".into(), path: "/api/v1/access/rules/dev_a/dev_b".into(), body: None, idempotency_key: Some("idem-key-0001".into()) },
            "INVALID_INPUT",
        ),
        (
            ApiRequest { method: "POST".into(), path: "/api/v1/devices/dev_work_pc/actions".into(), body: Some(json!({"action": "enroll"})), idempotency_key: Some("idem-key-0001".into()) },
            "INVALID_INPUT",
        ),
        (
            ApiRequest { method: "POST".into(), path: "/api/v1/devices/dev_work_pc/actions".into(), body: Some(json!({"action": "recheck", "pad": "x".repeat(70 * 1024)})), idempotency_key: Some("idem-key-0002".into()) },
            "INPUT_TOO_LARGE",
        ),
    ];
    for (req, code) in bad_requests {
        let err = core.api_request(req).await.unwrap_err();
        assert_eq!(err.code, code, "request should be rejected locally: {err:?}");
    }
    for (method, path, body) in [
        ("POST", "/api/v1/devices", Some(json!({"name":"pc"}))),
        ("POST", "/api/v1/devices/dev_work_pc/actions", Some(json!({"action":"recheck"}))),
        ("DELETE", "/api/v1/devices/dev_work_pc", None),
    ] {
        for key in [None, Some(String::new()), Some("short".into()), Some("a".repeat(129)), Some("long/unsafe".into())] {
            let error = core.api_request(ApiRequest {
                method: method.into(), path: path.into(), body: body.clone(), idempotency_key: key,
            }).await.unwrap_err();
            assert_eq!(error.code, "INVALID_INPUT");
        }
    }
    assert_eq!(admin.request_count(), before, "rejected requests must never reach the network");

    // --- authenticated write: Rust injects cookie, CSRF, Origin, Content-Type ---
    let outcome = core
        .api_request(ApiRequest {
            method: "POST".into(),
            path: "/api/v1/devices/dev_work_pc/actions".into(),
            body: Some(json!({ "action": "recheck" })),
            idempotency_key: Some("idem-key-0001".into()),
        })
        .await
        .unwrap();
    assert_eq!(outcome.status, 200);
    assert!(outcome.ok);
    assert_eq!(outcome.body.as_ref().unwrap()["action"], "recheck");
    assert!(outcome.idempotent_replayed);
    let req = admin.last_request().unwrap();
    assert_eq!(
        req.header("cookie"),
        Some(format!("mesh_admin_session={SESSION_COOKIE}").as_str())
    );
    assert_eq!(req.header("x-csrf-token"), Some(CSRF_TOKEN));
    assert_eq!(req.header("origin"), Some(admin.origin.as_str()));
    assert_eq!(req.header("idempotency-key"), Some("idem-key-0001"));
    assert_eq!(req.json_body().unwrap()["action"], "recheck");

    // --- create/delete replay markers and exact key forwarding ---
    let outcome = core
        .api_request(ApiRequest {
            method: "POST".into(),
            path: "/api/v1/devices".into(),
            body: Some(json!({ "name": "pc", "kind": "client" })),
            idempotency_key: Some("idem-create-0001".into()),
        })
        .await
        .unwrap();
    assert_eq!(outcome.status, 201);
    assert!(outcome.ok);
    assert!(outcome.idempotent_replayed);
    let req = admin.last_request().unwrap();
    assert_eq!(req.method, "POST");
    assert_eq!(req.path, "/api/v1/devices");
    assert_eq!(req.header("idempotency-key"), Some("idem-create-0001"));
    assert_eq!(req.header("origin"), Some(admin.origin.as_str()));
    assert!(req.header("x-csrf-token").is_some());

    let outcome = core
        .api_request(ApiRequest {
            method: "DELETE".into(),
            path: "/api/v1/devices/dev_work_pc".into(),
            body: None,
            idempotency_key: Some("idem-delete-0001".into()),
        })
        .await
        .unwrap();
    assert_eq!(outcome.status, 202);
    assert!(outcome.ok);
    assert!(outcome.idempotent_replayed);
    let req = admin.last_request().unwrap();
    assert_eq!(req.method, "DELETE");
    assert_eq!(req.path, "/api/v1/devices/dev_work_pc");
    assert_eq!(req.header("idempotency-key"), Some("idem-delete-0001"));
    assert!(req.body.is_empty());

    // --- idempotency conflicts keep their contract code and retry metadata ---
    let outcome = core
        .api_request(ApiRequest {
            method: "POST".into(),
            path: "/api/v1/devices/dev_work_pc/actions".into(),
            body: Some(json!({ "action": "rename", "display_title": "new" })),
            idempotency_key: Some("idem-key-0004".into()),
        })
        .await
        .unwrap();
    assert_eq!(outcome.status, 409);
    assert!(!outcome.ok);
    let problem = outcome.problem.as_ref().unwrap();
    assert_eq!(problem.code, "idempotency_in_progress");
    assert!(problem.retryable);
    assert_eq!(problem.retry_after_s, Some(1));

    let outcome = core
        .api_request(ApiRequest {
            method: "POST".into(),
            path: "/api/v1/devices/dev_work_pc/actions".into(),
            body: Some(json!({ "action": "set-egress", "egress_pref": "auto" })),
            idempotency_key: Some("idem-key-0005".into()),
        })
        .await
        .unwrap();
    assert_eq!(outcome.status, 409);
    assert!(!outcome.ok);
    assert_eq!(outcome.problem.as_ref().unwrap().code, "idempotency_conflict");
    assert!(!outcome.problem.as_ref().unwrap().retryable);

    // --- empty, non-JSON and non-object 2xx device writes are unconfirmed ---
    for (action, status) in [
        ("rotate-host-key", 200),
        ("issue-certificate", 204),
        ("rotate-credential", 200),
        ("enroll-target", 200),
    ] {
        let outcome = core
            .api_request(ApiRequest {
                method: "POST".into(),
                path: "/api/v1/devices/dev_work_pc/actions".into(),
                body: Some(json!({ "action": action })),
                idempotency_key: Some(format!("idem-uncertain-{action}")),
            })
            .await
            .unwrap();
        assert_eq!(outcome.status, status);
        assert!(!outcome.ok);
        assert!(outcome.body.is_none());
        let problem = outcome.problem.as_ref().unwrap();
        assert_eq!(problem.code, "unavailable");
        assert!(problem.retryable);
    }
    let outcome = core
        .api_request(ApiRequest {
            method: "POST".into(),
            path: "/api/v1/devices".into(),
            body: Some(json!({ "name": "pc", "kind": "client" })),
            idempotency_key: Some("idem-empty-create".into()),
        })
        .await
        .unwrap();
    assert_eq!(outcome.status, 200);
    assert!(!outcome.ok);
    assert!(outcome.body.is_none());
    assert_eq!(outcome.problem.as_ref().unwrap().code, "unavailable");
    assert!(outcome.problem.as_ref().unwrap().retryable);
    let outcome = core
        .api_request(ApiRequest {
            method: "DELETE".into(),
            path: "/api/v1/devices/dev_work_pc".into(),
            body: None,
            idempotency_key: Some("idem-empty-delete".into()),
        })
        .await
        .unwrap();
    assert_eq!(outcome.status, 204);
    assert!(!outcome.ok);
    assert!(outcome.body.is_none());
    assert_eq!(outcome.problem.as_ref().unwrap().code, "unavailable");
    assert!(outcome.problem.as_ref().unwrap().retryable);
    // Non-device endpoints keep their valid empty 204 success contract.
    let outcome = core
        .api_request(ApiRequest {
            method: "DELETE".into(),
            path: "/api/v1/sessions/sess_done".into(),
            body: None,
            idempotency_key: None,
        })
        .await
        .unwrap();
    assert_eq!(outcome.status, 204);
    assert!(outcome.ok);
    assert!(outcome.body.is_none());

    // 403 fresh_login_required is passed through unchanged; session stays intact.
    let outcome = core
        .api_request(ApiRequest {
            method: "POST".into(),
            path: "/api/v1/devices/dev_work_pc/actions".into(),
            body: Some(json!({ "action": "revoke" })),
            idempotency_key: Some("idem-key-0003".into()),
        })
        .await
        .unwrap();
    assert_eq!(outcome.status, 403);
    assert!(!outcome.ok);
    assert_eq!(outcome.problem.as_ref().unwrap().code, "fresh_login_required");
    assert!(!outcome.session_expired);
    assert!(core.session_state().session.authenticated);

    // --- step-up: failure and rate limit stay dialog-local and preserve the session ---
    let outcome = core.auth_step_up("wrong-pass", None).await.unwrap();
    assert_eq!(outcome.status, 403);
    assert!(!outcome.ok);
    assert_eq!(outcome.problem.as_ref().unwrap().code, "step_up_failed");
    assert!(!outcome.session_expired);
    let state = core.session_state().session;
    assert!(state.authenticated, "step_up failure must not log out");
    assert!(state.fresh);
    assert_eq!(
        state.fresh_until.as_deref(),
        Some(ownmesh_trust::encoding::format_timestamp(now_s() + 300).as_str())
    );
    let req = admin.last_request().unwrap();
    assert_eq!(req.path, "/api/v1/session/step-up");
    assert_eq!(req.header("x-csrf-token"), Some(CSRF_TOKEN));
    assert!(req.header("cookie").is_some());
    // Session still works after failed step-up.
    assert!(core.session_state().session.authenticated);

    let outcome = core.auth_step_up("rate-limit", None).await.unwrap();
    assert_eq!(outcome.status, 429);
    assert_eq!(outcome.problem.as_ref().unwrap().code, "rate_limited");
    assert_eq!(outcome.problem.as_ref().unwrap().retry_after_s, Some(30));
    assert!(!outcome.session_expired);
    assert!(core.session_state().session.authenticated);

    // Fresh expires on the client clock; successful step-up extends fresh_until and keeps
    // the same session/cookie/CSRF.
    harness.clock.advance(400);
    assert!(core.session_state().session.authenticated);
    assert!(!core.session_state().session.fresh);
    *sim.now.lock().unwrap() = now_s() + 400;
    let outcome = core.auth_step_up(GOOD_PASSWORD, None).await.unwrap();
    assert_eq!(outcome.status, 200);
    assert!(outcome.ok);
    assert!(core.session_state().session.authenticated);
    assert!(core.session_state().session.fresh);
    assert_eq!(
        core.session_state().session.fresh_until.as_deref(),
        Some(ownmesh_trust::encoding::format_timestamp(now_s() + 700).as_str())
    );
    let req = admin.last_request().unwrap();
    assert_eq!(
        req.header("cookie"),
        Some(format!("mesh_admin_session={SESSION_COOKIE}").as_str()),
        "cookie must be preserved across step-up"
    );

    // --- only 401 session_invalid clears the Rust session ---
    core.inventory_fetch_verified().await.unwrap();
    assert!(core.remote_prepare(TARGET_ID, "view").is_ok());
    sim.force_401.store(true, Ordering::SeqCst);
    let outcome = core
        .api_request(ApiRequest {
            method: "GET".into(),
            path: "/api/v1/overview".into(),
            body: None,
            idempotency_key: None,
        })
        .await
        .unwrap();
    assert_eq!(outcome.status, 401);
    assert_eq!(outcome.problem.as_ref().unwrap().code, "session_invalid");
    assert!(outcome.session_expired);
    assert_eq!(core.remote_prepare(TARGET_ID, "view").unwrap_err().code, "INVENTORY_REQUIRED");
    assert!(!core.session_state().session.authenticated);
    assert!(core.session_state().session.fresh_until.is_none());

    // --- re-login, then redirects are never followed ---
    sim.force_401.store(false, Ordering::SeqCst);
    let outcome = core.auth_login(GOOD_PASSWORD, Some("123456")).await.unwrap();
    assert!(outcome.ok);
    sim.redirect.store(true, Ordering::SeqCst);
    let outcome = core
        .api_request(ApiRequest {
            method: "GET".into(),
            path: "/api/v1/overview".into(),
            body: None,
            idempotency_key: None,
        })
        .await
        .unwrap();
    assert_eq!(outcome.status, 302);
    assert!(!outcome.ok);
    assert_eq!(outcome.problem.as_ref().unwrap().code, "unexpected_redirect");
    sim.redirect.store(false, Ordering::SeqCst);

    // --- logout: server DELETE with cookie/CSRF/Origin, then local clear ---
    let logout = core.auth_logout().await.unwrap();
    assert!(logout.local_cleared);
    assert_eq!(logout.server_status, Some(204));
    assert!(!core.session_state().session.authenticated);
    let req = admin.last_request().unwrap();
    assert_eq!(req.method, "DELETE");
    assert_eq!(req.path, "/api/v1/session");
    assert_eq!(req.header("x-csrf-token"), Some(CSRF_TOKEN));
    // Logout is idempotent locally even when already signed out.
    let again = core.auth_logout().await.unwrap();
    assert!(again.local_cleared);
    assert_eq!(again.server_status, None);
}

#[tokio::test]
async fn totp_required_metadata_and_codes_round_trip_to_backend() {
    let dir = tempfile::tempdir().unwrap();
    let (harness, sim, admin, _portal, _internal, _locator) = setup(&dir).await;
    let core = &harness.core;
    let expected_expiry = ownmesh_trust::encoding::format_timestamp(now_s() + 28800);

    // TOTP enabled: login carries the code to the backend.
    sim.totp_required.store(true, Ordering::SeqCst);
    let rejected = core.auth_login(GOOD_PASSWORD, None).await.unwrap();
    assert_eq!(rejected.status, 401);
    assert_eq!(rejected.problem.as_ref().unwrap().code, "invalid_credentials");
    assert!(rejected.body.is_none());
    assert!(!core.session_state().session.authenticated);
    let rejected_req = admin.last_request().unwrap();
    assert_eq!(rejected_req.path, "/api/v1/session");
    assert!(rejected_req.json_body().unwrap().get("code").is_none());

    let outcome = core.auth_login(GOOD_PASSWORD, Some("123456")).await.unwrap();
    assert_eq!(outcome.status, 200);
    assert!(outcome.ok);
    let login_body = outcome.body.as_ref().unwrap();
    assert_eq!(login_body["fresh"], true);
    assert_eq!(login_body["totp_required"], true);
    assert_eq!(login_body["device"]["id"], DEVICE_ID);
    assert_eq!(login_body["session"]["expires_at"].as_str(), Some(expected_expiry.as_str()));
    assert_eq!(login_body["expires_at"].as_str(), Some(expected_expiry.as_str()));
    assert!(login_body["session"].get("id").is_none(), "session id must not cross IPC");
    assert!(login_body.get("csrf").is_none());
    let serialized_login = serde_json::to_string(&outcome).unwrap();
    assert!(!serialized_login.contains(CSRF_TOKEN));
    assert!(!serialized_login.contains("sess_harness_1"));
    assert!(!serialized_login.contains("sess_login_secret"));
    assert!(!serialized_login.contains("login-token-secret"));
    assert!(!serialized_login.contains("login-cookie-secret"));
    assert!(!serialized_login.contains("device-secret"));
    let login_req = last_request_to(&admin, "POST", "/api/v1/session");
    assert_eq!(login_req.method, "POST");
    assert_eq!(login_req.path, "/api/v1/session");
    assert_eq!(login_req.json_body().unwrap()["code"], "123456");
    let refresh_req = admin.last_request().unwrap();
    assert_eq!(refresh_req.method, "GET");
    assert_eq!(refresh_req.path, "/api/v1/session");
    assert_eq!(
        refresh_req.header("cookie"),
        Some(format!("mesh_admin_session={SESSION_COOKIE}").as_str())
    );

    // The authoritative GET /session snapshot keeps totp_required and nested expiry,
    // while the Rust boundary strips csrf and the current session id.
    let outcome = core
        .api_request(ApiRequest {
            method: "GET".into(),
            path: "/api/v1/session".into(),
            body: None,
            idempotency_key: None,
        })
        .await
        .unwrap();
    assert_eq!(outcome.status, 200);
    assert!(outcome.ok);
    let body = outcome.body.as_ref().unwrap();
    assert_eq!(body["totp_required"], true);
    assert_eq!(body["session"]["expires_at"].as_str(), Some(expected_expiry.as_str()));
    assert_eq!(body["device"]["id"], DEVICE_ID);
    assert!(body["session"].get("id").is_none(), "session id must not cross IPC");
    assert!(body.get("csrf").is_none());
    let serialized = serde_json::to_string(&outcome).unwrap();
    assert!(!serialized.contains(CSRF_TOKEN));
    assert!(!serialized.contains("sess_harness_1"));
    assert!(!serialized.contains("sess_legacy_secret"));
    assert!(!serialized.contains("get-token-secret"));
    assert!(!serialized.contains("get-cookie-secret"));
    assert!(!serialized.contains("device-secret"));
    let session_req = admin.last_request().unwrap();
    assert_eq!(session_req.method, "GET");
    assert_eq!(session_req.path, "/api/v1/session");
    assert_eq!(
        session_req.header("cookie"),
        Some(format!("mesh_admin_session={SESSION_COOKIE}").as_str())
    );
    let view = core.session_state().session;
    assert_eq!(view.totp_required, Some(true));
    assert_eq!(view.session.as_ref().map(|s| s.expires_at.as_str()), Some(expected_expiry.as_str()));
    let view_json = serde_json::to_string(&view).unwrap();
    assert!(!view_json.contains("sess_harness_1"));
    assert!(!view_json.contains(CSRF_TOKEN));
    assert!(!view_json.contains("device-secret"));

    // Missing code is rejected by the backend; the valid session is preserved.
    let outcome = core.auth_step_up(GOOD_PASSWORD, None).await.unwrap();
    assert_eq!(outcome.status, 403);
    assert_eq!(outcome.problem.as_ref().unwrap().code, "step_up_failed");
    assert!(core.session_state().session.authenticated);
    let missing_code_req = admin.last_request().unwrap();
    assert_eq!(missing_code_req.path, "/api/v1/session/step-up");
    assert!(missing_code_req.json_body().unwrap().get("code").is_none());

    // Correct code is forwarded to the step-up endpoint.
    let outcome = core.auth_step_up(GOOD_PASSWORD, Some("123456")).await.unwrap();
    assert!(outcome.ok);
    let serialized_stepup = serde_json::to_string(&outcome).unwrap();
    assert!(!serialized_stepup.contains("sess_stepup_secret"));
    assert!(!serialized_stepup.contains("stepup-token-secret"));
    assert!(!serialized_stepup.contains("stepup-csrf-secret"));
    let step_up_req = admin.last_request().unwrap();
    assert_eq!(step_up_req.path, "/api/v1/session/step-up");
    assert_eq!(step_up_req.json_body().unwrap()["code"], "123456");

    // Legacy GET /session shape (top-level expiry/session_id/csrf) is accepted;
    // identifiers and secrets are stripped while expiry and the cached TOTP flag stay.
    sim.legacy_session_shape.store(true, Ordering::SeqCst);
    let outcome = core
        .api_request(ApiRequest {
            method: "GET".into(),
            path: "/api/v1/session".into(),
            body: None,
            idempotency_key: None,
        })
        .await
        .unwrap();
    assert!(outcome.ok);
    let body = outcome.body.as_ref().unwrap();
    assert_eq!(body["expires_at"].as_str(), Some(expected_expiry.as_str()));
    assert_eq!(body["session"]["expires_at"].as_str(), Some(expected_expiry.as_str()));
    assert!(body.get("session_id").is_none());
    assert!(body.get("csrf").is_none());
    assert!(body.get("access_token").is_none());
    assert!(body.get("cookie").is_none());
    assert!(body["session"].get("id").is_none());
    assert_eq!(core.session_state().session.totp_required, Some(true));

    // TOTP disabled: login and step-up omit the code; GET /session reports false.
    core.auth_logout().await.unwrap();
    sim.legacy_session_shape.store(false, Ordering::SeqCst);
    sim.totp_required.store(false, Ordering::SeqCst);
    let outcome = core.auth_login(GOOD_PASSWORD, None).await.unwrap();
    assert!(outcome.ok);
    assert_eq!(outcome.body.as_ref().unwrap()["totp_required"], false);
    let login_req = last_request_to(&admin, "POST", "/api/v1/session");
    assert_eq!(login_req.path, "/api/v1/session");
    assert!(login_req.json_body().unwrap().get("code").is_none());
    let outcome = core
        .api_request(ApiRequest {
            method: "GET".into(),
            path: "/api/v1/session".into(),
            body: None,
            idempotency_key: None,
        })
        .await
        .unwrap();
    assert_eq!(outcome.body.as_ref().unwrap()["totp_required"], false);
    assert_eq!(core.session_state().session.totp_required, Some(false));

    harness.clock.advance(400);
    *sim.now.lock().unwrap() = now_s() + 400;
    let outcome = core.auth_step_up(GOOD_PASSWORD, None).await.unwrap();
    assert!(outcome.ok);
    let step_up_req = admin.last_request().unwrap();
    assert_eq!(step_up_req.path, "/api/v1/session/step-up");
    assert!(step_up_req.json_body().unwrap().get("code").is_none());
}

#[tokio::test]
async fn login_runs_metadata_fallback_only_when_post_omits_totp_required() {
    let dir = tempfile::tempdir().unwrap();
    let (harness, sim, admin, _portal, _internal, _locator) = setup(&dir).await;
    let core = &harness.core;
    let expected_expiry = ownmesh_trust::encoding::format_timestamp(now_s() + 28800);
    sim.totp_required.store(true, Ordering::SeqCst);

    // Current POST contract omits totp_required, so the GET /session fallback runs.
    let gets_before = count_requests_to(&admin, "GET", "/api/v1/session");
    let outcome = core.auth_login(GOOD_PASSWORD, Some("123456")).await.unwrap();
    assert!(outcome.ok);
    assert_eq!(outcome.body.as_ref().unwrap()["totp_required"], true);
    assert_eq!(count_requests_to(&admin, "GET", "/api/v1/session"), gets_before + 1);
    core.auth_logout().await.unwrap();

    // A newer POST payload carrying totp_required must not trigger a second GET.
    sim.login_includes_totp_required.store(true, Ordering::SeqCst);
    let gets_before = count_requests_to(&admin, "GET", "/api/v1/session");
    let outcome = core.auth_login(GOOD_PASSWORD, Some("123456")).await.unwrap();
    assert!(outcome.ok);
    let body = outcome.body.as_ref().unwrap();
    assert_eq!(body["totp_required"], true);
    assert_eq!(body["session"]["expires_at"].as_str(), Some(expected_expiry.as_str()));
    assert_eq!(count_requests_to(&admin, "GET", "/api/v1/session"), gets_before);
    assert_eq!(core.session_state().session.totp_required, Some(true));
    assert_eq!(
        core.session_state().session.session.as_ref().map(|s| s.expires_at.as_str()),
        Some(expected_expiry.as_str())
    );
}

#[tokio::test]
async fn login_rejects_invalid_metadata_fallback_snapshot() {
    for (force_401, unauthenticated) in [(true, false), (false, true)] {
        let dir = tempfile::tempdir().unwrap();
        let (harness, sim, admin, _portal, _internal, _locator) = setup(&dir).await;
        sim.totp_required.store(true, Ordering::SeqCst);
        sim.metadata_force_401.store(force_401, Ordering::SeqCst);
        sim.metadata_unauthenticated.store(unauthenticated, Ordering::SeqCst);

        let outcome = harness.core.auth_login(GOOD_PASSWORD, Some("123456")).await.unwrap();
        assert_eq!(outcome.status, 401);
        assert!(!outcome.ok);
        assert_eq!(outcome.problem.as_ref().unwrap().code, "session_invalid");
        assert!(outcome.session_expired, "invalid metadata must clear the new session");
        assert!(outcome.body.is_none());
        let state = harness.core.session_state().session;
        assert!(!state.authenticated);
        assert!(state.fresh_until.is_none());
        assert!(state.session.is_none());
        assert!(state.totp_required.is_none());
        assert_eq!(count_requests_to(&admin, "GET", "/api/v1/session"), 1);
        let req = last_request_to(&admin, "GET", "/api/v1/session");
        assert_eq!(req.path, "/api/v1/session");
        assert!(req.header("cookie").is_some());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_logout_during_metadata_refresh_discards_old_login() {
    let dir = tempfile::tempdir().unwrap();
    let (harness, sim, admin, _portal, _internal, _locator) = setup(&dir).await;
    sim.totp_required.store(true, Ordering::SeqCst);
    let (entered, resume) = sim.arm_session_get_pause();

    let core = harness.core.clone();
    let login = tokio::spawn(async move { core.auth_login(GOOD_PASSWORD, Some("123456")).await });
    tokio::time::timeout(Duration::from_secs(10), entered).await.unwrap().unwrap();

    let logout = harness.core.auth_logout().await.unwrap();
    assert!(logout.local_cleared);
    assert!(!harness.core.session_state().session.authenticated);

    resume.send(()).unwrap();
    let outcome = login.await.unwrap();
    assert_eq!(outcome.unwrap_err().code, "SESSION_CHANGED");
    let state = harness.core.session_state().session;
    assert!(!state.authenticated);
    assert!(state.session.is_none());
    assert!(state.totp_required.is_none());
    assert_eq!(count_requests_to(&admin, "POST", "/api/v1/session"), 1);
    assert_eq!(count_requests_to(&admin, "GET", "/api/v1/session"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_relogin_during_metadata_refresh_never_mutates_or_returns_new_session() {
    for stale_invalid in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (harness, sim, _admin, _portal, _internal, _locator) = setup(&dir).await;
        sim.totp_required.store(true, Ordering::SeqCst);
        let (entered, resume) = sim.arm_session_get_pause();

        let core1 = harness.core.clone();
        let first_login =
            tokio::spawn(async move { core1.auth_login(GOOD_PASSWORD, Some("123456")).await });
        tokio::time::timeout(Duration::from_secs(10), entered).await.unwrap().unwrap();

        // A newer login replaces the generation while the old metadata GET is in flight.
        let second = harness.core.auth_login(GOOD_PASSWORD, Some("123456")).await.unwrap();
        assert!(second.ok);
        let second_state = harness.core.session_state().session;
        assert!(second_state.authenticated);
        assert_eq!(second_state.totp_required, Some(true));
        let second_fresh_until = second_state.fresh_until.clone();

        if stale_invalid {
            sim.metadata_unauthenticated.store(true, Ordering::SeqCst);
        } else {
            // If stale metadata were applied, the new generation's TOTP flag would flip.
            sim.totp_required.store(false, Ordering::SeqCst);
        }
        resume.send(()).unwrap();
        let stale = first_login.await.unwrap();
        assert_eq!(stale.unwrap_err().code, "SESSION_CHANGED");
        sim.metadata_unauthenticated.store(false, Ordering::SeqCst);
        sim.totp_required.store(true, Ordering::SeqCst);

        let after = harness.core.session_state().session;
        assert!(after.authenticated, "stale refresh must not clear the newer session");
        assert_eq!(after.totp_required, Some(true));
        assert_eq!(after.fresh_until, second_fresh_until);
        let still_valid = harness
            .core
            .api_request(ApiRequest {
                method: "GET".into(),
                path: "/api/v1/session".into(),
                body: None,
                idempotency_key: None,
            })
            .await
            .unwrap();
        assert!(still_valid.ok);
        assert_eq!(still_valid.body.as_ref().unwrap()["authenticated"], true);
    }
}

#[tokio::test]
async fn inventory_outage_keeps_current_grants_but_denial_withdraws_them() {
    let dir = tempfile::tempdir().unwrap();
    let (harness, sim, _admin, _portal, _internal, _locator) = setup(&dir).await;
    let core = &harness.core;
    assert!(core.auth_login(GOOD_PASSWORD, Some("123456")).await.unwrap().ok);
    core.inventory_fetch_verified().await.unwrap();
    *sim.next_inventory_error.lock().unwrap() = Some(TestResponse::problem(503, "unavailable", true, None));
    assert_eq!(core.inventory_fetch_verified().await.unwrap_err().code, "INVENTORY_UNAVAILABLE");
    assert!(core.remote_prepare(TARGET_ID, "view").is_ok());
    for (status, reason) in [(403, "permission_denied"), (503, "restore_quarantined")] {
        *sim.next_inventory_error.lock().unwrap() = Some(TestResponse::problem(status, reason, false, None));
        assert!(core.inventory_fetch_verified().await.is_err());
        assert_eq!(core.remote_prepare(TARGET_ID, "view").unwrap_err().code, "INVENTORY_REQUIRED");
        assert!(core.session_state().session.authenticated);
        core.inventory_fetch_verified().await.unwrap();
    }
}

#[tokio::test]
async fn inventory_poll_and_reconnect_can_verify_the_same_signed_document() {
    let dir = tempfile::tempdir().unwrap();
    let (harness, _sim, _admin, _portal, _internal, _locator) = setup(&dir).await;
    let core = &harness.core;
    assert!(core.auth_login(GOOD_PASSWORD, Some("123456")).await.unwrap().ok);
    let (poll, reconnect) = tokio::join!(core.inventory_fetch_verified(), core.inventory_fetch_verified());
    let (poll, reconnect) = (poll.unwrap(), reconnect.unwrap());
    assert!(poll.verified && reconnect.verified);
    assert_eq!(poll.sequence, reconnect.sequence);
    let path = dir.path().join("instance.json");
    let persisted = std::fs::read(&path).unwrap();
    harness.clock.advance(15);
    let next = core.inventory_fetch_verified().await.unwrap();
    assert_eq!(next.sequence, poll.sequence);
    assert!(std::fs::read(path).unwrap() == persisted, "a cached poll must not change the instance");
    assert!(core.remote_prepare(TARGET_ID, "view").is_ok());
}

#[tokio::test]
async fn inventory_fetch_verify_fail_closed_and_prepare() {
    let dir = tempfile::tempdir().unwrap();
    let (harness, sim, admin, _portal, _internal, _locator) = setup(&dir).await;
    let core = &harness.core;
    let spec = InventorySpec::base("SHA256:esqOr1izuomIuejyf9GUEWNgWTw1ZaxCHkV6uq39rIU=");

    // No verified inventory yet.
    let err = core.remote_prepare(TARGET_ID, "control").unwrap_err();
    assert_eq!(err.code, "INVENTORY_REQUIRED");

    let login = core.auth_login(GOOD_PASSWORD, Some("123456")).await.unwrap();
    assert!(login.ok);

    // --- fetch + verify against persisted trust state ---
    let view = core.inventory_fetch_verified().await.unwrap();
    assert!(view.verified);
    assert_eq!(view.revision, 1);
    assert_eq!(view.sequence, 1);
    assert_eq!(view.subject_device_id, DEVICE_ID);
    assert_eq!(view.authenticated_kids, vec!["ta_k0".to_string()]);
    assert!(!view.targets.is_empty());
    let target = &view.targets[0];
    assert_eq!(target.target_id, TARGET_ID);
    assert_eq!(target.name, TARGET_NAME);
    assert_eq!(target.addresses, vec!["127.0.0.1".to_string()]);
    assert_eq!(target.grant.remote, "control");
    assert_eq!(target.grant.files, "read");
    assert!(target.grant.clipboard);
    assert_eq!(target.certificate.revision, 1);
    assert_eq!(target.certificate.certificate_id.len(), 32);
    assert_eq!(target.certificate.ssh_host_fingerprint, spec.host_fingerprint);
    assert!(target.certificate_valid_now);
    assert!(!target.revoked);
    assert!(view.sessions_ended.is_empty());
    let req = admin.last_request().unwrap();
    assert_eq!(req.method, "GET");
    assert_eq!(req.path, "/api/v1/inventory");

    // Atomically persisted high-water mark.
    let read_instance = || {
        serde_json::from_slice::<JsonValue>(&std::fs::read(dir.path().join("instance.json")).unwrap()).unwrap()
    };
    let instance_json = read_instance();
    assert_eq!(instance_json["trust_state"]["highest_sequence"], 1);
    assert_eq!(instance_json["trust_state"]["highest_revision"], 1);

    // --- remote.prepare: grant-driven effective mode ---
    let prep = core.remote_prepare(TARGET_ID, "view").unwrap();
    assert_eq!(prep.mode, "view");
    assert_eq!(prep.effective_mode, "view");
    assert!(!prep.control_allowed);
    assert!(!prep.clipboard_allowed, "view-only sessions never get clipboard");
    assert_eq!(prep.host, "127.0.0.1");
    assert_eq!(prep.certificate_revision, 1);
    let prep = core.remote_prepare(TARGET_ID, "control").unwrap();
    assert!(prep.control_allowed);
    assert!(prep.clipboard_allowed);
    assert_eq!(prep.inventory_expires, "2026-01-02T00:00:00Z");
    let err = core.remote_prepare("dev_missing", "control").unwrap_err();
    assert_eq!(err.code, "GRANT_DENIED");
    assert_eq!(err.details.as_ref().unwrap()["reason"], "target_not_in_inventory");
    let err = core.remote_prepare(TARGET_ID, "admin").unwrap_err();
    assert_eq!(err.code, "INVALID_INPUT");

    // Identical replay is idempotent and does not end sessions.
    let replay = core.inventory_verify(&spec.envelope()).await.unwrap();
    assert_eq!(replay.sequence, 1);
    assert!(replay.sessions_ended.is_empty());

    // --- expired inventory: rejected, not advanced, no fail-closed latch ---
    let mut expired_spec = spec.clone();
    expired_spec.sequence = 2;
    expired_spec.expires = now_s() - 5;
    let err = core.inventory_verify(&expired_spec.envelope()).await.unwrap_err();
    assert_eq!(err.code, "POLICY_INVALID");
    assert_eq!(err.details.as_ref().unwrap()["reason"], "inventory_expired");
    assert_eq!(err.details.as_ref().unwrap()["fail_closed"], false);
    assert!(core.trust_status().fail_closed.is_none());

    // expires == now is already expired and must never be accepted.
    let mut boundary_spec = spec.clone();
    boundary_spec.sequence = 2;
    boundary_spec.expires = now_s();
    let err = core.inventory_verify(&boundary_spec.envelope()).await.unwrap_err();
    assert_eq!(err.code, "POLICY_INVALID");
    assert_eq!(err.details.as_ref().unwrap()["reason"], "inventory_expired");
    assert_eq!(err.details.as_ref().unwrap()["fail_closed"], false);
    assert!(core.trust_status().fail_closed.is_none());
    assert_eq!(
        core.instance_current().verified_inventory.unwrap().sequence,
        1,
        "boundary-expired inventory must not advance state"
    );

    // --- subject binding ---
    let persisted_before = std::fs::read(dir.path().join("instance.json")).unwrap();
    let mut wrong_subject = spec.clone();
    wrong_subject.subject = "dev_other".into();
    wrong_subject.sequence = 2;
    wrong_subject.revision = 2;
    let err = core.inventory_verify(&wrong_subject.envelope()).await.unwrap_err();
    assert_eq!(err.code, "TRUST_ANCHOR_MISMATCH");
    assert_eq!(
        err.details.as_ref(),
        Some(&json!({ "reason": "inventory_subject_mismatch" })),
        "external mismatch shape must stay stable and carry no device identifiers"
    );
    let serialized = serde_json::to_string(&err).unwrap();
    assert!(!serialized.contains("dev_other"));
    assert!(!serialized.contains(DEVICE_ID));
    assert!(core.trust_status().fail_closed.is_none());
    assert_eq!(
        core.instance_current().verified_inventory.unwrap().sequence,
        1,
        "rejected inventory must not advance state"
    );
    assert_eq!(
        std::fs::read(dir.path().join("instance.json")).unwrap(),
        persisted_before,
        "rejected wrong-subject candidate must not be persisted"
    );

    // --- unpinned/wrong signature -> fail closed, sessions blocked, latch until reset ---
    let mut forged = spec.clone();
    forged.sequence = 2;
    forged.revision = 2;
    forged.signer_seed = OTHER_SEED;
    forged.signer_kid = "ta_k0".into();
    let err = core.inventory_verify(&forged.envelope()).await.unwrap_err();
    assert_eq!(err.code, "TRUST_KEY_UNKNOWN");
    assert_eq!(err.details.as_ref().unwrap()["fail_closed"], true);
    assert_eq!(err.details.as_ref().unwrap()["reason"], "signature_verification_failed");
    let status = core.trust_status();
    assert!(status.fail_closed.is_some());
    assert!(status.verified_inventory.is_none(), "verified snapshot cleared on fail-closed");
    let err = core.inventory_fetch_verified().await.unwrap_err();
    assert_eq!(err.code, "TRUST_FAIL_CLOSED");
    let err = core.remote_prepare(TARGET_ID, "control").unwrap_err();
    assert_eq!(err.code, "TRUST_FAIL_CLOSED");
    let err = core.trust_reset(false).await.unwrap_err();
    assert_eq!(err.code, "CONFIRMATION_REQUIRED");
    let reset = core.trust_reset(true).await.unwrap();
    assert!(reset.fail_closed_cleared);
    assert!(core.trust_status().fail_closed.is_none());

    // State was preserved across the failed verification (high-water mark still 1).
    let replay = core.inventory_verify(&spec.envelope()).await.unwrap();
    assert_eq!(replay.sequence, 1);

    // --- rollback triggers fail closed -----------------------------------------------------------------
    // First advance the high-water mark with an expiry-only refresh (same content, seq 4).
    let mut advance = spec.clone();
    advance.sequence = 4;
    advance.issued_at = now_s();
    advance.expires = now_s() + 86_400;
    let advanced = core.inventory_verify(&advance.envelope()).await.unwrap();
    assert_eq!(advanced.sequence, 4);
    assert_eq!(advanced.revision, 1);
    assert_eq!(read_instance()["trust_state"]["highest_sequence"], 4);

    let mut rollback = spec.clone();
    rollback.revision = 2;
    rollback.sequence = 2;
    rollback.grant_remote = "view".into();
    rollback.grant_clipboard = false;
    let rollback_err = core.inventory_verify(&rollback.envelope()).await.unwrap_err();
    assert_eq!(rollback_err.code, "TRUST_ROLLBACK", "err={rollback_err:?}");
    let err = rollback_err;
    assert_eq!(err.details.as_ref().unwrap()["fail_closed"], true);
    let reset = core.trust_reset(true).await.unwrap();
    assert!(reset.fail_closed_cleared);
    assert!(core.inventory_verify(&advance.envelope()).await.is_ok());

    // --- grant downgrade / target revocation reflected in remote.prepare ---
    let mut downgraded = spec.clone();
    downgraded.revision = 2;
    downgraded.sequence = 5;
    downgraded.grant_remote = "view".into();
    downgraded.grant_clipboard = false;
    let view2 = core.inventory_verify(&downgraded.envelope()).await.unwrap();
    assert_eq!(view2.sequence, 5);
    let prep = core.remote_prepare(TARGET_ID, "control").unwrap_err();
    assert_eq!(prep.code, "GRANT_DENIED");
    assert_eq!(prep.details.as_ref().unwrap()["reason"], "remote_access_denied");
    assert!(core.remote_prepare(TARGET_ID, "view").is_ok());

    let mut revoked = downgraded.clone();
    revoked.revision = 3;
    revoked.sequence = 6;
    revoked.revoked = vec![TARGET_ID.to_string()];
    let raw_revoked: JsonValue = serde_json::from_str(&revoked.envelope()).unwrap();
    assert_eq!(
        raw_revoked["payload"]["revoked_targets"],
        json!([{
            "target_id": TARGET_ID,
            "revoked_at": ownmesh_trust::encoding::format_timestamp(revoked.issued_at),
        }])
    );
    assert_eq!(raw_revoked["payload"]["targets"], json!([]));
    let view3 = core.inventory_verify(&revoked.envelope()).await.unwrap();
    assert!(view3.targets.is_empty(), "revoked target must not stay in active targets");
    assert_eq!(view3.revoked_targets, vec![TARGET_ID.to_string()]);
    let prep = core.remote_prepare(TARGET_ID, "view").unwrap_err();
    assert_eq!(prep.code, "GRANT_DENIED");
    assert_eq!(prep.details.as_ref().unwrap()["reason"], "target_revoked");

    // --- HTTP fetch error propagation on 401 clears the session -------------
    sim.force_401.store(true, Ordering::SeqCst);
    let err = core.inventory_fetch_verified().await.unwrap_err();
    assert_eq!(err.code, "SESSION_INVALID");
    assert_eq!(err.details.as_ref().unwrap()["session_expired"], true);
    assert!(!core.session_state().session.authenticated);
    assert_eq!(core.remote_prepare(TARGET_ID, "view").unwrap_err().code, "INVENTORY_REQUIRED");
    assert!(core.inventory_verify_for_session(&spec.envelope()).await.is_err());

    // Malformed inventory supplied directly is rejected as an invalid document.
    let err = core.inventory_verify("{not-json").await.unwrap_err();
    assert!(err.code == "INVALID_DOCUMENT" || err.code == "INVALID_INPUT");
    let huge = "x".repeat(600 * 1024);
    let err = core.inventory_verify(&huge).await.unwrap_err();
    assert_eq!(err.code, "INPUT_TOO_LARGE");
}
