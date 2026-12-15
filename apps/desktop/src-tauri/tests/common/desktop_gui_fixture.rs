//! Shared real-AppCore / fake-HTTP fixture for the desktop GUI E2E and its offline
//! smoke test. Contains no WebView, display, Go peer, external network or secret
//! material.

use crate::common::*;
use ownmesh_desktop_lib::core::TestHarness;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub const SESSION_COOKIE: &str = "sess_tok_1";
pub const CSRF_TOKEN: &str = "csrf_tok_1";
pub const GOOD_PASSWORD: &str = "correct horse battery staple";
pub const GOOD_TOTP: &str = "123456";
pub const FAKE_SESSION_ID: &str = "sess_harness_1";

/// Valid SHA256:<base64> host fingerprint for offline tests that do not start GoPeer.
#[allow(dead_code)]
pub const OFFLINE_HOST_FINGERPRINT: &str =
    "SHA256:esqOr1izuomIuejyf9GUEWNgWTw1ZaxCHkV6uq39rIU=";

pub struct GuiFixture {
    pub inventory: String,
    pub now: i64,
    origin: Mutex<String>,
}

impl GuiFixture {
    pub fn new(inventory: String, now: i64) -> Self {
        GuiFixture {
            inventory,
            now,
            origin: Mutex::new(String::new()),
        }
    }

    pub fn set_origin(&self, origin: &str) {
        *self.origin.lock().unwrap() = origin.to_string();
    }

    pub fn check_origin(&self, req: &TestRequest) -> bool {
        req.header("origin") == Some(self.origin.lock().unwrap().as_str())
    }
}

pub fn gui_handler(
    sim: Arc<GuiFixture>,
) -> impl Fn(&TestRequest) -> TestResponse + Send + Sync + 'static {
    move |req| {
        let now = sim.now;
        match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/api/v1/session") => {
                let body = req.json_body().unwrap_or(serde_json::Value::Null);
                let password = body["password"].as_str().unwrap_or("");
                let ok = password == GOOD_PASSWORD
                    && body["code"].as_str() == Some(GOOD_TOTP)
                    && sim.check_origin(req);
                if !ok {
                    return TestResponse::problem(401, "invalid_credentials", false, None);
                }
                // Real POST /session shape (top-level expires_at, no session ref/totp flag).
                TestResponse::json(
                    200,
                    serde_json::json!({
                        "authenticated": true,
                        "csrf": CSRF_TOKEN,
                        "device": { "id": DEVICE_ID, "name": DEVICE_NAME, "kind": "target" },
                        "expires_at": ownmesh_trust::encoding::format_timestamp(now + 28800),
                        "fresh": true,
                        "fresh_until": ownmesh_trust::encoding::format_timestamp(now + 300)
                    }),
                )
                .with_header(
                    "Set-Cookie",
                    &format!("mesh_admin_session={SESSION_COOKIE}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800"),
                )
            }
            ("GET", "/api/v1/session") => {
                let cookie_ok = req
                    .header("cookie")
                    .map(|c| c.contains(&format!("mesh_admin_session={SESSION_COOKIE}")))
                    .unwrap_or(false);
                if !cookie_ok {
                    return TestResponse::json(
                        200,
                        serde_json::json!({
                            "authenticated": false,
                            "totp_required": true,
                            "https": false,
                            "fresh": false,
                            "fresh_until": null
                        }),
                    );
                }
                // Real GET /session `_session_payload` shape.
                TestResponse::json(
                    200,
                    serde_json::json!({
                        "authenticated": true,
                        "csrf": CSRF_TOKEN,
                        "device": {
                            "id": DEVICE_ID,
                            "name": DEVICE_NAME,
                            "kind": "target",
                            "status": "active"
                        },
                        "totp_required": true,
                        "https": false,
                        "fresh": true,
                        "fresh_until": ownmesh_trust::encoding::format_timestamp(now + 300),
                        "session": {
                            "id": FAKE_SESSION_ID,
                            "expires_at": ownmesh_trust::encoding::format_timestamp(now + 28800)
                        }
                    }),
                )
            }
            ("GET", "/api/v1/inventory") => {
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
                    body: sim.inventory.as_bytes().to_vec(),
                }
            }
            ("GET", "/api/v1/restore/status") => {
                TestResponse::json(200, serde_json::json!({ "quarantined": false }))
            }
            ("GET", path) if path.starts_with("/api/v1/traffic") => TestResponse::json(
                200,
                serde_json::json!({ "devices": [], "series": [] }),
            ),
            ("GET", "/api/v1/overview") => TestResponse::json(
                200,
                serde_json::json!({
                    "collected_at": ownmesh_trust::encoding::format_timestamp(now),
                    "services": [],
                    "egress": { "phase": "active" }
                }),
            ),
            _ => TestResponse::problem(404, "not_found", false, None),
        }
    }
}

#[allow(dead_code)]
pub struct GuiBoot {
    pub harness: TestHarness,
    pub sim: Arc<GuiFixture>,
    pub admin: TestServer,
    pub portal: TestServer,
    pub internal: TestServer,
}

/// Prepare the production AppCore identity, trust bundle and admin session against the
/// fake HTTP server. Returns once login has succeeded and the session is authenticated.
pub async fn boot_gui_fixture(
    app_data: PathBuf,
    host_fingerprint: &str,
    ssh_port_override: Option<u16>,
) -> Result<GuiBoot, &'static str> {
    let now = now_s();
    let mut spec = InventorySpec::base(host_fingerprint);
    spec.grant_remote = "view".to_string();
    spec.grant_files = "deny".to_string();
    spec.grant_clipboard = false;
    let inventory = spec.envelope();
    let sim = Arc::new(GuiFixture::new(inventory, now));

    let admin = TestServer::start(gui_handler(sim.clone())).await;
    sim.set_origin(&admin.origin);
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
        app_data,
        now,
        SIGNER_SEED,
        TEST_PASSPHRASE,
        true,
        ssh_port_override,
    );
    harness
        .core
        .bundle_apply_trust(&bundle, true, None, false)
        .await
        .map_err(|_| "bundle_apply_trust")?;
    let login = harness
        .core
        .auth_login(GOOD_PASSWORD, Some(GOOD_TOTP))
        .await
        .map_err(|_| "auth_login")?;
    if login.status != 200 || !login.ok {
        return Err("auth_login_rejected");
    }
    Ok(GuiBoot {
        harness,
        sim,
        admin,
        portal,
        internal,
    })
}
