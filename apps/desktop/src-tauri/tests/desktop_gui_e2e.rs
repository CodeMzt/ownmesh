//! Opt-in Linux GUI E2E harness for the packaged Tauri desktop app.
//!
//! This is intentionally a `harness = false` target so ordinary `cargo test` never
//! launches a GUI. It owns a real Tauri/WebKitGTK window with the already-built
//! `../dist` embedded through Tauri's custom protocol and the production CSP,
//! a real `AppCore` built with `TestHarness`/`MemoryVault`, the production
//! `commands::invoke_handler`, the existing Go host-agent loopback peer backed by
//! an isolated Xtigervnc display, and the original patched noVNC from `dist`.
//!
//! Safety: the JS driver reports only fixed stage names, booleans and the sampled
//! RGB/canvas size. This harness never prints bridge URLs, tokens, raw payloads,
//! DOM text, clipboard contents or arbitrary error strings.

mod common;

use common::go_peer::GoPeer;
use common::*;
use std::path::Path;
use std::sync::{mpsc, Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::{Listener, Manager};
use ownmesh_desktop_lib::commands::{invoke_handler, AppState};
use ownmesh_desktop_lib::core::TestHarness;
use ownmesh_rfb::protocol::{
    build_set_encodings_message, canonical_set_pixel_format_message,
};
use ownmesh_ssh::signer::SoftwareP256Signer;

const RUN_ENV: &str = "OWNMESH_RUN_DESKTOP_GUI_E2E";
const REPORT_EVENT: &str = "ownmesh-gui-e2e-report";
const SESSION_COOKIE: &str = "sess_tok_1";
const CSRF_TOKEN: &str = "csrf_tok_1";
const GOOD_PASSWORD: &str = "correct horse battery staple";
const EXPECTED_RGB: [u8; 3] = [16, 32, 48];
const EXPECTED_ENCODINGS: [i32; 7] = [0, 1, 5, 7, -223, -308, -312];

type SafeResult<T> = Result<T, &'static str>;

struct GuiFixture {
    inventory: String,
    now: i64,
    origin: Mutex<String>,
}

impl GuiFixture {
    fn set_origin(&self, origin: &str) {
        *self.origin.lock().unwrap() = origin.to_string();
    }

    fn check_origin(&self, req: &TestRequest) -> bool {
        req.header("origin") == Some(self.origin.lock().unwrap().as_str())
    }
}

fn gui_handler(sim: Arc<GuiFixture>) -> impl Fn(&TestRequest) -> TestResponse + Send + Sync + 'static {
    move |req| {
        let now = sim.now;
        match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/api/v1/session") => {
                let body = req.json_body().unwrap_or(serde_json::Value::Null);
                let password = body["password"].as_str().unwrap_or("");
                let ok = password == GOOD_PASSWORD
                    && body["code"].as_str() == Some("123456")
                    && sim.check_origin(req);
                if !ok {
                    return TestResponse::problem(401, "invalid_credentials", false, None);
                }
                TestResponse::json(
                    200,
                    serde_json::json!({
                        "authenticated": true,
                        "csrf": CSRF_TOKEN,
                        "device": { "id": DEVICE_ID, "name": DEVICE_NAME },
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
                            "csrf": null,
                            "device": null,
                            "fresh": false,
                            "fresh_until": null,
                            "https": true,
                            "totp_required": false
                        }),
                    );
                }
                TestResponse::json(
                    200,
                    serde_json::json!({
                        "authenticated": true,
                        "csrf": CSRF_TOKEN,
                        "device": { "id": DEVICE_ID, "name": DEVICE_NAME },
                        "expires_at": ownmesh_trust::encoding::format_timestamp(now + 28800),
                        "fresh": true,
                        "fresh_until": ownmesh_trust::encoding::format_timestamp(now + 300),
                        "https": true,
                        "totp_required": false,
                        "session": {
                            "id": "sess_harness_1",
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
            ("GET", path) if path.starts_with("/api/v1/traffic") => TestResponse::json(
                200,
                serde_json::json!({ "devices": [], "series": [] }),
            ),
            ("GET", "/api/v1/overview") => TestResponse::json(
                200,
                serde_json::json!({ "collected_at": "2026-01-01T00:05:00Z", "services": [] }),
            ),
            _ => TestResponse::problem(404, "not_found", false, None),
        }
    }
}

fn navigation_guard<R: tauri::Runtime>() -> tauri::plugin::TauriPlugin<R> {
    tauri::plugin::Builder::new("ownmesh-e2e-navigation-guard")
        .on_navigation(|_webview, url| ownmesh_desktop_lib::is_allowed_navigation_url(url, false))
        .build()
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn eval_bool(window: &tauri::WebviewWindow, expression: &str) -> SafeResult<bool> {
    let (tx, rx) = mpsc::channel();
    window
        .eval_with_callback(expression, move |result| {
            let _ = tx.send(result);
        })
        .map_err(|_| "webview_eval")?;
    let result = rx
        .recv_timeout(Duration::from_secs(3))
        .map_err(|_| "webview_eval_timeout")?;
    let trimmed = result.trim();
    if trimmed == "true" {
        return Ok(true);
    }
    if trimmed == "false" {
        return Ok(false);
    }
    if let Ok(serde_json::Value::Bool(value)) = serde_json::from_str(trimmed) {
        return Ok(value);
    }
    if let Ok(serde_json::Value::String(value)) = serde_json::from_str(trimmed) {
        return Ok(value == "true");
    }
    Ok(false)
}

fn wait_for_page(handle: &tauri::AppHandle) -> SafeResult<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if let Some(window) = handle.get_webview_window("main") {
            let ready = eval_bool(
                &window,
                "document.readyState === 'complete' && !!document.querySelector('#root') && document.querySelector('#root').children.length > 0",
            )
            .unwrap_or(false);
            if ready {
                return Ok(());
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("page_load_timeout")
}

fn parse_pixel(report: &serde_json::Value) -> SafeResult<[u8; 3]> {
    let arr = report
        .get("pixel")
        .and_then(serde_json::Value::as_array)
        .ok_or("report_pixel_missing")?;
    if arr.len() != 3 {
        return Err("report_pixel_shape");
    }
    let mut out = [0u8; 3];
    for (i, value) in arr.iter().enumerate() {
        let n = value.as_u64().ok_or("report_pixel_value")?;
        if n > 255 {
            return Err("report_pixel_range");
        }
        out[i] = n as u8;
    }
    let canvas = report
        .get("canvas")
        .and_then(serde_json::Value::as_array)
        .ok_or("report_canvas_missing")?;
    if canvas.len() != 2
        || canvas.iter().any(|v| v.as_u64().unwrap_or(0) == 0)
    {
        return Err("report_canvas_invalid");
    }
    Ok(out)
}

fn assert_wire_trace(trace: &serde_json::Value) -> SafeResult<()> {
    let obj = trace.as_object().ok_or("trace_shape")?;

    let expected_pf = hex_encode(&canonical_set_pixel_format_message());
    let pfs = obj
        .get("set_pixel_format_hex")
        .and_then(serde_json::Value::as_array)
        .ok_or("trace_pfs_missing")?;
    if pfs.is_empty() || pfs.iter().any(|v| v.as_str() != Some(expected_pf.as_str())) {
        return Err("trace_pfs_mismatch");
    }

    let expected_enc_bytes = build_set_encodings_message(&EXPECTED_ENCODINGS)
        .map_err(|_| "expected_encodings_build")?;
    let expected_enc = hex_encode(&expected_enc_bytes);
    let encs = obj
        .get("set_encodings_hex")
        .and_then(serde_json::Value::as_array)
        .ok_or("trace_encodings_missing")?;
    if encs.is_empty() || encs.iter().any(|v| v.as_str() != Some(expected_enc.as_str())) {
        return Err("trace_encodings_mismatch");
    }

    let clipboard = obj
        .get("clipboard_message_type_counts")
        .and_then(serde_json::Value::as_object)
        .ok_or("trace_clipboard_missing")?;
    if clipboard.get("6").and_then(serde_json::Value::as_u64) != Some(0) {
        return Err("trace_clipboard_used");
    }

    let continuous = obj
        .get("continuous_updates_message_type_counts")
        .and_then(serde_json::Value::as_object)
        .ok_or("trace_continuous_missing")?;
    if continuous.get("150").and_then(serde_json::Value::as_u64) != Some(0) {
        return Err("trace_continuous_used");
    }

    let fbur = obj
        .get("fbur_ms")
        .and_then(serde_json::Value::as_array)
        .ok_or("trace_fbur_missing")?;
    if fbur.is_empty() {
        return Err("trace_fbur_empty");
    }
    Ok(())
}

fn run_gui_scenario(
    handle: tauri::AppHandle,
    reports: mpsc::Receiver<String>,
    mut peer: GoPeer,
) -> SafeResult<()> {
    wait_for_page(&handle)?;
    let driver_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("desktop_gui_e2e_driver.js");
    let driver = std::fs::read_to_string(driver_path).map_err(|_| "driver_read")?;
    let window = handle
        .get_webview_window("main")
        .ok_or("window_missing")?;
    window.eval(driver).map_err(|_| "driver_eval")?;

    let deadline = Instant::now() + Duration::from_secs(40);
    let mut pixel = None;
    let mut saw_done = false;
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let wait = remaining.min(Duration::from_millis(500));
        let raw = match reports.recv_timeout(wait) {
            Ok(raw) => raw,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err("report_channel_closed"),
        };
        let report: serde_json::Value =
            serde_json::from_str(&raw).map_err(|_| "report_json")?;
        let ok = report.get("ok").and_then(serde_json::Value::as_bool) == Some(true);
        if !ok {
            // Fixed stage mapping only: never echo arbitrary JS/DOM strings.
            return Err(match report.get("stage").and_then(serde_json::Value::as_str) {
                Some("shell") => "driver_shell",
                Some("targets") => "driver_targets",
                Some("viewer") => "driver_viewer",
                Some("canvas") => "driver_canvas",
                Some("frame") => "driver_frame",
                _ => "driver_stage",
            });
        }
        match report.get("stage").and_then(serde_json::Value::as_str) {
            Some("first-frame") => pixel = Some(parse_pixel(&report)?),
            Some("done") => {
                saw_done = true;
                break;
            }
            _ => {}
        }
    }
    if !saw_done || pixel.is_none() {
        return Err("report_incomplete");
    }
    if pixel != Some(EXPECTED_RGB) {
        return Err("first_frame_pixel_mismatch");
    }

    let trace = peer
        .try_exchange(serde_json::json!("trace"))
        .map_err(|_| "trace_request")?;
    assert_wire_trace(&trace)?;
    Ok(())
}

fn run() -> SafeResult<()> {
    let temp = tempfile::tempdir().map_err(|_| "tempdir")?;
    let app_data = temp.path().join("appdata");
    std::fs::create_dir_all(&app_data).map_err(|_| "appdata")?;

    let signer = SoftwareP256Signer::from_seed(SIGNER_SEED).map_err(|_| "signer")?;
    let (mut peer, cfg, _hello) =
        GoPeer::start_with_hello(temp.path(), &signer, true, 90);
    if peer.try_exchange(serde_json::json!("remote")) != Ok(serde_json::json!(true)) {
        return Err("go_peer_remote");
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| "runtime")?;

    let spec = {
        let mut spec = InventorySpec::base(&cfg.host_key_fingerprint);
        spec.grant_remote = "view".to_string();
        spec.grant_files = "deny".to_string();
        spec.grant_clipboard = false;
        spec
    };
    let inventory = spec.envelope();
    let sim = Arc::new(GuiFixture {
        inventory,
        now: now_s(),
        origin: Mutex::new(String::new()),
    });

    let (harness, _admin, _portal, _internal) = runtime.block_on(async {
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
            app_data.clone(),
            now_s(),
            SIGNER_SEED,
            TEST_PASSPHRASE,
            true,
            Some(cfg.port),
        );
        harness
            .core
            .bundle_apply_trust(&bundle, true, None, false)
            .await
            .map_err(|_| "bundle_apply_trust")?;

        let login = harness
            .core
            .auth_login(GOOD_PASSWORD, Some("123456"))
            .await
            .map_err(|_| "auth_login")?;
        if login.status != 200 || !login.ok {
            return Err("auth_login_rejected");
        }
        Ok::<_, &'static str>((harness, admin, portal, internal))
    })?;

    let (report_tx, report_rx) = mpsc::channel::<String>();
    let core = harness.core.clone();

    // Align the WebView clock with the fixture clock while keeping it monotonic, so
    // UI expiry checks match the manual AppCore clock and noVNC request pacing still
    // advances with real setTimeout delays.
    let real_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "clock")?
        .as_millis() as i64;
    let offset = now_s().saturating_mul(1000).saturating_sub(real_ms);
    let clock_script = format!(
        "(function(){{const realNow=Date.now.bind(Date);const offset={offset};Date.now=()=>realNow()+offset;}})();"
    );

    let app = tauri::Builder::default()
        .plugin(navigation_guard())
        .append_invoke_initialization_script(clock_script)
        .invoke_handler(invoke_handler())
        .manage(AppState { core })
        .setup(move |app| {
            let report_tx = report_tx.clone();
            app.listen(REPORT_EVENT, move |event| {
                let _ = report_tx.send(event.payload().to_owned());
            });
            Ok(())
        })
        .build(tauri::generate_context!())
        .map_err(|_| "app_build")?;

    let app_handle = app.handle().clone();
    let result_slot: Arc<Mutex<Option<SafeResult<()>>>> = Arc::new(Mutex::new(None));
    let worker_done = Arc::new(AtomicBool::new(false));
    let slot = result_slot.clone();
    let done_worker = worker_done.clone();
    let worker_handle = app_handle.clone();
    let worker = std::thread::spawn(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_gui_scenario(worker_handle.clone(), report_rx, peer)
        }))
        .unwrap_or(Err("worker_panic"));
        let exit_code = {
            let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
            if guard.is_none() {
                *guard = Some(result);
            }
            done_worker.store(true, Ordering::SeqCst);
            if guard.as_ref().map(|r| r.is_ok()).unwrap_or(false) {
                0
            } else {
                1
            }
        };
        worker_handle.exit(exit_code);
    });

    // Independent watchdog: a blocked WebView/Go operation still terminates the Tauri
    // event loop with a fixed safe code well before the outer CI timeout.
    let watchdog_handle = app_handle.clone();
    let watchdog_done = worker_done.clone();
    let watchdog_slot = result_slot.clone();
    std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(120);
        while Instant::now() < deadline {
            if watchdog_done.load(Ordering::SeqCst) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        {
            let mut guard = watchdog_slot.lock().unwrap_or_else(|p| p.into_inner());
            if !watchdog_done.load(Ordering::SeqCst) && guard.is_none() {
                *guard = Some(Err("watchdog_timeout"));
            }
        }
        if !watchdog_done.load(Ordering::SeqCst) {
            watchdog_handle.exit(2);
        }
    });

    // `App::run` may terminate the process directly on Linux; `run_return` keeps control
    // here so the fixed PASS/FAIL marker and exit code are always emitted by main.
    let exit_code = app.run_return(|_app_handle, _event| {});
    let result = if worker_done.load(Ordering::SeqCst) {
        let _ = worker.join();
        result_slot
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
            .unwrap_or(Err("worker_end"))
    } else {
        // Watchdog/abnormal path: never block forever joining a stuck worker.
        result_slot
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
            .unwrap_or(Err("worker_timeout"))
    };
    if let Err(code) = result {
        return Err(code);
    }
    if exit_code != 0 {
        return Err(if exit_code == 2 {
            "watchdog_timeout"
        } else {
            "run_return_exit"
        });
    }
    Ok(())
}

fn main() {
    if std::env::var(RUN_ENV).as_deref() != Ok("1") {
        println!("desktop_gui_e2e skipped (set {RUN_ENV}=1 to run the Linux GUI harness)");
        return;
    }
    if !cfg!(target_os = "linux") {
        println!("desktop_gui_e2e skipped (Linux GUI harness)");
        return;
    }
    match run() {
        Ok(()) => {
            println!(
                "PASS: desktop_gui_e2e first-frame RGB and wire trace assertions passed"
            );
        }
        Err(code) => {
            eprintln!("FAIL: desktop_gui_e2e code={code}");
            std::process::exit(1);
        }
    }
}
