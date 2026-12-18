//! Opt-in Linux GUI E2E harness for the packaged Tauri desktop app.
//!
//! This is intentionally a `harness = false` target so ordinary `cargo test` never
//! launches a GUI. It owns a real Tauri/WebKitGTK window with the already-built
//! `../dist` embedded through Tauri's custom protocol and the production CSP,
//! a real `AppCore` built with `TestHarness`/`MemoryVault`, the production
//! `commands::invoke_handler`, the existing Go host-agent loopback peer backed by
//! an isolated Xtigervnc display, and the original patched noVNC from `dist`.
//!
//! Safety: the JS driver reports only fixed stage names, booleans, fixed pacing
//! preset metadata and the sampled RGB/canvas size. This harness never prints bridge
//! URLs, tokens, raw payloads, DOM text, clipboard contents or arbitrary error strings.

mod common;
#[path = "common/desktop_gui_fixture.rs"]
mod gui_fixture;

use common::go_peer::GoPeer;
use common::*;
use gui_fixture::boot_gui_fixture;
use std::path::Path;
use std::sync::{mpsc, Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tauri::{Listener, Manager};
use ownmesh_desktop_lib::commands::{invoke_handler, AppState};
use ownmesh_desktop_lib::core::AppCore;
use ownmesh_rfb::protocol::{
    build_set_encodings_message, canonical_set_pixel_format_message,
};
use ownmesh_ssh::signer::SoftwareP256Signer;

const RUN_ENV: &str = "OWNMESH_RUN_DESKTOP_GUI_E2E";
const REPORT_EVENT: &str = "ownmesh-gui-e2e-report";
const EXPECTED_RGB: [u8; 3] = [16, 32, 48];
const EXPECTED_ENCODINGS: [i32; 7] = [0, 1, 5, 7, -223, -308, -312];
const PACING_PRESETS: [(&str, u32); 3] = [("smooth", 60), ("balanced", 30), ("low", 15)];
const PACING_WINDOW_MS: u64 = 1500;
const MIN_PACING_REQUESTS: usize = 4;
const MIN_PACING_SPAN_MS: i64 = 1000;
// Host-arrival timestamps include WebView/bridge/Go scheduling jitter; a short
// gap of a few ms is not a pacing violation. Near-zero gaps still catch duplicate
// sends, while the window average below enforces the sustained request ceiling.
// The smooth/balanced tiers are also bounded by the ~40 ms Xtigervnc round trip.
const MIN_GAP_FACTOR: f64 = 0.25;
const RATE_CEILING_FACTOR: f64 = 1.30;

type SafeResult<T> = Result<T, &'static str>;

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

struct WireTrace {
    fbur_ms: Vec<i64>,
}

fn parse_wire_trace(trace: &serde_json::Value) -> SafeResult<WireTrace> {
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
    let mut fbur_ms = Vec::with_capacity(fbur.len());
    for value in fbur {
        let ms = value.as_i64().ok_or("trace_fbur_shape")?;
        if ms <= 0 {
            return Err("trace_fbur_shape");
        }
        if fbur_ms.last().is_some_and(|previous: &i64| ms < *previous) {
            return Err("trace_fbur_non_monotonic");
        }
        fbur_ms.push(ms);
    }
    Ok(WireTrace { fbur_ms })
}

fn assert_wire_trace(trace: &serde_json::Value) -> SafeResult<()> {
    parse_wire_trace(trace).map(|_| ())
}

struct PendingPreset {
    preset: &'static str,
    rate: u32,
    window_ms: u64,
    before: Vec<i64>,
}

struct PresetEvidence {
    preset: &'static str,
    rate: u32,
    window_ms: u64,
    requests: usize,
    span_ms: i64,
    min_gap_ms: i64,
    max_gap_ms: i64,
    observed_rate_x100: u64,
}

fn new_fbur_since(before: &[i64], after: &[i64]) -> SafeResult<Vec<i64>> {
    if after.len() < before.len() {
        return Err("trace_fbur_rollback");
    }
    if after[..before.len()] != before[..] {
        return Err("trace_fbur_prefix");
    }
    Ok(after[before.len()..].to_vec())
}

fn validate_preset_window(
    preset: &'static str,
    rate: u32,
    window_ms: u64,
    fbur_ms: &[i64],
) -> SafeResult<PresetEvidence> {
    if rate == 0 || window_ms != PACING_WINDOW_MS {
        return Err("pacing_window_shape");
    }
    if fbur_ms.len() < MIN_PACING_REQUESTS {
        return Err("pacing_requests_too_few");
    }
    let mut min_gap = i64::MAX;
    let mut max_gap = 0_i64;
    for pair in fbur_ms.windows(2) {
        let gap = pair[1] - pair[0];
        if gap <= 0 {
            return Err("pacing_gap_invalid");
        }
        min_gap = min_gap.min(gap);
        max_gap = max_gap.max(gap);
    }
    let first = *fbur_ms.first().ok_or("trace_fbur_empty")?;
    let last = *fbur_ms.last().ok_or("trace_fbur_empty")?;
    let span_ms = last - first;
    if span_ms < MIN_PACING_SPAN_MS {
        return Err("pacing_window_short");
    }
    let nominal_gap_ms = 1000.0 / rate as f64;
    let observed_rate = (fbur_ms.len() - 1) as f64 * 1000.0 / span_ms as f64;
    let observed_rate_x100 = (observed_rate * 100.0).round() as u64;
    if (min_gap as f64) + 1e-9 < nominal_gap_ms * MIN_GAP_FACTOR {
        eprintln!(
            "EVIDENCE-FAIL: desktop_gui_e2e preset={} requested_updates_per_s={} window_ms={} requests={} span_ms={} min_gap_ms={} max_gap_ms={} observed_rate_per_s_x100={}",
            preset, rate, window_ms, fbur_ms.len(), span_ms, min_gap, max_gap, observed_rate_x100
        );
        return Err("pacing_rate_exceeded");
    }
    if observed_rate > rate as f64 * RATE_CEILING_FACTOR + 1e-9 {
        eprintln!(
            "EVIDENCE-FAIL: desktop_gui_e2e preset={} requested_updates_per_s={} window_ms={} requests={} span_ms={} min_gap_ms={} max_gap_ms={} observed_rate_per_s_x100={}",
            preset, rate, window_ms, fbur_ms.len(), span_ms, min_gap, max_gap, observed_rate_x100
        );
        return Err("pacing_rate_exceeded");
    }
    Ok(PresetEvidence {
        preset,
        rate,
        window_ms,
        requests: fbur_ms.len(),
        span_ms,
        min_gap_ms: min_gap,
        max_gap_ms: max_gap,
        observed_rate_x100,
    })
}

fn sole_remote_session(core: &AppCore) -> SafeResult<(String, bool, String)> {
    let state = core.session_state();
    if state.remote_sessions.is_empty() {
        return Err("session_missing");
    }
    if state.remote_sessions.len() != 1 {
        return Err("session_multiple");
    }
    let session = &state.remote_sessions[0];
    Ok((
        session.session_id.clone(),
        session.bridge_running,
        session.quality.clone(),
    ))
}

fn report_preset(report: &serde_json::Value) -> SafeResult<&'static str> {
    match report.get("preset").and_then(serde_json::Value::as_str) {
        Some("smooth") => Ok("smooth"),
        Some("balanced") => Ok("balanced"),
        Some("low") => Ok("low"),
        _ => Err("pacing_event_shape"),
    }
}

fn report_rate(report: &serde_json::Value) -> SafeResult<u32> {
    let raw = report
        .get("rate")
        .and_then(serde_json::Value::as_u64)
        .ok_or("pacing_event_shape")?;
    u32::try_from(raw).map_err(|_| "pacing_event_shape")
}

fn report_window_ms(report: &serde_json::Value) -> SafeResult<u64> {
    report
        .get("window_ms")
        .and_then(serde_json::Value::as_u64)
        .ok_or("pacing_event_shape")
}

fn driver_failure_code(stage: Option<&str>) -> &'static str {
    match stage {
        Some("clock") => "driver_clock",
        Some("shell") => "driver_shell",
        Some("route") => "driver_route_not_visited",
        Some("targets_missing") => "driver_targets_missing",
        Some("targets_disabled") => "driver_targets_disabled",
        Some("ui_error") => "driver_ui_error",
        Some("ui_expired") => "driver_ui_expired",
        Some("targets") => "driver_targets",
        Some("viewer") => "driver_viewer",
        Some("canvas") => "driver_canvas",
        Some("frame") => "driver_frame",
        Some("pacing_controls") => "driver_pacing_controls",
        Some("pacing_apply") => "driver_pacing_apply",
        Some("pacing_window") => "driver_pacing_window",
        Some("pacing_sync") => "driver_pacing_sync",
        Some("pacing") => "driver_pacing",
        Some("revoke") => "driver_revoke_clear",
        _ => "driver_stage",
    }
}

fn run_gui_scenario(
    handle: tauri::AppHandle,
    reports: mpsc::Receiver<String>,
    mut peer: GoPeer,
    core: Arc<AppCore>,
    expected_now_ms: i64,
) -> SafeResult<()> {
    wait_for_page(&handle)?;
    let driver_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("desktop_gui_e2e_driver.js");
    let driver = std::fs::read_to_string(driver_path).map_err(|_| "driver_read")?;
    let window = handle
        .get_webview_window("main")
        .ok_or("window_missing")?;
    // WebKitGTK ignores invoke initialization scripts in the UI execution world.
    // Inject the test-only clock and the driver together in one main-world eval;
    // the fixture clock is needed before any device click (the initial root route
    // has no inventory/certificate clock checks).
    let clock_script = format!(
        "(function(){{const base=performance.now();const expected={expected_now_ms};Date.now=function(){{return expected+Math.floor(performance.now()-base);}};window.__OWNMESH_E2E_NOW_MS__=expected;}})();"
    );
    let injected = format!("{clock_script}\n{driver}");
    window.eval(injected).map_err(|_| "driver_eval")?;

    let deadline = Instant::now() + Duration::from_secs(100);
    let mut pixel = None;
    let mut saw_done = false;
    let mut initial_session: Option<String> = None;
    let mut pending: Option<PendingPreset> = None;
    let mut evidence: Vec<PresetEvidence> = Vec::new();
    let mut revoke_sent = false;
    let mut revoke_cleared = false;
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
        let stage = report.get("stage").and_then(serde_json::Value::as_str);
        if !ok {
            // Fixed stage mapping only: never echo arbitrary JS/DOM strings.
            return Err(driver_failure_code(stage));
        }
        match stage {
            Some("first-frame") => {
                if pixel.is_some() || initial_session.is_some() {
                    return Err("driver_stage");
                }
                let parsed = parse_pixel(&report)?;
                let session = sole_remote_session(&core)?;
                if !session.1 {
                    return Err("session_bridge_not_running");
                }
                if session.2 != "balanced" {
                    return Err("session_initial_quality");
                }
                initial_session = Some(session.0);
                pixel = Some(parsed);
            }
            Some("pacing-start") => {
                if pending.is_some() || initial_session.is_none() {
                    return Err("pacing_sequence");
                }
                let preset = report_preset(&report)?;
                let rate = report_rate(&report)?;
                let window_ms = report_window_ms(&report)?;
                if window_ms != PACING_WINDOW_MS {
                    return Err("pacing_window_shape");
                }
                let expected = PACING_PRESETS
                    .get(evidence.len())
                    .copied()
                    .ok_or("pacing_sequence")?;
                if expected != (preset, rate) {
                    return Err("pacing_sequence");
                }
                let session_id = initial_session.as_deref().ok_or("session_missing")?;
                let session = sole_remote_session(&core)?;
                if session.0 != session_id {
                    return Err("session_replaced");
                }
                if !session.1 {
                    return Err("session_bridge_closed");
                }
                if session.2 != preset {
                    return Err("pacing_quality_mismatch");
                }
                let trace = peer
                    .try_exchange(serde_json::json!("trace"))
                    .map_err(|_| "trace_request")?;
                let snapshot = parse_wire_trace(&trace)?;
                pending = Some(PendingPreset {
                    preset,
                    rate,
                    window_ms,
                    before: snapshot.fbur_ms,
                });
            }
            Some("pacing-done") => {
                let current = pending.take().ok_or("pacing_sequence")?;
                let preset = report_preset(&report)?;
                let rate = report_rate(&report)?;
                let window_ms = report_window_ms(&report)?;
                if preset != current.preset
                    || rate != current.rate
                    || window_ms != current.window_ms
                {
                    return Err("pacing_sequence");
                }
                let session_id = initial_session.as_deref().ok_or("session_missing")?;
                let session = sole_remote_session(&core)?;
                if session.0 != session_id {
                    return Err("session_replaced");
                }
                if !session.1 {
                    return Err("session_bridge_closed");
                }
                if session.2 != preset {
                    return Err("pacing_quality_mismatch");
                }
                let trace = peer
                    .try_exchange(serde_json::json!("trace"))
                    .map_err(|_| "trace_request")?;
                let snapshot = parse_wire_trace(&trace)?;
                let delta = new_fbur_since(&current.before, &snapshot.fbur_ms)?;
                evidence.push(validate_preset_window(
                    current.preset,
                    current.rate,
                    current.window_ms,
                    &delta,
                )?);
                let literal = serde_json::to_string("pacing").map_err(|_| "driver_ack")?;
                window
                    .eval(format!("window.__ownmeshE2eAck = {literal};"))
                    .map_err(|_| "driver_ack")?;
            }
            Some("revoke-request") => {
                if pending.is_some() || evidence.len() != PACING_PRESETS.len() {
                    return Err("pacing_incomplete");
                }
                if revoke_sent {
                    return Err("revoke_sequence");
                }
                let session_id = initial_session.as_deref().ok_or("session_missing")?;
                let session = sole_remote_session(&core)?;
                if session.0 != session_id {
                    return Err("session_replaced");
                }
                if !session.1 {
                    return Err("session_bridge_closed");
                }
                let ack = peer
                    .try_exchange(serde_json::json!("revoke"))
                    .map_err(|_| "revoke_request_failed")?;
                if ack != serde_json::Value::Bool(true) {
                    return Err("revoke_rejected");
                }
                revoke_sent = true;
            }
            Some("revoke-cleared") => {
                if !revoke_sent {
                    return Err("revoke_sequence");
                }
                let trace = peer
                    .try_exchange(serde_json::json!("trace"))
                    .map_err(|_| "trace_request")?;
                parse_wire_trace(&trace)?;
                let cleanup_deadline = Instant::now() + Duration::from_secs(5);
                loop {
                    if core.session_state().remote_sessions.is_empty() {
                        break;
                    }
                    if Instant::now() >= cleanup_deadline {
                        return Err("revoke_session_cleanup");
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                revoke_cleared = true;
            }
            Some("done") => {
                if pending.is_some() || evidence.len() != PACING_PRESETS.len() {
                    return Err("pacing_incomplete");
                }
                if !revoke_cleared {
                    return Err("revoke_incomplete");
                }
                saw_done = true;
                break;
            }
            _ => return Err("driver_stage"),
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
    if pending.is_some() || evidence.len() != PACING_PRESETS.len() || !revoke_cleared {
        return Err("evidence_incomplete");
    }
    for item in &evidence {
        println!(
            "EVIDENCE: desktop_gui_e2e preset={} requested_updates_per_s={} window_ms={} requests={} span_ms={} min_gap_ms={} max_gap_ms={} observed_rate_per_s_x100={} clipboard_msgs=0 continuous_updates_msgs=0 same_session=true",
            item.preset,
            item.rate,
            item.window_ms,
            item.requests,
            item.span_ms,
            item.min_gap_ms,
            item.max_gap_ms,
            item.observed_rate_x100
        );
    }
    println!(
        "EVIDENCE: desktop_gui_e2e presets_verified={} session_unchanged=true revoked_canvas_cleared=true clipboard_msgs=0 continuous_updates_msgs=0",
        evidence.len()
    );
    Ok(())
}

fn run() -> SafeResult<()> {
    let temp = tempfile::tempdir().map_err(|_| "tempdir")?;
    let app_data = temp.path().join("appdata");
    std::fs::create_dir_all(&app_data).map_err(|_| "appdata")?;

    let signer = SoftwareP256Signer::from_seed(SIGNER_SEED).map_err(|_| "signer")?;
    let (mut peer, cfg, _hello) =
        GoPeer::start_with_hello_motion(temp.path(), &signer, true, 90, true);
    if peer.try_exchange(serde_json::json!("remote")) != Ok(serde_json::json!(true)) {
        return Err("go_peer_remote");
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| "runtime")?;

    let boot = runtime.block_on(async {
        boot_gui_fixture(app_data.clone(), &cfg.host_key_fingerprint, Some(cfg.port)).await
    })?;
    let now = boot.sim.now;
    // Keep the fake HTTP servers and harness alive for the whole WebView scenario.
    let _fixture = boot;

    let (report_tx, report_rx) = mpsc::channel::<String>();
    let core = _fixture.harness.core.clone();
    let worker_core = core.clone();

    // now_s() is Unix seconds; the test-only main-world clock works in milliseconds.
    let expected_now_ms = now.saturating_mul(1000);

    let app = tauri::Builder::default()
        .plugin(navigation_guard())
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
            run_gui_scenario(
                worker_handle.clone(),
                report_rx,
                peer,
                worker_core,
                expected_now_ms,
            )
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
