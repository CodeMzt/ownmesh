//! Tauri command surface (08 搂9.3). Every command is a thin, non-blocking wrapper over
//! [`AppCore`]; all validation, trust verification and HTTP/SSH/RFB work happens in Rust.
//! Command arguments use snake_case (`rename_all = "snake_case"`).
//!
//! The WebView receives plain serializable results or a structured [`CommandError`]
//! (`code`, `message`, `retryable`, optional `details`). No command accepts a URL to fetch
//! (except locator->portal bootstrap lookup, which is bound to the locator's portal origin
//! and fixed path), a file path to read/write, or an SSH command.

use std::sync::Arc;

use serde_json::{json, Value as JsonValue};
use tauri::{Emitter, State};
use zeroize::Zeroizing;

use crate::core::{
    ApiRequest, AppCore, BundleSummary, ForgetPasswordOutcome, HostPolicyView,
    InstanceView, InventoryView, JournalCleanupView, JournalResumeView, JournalScanView,
    LogoutOutcome, PrepareOutcome, RootView, SessionSummaryView, TrustResetOutcome,
    TrustStatusView,
};
use crate::error::CommandError;
use crate::core::files::{DirectoryEntry, FileConnection, FolderSelection, UploadSelection};
use crate::core::remote_ops::{ClipboardReadOutcome, ClipboardSendOutcome, ResetPasswordOutcome};
use crate::core::system::{NetworkRefreshView, NetworkStatusView, UpdaterCheckView};
use crate::core::transfer::{EnqueueRequest, FileOpResult, TransferItemView};
use crate::http::ApiOutcome;
use crate::remote::{
    CaptureOutcome, ConnectOutcome, DisconnectOutcome, QualityOutcome, StartRfbOutcome,
};

pub struct AppState {
    pub core: Arc<AppCore>,
}

fn core_of(state: &State<'_, AppState>) -> Arc<AppCore> {
    state.core.clone()
}

// ---------------------------------------------------------------------------------------
// Instance / session / trust status
// ---------------------------------------------------------------------------------------

#[tauri::command]
pub fn instance_current(state: State<'_, AppState>) -> InstanceView {
    state.core.instance_current()
}

#[tauri::command]
pub fn session_state(state: State<'_, AppState>) -> SessionSummaryView {
    state.core.session_state()
}

#[tauri::command]
pub fn trust_status(state: State<'_, AppState>) -> TrustStatusView {
    state.core.trust_status()
}

#[tauri::command(rename_all = "snake_case")]
pub async fn trust_reset(state: State<'_, AppState>, confirm: bool) -> Result<TrustResetOutcome, CommandError> {
    let core = core_of(&state);
    core.trust_reset(confirm).await
}

// ---------------------------------------------------------------------------------------
// Bootstrap bundle
// ---------------------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub fn bootstrap_inspect(
    state: State<'_, AppState>,
    bundle_json: String,
    locator: Option<String>,
) -> Result<BundleSummary, CommandError> {
    state.core.bundle_inspect(&bundle_json, locator.as_deref())
}

#[tauri::command(rename_all = "snake_case")]
pub fn bootstrap_parse_locator(
    state: State<'_, AppState>,
    locator: String,
) -> Result<JsonValue, CommandError> {
    state.core.bootstrap_parse_locator(&locator)
}

/// Non-consuming locator lookup (`GET <s>/api/v1/bootstrap/<b>`) after explicit user action.
#[tauri::command(rename_all = "snake_case")]
pub async fn bootstrap_lookup(
    state: State<'_, AppState>,
    locator: String,
) -> Result<BundleSummary, CommandError> {
    let core = core_of(&state);
    core.bootstrap_lookup(&locator).await
}

#[tauri::command]
pub async fn device_key_login(state: State<'_, AppState>) -> Result<(), CommandError> {
    core_of(&state).device_key_login().await
}

#[tauri::command]
pub async fn device_key_needed(state: State<'_, AppState>) -> Result<Option<crate::core::Pairing>, CommandError> {
    core_of(&state).device_key_needed().await
}

#[tauri::command]
pub async fn device_key_register(
    state: State<'_, AppState>,
    action: Option<crate::core::Pairing>,
) -> Result<(), CommandError> {
    core_of(&state).ensure_device_key(action.unwrap_or(crate::core::Pairing::First)).await
}

#[tauri::command]
pub async fn first_device_pick(
    state: State<'_, AppState>, window: tauri::WebviewWindow,
) -> Result<Option<JsonValue>, CommandError> {
    state.core.first_device_pick(window).await
}

#[tauri::command]
pub fn first_device_cancel(state: State<'_, AppState>) -> Result<(), CommandError> {
    state.core.first_device_cancel()
}

#[tauri::command]
pub async fn first_device_confirm(
    state: State<'_, AppState>, fingerprint: String,
) -> Result<JsonValue, CommandError> {
    state.core.first_device_confirm(&fingerprint).await
}

#[tauri::command]
pub fn first_device_status(state: State<'_, AppState>) -> Option<JsonValue> {
    state.core.first_device_status()
}

#[tauri::command]
pub async fn first_device_resume(state: State<'_, AppState>) -> Result<JsonValue, CommandError> {
    state.core.first_device_resume().await
}

// ---------------------------------------------------------------------------------------
// Inventory
// ---------------------------------------------------------------------------------------

#[tauri::command]
pub async fn inventory_fetch_verified(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<InventoryView, CommandError> {
    let core = core_of(&state);
    match core.inventory_fetch_verified().await {
        Ok(view) => Ok(view),
        Err(err) => {
            // A 401 during the signed-inventory fetch clears the Rust session; tell the UI.
            if err.code == "SESSION_INVALID" {
                let _ = app.emit("auth-state-expired", json!({ "reason": "session_invalid" }));
            }
            Err(err)
        }
    }
}

#[tauri::command(rename_all = "snake_case")]
pub async fn inventory_verify(
    state: State<'_, AppState>,
    envelope_json: String,
) -> Result<InventoryView, CommandError> {
    let core = core_of(&state);
    core.inventory_verify_for_session(&envelope_json).await
}

// ---------------------------------------------------------------------------------------
// Host policy (desktop in managed-host role)
// ---------------------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub fn host_policy_verify(
    state: State<'_, AppState>,
    envelope_json: String,
    expected_nonce: String,
) -> Result<HostPolicyView, CommandError> {
    state.core.host_policy_verify(&envelope_json, &expected_nonce)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn host_policy_fetch_verified(
    state: State<'_, AppState>,
    nonce: String,
) -> Result<HostPolicyView, CommandError> {
    let core = core_of(&state);
    core.host_policy_fetch_verified(&nonce).await
}

#[tauri::command]
pub fn host_policy_status(state: State<'_, AppState>) -> JsonValue {
    state.core.host_policy_status()
}

// ---------------------------------------------------------------------------------------
// Admin session + allowlisted API proxy
// ---------------------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub async fn auth_login(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    password: String,
    code: Option<String>,
) -> Result<ApiOutcome, CommandError> {
    let core = core_of(&state);
    let password = Zeroizing::new(password);
    let outcome = core.auth_login(&password, code.as_deref()).await?;
    if outcome.session_expired {
        let _ = app.emit("auth-state-expired", json!({ "reason": "session_invalid" }));
    }
    Ok(outcome)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn auth_step_up(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    password: String,
    code: Option<String>,
) -> Result<ApiOutcome, CommandError> {
    let core = core_of(&state);
    let password = Zeroizing::new(password);
    let outcome = core.auth_step_up(&password, code.as_deref()).await?;
    if outcome.session_expired {
        let _ = app.emit("auth-state-expired", json!({ "reason": "session_invalid" }));
    }
    Ok(outcome)
}

#[tauri::command]
pub async fn auth_logout(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<LogoutOutcome, CommandError> {
    let core = core_of(&state);
    let outcome = core.auth_logout().await?;
    let _ = app.emit("auth-state-changed", json!({ "authenticated": false }));
    Ok(outcome)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn api_request(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    request: ApiRequest,
) -> Result<ApiOutcome, CommandError> {
    let core = core_of(&state);
    let outcome = core.api_request(request).await?;
    if outcome.session_expired {
        let _ = app.emit("auth-state-expired", json!({ "reason": "session_invalid" }));
    }
    Ok(outcome)
}

// ---------------------------------------------------------------------------------------
// Remote desktop
// ---------------------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub fn remote_prepare(
    state: State<'_, AppState>,
    target_id: String,
    mode: String,
) -> Result<PrepareOutcome, CommandError> {
    state.core.remote_prepare(&target_id, &mode)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn save_device_bundle(
    app: tauri::AppHandle, window: tauri::WebviewWindow,
    state: State<'_, AppState>, target_id: String, action: String, idempotency_key: String,
) -> Result<ApiOutcome, CommandError> {
    let outcome = core_of(&state)
        .save_device_bundle(window, &target_id, &action, &idempotency_key)
        .await?;
    if outcome.session_expired {
        let _ = app.emit("auth-state-expired", json!({ "reason": "session_invalid" }));
    }
    Ok(outcome)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn remote_connect(
    state: State<'_, AppState>,
    target_id: String,
    mode: String,
) -> Result<ConnectOutcome, CommandError> {
    let core = core_of(&state);
    core.remote_connect(&target_id, &mode).await
}

/// Starts the loopback RFB bridge after Rust terminates VncAuth. The returned `ws_url`
/// embeds the single-use 256-bit bridge token; it must be handed only to the bundled
/// patched noVNC and never logged.
#[tauri::command(rename_all = "snake_case")]
pub async fn remote_start_rfb(
    state: State<'_, AppState>,
    session_id: String,
    attempt_id: Option<String>,
) -> Result<StartRfbOutcome, CommandError> {
    let core = core_of(&state);
    core.start_rfb_with_attempt(&session_id, attempt_id.as_deref()).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn remote_disconnect(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    session_id: String,
) -> Result<DisconnectOutcome, CommandError> {
    let core = core_of(&state);
    let outcome = core.remote_disconnect(&session_id).await?;
    let _ = app.emit(
        "remote-session-ended",
        json!({ "session_id": outcome.session_id, "reason": "client_disconnect" }),
    );
    Ok(outcome)
}

#[tauri::command(rename_all = "snake_case")]
pub fn remote_quality(
    state: State<'_, AppState>,
    session_id: String,
    preset: String,
) -> Result<QualityOutcome, CommandError> {
    state.core.remote_quality(&session_id, &preset)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn remote_store_password(
    state: State<'_, AppState>, window: tauri::WebviewWindow, target_id: String,
    remember: Option<bool>,
) -> Result<crate::core::remote_ops::StorePasswordOutcome, CommandError> {
    state.core.remote_store_password(window, &target_id, remember.unwrap_or(false)).await
}

#[tauri::command(rename_all = "snake_case")]
pub fn remote_cancel_password(state: State<'_, AppState>, attempt_id: String) {
    state.core.remote_cancel_password(&attempt_id);
}

#[tauri::command(rename_all = "snake_case")]
pub fn remote_forget_password(
    state: State<'_, AppState>,
    target_id: String,
) -> Result<ForgetPasswordOutcome, CommandError> {
    state.core.remote_forget_password(&target_id)
}

// ---------------------------------------------------------------------------------------
// Local roots + encrypted transfer journal (implemented with ownmesh-journal)
// ---------------------------------------------------------------------------------------

#[tauri::command]
pub async fn files_pick_upload(
    state: State<'_, AppState>, window: tauri::WebviewWindow,
) -> Result<Option<UploadSelection>, CommandError> {
    core_of(&state).pick_upload(window).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn files_pick_local_folder(
    state: State<'_, AppState>, window: tauri::WebviewWindow, root_id: Option<String>,
) -> Result<Option<FolderSelection>, CommandError> {
    core_of(&state).pick_folder(window, root_id).await
}

#[tauri::command(rename_all = "snake_case")]
pub fn files_register_root(state: State<'_, AppState>, selection_id: String) -> Result<RootView, CommandError> {
    state.core.register_selection(&selection_id, None)
}

#[tauri::command]
pub fn files_list_roots(state: State<'_, AppState>) -> Result<Vec<RootView>, CommandError> {
    state.core.files_list_roots()
}

#[tauri::command(rename_all = "snake_case")]
pub fn files_remove_root(state: State<'_, AppState>, root_id: String) -> Result<JsonValue, CommandError> {
    state.core.files_remove_root(&root_id)
}

#[tauri::command(rename_all = "snake_case")]
pub fn files_reselect_root(
    state: State<'_, AppState>,
    root_id: String,
    selection_id: String,
) -> Result<RootView, CommandError> {
    state.core.register_selection(&selection_id, Some(&root_id))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn files_connect(
    state: State<'_, AppState>, target_id: String,
) -> Result<FileConnection, CommandError> {
    core_of(&state).files_connect(&target_id).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn files_list(
    state: State<'_, AppState>, session_id: String, root_id: String, path: String,
) -> Result<Vec<DirectoryEntry>, CommandError> {
    core_of(&state).files_list(&session_id, &root_id, &path).await
}

#[tauri::command(rename_all = "snake_case")]
pub fn files_disconnect(state: State<'_, AppState>, session_id: String) -> Result<(), CommandError> {
    state.core.files_disconnect(&session_id)
}

#[tauri::command]
pub fn journal_scan(state: State<'_, AppState>) -> Result<JournalScanView, CommandError> {
    state.core.journal_scan()
}

#[tauri::command]
pub fn journal_cleanup(state: State<'_, AppState>) -> Result<JournalCleanupView, CommandError> {
    state.core.journal_cleanup()
}

#[tauri::command(rename_all = "snake_case")]
pub fn journal_validate_for_resume(
    state: State<'_, AppState>,
    journal_id: String,
) -> Result<JournalResumeView, CommandError> {
    state.core.journal_validate_for_resume(&journal_id)
}

// ---------------------------------------------------------------------------------------
// File transfers (`ownmesh-transfer` v1) and remote file ops (`ownmesh-fileop-v1`)
// ---------------------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub async fn files_enqueue(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    request: EnqueueRequest,
) -> Result<TransferItemView, CommandError> {
    let core = core_of(&state);
    core.files_enqueue(request, move |snapshot| {
        let _ = app.emit("transfer-progress", &snapshot);
    })
    .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn files_resume_journal(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    session_id: String,
    journal_id: String,
    rate_limit: crate::core::transfer::RateLimitPreset,
) -> Result<TransferItemView, CommandError> {
    core_of(&state).files_resume_journal(&session_id, &journal_id, rate_limit, move |snapshot| {
        let _ = app.emit("transfer-progress", &snapshot);
    }).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn files_control(
    state: State<'_, AppState>,
    transfer_id: String,
    action: String,
) -> Result<TransferItemView, CommandError> {
    let core = core_of(&state);
    core.files_control(&transfer_id, &action)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn files_manage(
    state: State<'_, AppState>,
    session_id: String,
    action: String,
    payload: Option<JsonValue>,
) -> Result<FileOpResult, CommandError> {
    let core = core_of(&state);
    core.files_manage(&session_id, &action, payload).await
}

#[tauri::command(rename_all = "snake_case")]
pub fn files_set_rate_limit(
    state: State<'_, AppState>,
    transfer_id: String,
    preset: String,
) -> Result<TransferItemView, CommandError> {
    state.core.files_set_rate_limit(&transfer_id, &preset)
}

// ---------------------------------------------------------------------------------------
// Remote clipboard, capture tracking, password reset (fail-closed), network & updater
// ---------------------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub async fn remote_send_clipboard(
    state: State<'_, AppState>,
    session_id: String,
    text: String,
) -> Result<ClipboardSendOutcome, CommandError> {
    let core = core_of(&state);
    core.remote_send_clipboard(&session_id, &text).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn remote_read_clipboard(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<ClipboardReadOutcome, CommandError> {
    let core = core_of(&state);
    core.remote_read_clipboard(&session_id).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn remote_reset_password(
    state: State<'_, AppState>,
    target_id: String,
) -> Result<ResetPasswordOutcome, CommandError> {
    let core = core_of(&state);
    core.remote_reset_password(&target_id).await
}

#[tauri::command(rename_all = "snake_case")]
pub fn remote_set_capture(
    state: State<'_, AppState>,
    session_id: String,
    captured: bool,
) -> Result<CaptureOutcome, CommandError> {
    state.core.remote_set_capture(&session_id, captured)
}

#[tauri::command]
pub fn updater_check(state: State<'_, AppState>) -> UpdaterCheckView {
    state.core.updater_check()
}

#[tauri::command]
pub fn network_status(state: State<'_, AppState>) -> NetworkStatusView {
    state.core.network_status()
}

#[tauri::command]
pub async fn network_refresh(
    state: State<'_, AppState>,
) -> Result<NetworkRefreshView, CommandError> {
    let core = core_of(&state);
    core.network_refresh().await
}

// ---------------------------------------------------------------------------------------
// Preferences / diagnostics / version
// ---------------------------------------------------------------------------------------

#[tauri::command]
pub fn app_version(state: State<'_, AppState>) -> JsonValue {
    state.core.app_version()
}

#[tauri::command]
pub fn prefs_get(state: State<'_, AppState>) -> JsonValue {
    state.core.prefs_get()
}

#[tauri::command(rename_all = "snake_case")]
pub fn prefs_set(state: State<'_, AppState>, prefs: JsonValue) -> Result<JsonValue, CommandError> {
    state.core.prefs_set(prefs)
}

/// Redacted diagnostics text/JSON for support and copy-diagnostics actions.
#[tauri::command]
pub fn diagnostics_summary(state: State<'_, AppState>) -> JsonValue {
    state.core.diagnostics_summary()
}

pub fn invoke_handler() -> impl Fn(tauri::ipc::Invoke<tauri::Wry>) -> bool + Send + Sync + 'static {
    tauri::generate_handler![
        instance_current,
        session_state,
        trust_status,
        trust_reset,
        bootstrap_inspect,
        bootstrap_parse_locator,
        bootstrap_lookup,
        first_device_pick,
        first_device_cancel,
        first_device_confirm,
        first_device_status,
        first_device_resume,
        device_key_login,
        device_key_needed,
        device_key_register,
        inventory_fetch_verified,
        inventory_verify,
        host_policy_verify,
        host_policy_fetch_verified,
        host_policy_status,
        auth_login,
        auth_step_up,
        auth_logout,
        api_request,
        save_device_bundle,
        remote_prepare,
        remote_connect,
        remote_start_rfb,
        remote_disconnect,
        remote_quality,
        remote_store_password,
        remote_cancel_password,
        remote_forget_password,
        files_register_root,
        files_list_roots,
        files_remove_root,
        files_reselect_root,
        journal_scan,
        journal_cleanup,
        journal_validate_for_resume,
        files_connect,
        files_list,
        files_enqueue,
        files_resume_journal,
        files_control,
        files_manage,
        files_set_rate_limit,
        files_pick_upload,
        files_pick_local_folder,
        files_disconnect,
        remote_send_clipboard,
        remote_read_clipboard,
        remote_reset_password,
        remote_set_capture,
        updater_check,
        network_status,
        network_refresh,
        app_version,
        prefs_get,
        prefs_set,
        diagnostics_summary,
    ]
}
