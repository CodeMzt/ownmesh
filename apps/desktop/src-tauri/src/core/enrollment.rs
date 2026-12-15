//! Enrollment responses never pass through the general WebView API proxy.
//! The native save dialog and a private, exclusive destination precede POST.
mod output;

use super::{lock, AppCore, CommandError, JsonValue};
use crate::http::{send_raw, ApiOutcome, RawResponse};
use crate::validate::{require_device_id, require_idempotency_key};
use output::Output;
use reqwest::Method;
use serde_json::json;
use std::path::PathBuf;
use zeroize::Zeroizing;

fn receipt(status: &'static str) -> ApiOutcome {
    ApiOutcome {
        idempotent_replayed: status == "replayed",
        status: 200,
        ok: true,
        body: Some(json!({ "delivery": status })),
        problem: None,
        session_expired: false,
    }
}

/// Only contract problem codes may cross the native delivery boundary; details
/// are stripped separately, and unknown codes collapse to `unavailable`.
fn delivery_problem_code(code: &str) -> &'static str {
    match code {
        "session_invalid" => "session_invalid",
        "fresh_login_required" => "fresh_login_required",
        "rate_limited" => "rate_limited",
        "device_state_invalid" => "device_state_invalid",
        "conflict" => "conflict",
        "not_found" => "not_found",
        "forbidden" => "forbidden",
        "idempotency_conflict" => "idempotency_conflict",
        "idempotency_in_progress" => "idempotency_in_progress",
        "headscale_unavailable" => "headscale_unavailable",
        "headscale_timeout" => "headscale_timeout",
        "signing_unavailable" => "signing_unavailable",
        "maintenance_in_progress" => "maintenance_in_progress",
        "restore_quarantined" => "restore_quarantined",
        _ => "unavailable",
    }
}

enum BundleSave {
    Saved,
    WriteFailed,
    Unverified,
}

impl AppCore {
    pub(crate) async fn save_device_bundle(
        &self,
        window: tauri::WebviewWindow,
        target: &str,
        action: &str,
        key: &str,
    ) -> Result<ApiOutcome, CommandError> {
        require_device_id("target_id", target)?;
        require_idempotency_key(key)?;
        let operation = match action {
            "enroll" => "Enroll",
            "rotate-token" => "Replace subscription",
            _ => {
                return Err(CommandError::invalid_input(
                    "action",
                    "not an enrollment action",
                ))
            }
        };
        let _guard = self
            .folder_picker
            .try_lock()
            .map_err(|_| CommandError::coded("FILES_BUSY", false))?;
        let (client, origin, epoch) = self.admin_parts()?;
        let (cookie, csrf) = {
            let rt = lock(&self.runtime);
            rt.check_session(epoch)?;
            let session = rt
                .session
                .as_ref()
                .ok_or_else(|| CommandError::coded("SESSION_INVALID", false))?;
            let csrf = session
                .csrf
                .clone()
                .ok_or_else(|| CommandError::coded("SESSION_INVALID", false))?;
            (session.cookie.clone(), csrf)
        };
        let title = format!("OwnMesh — {operation} · {target} · Save private JSON");
        let name = format!("ownmesh-{target}.json");
        let (tx, rx) = tokio::sync::oneshot::channel();
        let owner = window.clone();
        window
            .run_on_main_thread(move || {
                let _ = tx.send(choose_file(&owner, &title, &name));
            })
            .map_err(|_| CommandError::internal())?;
        let Some(path) = rx.await.map_err(|_| CommandError::internal())?? else {
            return Ok(receipt("cancelled"));
        };
        let Some(output) = Output::reserve(path) else {
            return Ok(receipt("unsafe_destination"));
        };
        {
            let rt = lock(&self.runtime);
            rt.check_session(epoch)?;
            if rt.fail_closed.is_some() {
                return Err(CommandError::coded("TRUST_FAIL_CLOSED", false));
            }
        }
        let headers = vec![
            ("Accept".to_owned(), "application/json".to_owned()),
            ("Content-Type".to_owned(), "application/json".to_owned()),
            ("Origin".to_owned(), origin.clone()),
            (
                "Cookie".to_owned(),
                format!("mesh_admin_session={}", cookie.as_str()),
            ),
            ("X-CSRF-Token".to_owned(), csrf.as_str().to_owned()),
            ("Idempotency-Key".to_owned(), key.to_owned()),
        ];
        let body = json!({"action":action}).to_string().into_bytes();
        let result = send_raw(
            &client,
            Method::POST,
            &format!("{origin}/api/v1/devices/{target}/actions"),
            &headers,
            Some(body),
            64 * 1024,
        )
        .await;
        let Ok(mut raw) = result else {
            return Ok(receipt("unknown"));
        };
        if !(200..300).contains(&raw.status) {
            let mut outcome = self.finalize_api_response(&raw, epoch, false).await?;
            outcome.body = None;
            if let Some(p) = &mut outcome.problem {
                p.code = delivery_problem_code(&p.code).to_owned();
                p.detail = None;
                p.title = None;
                p.request_id = None;
                p.recovery = None;
            }
            return Ok(outcome);
        }
        Ok(receipt(
            self.deliver_bundle(&mut raw, output, epoch, target, action),
        ))
    }

    fn deliver_bundle(
        &self,
        raw: &mut RawResponse,
        output: Output,
        epoch: u64,
        target: &str,
        action: &str,
    ) -> &'static str {
        let body = Zeroizing::new(std::mem::take(&mut raw.body));
        // A response from a superseded session is never accepted, including a
        // replay receipt: the reserved output is dropped either way.
        let session_current = {
            let rt = lock(&self.runtime);
            rt.session_epoch == epoch && rt.session.is_some() && rt.fail_closed.is_none()
        };
        if !session_current {
            return "unknown";
        }
        // A successful replay acknowledges the action only. Drop the reserved
        // output even if a malformed peer included a valid bundle as well.
        if raw.idempotent_replayed {
            return "replayed";
        }
        if body.is_empty() {
            return "unknown";
        }
        let Ok(data) = serde_json::from_slice::<JsonValue>(&body) else {
            return "unknown";
        };
        if data
            .get("replay_secret_omitted")
            .is_some_and(|v| v.as_bool() != Some(false))
        {
            return "replayed";
        }
        match self.save_verified_bundle(&data, output, epoch, target, action) {
            BundleSave::Saved => "saved",
            BundleSave::WriteFailed => "delivery_failed",
            BundleSave::Unverified => "unknown",
        }
    }

    fn save_verified_bundle(
        &self,
        data: &JsonValue,
        output: Output,
        epoch: u64,
        target: &str,
        action: &str,
    ) -> BundleSave {
        let Some(locator) = data.get("locator").and_then(JsonValue::as_str) else {
            return BundleSave::Unverified;
        };
        let Some(bundle_value) = data.get("bundle") else {
            return BundleSave::Unverified;
        };
        let Ok(contents) = serde_json::to_string(bundle_value) else {
            return BundleSave::Unverified;
        };
        let contents = Zeroizing::new(contents);
        let Ok(verified) = self.verify_bundle_input(&contents, Some(locator)) else {
            return BundleSave::Unverified;
        };
        let bundle = &verified.bundle;
        let expected = match action {
            "enroll" => "enroll",
            "rotate-token" => "reauth",
            _ => return BundleSave::Unverified,
        };
        let rt = lock(&self.runtime);
        let Some(instance) = rt.instance.as_ref() else {
            return BundleSave::Unverified;
        };
        if rt.session_epoch != epoch
            || rt.session.is_none()
            || rt.fail_closed.is_some()
            || data.get("ok").and_then(JsonValue::as_bool) != Some(true)
            || bundle.purpose != expected
            || bundle.device.id != target
            || bundle.instance_id != instance.instance_id
            || bundle.origin != instance.origin
            || bundle.portal_origin != instance.portal_origin
        {
            return BundleSave::Unverified;
        }
        match output.commit(verified.canonical_signed_bundle.as_bytes()) {
            Ok(()) => BundleSave::Saved,
            Err(_) => BundleSave::WriteFailed,
        }
    }
}

#[tokio::test]
async fn delivery_binds_signed_bundle_to_approved_device_session_and_purpose() {
    use super::{SessionState, TestHarness};
    use ownmesh_trust::encoding::parse_timestamp;
    let fixtures: JsonValue = serde_json::from_str(include_str!(
        "../../../../../contracts/protocol/vectors/bootstrap.json"
    ))
    .unwrap();
    for fixture in fixtures["vectors"].as_array().unwrap() {
        let dir = tempfile::tempdir().unwrap();
        let doc = &fixture["bundle"];
        let target = doc["device"]["id"].as_str().unwrap();
        let now = parse_timestamp(doc["issued_at"].as_str().unwrap()).unwrap() + 1;
        let harness = TestHarness::new(dir.path(), now, [7; 32], "", false, None);
        let core = &harness.core;
        let contents = fixture["canonical_signed_bundle"].as_str().unwrap();
        core.bundle_apply_trust(contents, true, None, false)
            .await
            .unwrap();
        let epoch = {
            let mut rt = lock(&core.runtime);
            rt.session = Some(SessionState {
                cookie: Default::default(),
                csrf: None,
                fresh_until: None,
                auth_method: "fixture".into(),
                device: None,
                totp_required: None,
                expires_at: None,
            });
            rt.session_epoch
        };
        let path = dir.path().join("bundle.json");
        let attempt = |epoch: u64, target: &str, action: &str, header: bool, omitted: bool| {
            let mut raw = RawResponse {
                idempotent_replayed: header,
                status: 200,
                content_type: "application/json".into(),
                body: serde_json::to_vec(
                    &json!({"ok":true, "bundle":doc, "locator":fixture["locator"], "replay_secret_omitted":omitted}),
                )
                .unwrap(),
                set_cookies: vec![],
                retry_after: None,
                location: None,
            };
            core.deliver_bundle(
                &mut raw,
                Output::reserve(path.clone()).unwrap(),
                epoch,
                target,
                action,
            )
        };
        let (action, other) = if doc["purpose"] == "enroll" {
            ("enroll", "rotate-token")
        } else {
            ("rotate-token", "enroll")
        };
        assert_eq!(
            attempt(epoch, "dev_other", action, false, false),
            "unknown"
        );
        assert_eq!(
            attempt(epoch, target, other, false, false),
            "unknown"
        );
        assert_eq!(
            attempt(epoch + 1, target, action, false, false),
            "unknown"
        );
        assert_eq!(
            attempt(epoch + 1, target, action, true, true),
            "unknown"
        );
        assert!(!path.exists());
        for (header, omitted) in [(true, false), (false, true), (true, true)] {
            assert_eq!(attempt(epoch, target, action, header, omitted), "replayed");
            assert!(!path.exists());
        }
        let raw_attempt = |body: Vec<u8>, header: bool| {
            let mut raw = RawResponse {
                idempotent_replayed: header,
                status: 200,
                content_type: "application/json".into(),
                body,
                set_cookies: vec![],
                retry_after: None,
                location: None,
            };
            core.deliver_bundle(
                &mut raw,
                Output::reserve(path.clone()).unwrap(),
                epoch,
                target,
                action,
            )
        };
        // A malformed replay acknowledgement still must not save or leak bytes.
        assert_eq!(raw_attempt(b"not json".to_vec(), true), "replayed");
        assert!(!path.exists());
        assert_eq!(
            raw_attempt(
                serde_json::to_vec(&json!({"ok": false, "replay_secret_omitted": true})).unwrap(),
                false
            ),
            "replayed"
        );
        assert!(!path.exists());
        // Empty, malformed or non-envelope 2xx responses leave the server
        // outcome uncertain and must preserve the idempotency key.
        assert_eq!(raw_attempt(Vec::new(), false), "unknown");
        assert!(!path.exists());
        assert_eq!(raw_attempt(b"not json".to_vec(), false), "unknown");
        assert!(!path.exists());
        assert_eq!(raw_attempt(b"{}".to_vec(), false), "unknown");
        assert!(!path.exists());
        assert_eq!(raw_attempt(b"null".to_vec(), false), "unknown");
        assert!(!path.exists());
        assert_eq!(
            raw_attempt(
                serde_json::to_vec(&json!({"ok": false, "bundle": doc, "locator": fixture["locator"]})).unwrap(),
                false
            ),
            "unknown"
        );
        assert!(!path.exists());
        let mut empty204 = RawResponse {
            idempotent_replayed: false,
            status: 204,
            content_type: String::new(),
            body: Vec::new(),
            set_cookies: vec![],
            retry_after: None,
            location: None,
        };
        assert_eq!(
            core.deliver_bundle(
                &mut empty204,
                Output::reserve(path.clone()).unwrap(),
                epoch,
                target,
                action,
            ),
            "unknown"
        );
        assert!(!path.exists());
        assert_eq!(
            raw_attempt(
                serde_json::to_vec(&json!({
                    "ok": true,
                    "bundle": doc,
                    "locator": fixture["locator"]
                }))
                .unwrap(),
                false
            ),
            "saved"
        );
        assert!(std::fs::read_to_string(&path).unwrap() == contents);
        std::fs::remove_file(&path).unwrap();
        let mut failed_output = Output::reserve(path.clone()).unwrap();
        failed_output.fail_commit_for_test();
        let mut failed_raw = RawResponse {
            idempotent_replayed: false,
            status: 200,
            content_type: "application/json".into(),
            body: serde_json::to_vec(&json!({
                "ok": true,
                "bundle": doc,
                "locator": fixture["locator"]
            }))
            .unwrap(),
            set_cookies: vec![],
            retry_after: None,
            location: None,
        };
        assert_eq!(
            core.deliver_bundle(&mut failed_raw, failed_output, epoch, target, action),
            "delivery_failed"
        );
        assert!(!path.exists());
        assert_eq!(attempt(epoch, target, action, false, false), "saved");
        assert!(std::fs::read_to_string(&path).unwrap() == contents);
        assert!(receipt("saved").body == Some(json!({"delivery":"saved"})));
        let replayed = receipt("replayed");
        assert!(replayed.idempotent_replayed);
        assert_eq!(replayed.body, Some(json!({"delivery":"replayed"})));
        let unknown = receipt("unknown");
        assert!(!unknown.idempotent_replayed);
        assert_eq!(unknown.body, Some(json!({"delivery":"unknown"})));
    }
}

#[test]
fn delivery_problem_codes_match_the_contract() {
    for code in [
        "session_invalid",
        "fresh_login_required",
        "rate_limited",
        "device_state_invalid",
        "conflict",
        "not_found",
        "forbidden",
        "idempotency_conflict",
        "idempotency_in_progress",
        "headscale_unavailable",
        "headscale_timeout",
        "signing_unavailable",
        "maintenance_in_progress",
        "restore_quarantined",
    ] {
        assert_eq!(delivery_problem_code(code), code);
    }
    assert_eq!(delivery_problem_code("maintenance"), "unavailable");
    assert_eq!(delivery_problem_code("internal_error"), "unavailable");
}

#[cfg(windows)]
fn choose_file(
    window: &tauri::WebviewWindow,
    title: &str,
    name: &str,
) -> Result<Option<PathBuf>, CommandError> {
    Ok(rfd::FileDialog::new()
        .set_parent(window)
        .set_title(title)
        .add_filter("OwnMesh JSON", &["json"])
        .set_file_name(name)
        .save_file())
}

#[cfg(target_os = "linux")]
fn choose_file(
    window: &tauri::WebviewWindow,
    title: &str,
    name: &str,
) -> Result<Option<PathBuf>, CommandError> {
    use gtk::prelude::{FileChooserExt, NativeDialogExt};
    let owner = window.gtk_window().map_err(|_| CommandError::internal())?;
    let dialog = gtk::FileChooserNative::new(
        Some(title),
        Some(&owner),
        gtk::FileChooserAction::Save,
        None,
        None,
    );
    dialog.set_local_only(true);
    dialog.set_create_folders(false);
    dialog.set_current_name(name);
    dialog.set_modal(true);
    Ok(if dialog.run() == gtk::ResponseType::Accept {
        dialog.filename()
    } else {
        None
    })
}

#[cfg(not(any(windows, target_os = "linux")))]
fn choose_file(
    _: &tauri::WebviewWindow,
    _: &str,
    _: &str,
) -> Result<Option<PathBuf>, CommandError> {
    Err(CommandError::coded("NOT_IMPLEMENTED", false))
}
