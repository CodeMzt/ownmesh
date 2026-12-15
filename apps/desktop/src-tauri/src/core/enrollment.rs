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
        status: 200,
        ok: true,
        body: Some(json!({ "delivery": status })),
        problem: None,
        session_expired: false,
    }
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
            let mut outcome = self.finalize_api_response(&raw, epoch).await?;
            outcome.body = None;
            if let Some(p) = &mut outcome.problem {
                if !matches!(
                    p.code.as_str(),
                    "session_invalid"
                        | "fresh_login_required"
                        | "rate_limited"
                        | "device_state_invalid"
                        | "not_found"
                        | "maintenance"
                        | "forbidden"
                        | "idempotency_conflict"
                ) {
                    p.code = "unavailable".to_owned();
                }
                p.detail = None;
                p.title = None;
                p.request_id = None;
                p.recovery = None;
            }
            return Ok(outcome);
        }
        let saved = self.deliver_bundle(&mut raw, output, epoch, target, action);
        Ok(receipt(if saved.is_some() {
            "saved"
        } else {
            "delivery_failed"
        }))
    }

    fn deliver_bundle(
        &self,
        raw: &mut RawResponse,
        output: Output,
        epoch: u64,
        target: &str,
        action: &str,
    ) -> Option<()> {
        let body = Zeroizing::new(std::mem::take(&mut raw.body));
        let data: JsonValue = serde_json::from_slice(&body).ok()?;
        let locator = data.get("locator")?.as_str()?;
        let contents = Zeroizing::new(serde_json::to_string(data.get("bundle")?).ok()?);
        let verified = self.verify_bundle_input(&contents, Some(locator)).ok()?;
        let bundle = &verified.bundle;
        let expected = match action {
            "enroll" => "enroll",
            "rotate-token" => "reauth",
            _ => return None,
        };
        let rt = lock(&self.runtime);
        let instance = rt.instance.as_ref()?;
        if rt.session_epoch != epoch
            || rt.session.is_none()
            || rt.fail_closed.is_some()
            || !data.get("ok")?.as_bool()?
            || bundle.purpose != expected
            || bundle.device.id != target
            || bundle.instance_id != instance.instance_id
            || bundle.origin != instance.origin
            || bundle.portal_origin != instance.portal_origin
        {
            return None;
        }
        output
            .commit(verified.canonical_signed_bundle.as_bytes())
            .ok()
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
            });
            rt.session_epoch
        };
        let path = dir.path().join("bundle.json");
        let attempt = |epoch: u64, target: &str, action: &str| {
            let mut raw = RawResponse {
                status: 200,
                content_type: "application/json".into(),
                body: serde_json::to_vec(
                    &json!({"ok":true, "bundle":doc, "locator":fixture["locator"]}),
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
        assert!(attempt(epoch, "dev_other", action).is_none());
        assert!(attempt(epoch, target, other).is_none());
        assert!(attempt(epoch + 1, target, action).is_none());
        assert!(!path.exists());
        assert!(attempt(epoch, target, action).is_some());
        assert!(std::fs::read_to_string(&path).unwrap() == contents);
        assert!(receipt("saved").body == Some(json!({"delivery":"saved"})));
    }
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
