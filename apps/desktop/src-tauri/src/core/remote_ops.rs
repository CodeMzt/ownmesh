//! Remote session operations: explicit manual clipboard relay (`ownmesh-clipboard-v1`),
//! input-capture state tracking, and fail-closed password reset (`ownmesh-rotate-v1`).
//!
//! Security invariants:
//! * clipboard text is strictly UTF-8, non-empty, NUL-free, <= 65,536 bytes, zeroized on
//!   drop, never logged, and never polled automatically;
//! * clipboard and capture are allowed ONLY on active `control` sessions (clipboard also
//!   requires `grant.clipboard == true` in the current verified inventory);
//! * `remote_reset_password` fails closed explicitly when the ticket proof endpoint or
//!   host rotation helper is unavailable — zero fake success.

use serde::Serialize;
use serde_json::json;
use zeroize::Zeroizing;

use ownmesh_rfb::credential::{derive_credential, Credential};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use ownmesh_ssh::channels::FixedExec;
use ownmesh_trust::inventory::RemoteAccess;

use super::{lock, AppCore};
use crate::error::CommandError;
use crate::remote::{
    build_clipboard_get_request, build_clipboard_set_request, validate_clipboard_text,
    CaptureOutcome, MAX_EXEC_RESPONSE_BYTES,
};
use crate::validate::{require_device_id, require_path_segment};
use crate::vault::vnc_credential_vault_key;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ClipboardSendOutcome {
    pub session_id: String,
    pub bytes: usize,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ClipboardReadOutcome {
    pub session_id: String,
    pub text: Zeroizing<String>,
}

impl std::fmt::Debug for ClipboardReadOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClipboardReadOutcome")
            .field("session_id", &self.session_id)
            .field("bytes", &self.text.len())
            .field("text", &"[REDACTED]")
            .finish()
    }
}

impl Serialize for ClipboardReadOutcome {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut s = serializer.serialize_struct("ClipboardReadOutcome", 2)?;
        s.serialize_field("session_id", &self.session_id)?;
        s.serialize_field("text", self.text.as_str())?;
        s.end()
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ResetPasswordOutcome {
    pub target_id: String,
    pub rotated: bool,
    pub source_id: String,
    pub authenticated_kids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct StorePasswordOutcome {
    pub target_id: String,
    pub attempt_id: Option<String>,
}

// A native prompt grants one authentication attempt, not a reusable credential API.
// The raw passphrase is retained only with consent and never leaves Rust.
pub(super) struct PasswordAttempt {
    id: String,
    pub(super) key: String,
    pub(super) target: super::TargetSnapshot,
    expires: Instant,
    session: Option<String>,
    credential: Option<Credential>,
    save_after_success: Option<Zeroizing<String>>,
}

impl PasswordAttempt {
    fn new(
        target: super::TargetSnapshot, key: String, pass: Zeroizing<String>, remember: bool,
    ) -> Result<Self, CommandError> {
        let credential = derive_credential(pass.as_str(), &target.target_id)
            .map_err(|e| CommandError::from_rfb(&e))?;
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random).map_err(|_| CommandError::internal())?;
        Ok(Self {
            id: ownmesh_trust::encoding::hex_lower(&random),
            key,
            target,
            expires: Instant::now() + Duration::from_secs(45),
            session: None,
            credential: Some(credential),
            save_after_success: remember.then_some(pass),
        })
    }

    pub(super) fn matches(&self, id: &str) -> bool {
        self.id == id
    }

    pub(super) fn uses(&self, session: &str) -> bool {
        self.session.as_deref() == Some(session)
    }

    pub(super) fn claim(&mut self, key: &str, session: &str) -> Option<Credential> {
        if Instant::now() >= self.expires || key != self.key { return None; }
        let credential = self.credential.take()?;
        self.session = Some(session.to_string());
        Some(credential)
    }

    pub(super) fn finish(
        self, session: &str, vault: &dyn crate::vault::SecretVault,
    ) -> Result<(), CommandError> {
        if !self.uses(session) || Instant::now() >= self.expires {
            return Err(CommandError::coded("CREDENTIAL_REQUIRED", false));
        }
        if let Some(pass) = self.save_after_success {
            vault.set(&self.key, pass.as_str()).map_err(|_| CommandError::vault_unavailable())?;
        }
        Ok(())
    }
}

/// Do not delete a newer password after a stale handshake, or interpret lockout,
/// transport loss, policy changes or SSH authentication errors as a bad RFB password.
pub(super) fn clear_rejected_password(
    vault: &dyn crate::vault::SecretVault, key: &str, target_id: &str,
    used: &Credential, error: &CommandError,
) -> Result<(), CommandError> {
    if error.code != "AUTH_REJECTED"
        || error.details.as_ref().and_then(|d| d["reason"].as_str()) != Some("auth_rejected")
    {
        return Ok(());
    }
    if let Some(saved) = vault.get(key).map_err(|_| CommandError::vault_unavailable())? {
        if derive_credential(saved.as_str(), target_id).is_ok_and(|p| p.as_bytes() == used.as_bytes()) {
            vault.delete(key).map_err(|_| CommandError::vault_unavailable())?;
        }
    }
    Ok(())
}

fn safe_display_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "target".to_string()
    } else {
        cleaned
    }
}

fn prompt_message(display_name: &str, target_id: &str, remember: bool) -> String {
    let handling = if remember {
        "Saved in this computer's system vault only if the connection succeeds."
    } else {
        "Used once for this connection. It will not be saved."
    };
    format!(
        "Enter the desktop password ONLY for OwnMesh target \"{display_name}\" ({target_id}). \
Do not enter your OS/system account password. {handling}"
    )
}

impl AppCore {
    fn ensure_active_clipboard_grant(&self, session_id: &str) -> Result<String, CommandError> {
        let policy = self
            .remotes
            .session_policy(session_id)
            .ok_or_else(|| CommandError::coded("SESSION_NOT_FOUND", false))?;
        if policy.effective_remote != RemoteAccess::Control || !policy.clipboard {
            return Err(CommandError::coded("GRANT_DENIED", false)
                .with_details(json!({ "reason": "clipboard_not_granted" })));
        }
        let rt = lock(&self.runtime);
        let (target, _, _, _) = Self::verified_target(&rt, self.now(), &policy.target_id)?;
        if target.grant.remote != RemoteAccess::Control || !target.grant.clipboard {
            return Err(CommandError::coded("GRANT_DENIED", false)
                .with_details(json!({ "reason": "clipboard_not_granted" })));
        }
        Ok(policy.target_id)
    }

    /// Explicitly send UTF-8 clipboard text to the host via `ownmesh-clipboard-v1`.
    pub async fn remote_send_clipboard(
        &self,
        session_id: &str,
        text: &str,
    ) -> Result<ClipboardSendOutcome, CommandError> {
        require_path_segment("session_id", session_id, 64)?;
        let text = Zeroizing::new(text.to_string());
        let byte_len = validate_clipboard_text(text.as_str())?;
        self.ensure_active_clipboard_grant(session_id)?;
        let payload = build_clipboard_set_request(text.as_str())?;
        let result = self
            .remotes
            .exec_fixed_json(
                session_id,
                FixedExec::ClipboardStdio,
                &payload,
                MAX_EXEC_RESPONSE_BYTES,
            )
            .await?;
        let reported = result
            .get("bytes")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| CommandError::coded("INVALID_RESPONSE", false))?;
        if reported as usize != byte_len {
            return Err(CommandError::coded("INVALID_RESPONSE", false));
        }
        Ok(ClipboardSendOutcome {
            session_id: session_id.to_string(),
            bytes: byte_len,
        })
    }

    /// Explicitly read UTF-8 clipboard text from the host via `ownmesh-clipboard-v1`.
    pub async fn remote_read_clipboard(
        &self,
        session_id: &str,
    ) -> Result<ClipboardReadOutcome, CommandError> {
        require_path_segment("session_id", session_id, 64)?;
        self.ensure_active_clipboard_grant(session_id)?;
        let payload = build_clipboard_get_request();
        let result = self
            .remotes
            .exec_fixed_json(
                session_id,
                FixedExec::ClipboardStdio,
                &payload,
                MAX_EXEC_RESPONSE_BYTES,
            )
            .await?;
        let raw_text = result
            .get("text")
            .and_then(|v| v.as_str())
            .ok_or_else(|| CommandError::coded("INVALID_RESPONSE", false))?;
        let text = Zeroizing::new(raw_text.to_string());
        validate_clipboard_text(text.as_str())?;
        Ok(ClipboardReadOutcome {
            session_id: session_id.to_string(),
            text,
        })
    }

    /// Track input-capture state for an active session; rejects `captured: true` on `view`.
    pub fn remote_set_capture(
        &self,
        session_id: &str,
        captured: bool,
    ) -> Result<CaptureOutcome, CommandError> {
        require_path_segment("session_id", session_id, 64)?;
        if captured {
            let policy = self
                .remotes
                .session_policy(session_id)
                .ok_or_else(|| CommandError::coded("SESSION_NOT_FOUND", false))?;
            if policy.effective_remote != RemoteAccess::Control {
                return Err(CommandError::coded("GRANT_DENIED", false)
                    .with_details(json!({ "reason": "capture_requires_control" })));
            }
            let rt = lock(&self.runtime);
            let (target, _, _, _) = Self::verified_target(&rt, self.now(), &policy.target_id)?;
            if target.grant.remote != RemoteAccess::Control {
                return Err(CommandError::coded("GRANT_DENIED", false)
                    .with_details(json!({ "reason": "capture_requires_control" })));
            }
        }
        self.remotes.set_capture(session_id, captured)
    }

    /// Password-ticket rotation (`ownmesh-rotate-v1`).
    ///
    /// Fails closed without issuing or burning single-use host challenges until the
    /// raw P-256 desktop-password ticket proof flow (`POST /api/v1/pairing/challenge` +
    /// `POST /api/v1/desktop-password/authorize`) and host rotation helper are wired.
    pub async fn remote_reset_password(
        &self,
        target_id: &str,
    ) -> Result<ResetPasswordOutcome, CommandError> {
        require_device_id("target_id", target_id)?;
        {
            let rt = lock(&self.runtime);
            let (target, _, _, _) = Self::verified_target(&rt, self.now(), target_id)?;
            if target.grant.remote != RemoteAccess::Control {
                return Err(CommandError::coded("GRANT_DENIED", false)
                    .with_details(json!({ "reason": "control_required" })));
            }
            if rt.session.is_none() {
                return Err(CommandError::coded("SESSION_INVALID", false));
            }
        }
        let session = self
            .remotes
            .session_policy_for_target(target_id)
            .ok_or_else(|| {
                CommandError::coded("SESSION_NOT_FOUND", false)
                    .with_details(json!({ "reason": "control_session_required" }))
            })?;
        if session.effective_remote != RemoteAccess::Control {
            return Err(CommandError::coded("GRANT_DENIED", false)
                .with_details(json!({ "reason": "control_required" })));
        }
        Err(CommandError::coded("UNSUPPORTED", false).with_details(json!({
            "reason": "password_ticket_endpoint_unavailable",
        })))
    }

    /// Collect the target's desktop password via a Rust-owned native prompt (never WebView/IPC),
    /// then issue a short-lived attempt for the next RFB handshake on this binding.
    pub(crate) async fn remote_store_password(
        self: &Arc<Self>,
        window: tauri::WebviewWindow,
        target_id: &str,
        remember: bool,
    ) -> Result<StorePasswordOutcome, CommandError> {
        require_device_id("target_id", target_id)?;
        let _guard = self
            .folder_picker
            .try_lock()
            .map_err(|_| CommandError::coded("FILES_BUSY", false))?;
        let (original, sess_epoch, device_id, display_name, fp) = {
            let rt = lock(&self.runtime);
            let (target, _, _, _) = Self::verified_target(&rt, self.now(), target_id)?;
            if target.grant.remote == RemoteAccess::Deny {
                return Err(CommandError::coded("GRANT_DENIED", false));
            }
            let inst = rt.instance.as_ref().ok_or_else(CommandError::not_configured)?;
            (
                target.clone(),
                rt.session_epoch,
                inst.device.id.clone(),
                safe_display_name(&target.name),
                target.ssh_host_fingerprint.clone(),
            )
        };
        let signer_pub = self.signers.signer_for(&device_id)?.public_key_b64url();
        let target_owned = target_id.to_string();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let owner = window.clone();
        window
            .run_on_main_thread(move || {
                // Running a nested GTK loop from a Tauri event can leave the modal unpainted.
                #[cfg(target_os = "linux")]
                gtk::glib::MainContext::default().spawn_local(async move {
                    let _ = tx.send(prompt_native_password(&owner, &display_name, &target_owned, remember).await);
                });
                #[cfg(not(target_os = "linux"))]
                let _ = tx.send(prompt_native_password(&owner, &display_name, &target_owned, remember));
            })
            .map_err(|_| CommandError::internal())?;
        let Some(pass) = rx.await.map_err(|_| CommandError::internal())?? else {
            return Ok(StorePasswordOutcome {
                target_id: target_id.to_string(),
                attempt_id: None,
            });
        };
        if self.signers.signer_for(&device_id)?.public_key_b64url() != signer_pub {
            return Err(CommandError::coded("GRANT_DENIED", false)
                .with_details(json!({ "reason": "signer_changed" })));
        }
        let key = vnc_credential_vault_key(target_id, &fp, &signer_pub);
        let attempt = PasswordAttempt::new(original, key, pass, remember)?;
        let id = attempt.id.clone();
        let expires = attempt.expires;
        {
            let mut rt = lock(&self.runtime);
            rt.check_session(sess_epoch)?;
            let (target, source, _, _) = Self::verified_target(&rt, self.now(), target_id)?;
            if !target.relevant_eq(&attempt.target)
                || target.name != attempt.target.name || source != device_id
            {
                return Err(CommandError::coded("GRANT_DENIED", false)
                    .with_details(json!({ "reason": "binding_changed" })));
            }
            rt.password = Some(attempt);
        }
        let weak = Arc::downgrade(self);
        let expired_id = id.clone();
        tokio::spawn(async move {
            tokio::time::sleep_until(expires).await;
            if let Some(core) = weak.upgrade() {
                core.remote_cancel_password(&expired_id);
            }
        });
        Ok(StorePasswordOutcome {
            target_id: target_id.to_string(),
            attempt_id: Some(id),
        })
    }

    pub(crate) fn remote_cancel_password(&self, id: &str) {
        let mut rt = lock(&self.runtime);
        if rt.password.as_ref().is_some_and(|p| p.matches(id)) {
            rt.password = None;
        }
    }
}

#[cfg(windows)]
fn prompt_native_password(
    window: &tauri::WebviewWindow,
    display_name: &str,
    target_id: &str,
    remember: bool,
) -> Result<Option<Zeroizing<String>>, CommandError> {
    use windows_sys::Win32::Foundation::{ERROR_CANCELLED, NO_ERROR};
    use windows_sys::Win32::Security::Credentials::{
        CredUIPromptForCredentialsW, CREDUI_FLAGS_ALWAYS_SHOW_UI, CREDUI_FLAGS_DO_NOT_PERSIST,
        CREDUI_FLAGS_EXCLUDE_CERTIFICATES, CREDUI_FLAGS_GENERIC_CREDENTIALS,
        CREDUI_FLAGS_PASSWORD_ONLY_OK, CREDUI_INFOW, CREDUI_MAX_USERNAME_LENGTH,
    };
    let to_wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    let caption = to_wide("OwnMesh — Desktop password");
    let message = to_wide(&prompt_message(display_name, target_id, remember));
    let target = to_wide(&format!("OwnMesh/{target_id}"));
    let hwnd = window
        .hwnd()
        .ok()
        .map(|h| h.0 as _)
        .unwrap_or(std::ptr::null_mut());
    let info = CREDUI_INFOW {
        cbSize: std::mem::size_of::<CREDUI_INFOW>() as u32,
        hwndParent: hwnd,
        pszMessageText: message.as_ptr(),
        pszCaptionText: caption.as_ptr(),
        hbmBanner: std::ptr::null_mut(),
    };
    let mut username = Zeroizing::new(vec![0u16; CREDUI_MAX_USERNAME_LENGTH as usize + 1]);
    let mut password = Zeroizing::new(vec![0u16; 257]);
    let mut save = 0i32;
    let flags = CREDUI_FLAGS_GENERIC_CREDENTIALS
        | CREDUI_FLAGS_DO_NOT_PERSIST
        | CREDUI_FLAGS_ALWAYS_SHOW_UI
        | CREDUI_FLAGS_EXCLUDE_CERTIFICATES
        | CREDUI_FLAGS_PASSWORD_ONLY_OK;
    // SAFETY: All pointers reference live NUL-terminated/sized buffers for the modal call.
    let code = unsafe {
        CredUIPromptForCredentialsW(
            &info,
            target.as_ptr(),
            std::ptr::null(),
            0,
            username.as_mut_ptr(),
            username.len() as u32,
            password.as_mut_ptr(),
            password.len() as u32,
            &mut save,
            flags,
        )
    };
    if code == ERROR_CANCELLED {
        return Ok(None);
    }
    if code != NO_ERROR {
        return Err(CommandError::internal());
    }
    let end = password.iter().position(|&c| c == 0).unwrap_or(password.len());
    let text = String::from_utf16(&password[..end])
        .map_err(|_| CommandError::invalid_input("password", "invalid UTF-16"))?;
    Ok(Some(Zeroizing::new(text)))
}

#[cfg(target_os = "linux")]
async fn prompt_native_password(
    window: &tauri::WebviewWindow,
    display_name: &str,
    target_id: &str,
    remember: bool,
) -> Result<Option<Zeroizing<String>>, CommandError> {
    use gtk::prelude::{
        BoxExt, ContainerExt, DialogExt, DialogExtManual, EntryExt, GtkWindowExt, LabelExt, WidgetExt,
    };
    let zh = gtk::glib::language_names()
        .first()
        .is_some_and(|lang| lang.starts_with("zh"));
    let owner = window.gtk_window().map_err(|_| CommandError::internal())?;
    let dialog = gtk::Dialog::with_buttons(
        Some(if zh { "OwnMesh — 桌面密码" } else { "OwnMesh — Desktop password" }),
        Some(&owner),
        gtk::DialogFlags::MODAL | gtk::DialogFlags::DESTROY_WITH_PARENT,
        &[
            (if zh { "取消" } else { "Cancel" }, gtk::ResponseType::Cancel),
            (if zh { "连接" } else { "Connect" }, gtk::ResponseType::Accept),
        ],
    );
    dialog.set_default_size(464, -1);
    dialog.set_resizable(false);
    dialog.set_position(gtk::WindowPosition::CenterOnParent);
    dialog.set_default_response(gtk::ResponseType::Accept);
    let area = dialog.content_area();
    area.set_spacing(12);
    area.set_border_width(12);
    let message = if zh {
        format!(
            "请输入 OwnMesh 目标“{display_name}”（{target_id}）的桌面密码。\n\n\
请勿输入系统登录密码。{}",
            if remember { "连接成功后保存到本机系统凭据库。" } else { "仅用于本次连接，不保存。" }
        )
    } else {
        prompt_message(display_name, target_id, remember)
    };
    let label = gtk::Label::new(Some(&message));
    // GtkLabel's natural width otherwise includes the whole message even with wrapping enabled.
    label.set_max_width_chars(42);
    label.set_line_wrap(true);
    label.set_line_wrap_mode(gtk::pango::WrapMode::WordChar);
    label.set_xalign(0.0);
    let entry = gtk::Entry::new();
    entry.set_visibility(false);
    entry.set_input_purpose(gtk::InputPurpose::Password);
    entry.set_activates_default(true);
    entry.set_max_length(256);
    if let Some(save) = dialog.widget_for_response(gtk::ResponseType::Accept) {
        save.set_sensitive(false);
        entry.connect_text_notify(move |field| save.set_sensitive(field.text_length() > 0));
    }
    area.pack_start(&label, false, false, 0);
    area.pack_start(&entry, false, false, 0);
    dialog.show_all();
    entry.grab_focus();
    let resp = dialog.run_future().await;
    let out = if resp == gtk::ResponseType::Accept && entry.text_length() > 0 {
        Some(Zeroizing::new(entry.text().to_string()))
    } else {
        None
    };
    entry.set_text("");
    dialog.close();
    Ok(out)
}

#[cfg(not(any(windows, target_os = "linux")))]
fn prompt_native_password(
    _: &tauri::WebviewWindow,
    _: &str,
    _: &str,
    _: bool,
) -> Result<Option<Zeroizing<String>>, CommandError> {
    Err(CommandError::coded("UNSUPPORTED", false))
}

#[cfg(test)]
mod password_tests {
    use super::*;
    use crate::core::TargetSnapshot;
    use crate::vault::{MemoryVault, SecretVault};
    use ownmesh_rfb::RfbError;
    use ownmesh_trust::inventory::{FileAccess, Grant};
    use ownmesh_trust::target_cert::TargetCertificate;

    const TARGET: &str = "dev_target";

    fn attempt(remember: bool) -> PasswordAttempt {
        let target = TargetSnapshot {
            target_id: TARGET.into(),
            name: "Test".into(),
            addresses: vec![],
            transport: String::new(),
            ssh_host_fingerprint: "host".into(),
            grant: Grant { remote: RemoteAccess::View, files: FileAccess::Deny, clipboard: false },
            certificate: TargetCertificate {
                v: 1, target_id: TARGET.into(), addresses: vec![], transport: String::new(),
                ssh_host_fingerprint: "host".into(), not_before: 1, not_after: 100,
                revision: 1, certificate_id: "test".into(),
            },
        };
        PasswordAttempt::new(target, "binding".into(), Zeroizing::new("testonly".into()), remember).unwrap()
    }

    #[test]
    fn password_is_single_use_and_persists_only_on_confirmed_session_with_consent() {
        let vault = MemoryVault::new();
        for remember in [false, true] {
            let mut pending = attempt(remember);
            assert_eq!(pending.save_after_success.is_some(), remember);
            assert!(pending.claim("other-binding", "s").is_none());
            assert!(pending.claim("binding", "s").is_some());
            assert!(pending.claim("binding", "s").is_none());
            assert!(vault.get("binding").unwrap().is_none());
            pending.finish("s", &vault).unwrap();
            assert_eq!(vault.get("binding").unwrap().is_some(), remember);
        }
    }

    #[test]
    fn expired_or_cancelled_attempts_cannot_save_a_secret() {
        let vault = MemoryVault::new();
        let mut pending = attempt(true);
        pending.expires = Instant::now();
        assert!(pending.claim("binding", "s").is_none());
        let mut pending = attempt(true);
        assert!(pending.claim("binding", "s").is_some());
        assert!(pending.finish("new-session", &vault).is_err());
        let mut pending = attempt(true);
        assert!(pending.claim("binding", "s").is_some());
        pending.expires = Instant::now();
        assert!(pending.finish("s", &vault).is_err());
        assert!(vault.get("binding").unwrap().is_none());
    }

    #[test]
    fn only_an_explicit_rfb_rejection_removes_the_matching_saved_password() {
        let vault = MemoryVault::new();
        let used = derive_credential("testonly", TARGET).unwrap();
        vault.set("binding", "testonly").unwrap();
        for error in [
            CommandError::coded("TRANSPORT_LOST", true),
            CommandError::from_rfb(&RfbError::TooManyAuthFailures),
        ] {
            clear_rejected_password(&vault, "binding", TARGET, &used, &error).unwrap();
            assert!(vault.get("binding").unwrap().is_some());
        }
        let rejected = CommandError::from_rfb(&RfbError::AuthRejected);
        let stale = derive_credential("olderone", TARGET).unwrap();
        clear_rejected_password(&vault, "binding", TARGET, &stale, &rejected).unwrap();
        assert!(vault.get("binding").unwrap().is_some());
        clear_rejected_password(&vault, "binding", TARGET, &used, &rejected).unwrap();
        assert!(vault.get("binding").unwrap().is_none());
    }
}
