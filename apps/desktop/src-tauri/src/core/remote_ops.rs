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

use ownmesh_rfb::credential::derive_credential;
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
    pub saved: bool,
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

fn prompt_message(display_name: &str, target_id: &str) -> String {
    format!(
        "Enter the desktop password ONLY for OwnMesh target \"{display_name}\" ({target_id}). \
Do not enter your OS/system account password. Stored only in the OS vault bound to this target's host key and this device key."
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
    /// re-verify target authorization and key binding after the dialog closes, and save it to
    /// the OS vault bound to `(target_id, host_key_fingerprint, device_signer_public)`.
    pub(crate) async fn remote_store_password(
        &self,
        window: tauri::WebviewWindow,
        target_id: &str,
    ) -> Result<StorePasswordOutcome, CommandError> {
        require_device_id("target_id", target_id)?;
        let _guard = self
            .folder_picker
            .try_lock()
            .map_err(|_| CommandError::coded("FILES_BUSY", false))?;
        let (inv_epoch, sess_epoch, device_id, display_name, fp) = {
            let rt = lock(&self.runtime);
            let (target, _, _, _) = Self::verified_target(&rt, self.now(), target_id)?;
            if target.grant.remote == RemoteAccess::Deny {
                return Err(CommandError::coded("GRANT_DENIED", false));
            }
            let inst = rt.instance.as_ref().ok_or_else(CommandError::not_configured)?;
            (
                rt.inventory_epoch,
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
                let _ = tx.send(prompt_native_password(&owner, &display_name, &target_owned));
            })
            .map_err(|_| CommandError::internal())?;
        let Some(pass) = rx.await.map_err(|_| CommandError::internal())?? else {
            return Ok(StorePasswordOutcome {
                target_id: target_id.to_string(),
                saved: false,
            });
        };
        {
            let rt = lock(&self.runtime);
            if rt.inventory_epoch != inv_epoch || rt.session_epoch != sess_epoch {
                return Err(CommandError::coded("GRANT_DENIED", false)
                    .with_details(json!({ "reason": "authorization_changed" })));
            }
            let (target, _, _, _) = Self::verified_target(&rt, self.now(), target_id)?;
            let inst = rt.instance.as_ref().ok_or_else(CommandError::not_configured)?;
            if target.grant.remote == RemoteAccess::Deny
                || target.ssh_host_fingerprint != fp
                || inst.device.id != device_id
            {
                return Err(CommandError::coded("GRANT_DENIED", false)
                    .with_details(json!({ "reason": "binding_changed" })));
            }
        }
        if self.signers.signer_for(&device_id)?.public_key_b64url() != signer_pub {
            return Err(CommandError::coded("GRANT_DENIED", false)
                .with_details(json!({ "reason": "signer_changed" })));
        }
        // Validate derivation before persisting; zeroized immediately when dropped.
        let _cred = derive_credential(pass.as_str(), target_id).map_err(|e| CommandError::from_rfb(&e))?;
        let key = vnc_credential_vault_key(target_id, &fp, &signer_pub);
        self.vault
            .set(&key, pass.as_str())
            .map_err(|_| CommandError::vault_unavailable())?;
        Ok(StorePasswordOutcome {
            target_id: target_id.to_string(),
            saved: true,
        })
    }
}

#[cfg(windows)]
fn prompt_native_password(
    window: &tauri::WebviewWindow,
    display_name: &str,
    target_id: &str,
) -> Result<Option<Zeroizing<String>>, CommandError> {
    use windows_sys::Win32::Foundation::{ERROR_CANCELLED, NO_ERROR};
    use windows_sys::Win32::Security::Credentials::{
        CredUIPromptForCredentialsW, CREDUI_FLAGS_ALWAYS_SHOW_UI, CREDUI_FLAGS_DO_NOT_PERSIST,
        CREDUI_FLAGS_EXCLUDE_CERTIFICATES, CREDUI_FLAGS_GENERIC_CREDENTIALS,
        CREDUI_FLAGS_PASSWORD_ONLY_OK, CREDUI_INFOW, CREDUI_MAX_USERNAME_LENGTH,
    };
    let to_wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    let caption = to_wide("OwnMesh — Desktop password");
    let message = to_wide(&prompt_message(display_name, target_id));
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
fn prompt_native_password(
    window: &tauri::WebviewWindow,
    display_name: &str,
    target_id: &str,
) -> Result<Option<Zeroizing<String>>, CommandError> {
    use gtk::prelude::{
        BoxExt, ContainerExt, DialogExt, EntryExt, GtkWindowExt, LabelExt, WidgetExt,
    };
    let owner = window.gtk_window().map_err(|_| CommandError::internal())?;
    let dialog = gtk::Dialog::with_buttons(
        Some("OwnMesh — Desktop password"),
        Some(&owner),
        gtk::DialogFlags::MODAL | gtk::DialogFlags::DESTROY_WITH_PARENT,
        &[
            ("Cancel", gtk::ResponseType::Cancel),
            ("Save", gtk::ResponseType::Accept),
        ],
    );
    dialog.set_default_response(gtk::ResponseType::Accept);
    let area = dialog.content_area();
    area.set_spacing(8);
    area.set_border_width(12);
    let label = gtk::Label::new(Some(&prompt_message(display_name, target_id)));
    label.set_line_wrap(true);
    let entry = gtk::Entry::new();
    entry.set_visibility(false);
    entry.set_input_purpose(gtk::InputPurpose::Password);
    entry.set_activates_default(true);
    entry.set_max_length(256);
    area.pack_start(&label, false, false, 0);
    area.pack_start(&entry, false, false, 0);
    dialog.show_all();
    let resp = dialog.run();
    let out = if resp == gtk::ResponseType::Accept {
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
) -> Result<Option<Zeroizing<String>>, CommandError> {
    Err(CommandError::coded("UNSUPPORTED", false))
}
