//! Native folder consent. The renderer can only redeem a short-lived receipt
//! for the exact folder and operation confirmed in the native chooser.

use super::{busy, denied, lock, opaque_id, AppCore, CommandError};
use crate::core::RootView;
use serde::Serialize;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Serialize)]
pub struct FolderSelection {
    pub selection_id: String,
    pub display_name: String,
}

pub(super) struct SelectedFolder {
    id: String,
    path: PathBuf,
    replace_root: Option<String>,
    selected: Instant,
}

impl AppCore {
    pub(crate) async fn pick_folder(
        &self,
        window: tauri::WebviewWindow,
        replace_root: Option<String>,
    ) -> Result<Option<FolderSelection>, CommandError> {
        let _picking = self.folder_picker.try_lock().map_err(|_| busy())?;
        if let Some(root) = &replace_root {
            if !self.load_roots()?.contains_key(root) {
                return Err(CommandError::coded("NOT_FOUND", false));
            }
        }
        let generation = {
            let mut rt = lock(&self.runtime);
            rt.files.selection = None;
            rt.files.generation
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let owner = window.clone();
        let title = if replace_root.is_some() {
            "OwnMesh — Replace local transfer folder"
        } else {
            "OwnMesh — Authorize a local transfer folder"
        };
        window
            .run_on_main_thread(move || {
                let _ = tx.send(choose_native(&owner, title, true));
            })
            .map_err(|_| CommandError::internal())?;
        let Some(path) = rx.await.map_err(|_| CommandError::internal())?? else {
            return Ok(None);
        };
        self.remember_folder(path, replace_root, generation)
            .map(Some)
    }

    fn remember_folder(
        &self,
        path: PathBuf,
        replace_root: Option<String>,
        generation: u64,
    ) -> Result<FolderSelection, CommandError> {
        let raw = path.to_str().ok_or_else(denied)?;
        // The chooser never authorizes volumes, shares or a symlink target
        // implicitly. A user can select the real directory directly.
        if path.parent().is_none()
            || raw.starts_with(r"\\")
            || raw.starts_with("//")
            || std::fs::symlink_metadata(&path)
                .map_err(|_| denied())?
                .is_symlink()
        {
            return Err(denied());
        }
        let (path, display_name) = Self::validate_root_folder(raw)?;
        if path.parent().is_none() || path.to_str().is_none() {
            return Err(denied());
        }
        let id = opaque_id("pick")?;
        let mut rt = lock(&self.runtime);
        if generation != rt.files.generation {
            return Err(denied());
        }
        rt.files.selection = Some(SelectedFolder {
            id: id.clone(),
            path,
            replace_root,
            selected: Instant::now(),
        });
        Ok(FolderSelection {
            selection_id: id,
            display_name,
        })
    }

    pub(crate) fn register_selection(
        &self,
        selection_id: &str,
        replace_root: Option<&str>,
    ) -> Result<RootView, CommandError> {
        let selection = lock(&self.runtime)
            .files
            .selection
            .take()
            .ok_or_else(denied)?;
        if selection.selected.elapsed() >= Duration::from_secs(120)
            || selection.id != selection_id
            || selection.replace_root.as_deref() != replace_root
        {
            return Err(denied());
        }
        let raw = selection.path.to_str().ok_or_else(denied)?;
        if Self::validate_root_folder(raw)?.0 != selection.path {
            return Err(denied());
        }
        match replace_root {
            Some(root) => self.files_reselect_root(root, raw),
            None => self.files_register_root(raw),
        }
    }
}

#[cfg(windows)]
pub(in crate::core) fn choose_native(
    window: &tauri::WebviewWindow,
    title: &str,
    folder: bool,
) -> Result<Option<PathBuf>, CommandError> {
    let dialog = rfd::FileDialog::new().set_parent(window).set_title(title);
    Ok(if folder { dialog.pick_folder() } else { dialog.pick_file() })
}

#[cfg(target_os = "linux")]
pub(in crate::core) fn choose_native(
    window: &tauri::WebviewWindow,
    title: &str,
    folder: bool,
) -> Result<Option<PathBuf>, CommandError> {
    use gtk::prelude::{FileChooserExt, NativeDialogExt};
    let owner = window.gtk_window().map_err(|_| CommandError::internal())?;
    let dialog = gtk::FileChooserNative::new(
        Some(title),
        Some(&owner),
        if folder { gtk::FileChooserAction::SelectFolder } else { gtk::FileChooserAction::Open },
        None,
        None,
    );
    dialog.set_local_only(true);
    dialog.set_create_folders(false);
    dialog.set_modal(true);
    Ok(if dialog.run() == gtk::ResponseType::Accept {
        dialog.filename()
    } else {
        None
    })
}

#[cfg(not(any(windows, target_os = "linux")))]
pub(in crate::core) fn choose_native(_: &tauri::WebviewWindow, _: &str, _: bool) -> Result<Option<PathBuf>, CommandError> {
    Err(denied())
}

#[test]
fn only_native_receipts_can_authorize_local_folders() {
    let temp = tempfile::tempdir().unwrap();
    let core = AppCore::new(crate::CoreConfig::new(temp.path().join("app")));
    let dir = temp.path().join("chosen");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::create_dir_all(temp.path().join("app")).unwrap();
    assert!(core
        .register_selection(dir.to_str().unwrap(), None)
        .is_err());
    let first = core.remember_folder(dir.clone(), None, 0).unwrap();
    let json = serde_json::to_string(&first).unwrap();
    assert!(!json.contains(temp.path().file_name().unwrap().to_str().unwrap()));
    let root = core.register_selection(&first.selection_id, None).unwrap();
    assert!(core.register_selection(&first.selection_id, None).is_err());
    let replace = core
        .remember_folder(dir.clone(), Some(root.root_id.clone()), 0)
        .unwrap();
    assert!(core
        .register_selection(&replace.selection_id, Some("another-root"))
        .is_err());
    let expired = core.remember_folder(dir.clone(), None, 0).unwrap();
    lock(&core.runtime)
        .files
        .selection
        .as_mut()
        .unwrap()
        .selected -= Duration::from_secs(121);
    assert!(core
        .register_selection(&expired.selection_id, None)
        .is_err());
    let reset = core.remember_folder(dir, None, 0).unwrap();
    lock(&core.runtime).files.clear();
    assert!(core.register_selection(&reset.selection_id, None).is_err());
}
