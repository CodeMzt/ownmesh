//! Native consent for an authorized directory or a single read-only upload.
//! Only opaque receipts and display names cross IPC.

use super::{busy, denied, lock, opaque_id, AppCore, CommandError};
use crate::core::transfer::{
    self, download, EnqueueRequest, TransferDirection, TransferError, UploadSource,
};
use crate::core::RootView;
use crate::validate::MAX_ROOT_PATH_BYTES;
use serde::Serialize;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const RECEIPT_TTL: Duration = Duration::from_secs(120);

#[derive(Serialize)]
pub struct FolderSelection {
    pub selection_id: String,
    pub display_name: String,
}

#[derive(Clone, Serialize)]
pub struct UploadSelection {
    pub root_id: String,
    pub name: String,
    pub file: String,
}

/// The selected handle follows the queue item. Its parent is never registered.
pub(super) struct SelectedUpload {
    view: UploadSelection,
    source: File,
    journal_id: Option<String>,
    selected: Instant,
}

impl SelectedUpload {
    fn open(path: &Path, root_id: String) -> Result<Self, CommandError> {
        let raw = path.to_str().ok_or_else(denied)?;
        if !path.is_absolute()
            || raw.len() > MAX_ROOT_PATH_BYTES
            || raw.starts_with(r"\\")
            || raw.starts_with("//")
        {
            return Err(denied());
        }
        let file = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(denied)?;
        let parent = path.parent().ok_or_else(denied)?;
        for dir in parent.ancestors() {
            let meta = std::fs::symlink_metadata(dir).map_err(|_| denied())?;
            if !meta.is_dir() || download::is_symlink_or_reparse(&meta) {
                return Err(denied());
            }
        }
        let (folder, name) = AppCore::validate_root_folder(parent.to_str().ok_or_else(denied)?)?;
        let source =
            download::open_regular_readonly(&folder, file).map_err(|e| e.to_command_error())?;
        Ok(Self {
            view: UploadSelection {
                root_id,
                name,
                file: file.to_string(),
            },
            source,
            journal_id: None,
            selected: Instant::now(),
        })
    }

    fn matches(&self, req: &EnqueueRequest) -> bool {
        self.selected.elapsed() < RECEIPT_TTL
            && req.direction == TransferDirection::Upload
            && self.view.root_id == req.local_root_id
            && self.view.file == req.local_rel_path
            && self.journal_id == req.journal_id
    }
}

impl UploadSource for SelectedUpload {
    fn open_upload(&self, root: &str, relative: &str) -> Result<File, TransferError> {
        if root != self.view.root_id || relative != self.view.file {
            return Err(TransferError::GrantDenied);
        }
        self.source
            .try_clone()
            .map_err(|_| TransferError::Io("open_source_failed"))
    }
}

enum Selection {
    Directory(PathBuf),
    Upload(SelectedUpload),
}

pub(super) struct PendingSelection {
    id: String,
    target: Selection,
    replace_root: Option<String>,
    selected: Instant,
}

impl AppCore {
    async fn choose_transfer_path(
        &self,
        window: tauri::WebviewWindow,
        title: &'static str,
        folder: bool,
    ) -> Result<Option<(PathBuf, u64)>, CommandError> {
        let generation = {
            let mut rt = lock(&self.runtime);
            if !folder
                && !rt
                    .files
                    .browser
                    .as_ref()
                    .is_some_and(|b| !b.binding.read_only)
            {
                return Err(denied());
            }
            rt.files.selection = None;
            rt.files.generation
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let owner = window.clone();
        window
            .run_on_main_thread(move || {
                let _ = tx.send(choose_native(&owner, title, folder));
            })
            .map_err(|_| CommandError::internal())?;
        let chosen = rx.await.map_err(|_| CommandError::internal())??;
        Ok(chosen.map(|path| (path, generation)))
    }

    pub(crate) async fn pick_upload(
        &self,
        window: tauri::WebviewWindow,
    ) -> Result<Option<UploadSelection>, CommandError> {
        let _picking = self.folder_picker.try_lock().map_err(|_| busy())?;
        let Some((path, generation)) = self
            .choose_transfer_path(window, "OwnMesh — Choose a file to upload", false)
            .await?
        else {
            return Ok(None);
        };
        let upload = SelectedUpload::open(&path, opaque_id("upload")?)?;
        let view = upload.view.clone();
        let mut rt = lock(&self.runtime);
        if generation != rt.files.generation {
            return Err(denied());
        }
        rt.files.upload = Some(upload);
        Ok(Some(view))
    }

    pub(in crate::core) fn take_upload_source(
        &self,
        req: &EnqueueRequest,
    ) -> Result<Option<Arc<dyn UploadSource>>, CommandError> {
        if !transfer::is_upload_root(&req.local_root_id) {
            return Ok(None);
        }
        let mut rt = lock(&self.runtime);
        let browser = rt.files.browser.as_ref().ok_or_else(denied)?;
        if browser.binding.session_id != req.session_id
            || browser.binding.read_only
            || !rt
                .files
                .upload
                .as_ref()
                .is_some_and(|upload| upload.matches(req))
        {
            return Err(denied());
        }
        Ok(Some(Arc::new(rt.files.upload.take().ok_or_else(denied)?)))
    }

    pub(crate) async fn pick_folder(
        &self,
        window: tauri::WebviewWindow,
        replace_root: Option<String>,
    ) -> Result<Option<FolderSelection>, CommandError> {
        let _picking = self.folder_picker.try_lock().map_err(|_| busy())?;
        if let Some(root) = &replace_root {
            if !self.load_roots()?.contains_key(root) && !self.journal_owns_root(root)? {
                return Err(CommandError::coded("NOT_FOUND", false));
            }
        }
        let single_file = replace_root
            .as_deref()
            .is_some_and(transfer::is_upload_root);
        let title = if single_file {
            "OwnMesh — Choose the original file to resume uploading"
        } else if replace_root.is_some() {
            "OwnMesh — Replace local transfer folder"
        } else {
            "OwnMesh — Authorize a local transfer folder"
        };
        let Some((path, generation)) = self
            .choose_transfer_path(window, title, !single_file)
            .await?
        else {
            return Ok(None);
        };
        self.remember_folder(path, replace_root, generation)
            .map(Some)
    }

    fn reselect_upload(&self, path: &Path, root: &str) -> Result<SelectedUpload, CommandError> {
        let mut upload = SelectedUpload::open(path, root.to_owned())?;
        let (size, modified) =
            transfer::upload_metadata(&upload.source).map_err(|e| e.to_command_error())?;
        let (records, _) = self
            .journal_store()?
            .scan()
            .map_err(|e| CommandError::from_journal(&e))?;
        let key = self.journal_key()?;
        let record = records
            .into_iter()
            .find(|record| {
                record.local_root_id == root
                    && record.direction == ownmesh_journal::Direction::Upload
                    && record.source_size == size
                    && record.source_mtime_ns == modified
                    && record
                        .decrypt_binding(&key)
                        .is_ok_and(|binding| binding.local_rel_path == upload.view.file)
            })
            .ok_or_else(denied)?;
        // The upload worker also checks the peer, remote path and host's committed prefix.
        upload.journal_id = Some(record.journal_id);
        Ok(upload)
    }

    fn remember_folder(
        &self,
        path: PathBuf,
        replace_root: Option<String>,
        generation: u64,
    ) -> Result<FolderSelection, CommandError> {
        let (target, display_name) = if let Some(root) = replace_root
            .as_deref()
            .filter(|id| transfer::is_upload_root(id))
        {
            let upload = self.reselect_upload(&path, root)?;
            let name = upload.view.file.clone();
            (Selection::Upload(upload), name)
        } else {
            let raw = path.to_str().ok_or_else(denied)?;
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
            (Selection::Directory(path), display_name)
        };
        let id = opaque_id("pick")?;
        let mut rt = lock(&self.runtime);
        if generation != rt.files.generation {
            return Err(denied());
        }
        rt.files.selection = Some(PendingSelection {
            id: id.clone(),
            target,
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
        let mut rt = lock(&self.runtime);
        let selection = rt.files.selection.take().ok_or_else(denied)?;
        if selection.selected.elapsed() >= RECEIPT_TTL
            || selection.id != selection_id
            || selection.replace_root.as_deref() != replace_root
        {
            return Err(denied());
        }
        let path = match selection.target {
            Selection::Upload(upload) => {
                let root = RootView {
                    root_id: upload.view.root_id.clone(),
                    display_name: upload.view.file.clone(),
                };
                rt.files.upload = Some(upload);
                return Ok(root);
            }
            Selection::Directory(path) => path,
        };
        drop(rt);
        let raw = path.to_str().ok_or_else(denied)?;
        if Self::validate_root_folder(raw)?.0 != path {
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
fn is_zh_locale() -> bool {
    gtk::glib::language_names()
        .first()
        .is_some_and(|lang| lang.starts_with("zh"))
}

#[cfg(target_os = "linux")]
fn localized_title(title: &str, zh: bool) -> &str {
    if !zh {
        return title;
    }
    match title {
        "OwnMesh — Choose a file to upload" => "OwnMesh — 选择要上传的文件",
        "OwnMesh — Choose the original file to resume uploading" => "OwnMesh — 选择原文件以继续上传",
        "OwnMesh — Replace local transfer folder" => "OwnMesh — 替换本地传输文件夹",
        "OwnMesh — Authorize a local transfer folder" => "OwnMesh — 授权本地传输文件夹",
        _ => title,
    }
}

#[cfg(target_os = "linux")]
pub(in crate::core) fn choose_native(
    window: &tauri::WebviewWindow,
    title: &str,
    folder: bool,
) -> Result<Option<PathBuf>, CommandError> {
    use gtk::prelude::{FileChooserExt, NativeDialogExt};
    let zh = is_zh_locale();
    let owner = window.gtk_window().map_err(|_| CommandError::internal())?;
    let dialog = gtk::FileChooserNative::new(
        Some(localized_title(title, zh)),
        Some(&owner),
        if folder { gtk::FileChooserAction::SelectFolder } else { gtk::FileChooserAction::Open },
        Some(if zh {
            if folder { "选择" } else { "打开" }
        } else if folder {
            "Select"
        } else {
            "Open"
        }),
        Some(if zh { "取消" } else { "Cancel" }),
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
fn upload_selection_is_one_read_only_file_even_after_path_replacement() {
    use std::io::{Read, Write};

    let temp = tempfile::tempdir().unwrap();
    let folder = temp.path().join("Reports");
    std::fs::create_dir(&folder).unwrap();
    let path = folder.join("chosen.txt");
    std::fs::write(&path, "original").unwrap();
    let root = opaque_id("upload").unwrap();
    let mut upload = SelectedUpload::open(&path, root.clone()).unwrap();
    assert_eq!(
        serde_json::to_value(&upload.view).unwrap(),
        serde_json::json!({ "root_id": root, "name": "Reports", "file": "chosen.txt" })
    );
    let mut req = EnqueueRequest {
        session_id: "files_a".into(),
        direction: TransferDirection::Upload,
        local_root_id: root.clone(),
        local_rel_path: "chosen.txt".into(),
        remote_rel_path: "renamed.txt".into(),
        rate_limit: None,
        expected_sha256: None,
        journal_id: None,
    };
    assert!(req.validate().is_ok() && upload.matches(&req));
    req.direction = TransferDirection::Download;
    assert!(req.validate().is_err() && !upload.matches(&req));
    req.direction = TransferDirection::Upload;
    for other in [
        "sibling.txt",
        "dir/chosen.txt",
        "../chosen.txt",
        "CHOSEN.TXT",
    ] {
        req.local_rel_path = other.into();
        assert!(!upload.matches(&req));
        assert!(upload.open_upload(&root, other).is_err());
    }
    req.local_rel_path = "chosen.txt".into();
    upload.selected -= RECEIPT_TTL;
    assert!(!upload.matches(&req));
    std::fs::rename(&path, folder.join("moved.txt")).unwrap();
    std::fs::write(&path, "different").unwrap();
    let mut pinned = upload.open_upload(&root, "chosen.txt").unwrap();
    let mut data = String::new();
    pinned.read_to_string(&mut data).unwrap();
    assert_eq!(data, "original");
    assert!(pinned.write_all(b"not permitted").is_err());
    #[cfg(unix)]
    {
        let link = folder.join("link.txt");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(SelectedUpload::open(&link, root).is_err());
    }
}

#[test]
fn upload_journal_reselection_does_not_register_a_directory() {
    use ownmesh_journal::{Direction, JournalDraft, JournalRecord};

    let temp = tempfile::tempdir().unwrap();
    let now = 1_800_000_000;
    let core = crate::core::TestHarness::new(temp.path(), now, [1; 32], "test", false, None).core;
    let store = core.journal_store().unwrap();
    core.ensure_journal_key(&store, false).unwrap();
    let path = temp.path().join("report.txt");
    std::fs::write(&path, "example").unwrap();
    let root = opaque_id("upload").unwrap();
    let (size, modified) = transfer::upload_metadata(&File::open(&path).unwrap()).unwrap();
    let record = JournalRecord::create(
        JournalDraft {
            peer_id: "target",
            account: "device",
            host_key_fingerprint: "SHA256:test",
            direction: Direction::Upload,
            local_root_id: &root,
            local_rel_path: "report.txt",
            remote_root_id: "remote_share",
            remote_rel_path: "copy.txt",
            transfer_id: Some("tr_0123456789abcdef"),
            local_temp_name: None,
            total_size: size,
            source_size: size,
            source_mtime_ns: modified,
            updated_at: now,
        },
        &core.journal_key().unwrap(),
        now,
    )
    .unwrap();
    store.save(&record).unwrap();
    assert!(core
        .files_reselect_root(&root, temp.path().to_str().unwrap())
        .is_err());
    let picked = core
        .remember_folder(path.clone(), Some(root.clone()), 0)
        .unwrap();
    let restored = core
        .register_selection(&picked.selection_id, Some(&root))
        .unwrap();
    assert_eq!(restored.root_id, root);
    assert!(core.files_list_roots().unwrap().is_empty());
    assert!(core
        .register_selection(&picked.selection_id, Some(&root))
        .is_err());
    let mut runtime = lock(&core.runtime);
    assert_eq!(
        runtime.files.upload.as_ref().unwrap().journal_id.as_ref(),
        Some(&record.journal_id)
    );
    runtime.files.disconnect();
    assert!(runtime.files.upload.is_none());
    drop(runtime);
    std::fs::write(&path, "changed source").unwrap();
    assert!(core.reselect_upload(&path, &root).is_err());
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
