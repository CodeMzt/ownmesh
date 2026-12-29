//! Read-only remote directory browsing. A remote root is valid only for
//! this signed target and session. It can never select a local folder.

use super::{lock, AppCore, InventorySnapshot, TargetSnapshot};
use crate::error::CommandError;
use ownmesh_ssh::client::{connect_via, SshClientConfig, SshConnection};
use ownmesh_trust::inventory::FileAccess;
use russh_sftp::client::{error::Error, RawSftpSession};
use russh_sftp::protocol::StatusCode;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::timeout;

pub(super) mod picker;
pub use picker::{FolderSelection, UploadSelection};

const MAX_ENTRIES: usize = 4096;
const LIST_TIMEOUT: Duration = Duration::from_secs(12);

#[derive(Debug, Clone, Serialize)]
pub struct FileConnection {
    pub session_id: String,
    pub remote_root_id: String,
    pub target_id: String,
    pub read_only: bool,
}

#[derive(Debug, Serialize)]
pub struct DirectoryEntry {
    pub name: String,
    pub directory: bool,
    /// Decimal string preserves full precision across Javascript IPC.
    pub size_bytes: Option<String>,
    pub modified_unix_s: Option<u32>,
}

struct Browser {
    binding: FileConnection,
    target: TargetSnapshot,
    source_device_id: String,
    sftp: RawSftpSession,
    ssh: Arc<Mutex<SshConnection>>,
    busy: Mutex<()>,
}

/// Metadata and shared SSH handle for an active, verified file session.
pub(crate) struct ActiveFileSession {
    pub binding: FileConnection,
    pub journal_root_id: String,
    pub source_device_id: String,
    pub host_key_fingerprint: String,
    pub files_access: FileAccess,
    pub ssh: Arc<Mutex<SshConnection>>,
}

#[derive(Default)]
pub(super) struct FileState {
    browser: Option<Arc<Browser>>,
    generation: u64,
    selection: Option<picker::PendingSelection>,
    upload: Option<picker::SelectedUpload>,
}

impl FileState {
    fn disconnect(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.selection = None;
        self.upload = None;
        if let Some(browser) = self.browser.take() {
            let _ = browser.sftp.close_session();
        }
    }

    pub(super) fn clear(&mut self) {
        self.disconnect();
    }

    pub(super) fn recheck(&mut self, snapshot: &InventorySnapshot) {
        if let Some(browser) = &self.browser {
            let id = &browser.target.target_id;
            if snapshot.is_revoked(id)
                || !snapshot
                    .target(id)
                    .is_some_and(|t| t.relevant_eq(&browser.target))
            {
                self.disconnect();
            }
        }
    }
}

fn opaque_id(prefix: &str) -> Result<String, CommandError> {
    let mut bytes = [0; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| CommandError::internal())?;
    Ok(format!(
        "{prefix}_{}",
        ownmesh_trust::encoding::hex_lower(&bytes)
    ))
}

fn denied() -> CommandError {
    CommandError::coded("GRANT_DENIED", false)
}

fn lost() -> CommandError {
    CommandError::coded("TRANSPORT_LOST", true)
}

fn busy() -> CommandError {
    CommandError::coded("FILES_BUSY", true)
}

fn sftp_error(err: Error) -> CommandError {
    match err {
        Error::Status(status) if status.status_code == StatusCode::NoSuchFile => {
            CommandError::coded("NOT_FOUND", false)
        }
        Error::Status(status) if status.status_code == StatusCode::PermissionDenied => denied(),
        _ => lost(),
    }
}

fn valid_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 240
        || name.starts_with('.')
        || name.ends_with([' ', '.'])
        || name
            .chars()
            .any(|c| c.is_control() || "/\\:<>|?*\"".contains(c))
    {
        return false;
    }
    let base = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    !matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        && !matches!(
            base.as_bytes(),
            [b'C', b'O', b'M', b'1'..=b'9'] | [b'L', b'P', b'T', b'1'..=b'9']
        )
}

fn relative_folder(path: &str) -> Result<&str, CommandError> {
    if path.is_empty() || path == "." {
        return Ok(".");
    }
    if path.len() > 2048 || !path.split('/').all(valid_name) {
        return Err(CommandError::coded("PATH_REJECTED", false));
    }
    Ok(path)
}

impl Browser {
    async fn list(&self, path: &str) -> Result<Vec<DirectoryEntry>, CommandError> {
        let handle = self.sftp.opendir(path).await.map_err(sftp_error)?.handle;
        // The high-level read_dir buffers the whole directory. Use the crate's
        // lower-level session to bound both memory and the number of round trips.
        let result = self.read_batches(&handle).await;
        self.sftp.close(handle).await.map_err(sftp_error)?;
        result
    }

    async fn read_batches(
        &self,
        handle: &russh_sftp::protocol::SftpHandle,
    ) -> Result<Vec<DirectoryEntry>, CommandError> {
        let mut entries = BTreeMap::new();
        let mut count = 0usize;
        loop {
            let batch = match self.sftp.readdir(handle.clone()).await {
                Ok(batch) if !batch.files.is_empty() => batch,
                Ok(_) => return Err(lost()),
                Err(Error::Status(status)) if status.status_code == StatusCode::Eof => break,
                Err(err) => return Err(sftp_error(err)),
            };
            count += batch.files.len();
            if count > MAX_ENTRIES + 2 {
                return Err(CommandError::too_large("directory_entries", MAX_ENTRIES));
            }
            for file in batch.files {
                let name = file.filename;
                if matches!(name.as_str(), "." | "..") {
                    continue;
                }
                if !valid_name(&name) || entries.contains_key(&name) {
                    return Err(CommandError::coded("PATH_REJECTED", false));
                }
                let directory = match file.attrs.permissions.unwrap_or_default() & 0o170000 {
                    0o040000 => true,
                    0o100000 => false,
                    _ => return Err(CommandError::coded("PATH_REJECTED", false)),
                };
                if entries.len() >= MAX_ENTRIES {
                    return Err(CommandError::too_large("directory_entries", MAX_ENTRIES));
                }
                entries.insert(
                    name.clone(),
                    DirectoryEntry {
                        name,
                        directory,
                        modified_unix_s: file.attrs.mtime,
                        size_bytes: file
                            .attrs
                            .size
                            .filter(|_| !directory)
                            .map(|n| n.to_string()),
                    },
                );
            }
        }
        Ok(entries.into_values().collect())
    }
}

impl AppCore {
    pub async fn files_connect(
        self: &Arc<Self>,
        target_id: &str,
    ) -> Result<FileConnection, CommandError> {
        let _connecting = self.files_connecting.try_lock().map_err(|_| busy())?;
        let (target, source, host, expires, generation, via) = {
            let mut rt = lock(&self.runtime);
            let via = rt.ssh_bridge()?;
            let (target, source, host, expires) =
                Self::verified_target(&rt, self.now(), target_id)?;
            if target.grant.files == FileAccess::Deny {
                return Err(denied());
            }
            if rt.files.browser.is_some() {
                return Err(busy());
            }
            (
                target.clone(),
                source.to_string(),
                host,
                expires,
                rt.files.generation,
                via,
            )
        };
        let signer = self.signers.signer_for(&source)?;
        let mut cfg = SshClientConfig::from_target_certificate(host, &source, &target.certificate)
            .map_err(|e| CommandError::from_ssh(&e))?;
        if let Some(port) = self.config.ssh_port_override {
            cfg.port = port;
        }
        if let Some(limit) = self.config.ssh_timeout {
            cfg.connect_timeout = limit;
            cfg.request_timeout = limit;
        }
        let (ssh, sftp) = timeout(Duration::from_secs(20), async {
            let mut ssh = connect_via(&cfg, signer, via.as_ref())
                .await
                .map_err(|e| CommandError::from_ssh(&e))?;
            let channel = ssh
                .open_sftp()
                .await
                .map_err(|e| CommandError::from_ssh(&e))?;
            let client = RawSftpSession::new(channel.into_stream());
            client.set_timeout(5);
            if client.init().await.map_err(sftp_error)?.version != 3 {
                return Err(lost());
            }
            Ok((ssh, client))
        })
        .await
        .map_err(|_| lost())??;
        let binding = FileConnection {
            session_id: opaque_id("files")?,
            remote_root_id: opaque_id("remote")?,
            target_id: target_id.to_string(),
            read_only: target.grant.files != FileAccess::Write,
        };
        let now = self.now();
        let remaining = expires
            .min(target.certificate.not_after)
            .saturating_sub(now);
        let mut rt = lock(&self.runtime);
        let (current, current_source, _, _) = Self::verified_target(&rt, now, target_id)?;
        if remaining <= 0
            || generation != rt.files.generation
            || current_source != source
            || !current.relevant_eq(&target)
        {
            return Err(denied());
        }
        let expiry = rt.session_expiry(target.certificate.not_after, now).ok_or_else(denied)?;
        let browser = Arc::new(Browser {
            binding: binding.clone(),
            target,
            source_device_id: source,
            sftp,
            ssh: Arc::new(Mutex::new(ssh)),
            busy: Mutex::new(()),
        });
        rt.files.browser = Some(browser.clone());
        let weak_core = Arc::downgrade(self);
        let weak_session = Arc::downgrade(&browser);
        tokio::spawn(async move {
            if !expiry.elapsed(|| weak_session.strong_count() > 0).await { return; }
            if let (Some(core), Some(session)) = (weak_core.upgrade(), weak_session.upgrade()) {
                core.close_if_current(&session);
            }
        });
        Ok(binding)
    }

    fn close_if_current(&self, session: &Arc<Browser>) {
        let mut rt = lock(&self.runtime);
        if rt
            .files
            .browser
            .as_ref()
            .is_some_and(|s| Arc::ptr_eq(s, session))
        {
            rt.files.disconnect();
        }
    }

    fn current_browser(&self, id: &str, root: &str) -> Result<Arc<Browser>, CommandError> {
        let mut rt = lock(&self.runtime);
        let browser = rt.files.browser.clone().ok_or_else(denied)?;
        if browser.binding.session_id != id || browser.binding.remote_root_id != root {
            return Err(denied());
        }
        if let Err(err) = Self::verified_target(&rt, self.now(), &browser.target.target_id) {
            rt.files.disconnect();
            return Err(err);
        }
        Ok(browser)
    }

    pub(crate) fn active_file_session(
        &self,
        session_id: &str,
    ) -> Result<ActiveFileSession, CommandError> {
        let mut rt = lock(&self.runtime);
        let browser = rt.files.browser.clone().ok_or_else(denied)?;
        if browser.binding.session_id != session_id {
            return Err(denied());
        }
        if let Err(err) = Self::verified_target(&rt, self.now(), &browser.target.target_id) {
            rt.files.disconnect();
            return Err(err);
        }
        Ok(ActiveFileSession {
            binding: browser.binding.clone(),
            // The SFTP handle is deliberately unique per connection. A journal
            // instead binds the host's single share to the signed target identity.
            journal_root_id: format!("remote_{}", browser.target.certificate.certificate_id),
            source_device_id: browser.source_device_id.clone(),
            host_key_fingerprint: browser.target.ssh_host_fingerprint.clone(),
            files_access: browser.target.grant.files.clone(),
            ssh: browser.ssh.clone(),
        })
    }

    pub async fn files_list(
        &self,
        session_id: &str,
        root_id: &str,
        path: &str,
    ) -> Result<Vec<DirectoryEntry>, CommandError> {
        let folder = relative_folder(path)?;
        let browser = self.current_browser(session_id, root_id)?;
        let _listing = browser.busy.try_lock().map_err(|_| busy())?;
        let result = timeout(LIST_TIMEOUT, browser.list(folder))
            .await
            .unwrap_or_else(|_| Err(lost()));
        self.current_browser(session_id, root_id)?;
        if matches!(&result, Err(e) if e.code == "TRANSPORT_LOST") {
            self.close_if_current(&browser);
        }
        result
    }

    pub fn files_disconnect(&self, session_id: &str) -> Result<(), CommandError> {
        let mut rt = lock(&self.runtime);
        if !rt
            .files
            .browser
            .as_ref()
            .is_some_and(|b| b.binding.session_id == session_id)
        {
            return Err(denied());
        }
        rt.files.disconnect();
        Ok(())
    }
}

#[test]
fn portable_relative_directories_only() {
    for path in ["", ".", "Documents/测试"] {
        assert!(relative_folder(path).is_ok());
    }
    for path in [
        "/",
        "../other",
        "a//b",
        "a/.",
        "a/b ",
        ".ssh",
        "A/.ownmesh-trash",
        "CON.txt",
        "aux",
        "Lpt2.txt",
        "C:\\Windows",
        "file:stream",
        "a\nb",
        "a\\b",
    ] {
        assert!(relative_folder(path).is_err());
    }
}
