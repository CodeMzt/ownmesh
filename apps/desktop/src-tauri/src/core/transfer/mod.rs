//! Desktop `G2-11` file transfer engine, `ownmesh-fileop-v1` client, and queue manager.
//!
//! Layers:
//! * [`framing`]: `ownmesh-transfer` v1 framed binary RPC client (upload & download ops).
//! * [`download`]: private `.ownmesh-dl-*` staging, `<= 4 MiB` fsync/journal checkpoints,
//!   prefix + tail SHA-256 resume verification, and atomic no-replace rename.
//! * [`fileop`]: typed `ownmesh-fileop-v1` fixed-exec client (`mkdir`, `rename`, `copy`,
//!   `delete`, `trash`, `restore`, `list_trash`).
//! * [`queue`]: bounded FIFO queue (depth 32, `<= 1` upload + `<= 1` download), dynamic
//!   token-bucket rate limiter presets, and `<= 8/s` progress snapshot throttle.

pub mod download;
pub mod fileop;
pub mod framing;
pub mod queue;

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::{Arc, Mutex};
use std::time::{Instant, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};

use ownmesh_journal::{
    Direction, JournalDraft, JournalKey, JournalRecord, JournalState, JournalStore, RootRegistry,
};
use ownmesh_trust::encoding::hex_lower;
use ownmesh_trust::inventory::FileAccess;

pub use download::{
    download_file, rename_no_replace, split_rel_dir_and_name, validate_relative_dir_path,
    validate_relative_file_path, DownloadOutcome, DownloadProgress, DownloadRequest, LoopSignal,
    CHECKPOINT_INTERVAL_BYTES, DOWNLOAD_TEMP_PREFIX,
};
pub use fileop::{execute_fileop, FileOpRequest, FileOpResult, TrashEntry};
pub use framing::{
    read_frame, write_frame, TransferClient, TransferError, CHUNK_SIZE, FRAME_DATA, FRAME_REQUEST,
    FRAME_RESPONSE, HEADER_BYTES, MAX_CONTROL_PAYLOAD, MAX_DATA_PAYLOAD, PROTOCOL_VERSION,
};
pub use queue::{
    ControlAction, ProgressThrottle, RateLimitPreset, TokenBucketLimiter, TransferDirection,
    TransferItemView, TransferQueue, TransferState, MAX_ACTIVE_DOWNLOADS, MAX_ACTIVE_UPLOADS,
    MAX_QUEUE_DEPTH, MIN_PROGRESS_INTERVAL,
};

#[derive(Debug, Clone)]
pub struct UploadRequest<'a> {
    pub peer_id: &'a str,
    pub account: &'a str,
    pub host_key_fingerprint: &'a str,
    pub local_root_id: &'a str,
    pub local_rel_path: &'a str,
    pub remote_root_id: &'a str,
    pub remote_rel_path: &'a str,
    pub resume_journal_id: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadOutcome {
    pub journal_id: String,
    pub host_transfer_id: String,
    pub bytes: i64,
    pub sha256: String,
    pub resumed_from: i64,
}

#[derive(Debug, Clone)]
pub struct UploadProgress {
    pub journal_id: String,
    pub bytes: i64,
    pub total_bytes: i64,
    pub verifying: bool,
}

/// Request accepted by the `files_enqueue` IPC command.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnqueueRequest {
    pub session_id: String,
    pub direction: TransferDirection,
    pub local_root_id: String,
    pub local_rel_path: String,
    pub remote_rel_path: String,
    #[serde(default)]
    pub rate_limit: Option<RateLimitPreset>,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub journal_id: Option<String>,
}

impl EnqueueRequest {
    pub fn validate(&self) -> Result<(), TransferError> {
        if self.session_id.is_empty() || self.session_id.len() > 128 {
            return Err(TransferError::InvalidInput("invalid_session_id"));
        }
        if self.local_root_id.is_empty() || self.local_root_id.len() > 128 {
            return Err(TransferError::InvalidInput("invalid_local_root_id"));
        }
        validate_relative_file_path(&self.local_rel_path)?;
        validate_relative_file_path(&self.remote_rel_path)?;
        if is_upload_root(&self.local_root_id)
            && (self.direction != TransferDirection::Upload || self.local_rel_path.contains('/'))
        {
            return Err(TransferError::GrantDenied);
        }
        if let Some(sha) = &self.expected_sha256 {
            if self.direction != TransferDirection::Download || !framing::is_sha256_hex(sha) {
                return Err(TransferError::InvalidInput("invalid_expected_sha256"));
            }
        }
        if let Some(jid) = &self.journal_id {
            if !framing::is_sha256_hex(jid) {
                return Err(TransferError::InvalidInput("invalid_journal_id"));
            }
        }
        Ok(())
    }
}

/// Enforce `files=write` before invoking `ownmesh-fileop-v1` or upload operations.
pub fn require_write_access(access: &FileAccess) -> Result<(), TransferError> {
    if *access == FileAccess::Write {
        Ok(())
    } else {
        Err(TransferError::GrantDenied)
    }
}

/// A one-file grant never resolves through the persisted directory registry.
pub(super) fn is_upload_root(id: &str) -> bool {
    id.starts_with("upload_")
}

pub trait UploadSource: Send + Sync {
    fn open_upload(&self, root: &str, relative: &str) -> Result<File, TransferError>;
}

impl UploadSource for RootRegistry {
    fn open_upload(&self, root: &str, relative: &str) -> Result<File, TransferError> {
        if is_upload_root(root) {
            return Err(TransferError::GrantDenied);
        }
        let base = self
            .resolve(root)
            .ok_or(TransferError::NeedsReselect("missing_local_root"))?;
        let (dir, name) = split_rel_dir_and_name(relative)?;
        let parent = download::resolve_safe_parent_dir(base, &dir)?;
        download::open_regular_readonly(&parent, &name)
    }
}

pub(super) fn upload_metadata(file: &File) -> Result<(i64, i64), TransferError> {
    let meta = file.metadata().map_err(|_| TransferError::Io("stat_source_failed"))?;
    let size = i64::try_from(meta.len()).map_err(|_| TransferError::PathRejected)?;
    let modified = meta
        .modified()
        .map_err(|_| TransferError::Io("stat_source_failed"))?
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0);
    Ok((size, modified))
}

/// Upload a regular local file inside `local_root_id` using `ownmesh-transfer` v1
/// (`begin` / `resume` / `write` / `commit` / `abort`).
#[allow(clippy::too_many_arguments)]
pub async fn upload_file<S, A, C, P, N>(
    client: &mut TransferClient<S>,
    store: &JournalStore,
    key: &JournalKey,
    source: &dyn UploadSource,
    req: &UploadRequest<'_>,
    limiter: &TokenBucketLimiter,
    mut authorize: A,
    mut check_signal: C,
    mut on_progress: P,
    now_unix: N,
) -> Result<UploadOutcome, TransferError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    A: FnMut() -> Result<(), TransferError>,
    C: FnMut() -> LoopSignal,
    P: FnMut(UploadProgress),
    N: Fn() -> i64,
{
    authorize()?;
    let clean_local = validate_relative_file_path(req.local_rel_path)?;
    let clean_remote = validate_relative_file_path(req.remote_rel_path)?;
    let (remote_dir_rel, remote_name) = split_rel_dir_and_name(&clean_remote)?;
    let mut file = source.open_upload(req.local_root_id, &clean_local)?;
    // A retried native selection shares its file cursor. Runs are serialized by the upload slot.
    file.rewind().map_err(|_| TransferError::Io("seek_failed"))?;
    let (total_size, source_mtime_ns) = upload_metadata(&file)?;

    let (mut record, host_transfer_id, mut offset, mut hasher) =
        if let Some(jid) = req.resume_journal_id {
            let mut rec = store.load(jid).map_err(download::map_journal_err)?;
            if rec.direction != Direction::Upload || rec.local_temp_name.is_some() {
                return Err(TransferError::InvalidInput("not_an_upload_journal"));
            }
            if rec.peer_id != req.peer_id
                || rec.account != req.account
                || rec.host_key_fingerprint != req.host_key_fingerprint
                || rec.local_root_id != req.local_root_id
                || rec.remote_root_id != req.remote_root_id
            {
                rec.mark_needs_reselect(now_unix());
                let _ = store.save(&rec);
                return Err(TransferError::NeedsReselect("binding_mismatch"));
            }
            let binding = match rec.decrypt_binding(key) {
                Ok(b) => b,
                Err(_) => {
                    rec.mark_needs_reselect(now_unix());
                    let _ = store.save(&rec);
                    return Err(TransferError::NeedsReselect("undecryptable_path"));
                }
            };
            if binding.local_rel_path != clean_local || binding.remote_rel_path != clean_remote {
                rec.mark_needs_reselect(now_unix());
                let _ = store.save(&rec);
                return Err(TransferError::NeedsReselect("binding_mismatch"));
            }
            if rec.source_size != total_size || rec.source_mtime_ns != source_mtime_ns {
                download::remove_journal_file(store, &rec.journal_id);
                return Err(TransferError::RestartRequired("source_changed"));
            }
            let tid = rec
                .transfer_id
                .clone()
                .ok_or(TransferError::InvalidState)?;
            let resumed = match client
                .upload_resume(&framing::UploadResumeParams {
                    transfer_id: &tid,
                    source_size: total_size,
                    source_mtime_ns,
                })
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    if matches!(err, TransferError::SourceChanged | TransferError::NotFound) {
                        download::remove_journal_file(store, &rec.journal_id);
                        return Err(TransferError::RestartRequired("host_resume_rejected"));
                    }
                    return Err(err);
                }
            };
            let prefix_hasher = download::hash_file_prefix(&mut file, resumed.bytes_committed)?;
            if download::digest_hex(&prefix_hasher) != resumed.prefix_sha256 {
                let _ = client.upload_abort(&tid).await;
                download::remove_journal_file(store, &rec.journal_id);
                return Err(TransferError::RestartRequired("prefix_digest_mismatch"));
            }
            file.seek(SeekFrom::Start(resumed.bytes_committed as u64))
                .map_err(|_| TransferError::Io("seek_failed"))?;
            download::save_checkpoint(
                store,
                &mut rec,
                resumed.bytes_committed,
                &prefix_hasher,
                JournalState::Active,
                now_unix(),
            )?;
            (rec, tid, resumed.bytes_committed, prefix_hasher)
        } else {
            let begin = client
                .upload_begin(&framing::UploadBeginParams {
                    dest_rel_dir: &remote_dir_rel,
                    dest_name: &remote_name,
                    size: total_size,
                    source_mtime_ns,
                    chunk_size: CHUNK_SIZE,
                })
                .await?;
            let draft = JournalDraft {
                peer_id: req.peer_id,
                account: req.account,
                host_key_fingerprint: req.host_key_fingerprint,
                direction: Direction::Upload,
                local_root_id: req.local_root_id,
                local_rel_path: &clean_local,
                remote_root_id: req.remote_root_id,
                remote_rel_path: &clean_remote,
                transfer_id: Some(&begin.transfer_id),
                local_temp_name: None,
                total_size,
                source_mtime_ns,
                source_size: total_size,
                updated_at: now_unix(),
            };
            let mut rec = JournalRecord::create(draft, key, now_unix())
                .map_err(download::map_journal_err)?;
            let h = Sha256::new();
            download::save_checkpoint(
                store,
                &mut rec,
                0,
                &h,
                JournalState::Active,
                now_unix(),
            )?;
            (rec, begin.transfer_id, 0i64, h)
        };

    let resumed_from = offset;
    let mut bytes_since_sync = 0i64;
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut throttle = ProgressThrottle::default();
    if throttle.should_emit(Instant::now(), true) {
        on_progress(UploadProgress {
            journal_id: record.journal_id.clone(),
            bytes: offset,
            total_bytes: total_size,
            verifying: false,
        });
    }

    while offset < total_size {
        if let Err(err) = authorize() {
            let _ = download::save_checkpoint(
                store,
                &mut record,
                offset,
                &hasher,
                JournalState::Active,
                now_unix(),
            );
            return Err(err);
        }
        match check_signal() {
            LoopSignal::Continue => {}
            LoopSignal::Pause => {
                download::save_checkpoint(
                    store,
                    &mut record,
                    offset,
                    &hasher,
                    JournalState::Active,
                    now_unix(),
                )?;
                return Err(TransferError::Paused);
            }
            LoopSignal::Cancel => {
                let _ = client.upload_abort(&host_transfer_id).await;
                download::remove_journal_file(store, &record.journal_id);
                return Err(TransferError::Cancelled);
            }
        }

        let want = (total_size - offset).min(CHUNK_SIZE as i64) as usize;
        if let Err(sig_err) = limiter
            .acquire(want, || match check_signal() {
                LoopSignal::Continue => Ok(()),
                LoopSignal::Pause => Err(TransferError::Paused),
                LoopSignal::Cancel => Err(TransferError::Cancelled),
            })
            .await
        {
            match sig_err {
                TransferError::Paused => {
                    download::save_checkpoint(
                        store,
                        &mut record,
                        offset,
                        &hasher,
                        JournalState::Active,
                        now_unix(),
                    )?;
                    return Err(TransferError::Paused);
                }
                TransferError::Cancelled => {
                    let _ = client.upload_abort(&host_transfer_id).await;
                    download::remove_journal_file(store, &record.journal_id);
                    return Err(TransferError::Cancelled);
                }
                other => return Err(other),
            }
        }

        let n = file
            .read(&mut buf[..want])
            .map_err(|_| TransferError::Io("read_source_failed"))?;
        if n == 0 {
            let _ = client.upload_abort(&host_transfer_id).await;
            download::remove_journal_file(store, &record.journal_id);
            return Err(TransferError::SourceChanged);
        }
        if let Err(err) = client
            .upload_write(&host_transfer_id, offset, &buf[..n])
            .await
        {
            let _ = download::save_checkpoint(
                store,
                &mut record,
                offset,
                &hasher,
                JournalState::Active,
                now_unix(),
            );
            return Err(err);
        }
        hasher.update(&buf[..n]);
        offset += n as i64;
        bytes_since_sync += n as i64;

        if bytes_since_sync >= CHECKPOINT_INTERVAL_BYTES {
            download::save_checkpoint(
                store,
                &mut record,
                offset,
                &hasher,
                JournalState::Active,
                now_unix(),
            )?;
            bytes_since_sync = 0;
        }
        if throttle.should_emit(Instant::now(), false) {
            on_progress(UploadProgress {
                journal_id: record.journal_id.clone(),
                bytes: offset,
                total_bytes: total_size,
                verifying: false,
            });
        }
    }

    download::save_checkpoint(
        store,
        &mut record,
        offset,
        &hasher,
        JournalState::Verifying,
        now_unix(),
    )?;
    on_progress(UploadProgress {
        journal_id: record.journal_id.clone(),
        bytes: offset,
        total_bytes: total_size,
        verifying: true,
    });

    // A disconnect or cancellation may arrive during the last write.
    authorize()?;
    match check_signal() {
        LoopSignal::Continue => {}
        LoopSignal::Pause => return Err(TransferError::Paused),
        LoopSignal::Cancel => {
            let _ = client.upload_abort(&host_transfer_id).await;
            download::remove_journal_file(store, &record.journal_id);
            return Err(TransferError::Cancelled);
        }
    }
    let commit = client.upload_commit(&host_transfer_id).await?;
    let local_sha = download::digest_hex(&hasher);
    if commit.committed_bytes != total_size || commit.sha256 != local_sha {
        download::remove_journal_file(store, &record.journal_id);
        return Err(TransferError::DigestMismatch);
    }
    download::remove_journal_file(store, &record.journal_id);

    Ok(UploadOutcome {
        journal_id: record.journal_id,
        host_transfer_id,
        bytes: total_size,
        sha256: local_sha,
        resumed_from,
    })
}

/// Thread-safe queue controller coordinating enqueue, control actions, rate-limit updates,
/// and throttled progress snapshots for Tauri event emission.
#[derive(Debug, Default)]
pub struct TransferController {
    queue: Mutex<TransferQueue>,
}

impl TransferController {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock_queue(&self) -> std::sync::MutexGuard<'_, TransferQueue> {
        self.queue.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn enqueue(
        &self,
        req: &EnqueueRequest,
        peer_id: &str,
        total_bytes: i64,
        now_s: i64,
    ) -> Result<(TransferItemView, TokenBucketLimiter), TransferError> {
        req.validate()?;
        let mut raw = [0u8; 16];
        getrandom::getrandom(&mut raw).map_err(|_| TransferError::Io("rng_failed"))?;
        let id = format!("xfer_{}", hex_lower(&raw));
        let display = download::basename(&req.local_rel_path).to_string();
        let preset = req.rate_limit.unwrap_or_default();
        self.lock_queue().enqueue(
            id,
            req.direction,
            display,
            peer_id.to_string(),
            req.local_root_id.clone(),
            total_bytes,
            preset,
            req.journal_id.clone(),
            now_s,
        )
    }

    pub fn next_dispatchable(&self, now_s: i64) -> Option<TransferItemView> {
        self.lock_queue().next_dispatchable(now_s)
    }

    pub fn control(
        &self,
        transfer_id: &str,
        action: &str,
        now_s: i64,
    ) -> Result<TransferItemView, TransferError> {
        let parsed = ControlAction::parse(action)?;
        self.lock_queue().control(transfer_id, parsed, now_s)
    }

    pub fn set_rate_limit(
        &self,
        transfer_id: &str,
        preset: &str,
        now_s: i64,
    ) -> Result<TransferItemView, TransferError> {
        let parsed = RateLimitPreset::parse(preset)?;
        self.lock_queue().set_rate_limit(transfer_id, parsed, now_s)
    }

    pub fn update_progress(
        &self,
        transfer_id: &str,
        bytes: i64,
        total: i64,
        state: Option<TransferState>,
        journal_id: Option<&str>,
        now_s: i64,
    ) -> Option<TransferItemView> {
        self.lock_queue().update_progress(
            transfer_id,
            bytes,
            total,
            state,
            journal_id,
            Instant::now(),
            now_s,
        )
    }

    pub fn mark_completed(&self, transfer_id: &str, bytes: i64, now_s: i64) -> Option<TransferItemView> {
        self.lock_queue().mark_completed(transfer_id, bytes, now_s)
    }

    pub fn mark_error(
        &self,
        transfer_id: &str,
        state: TransferState,
        err: &TransferError,
        now_s: i64,
    ) -> Option<TransferItemView> {
        self.lock_queue().set_error(transfer_id, state, err, now_s)
    }

    pub fn list(&self) -> Vec<TransferItemView> {
        self.lock_queue().list()
    }

    pub fn get(&self, transfer_id: &str) -> Option<TransferItemView> {
        self.lock_queue().get(transfer_id)
    }

    pub fn limiter(&self, transfer_id: &str) -> Option<TokenBucketLimiter> {
        self.lock_queue().limiter(transfer_id)
    }

    pub fn signal_for(&self, transfer_id: &str) -> LoopSignal {
        match self.lock_queue().get(transfer_id).map(|v| v.state) {
            Some(TransferState::Active | TransferState::Verifying) => LoopSignal::Continue,
            Some(TransferState::Paused) => LoopSignal::Pause,
            _ => LoopSignal::Cancel,
        }
    }
}

/// Ensure a local `Arc<TransferController>` helper stays unused-warning-free when embedded.
pub type SharedTransferController = Arc<TransferController>;
