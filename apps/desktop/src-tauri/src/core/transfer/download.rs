//! Client-local download staging, resume verification, fsync checkpointing,
//! SHA-256 verification, and atomic no-replace publication.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};

use ownmesh_journal::{
    Direction, JournalDraft, JournalError, JournalKey, JournalRecord, JournalState, JournalStore,
    RootRegistry,
};
use ownmesh_trust::encoding::hex_lower;

use super::framing::{
    is_sha256_hex, DownloadBeginParams, TransferClient, TransferError, CHUNK_SIZE,
};
use super::queue::{ProgressThrottle, TokenBucketLimiter};

pub const CHECKPOINT_INTERVAL_BYTES: i64 = 4 * 1024 * 1024;
pub const DOWNLOAD_TEMP_PREFIX: &str = ".ownmesh-dl-";
const MAX_REL_PATH_BYTES: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopSignal {
    Continue,
    Pause,
    Cancel,
}

#[derive(Debug, Clone)]
pub struct DownloadRequest<'a> {
    pub peer_id: &'a str,
    pub account: &'a str,
    pub host_key_fingerprint: &'a str,
    pub local_root_id: &'a str,
    pub local_rel_path: &'a str,
    pub remote_root_id: &'a str,
    pub remote_rel_path: &'a str,
    pub expected_root_hash: Option<&'a str>,
    pub expected_sha256: Option<&'a str>,
    pub resume_journal_id: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadOutcome {
    pub journal_id: String,
    pub bytes: i64,
    pub sha256: String,
    pub resumed_from: i64,
    pub mtime_ns: i64,
    pub root_hash: String,
}

#[derive(Debug, Clone)]
pub struct DownloadProgress {
    pub journal_id: String,
    pub bytes: i64,
    pub total_bytes: i64,
    pub verifying: bool,
}

// ---------------------------------------------------------------------------------------
// Portable relative-path & symlink-safe local filesystem helpers
// ---------------------------------------------------------------------------------------

fn valid_segment(name: &str) -> bool {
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

pub fn validate_relative_dir_path(path: &str) -> Result<String, TransferError> {
    if path.is_empty() {
        return Ok(String::new());
    }
    if path.len() > MAX_REL_PATH_BYTES || !path.split('/').all(valid_segment) {
        return Err(TransferError::PathRejected);
    }
    Ok(path.to_string())
}

pub fn validate_relative_file_path(path: &str) -> Result<String, TransferError> {
    if path.is_empty() || path.len() > MAX_REL_PATH_BYTES || !path.split('/').all(valid_segment) {
        return Err(TransferError::PathRejected);
    }
    Ok(path.to_string())
}

pub fn split_rel_dir_and_name(rel: &str) -> Result<(String, String), TransferError> {
    let clean = validate_relative_file_path(rel)?;
    match clean.rsplit_once('/') {
        Some((dir, name)) => Ok((dir.to_string(), name.to_string())),
        None => Ok((String::new(), clean)),
    }
}

pub fn basename(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

pub fn valid_download_temp_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(DOWNLOAD_TEMP_PREFIX) else {
        return false;
    };
    !rest.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !rest.contains('/')
        && !rest.contains('\\')
}

pub fn new_download_temp_name() -> Result<String, TransferError> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|_| TransferError::Io("rng_failed"))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "{DOWNLOAD_TEMP_PREFIX}{}-{}-{}-{}-{}",
        hex_lower(&b[0..4]),
        hex_lower(&b[4..6]),
        hex_lower(&b[6..8]),
        hex_lower(&b[8..10]),
        hex_lower(&b[10..16]),
    ))
}

#[cfg(windows)]
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Resolve and validate `root / rel_dir` refusing symlinks and reparse points in `root`
/// and every segment of `rel_dir`.
pub fn resolve_safe_parent_dir(root: &Path, rel_dir: &str) -> Result<PathBuf, TransferError> {
    let root_meta = fs::symlink_metadata(root).map_err(|_| TransferError::PathRejected)?;
    if !root_meta.is_dir() || is_symlink_or_reparse(&root_meta) {
        return Err(TransferError::PathRejected);
    }
    let mut current = root.to_path_buf();
    if rel_dir.is_empty() {
        return Ok(current);
    }
    for seg in rel_dir.split('/') {
        if !valid_segment(seg) {
            return Err(TransferError::PathRejected);
        }
        current.push(seg);
        let meta = fs::symlink_metadata(&current).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                TransferError::NotFound
            } else {
                TransferError::PathRejected
            }
        })?;
        if !meta.is_dir() || is_symlink_or_reparse(&meta) {
            return Err(TransferError::PathRejected);
        }
    }
    Ok(current)
}

pub fn ensure_destination_absent(dest: &Path) -> Result<(), TransferError> {
    match fs::symlink_metadata(dest) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(TransferError::DestinationExists),
        Err(_) => Err(TransferError::Io("stat_destination_failed")),
    }
}

pub fn open_staging_new(parent: &Path, temp_name: &str) -> Result<File, TransferError> {
    if !valid_download_temp_name(temp_name) {
        return Err(TransferError::PathRejected);
    }
    let path = parent.join(temp_name);
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(&path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            TransferError::InvalidState
        } else {
            TransferError::Io("create_staging_failed")
        }
    })
}

pub fn open_staging_existing(parent: &Path, temp_name: &str) -> Result<File, TransferError> {
    if !valid_download_temp_name(temp_name) {
        return Err(TransferError::PathRejected);
    }
    let path = parent.join(temp_name);
    let meta = fs::symlink_metadata(&path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            TransferError::RestartRequired("temp_missing")
        } else {
            TransferError::PathRejected
        }
    })?;
    if !meta.file_type().is_file() || is_symlink_or_reparse(&meta) {
        return Err(TransferError::PathRejected);
    }
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|_| TransferError::Io("open_staging_failed"))
}

pub fn open_regular_readonly(parent: &Path, name: &str) -> Result<File, TransferError> {
    if !valid_segment(name) {
        return Err(TransferError::PathRejected);
    }
    let path = parent.join(name);
    let meta = fs::symlink_metadata(&path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            TransferError::NotFound
        } else {
            TransferError::PathRejected
        }
    })?;
    if !meta.file_type().is_file() || is_symlink_or_reparse(&meta) {
        return Err(TransferError::PathRejected);
    }
    // Do not follow a link swapped in after the metadata check.
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(&path).map_err(|_| TransferError::Io("open_source_failed"))?;
    let opened = file.metadata().map_err(|_| TransferError::Io("stat_source_failed"))?;
    if !opened.is_file() || is_symlink_or_reparse(&opened) {
        return Err(TransferError::PathRejected);
    }
    Ok(file)
}

/// Atomically publish `src` to `dst` without ever replacing an existing destination.
#[cfg(windows)]
pub fn rename_no_replace(src: &Path, dst: &Path) -> Result<(), TransferError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, GetLastError};
    use windows_sys::Win32::Storage::FileSystem::MoveFileExW;

    ensure_destination_absent(dst)?;
    let src_w: Vec<u16> = src.as_os_str().encode_wide().chain(Some(0)).collect();
    let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();
    // Flags = 0 intentionally omits MOVEFILE_REPLACE_EXISTING so Windows fails atomically
    // if `dst` appears between the check and the rename.
    let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), 0) };
    if ok != 0 {
        return Ok(());
    }
    let err = unsafe { GetLastError() };
    if err == ERROR_ALREADY_EXISTS || err == ERROR_FILE_EXISTS {
        Err(TransferError::DestinationExists)
    } else {
        Err(TransferError::Io("rename_failed"))
    }
}

/// Atomically publish `src` to `dst` without ever replacing an existing destination.
#[cfg(not(windows))]
pub fn rename_no_replace(src: &Path, dst: &Path) -> Result<(), TransferError> {
    ensure_destination_absent(dst)?;
    // `hard_link` is atomic and fails with EEXIST if `dst` exists (including a dangling symlink).
    fs::hard_link(src, dst).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            TransferError::DestinationExists
        } else {
            TransferError::Io("rename_failed")
        }
    })?;
    let _ = fs::remove_file(src);
    if let Some(parent) = dst.parent() {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

pub fn remove_journal_file(store: &JournalStore, journal_id: &str) {
    if let Ok(path) = store.path_for(journal_id) {
        let _ = fs::remove_file(path);
    }
}

/// Stream-hash `[0..length)` from `file` into a fresh `Sha256` hasher using a bounded buffer.
pub fn hash_file_prefix(file: &mut File, length: i64) -> Result<Sha256, TransferError> {
    file.seek(SeekFrom::Start(0))
        .map_err(|_| TransferError::Io("seek_failed"))?;
    let mut hasher = Sha256::new();
    let mut remaining = length.max(0) as u64;
    let mut buf = vec![0u8; CHUNK_SIZE];
    while remaining > 0 {
        let to_read = remaining.min(buf.len() as u64) as usize;
        let n = file
            .read(&mut buf[..to_read])
            .map_err(|_| TransferError::Io("read_prefix_failed"))?;
        if n == 0 {
            return Err(TransferError::RestartRequired("prefix_truncated"));
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    Ok(hasher)
}

pub fn digest_hex(hasher: &Sha256) -> String {
    hex_lower(&hasher.clone().finalize())
}

pub fn save_checkpoint(
    store: &JournalStore,
    record: &mut JournalRecord,
    offset: i64,
    hasher: &Sha256,
    state: JournalState,
    now_s: i64,
) -> Result<(), TransferError> {
    let ranges = if offset > 0 {
        vec![(0, offset)]
    } else {
        Vec::new()
    };
    let prefix_hex = digest_hex(hasher);
    record
        .update_progress(ranges, offset, &prefix_hex, state, now_s)
        .map_err(map_journal_err)?;
    store.save(record).map_err(map_journal_err)?;
    Ok(())
}

pub fn map_journal_err(err: JournalError) -> TransferError {
    match err {
        JournalError::MissingRoot(_) => TransferError::NeedsReselect("missing_local_root"),
        JournalError::Crypto => TransferError::NeedsReselect("undecryptable_path"),
        JournalError::NotFound(_) => TransferError::NotFound,
        JournalError::InvalidInput(_) => TransferError::InvalidInput("journal_invalid"),
        JournalError::Corrupt(_) => TransferError::InvalidState,
        JournalError::VaultUnavailable(_) => TransferError::Io("vault_unavailable"),
        JournalError::Io(_) => TransferError::Io("journal_io_error"),
    }
}

fn verify_expected_digest(
    computed: &str,
    begin_sha: Option<&str>,
    eof_sha: Option<&str>,
    caller_expected: Option<&str>,
) -> Result<(), TransferError> {
    let mut saw_authoritative = false;
    for candidate in [begin_sha, eof_sha, caller_expected].into_iter().flatten() {
        saw_authoritative = true;
        if candidate != computed {
            return Err(TransferError::DigestMismatch);
        }
    }
    if !saw_authoritative {
        return Err(TransferError::DigestMismatch);
    }
    Ok(())
}

fn check_disk_full(err: &std::io::Error) -> TransferError {
    if err.raw_os_error() == Some(28) || err.raw_os_error() == Some(112) {
        TransferError::NoSpace
    } else {
        TransferError::Io("write_staging_failed")
    }
}

/// Download a remote file via `ownmesh-transfer` v1 into an exclusive private `.ownmesh-dl-*`
/// staging file inside `local_root_id`, checkpointing every `<= 4 MiB`, verifying SHA-256
/// (including local prefix + streamed tail on resume), and publishing atomically without
/// replacing an existing destination.
#[allow(clippy::too_many_arguments)]
pub async fn download_file<S, A, C, P, N>(
    client: &mut TransferClient<S>,
    store: &JournalStore,
    key: &JournalKey,
    registry: &RootRegistry,
    req: &DownloadRequest<'_>,
    limiter: &TokenBucketLimiter,
    mut authorize: A,
    mut check_signal: C,
    mut on_progress: P,
    now_unix: N,
) -> Result<DownloadOutcome, TransferError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    A: FnMut() -> Result<(), TransferError>,
    C: FnMut() -> LoopSignal,
    P: FnMut(DownloadProgress),
    N: Fn() -> i64,
{
    authorize()?;
    if let Some(exp) = req.expected_sha256 {
        if !is_sha256_hex(exp) {
            return Err(TransferError::InvalidInput("invalid_expected_sha256"));
        }
    }
    let clean_local = validate_relative_file_path(req.local_rel_path)?;
    let clean_remote = validate_relative_file_path(req.remote_rel_path)?;
    let (local_dir_rel, dest_name) = split_rel_dir_and_name(&clean_local)?;

    if super::is_upload_root(req.local_root_id) {
        return Err(TransferError::GrantDenied);
    }
    let local_root = registry
        .resolve(req.local_root_id)
        .ok_or(TransferError::NeedsReselect("missing_local_root"))?
        .to_path_buf();
    let parent_dir = resolve_safe_parent_dir(&local_root, &local_dir_rel)?;
    let dest_path = parent_dir.join(&dest_name);
    ensure_destination_absent(&dest_path)?;

    // Either reopen a verified download journal or create a fresh private staging file.
    let (mut record, mut file, mut hasher, mut offset, resume_meta) =
        if let Some(jid) = req.resume_journal_id {
            let mut rec = store.load(jid).map_err(map_journal_err)?;
            if rec.direction != Direction::Download || rec.transfer_id.is_some() {
                return Err(TransferError::InvalidInput("not_a_download_journal"));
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
            let temp_name = rec
                .local_temp_name
                .clone()
                .ok_or(TransferError::RestartRequired("temp_missing"))?;
            let mut f = open_staging_existing(&parent_dir, &temp_name)?;
            let temp_len = f
                .metadata()
                .map_err(|_| TransferError::Io("stat_staging_failed"))?
                .len() as i64;
            if temp_len < rec.bytes_committed {
                drop(f);
                let _ = fs::remove_file(parent_dir.join(&temp_name));
                remove_journal_file(store, &rec.journal_id);
                return Err(TransferError::RestartRequired("prefix_truncated"));
            }
            if temp_len > rec.bytes_committed {
                f.set_len(rec.bytes_committed as u64)
                    .map_err(|_| TransferError::Io("truncate_staging_failed"))?;
                f.sync_all()
                    .map_err(|_| TransferError::Io("fsync_staging_failed"))?;
            }
            let prefix_hasher = hash_file_prefix(&mut f, rec.bytes_committed)?;
            if digest_hex(&prefix_hasher) != rec.prefix_sha256 {
                drop(f);
                let _ = fs::remove_file(parent_dir.join(&temp_name));
                remove_journal_file(store, &rec.journal_id);
                return Err(TransferError::RestartRequired("prefix_digest_mismatch"));
            }
            f.seek(SeekFrom::Start(rec.bytes_committed as u64))
                .map_err(|_| TransferError::Io("seek_failed"))?;
            let off = rec.bytes_committed;
            let meta = (rec.source_size, rec.source_mtime_ns);
            (rec, f, prefix_hasher, off, Some(meta))
        } else {
            let temp_name = new_download_temp_name()?;
            let f = open_staging_new(&parent_dir, &temp_name)?;
            let draft = JournalDraft {
                peer_id: req.peer_id,
                account: req.account,
                host_key_fingerprint: req.host_key_fingerprint,
                direction: Direction::Download,
                local_root_id: req.local_root_id,
                local_rel_path: &clean_local,
                remote_root_id: req.remote_root_id,
                remote_rel_path: &clean_remote,
                transfer_id: None,
                local_temp_name: Some(&temp_name),
                total_size: 0,
                source_mtime_ns: 0,
                source_size: 0,
                updated_at: now_unix(),
            };
            let rec = JournalRecord::create(draft, key, now_unix()).map_err(map_journal_err)?;
            (rec, f, Sha256::new(), 0i64, None)
        };

    let temp_name = record
        .local_temp_name
        .clone()
        .ok_or(TransferError::InvalidState)?;
    let temp_path = parent_dir.join(&temp_name);

    // When resuming from `offset > 0`, the host omits `sha256` on EOF `download_read`, so
    // request `compute_sha256: true` on `download_begin` and cross-check our combined
    // `SHA-256(verified_local_prefix || streamed_tail)` against it.
    let begin_params = DownloadBeginParams {
        path: &clean_remote,
        chunk_size: CHUNK_SIZE,
        root_hash: req.expected_root_hash,
        expected_size: resume_meta.map(|(s, _)| s),
        expected_mtime_ns: resume_meta.map(|(_, m)| m),
        compute_sha256: if offset > 0 { Some(true) } else { None },
        expected_sha256: req.expected_sha256,
    };
    let begin = match client.download_begin(&begin_params).await {
        Ok(b) => b,
        Err(err) => {
            drop(file);
            if matches!(err, TransferError::SourceChanged) && resume_meta.is_some() {
                let _ = fs::remove_file(&temp_path);
                remove_journal_file(store, &record.journal_id);
                return Err(TransferError::RestartRequired("source_changed"));
            }
            if resume_meta.is_none() {
                let _ = fs::remove_file(&temp_path);
            }
            return Err(err);
        }
    };

    if let Some(exp_root) = req.expected_root_hash {
        if begin.root_hash != exp_root {
            let _ = client.download_close(&begin.transfer_id).await;
            drop(file);
            if resume_meta.is_none() {
                let _ = fs::remove_file(&temp_path);
            }
            return Err(TransferError::GrantDenied);
        }
    }
    if let Some((exp_size, exp_mtime)) = resume_meta {
        if begin.size != exp_size || begin.mtime_ns != exp_mtime {
            let _ = client.download_close(&begin.transfer_id).await;
            drop(file);
            let _ = fs::remove_file(&temp_path);
            remove_journal_file(store, &record.journal_id);
            return Err(TransferError::RestartRequired("source_changed"));
        }
    } else {
        record.total_size = begin.size;
        record.source_size = begin.size;
        record.source_mtime_ns = begin.mtime_ns;
        save_checkpoint(
            store,
            &mut record,
            0,
            &hasher,
            JournalState::Active,
            now_unix(),
        )?;
    }

    let resumed_from = offset;
    let total_size = begin.size;
    let mut bytes_since_sync = 0i64;
    let mut throttle = ProgressThrottle::default();
    let eof_sha: Option<String>;

    if throttle.should_emit(Instant::now(), true) {
        on_progress(DownloadProgress {
            journal_id: record.journal_id.clone(),
            bytes: offset,
            total_bytes: total_size,
            verifying: false,
        });
    }

    loop {
        if let Err(err) = authorize() {
            let _ = file.flush();
            let _ = file.sync_all();
            let _ = save_checkpoint(
                store,
                &mut record,
                offset,
                &hasher,
                JournalState::Active,
                now_unix(),
            );
            let _ = client.download_close(&begin.transfer_id).await;
            return Err(err);
        }
        match check_signal() {
            LoopSignal::Continue => {}
            LoopSignal::Pause => {
                file.flush()
                    .and_then(|_| file.sync_all())
                    .map_err(|_| TransferError::Io("fsync_staging_failed"))?;
                save_checkpoint(
                    store,
                    &mut record,
                    offset,
                    &hasher,
                    JournalState::Active,
                    now_unix(),
                )?;
                let _ = client.download_close(&begin.transfer_id).await;
                return Err(TransferError::Paused);
            }
            LoopSignal::Cancel => {
                let _ = client.download_close(&begin.transfer_id).await;
                drop(file);
                let _ = fs::remove_file(&temp_path);
                remove_journal_file(store, &record.journal_id);
                return Err(TransferError::Cancelled);
            }
        }

        let remaining = total_size - offset;
        let req_len = if remaining == 0 {
            CHUNK_SIZE as i64
        } else {
            remaining.min(CHUNK_SIZE as i64)
        };
        if remaining > 0 {
            if let Err(sig_err) = limiter.acquire(req_len as usize, || match check_signal() {
                LoopSignal::Continue => Ok(()),
                LoopSignal::Pause => Err(TransferError::Paused),
                LoopSignal::Cancel => Err(TransferError::Cancelled),
            }).await
            {
                match sig_err {
                    TransferError::Paused => {
                        file.flush()
                            .and_then(|_| file.sync_all())
                            .map_err(|_| TransferError::Io("fsync_staging_failed"))?;
                        save_checkpoint(
                            store,
                            &mut record,
                            offset,
                            &hasher,
                            JournalState::Active,
                            now_unix(),
                        )?;
                        let _ = client.download_close(&begin.transfer_id).await;
                        return Err(TransferError::Paused);
                    }
                    TransferError::Cancelled => {
                        let _ = client.download_close(&begin.transfer_id).await;
                        drop(file);
                        let _ = fs::remove_file(&temp_path);
                        remove_journal_file(store, &record.journal_id);
                        return Err(TransferError::Cancelled);
                    }
                    other => return Err(other),
                }
            }
        }

        let (read_res, chunk) = match client.download_read(&begin.transfer_id, offset, req_len).await
        {
            Ok(pair) => pair,
            Err(err) => {
                let resumable = matches!(
                    err,
                    TransferError::TransportLost
                        | TransferError::Io(_)
                        | TransferError::NoSpace
                        | TransferError::GrantDenied
                );
                let _ = client.download_close(&begin.transfer_id).await;
                if resumable {
                    let _ = file.flush();
                    let _ = file.sync_all();
                    let _ = save_checkpoint(
                        store,
                        &mut record,
                        offset,
                        &hasher,
                        JournalState::Active,
                        now_unix(),
                    );
                } else {
                    drop(file);
                    let _ = fs::remove_file(&temp_path);
                    remove_journal_file(store, &record.journal_id);
                }
                return Err(err);
            }
        };

        if !chunk.is_empty() {
            if let Err(io_err) = file.write_all(&chunk) {
                let mapped = check_disk_full(&io_err);
                let _ = file.set_len(offset as u64);
                let _ = file.sync_all();
                let _ = save_checkpoint(
                    store,
                    &mut record,
                    offset,
                    &hasher,
                    JournalState::Active,
                    now_unix(),
                );
                let _ = client.download_close(&begin.transfer_id).await;
                return Err(mapped);
            }
            hasher.update(&chunk);
            offset = read_res.next_offset;
            bytes_since_sync += chunk.len() as i64;
        }

        if read_res.eof {
            if offset != total_size {
                let _ = client.download_close(&begin.transfer_id).await;
                drop(file);
                let _ = fs::remove_file(&temp_path);
                remove_journal_file(store, &record.journal_id);
                return Err(TransferError::Protocol("eof_size_mismatch"));
            }
            eof_sha = read_res.sha256;
            break;
        }

        if chunk.is_empty() {
            let _ = client.download_close(&begin.transfer_id).await;
            return Err(TransferError::Protocol("empty_non_eof_chunk"));
        }

        if bytes_since_sync >= CHECKPOINT_INTERVAL_BYTES {
            file.flush()
                .and_then(|_| file.sync_all())
                .map_err(|_| TransferError::Io("fsync_staging_failed"))?;
            save_checkpoint(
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
            on_progress(DownloadProgress {
                journal_id: record.journal_id.clone(),
                bytes: offset,
                total_bytes: total_size,
                verifying: false,
            });
        }
    }

    // Always close the host download slot before finalizing local publication.
    let _ = client.download_close(&begin.transfer_id).await;

    file.flush()
        .and_then(|_| file.sync_all())
        .map_err(|_| TransferError::Io("fsync_staging_failed"))?;
    let final_len = file
        .metadata()
        .map_err(|_| TransferError::Io("stat_staging_failed"))?
        .len() as i64;
    if final_len != total_size {
        drop(file);
        let _ = fs::remove_file(&temp_path);
        remove_journal_file(store, &record.journal_id);
        return Err(TransferError::DigestMismatch);
    }

    save_checkpoint(
        store,
        &mut record,
        offset,
        &hasher,
        JournalState::Verifying,
        now_unix(),
    )?;
    on_progress(DownloadProgress {
        journal_id: record.journal_id.clone(),
        bytes: offset,
        total_bytes: total_size,
        verifying: true,
    });

    let computed_sha = digest_hex(&hasher);
    if let Err(err) = verify_expected_digest(
        &computed_sha,
        begin.sha256.as_deref(),
        eof_sha.as_deref(),
        req.expected_sha256,
    ) {
        drop(file);
        let _ = fs::remove_file(&temp_path);
        remove_journal_file(store, &record.journal_id);
        return Err(err);
    }

    // Close before atomic no-replace rename (required on Windows).
    drop(file);
    authorize()?;
    match check_signal() {
        LoopSignal::Continue => {}
        LoopSignal::Pause => return Err(TransferError::Paused),
        LoopSignal::Cancel => {
            let _ = fs::remove_file(&temp_path);
            remove_journal_file(store, &record.journal_id);
            return Err(TransferError::Cancelled);
        }
    }
    if let Err(err) = rename_no_replace(&temp_path, &dest_path) {
        let _ = fs::remove_file(&temp_path);
        remove_journal_file(store, &record.journal_id);
        return Err(err);
    }
    remove_journal_file(store, &record.journal_id);

    Ok(DownloadOutcome {
        journal_id: record.journal_id,
        bytes: total_size,
        sha256: computed_sha,
        resumed_from,
        mtime_ns: begin.mtime_ns,
        root_hash: begin.root_hash,
    })
}
