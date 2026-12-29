//! Integration tests for Desktop G2-11 file transfer engine, `ownmesh-transfer` v1
//! framing & upload/download/resume flows, `ownmesh-fileop-v1` typed client, queue/rate-limit/
//! throttle logic, and `core/files.rs` `read_only` binding.

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use base64::Engine;
use common::*;
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{self, Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelId, CryptoVec};
use serde_json::{json, Value as JsonValue};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use ownmesh_desktop_lib::core::{transfer, TestHarness};
use ownmesh_desktop_lib::vault::{SecretVault, VAULT_KEY_JOURNAL_AEAD};
use ownmesh_journal::{Direction, JournalKey, JournalRecord, JournalState, JournalStore, RootRegistry};
use ownmesh_ssh::client::{connect_with_signer, SshClientConfig};
use ownmesh_ssh::signer::SoftwareP256Signer;
use ownmesh_ssh::{DeviceSigner, FixedExec};
use ownmesh_trust::encoding::hex_lower;
use ownmesh_trust::inventory::FileAccess;

use transfer::download::{
    download_file, rename_no_replace, validate_relative_file_path, DownloadRequest, LoopSignal,
    CHECKPOINT_INTERVAL_BYTES,
};
use transfer::fileop::{execute_fileop, FileOpRequest, FileOpResult};
use transfer::framing::{
    decode_header, encode_header, read_frame, write_frame, TransferClient, TransferError,
    CHUNK_SIZE, FRAME_DATA, FRAME_REQUEST, FRAME_RESPONSE, HEADER_BYTES, MAX_CONTROL_PAYLOAD,
    MAX_DATA_PAYLOAD,
};
use transfer::queue::{
    ControlAction, ProgressThrottle, RateLimitPreset, TokenBucketLimiter, TransferDirection,
    TransferQueue, TransferState, MAX_QUEUE_DEPTH, MIN_PROGRESS_INTERVAL,
};
use transfer::{require_write_access, upload_file, EnqueueRequest, TransferController, UploadRequest};

fn sha256_hex(data: &[u8]) -> String {
    hex_lower(&Sha256::digest(data))
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn file_mtime_ns(path: &std::path::Path) -> i64 {
    std::fs::metadata(path)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64
}

// ---------------------------------------------------------------------------------------
// Fake host-agent SSH server speaking ownmesh-transfer v1, ownmesh-fileop-v1, and SFTP v3
// ---------------------------------------------------------------------------------------

#[derive(Clone)]
struct UploadRec {
    dest_rel: String,
    size: i64,
    mtime_ns: i64,
    data: Vec<u8>,
    state: String,
}

#[derive(Clone)]
struct RemoteFile {
    data: Vec<u8>,
    mtime_ns: i64,
}

#[derive(Clone)]
struct DownloadRec {
    path: String,
    size: i64,
    mtime_ns: i64,
    data: Vec<u8>,
    hash_valid: bool,
    hash_offset: i64,
    hasher: Vec<u8>,
}

#[derive(Default)]
struct TransferServerState {
    root_hash: String,
    files: HashMap<String, RemoteFile>,
    uploads: HashMap<String, UploadRec>,
    downloads: HashMap<String, DownloadRec>,
    trash: HashMap<String, (String, String, Vec<u8>)>,
    next_hex: u64,
    /// Optional corruption hook: flip last byte of next download_read payload.
    corrupt_next_download: bool,
    /// Optional hook: drop stream after N write/download_read calls.
    fail_after_reads: Option<usize>,
    read_count: usize,
    fail_after_writes: Option<usize>,
    write_count: usize,
    /// Optional hook: send `error` on a download_read matching this offset.
    error_on_download_offset: Option<i64>,
    /// Tracks whether `download_close` was called cleanly.
    download_closes: AtomicUsize,
    /// Tracks whether `upload_abort` was called cleanly.
    upload_aborts: AtomicUsize,
    /// Tracks SFTP channel opens.
    sftp_opens: AtomicUsize,
}

impl TransferServerState {
    fn alloc_id(&mut self) -> String {
        self.next_hex += 1;
        format!("{:032x}", self.next_hex)
    }
}

#[derive(Clone)]
enum ChannelMode {
    Transfer,
    FileOp,
    Sftp,
}

#[derive(Clone)]
struct FakeTransferAgent {
    allowed_key: PublicKey,
    state: Arc<Mutex<TransferServerState>>,
    channels: Arc<Mutex<HashMap<ChannelId, (ChannelMode, Vec<u8>, i64, Option<(String, i64, i64)>)>>>,
    allow_write: Arc<AtomicBool>,
}

impl server::Server for FakeTransferAgent {
    type Handler = FakeTransferAgent;
    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> Self {
        self.clone()
    }
    fn handle_session_error(&mut self, _error: <Self::Handler as server::Handler>::Error) {}
}

fn send_transfer_frame(
    channel: ChannelId,
    session: &mut Session,
    frame_type: u8,
    payload: &[u8],
) {
    let hdr = encode_header(frame_type, payload.len()).unwrap();
    let mut out = Vec::with_capacity(HEADER_BYTES + payload.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    let _ = session.data(channel, CryptoVec::from(out));
}

fn send_transfer_ok(channel: ChannelId, session: &mut Session, id: i64, result: JsonValue) {
    let payload = serde_json::to_vec(&json!({ "id": id, "ok": true, "result": result })).unwrap();
    send_transfer_frame(channel, session, FRAME_RESPONSE, &payload);
}

fn send_transfer_err(channel: ChannelId, session: &mut Session, id: i64, code: &str, msg: &str) {
    let payload = serde_json::to_vec(&json!({
        "id": id,
        "ok": false,
        "error": { "code": code, "message": msg }
    }))
    .unwrap();
    send_transfer_frame(channel, session, FRAME_RESPONSE, &payload);
}

impl FakeTransferAgent {
    fn process_transfer(
        &self,
        channel: ChannelId,
        session: &mut Session,
        buf: &mut Vec<u8>,
        expected_id: &mut i64,
        pending_write: &mut Option<(String, i64, i64)>,
    ) {
        loop {
            if buf.len() < HEADER_BYTES {
                break;
            }
            let hdr: [u8; HEADER_BYTES] = buf[..HEADER_BYTES].try_into().unwrap();
            let Ok((ftype, flen)) = decode_header(&hdr) else {
                send_transfer_err(channel, session, *expected_id, "invalid_request", "bad header");
                let _ = session.close(channel);
                return;
            };
            if buf.len() < HEADER_BYTES + flen {
                break;
            }
            buf.drain(..HEADER_BYTES);
            let payload: Vec<u8> = buf.drain(..flen).collect();

            if let Some((tid, offset, expected_len)) = pending_write.take() {
                if ftype != FRAME_DATA || payload.len() as i64 != expected_len {
                    send_transfer_err(channel, session, *expected_id, "frame_sequence_error", "bad data");
                    return;
                }
                let mut st = self.state.lock().unwrap();
                st.write_count += 1;
                if st.fail_after_writes.is_some_and(|n| st.write_count >= n) {
                    let _ = session.close(channel);
                    return;
                }
                let rec = match st.uploads.get_mut(&tid) {
                    Some(r) => r,
                    None => {
                        send_transfer_err(channel, session, *expected_id, "transfer_not_found", "missing");
                        *expected_id += 1;
                        continue;
                    }
                };
                if offset != rec.data.len() as i64 {
                    send_transfer_err(channel, session, *expected_id, "offset_mismatch", "bad offset");
                    *expected_id += 1;
                    continue;
                }
                rec.data.extend_from_slice(&payload);
                let committed = rec.data.len() as i64;
                drop(st);
                send_transfer_ok(
                    channel,
                    session,
                    *expected_id,
                    json!({ "transfer_id": tid, "bytes_committed": committed }),
                );
                *expected_id += 1;
                continue;
            }

            if ftype != FRAME_REQUEST {
                send_transfer_err(channel, session, *expected_id, "unexpected_frame", "need req");
                return;
            }
            let req: JsonValue = serde_json::from_slice(&payload).unwrap();
            let id = req["id"].as_i64().unwrap();
            assert_eq!(id, *expected_id, "request id sequence must start at 1 and increment");
            let op = req["op"].as_str().unwrap();
            let params = &req["params"];

            match op {
                "begin" => {
                    if !self.allow_write.load(Ordering::SeqCst) {
                        send_transfer_err(channel, session, id, "grant_denied", "secret-detail");
                        *expected_id += 1;
                        continue;
                    }
                    let dir = params["dest_rel_dir"].as_str().unwrap();
                    let name = params["dest_name"].as_str().unwrap();
                    let dest_rel = if dir.is_empty() {
                        name.to_string()
                    } else {
                        format!("{dir}/{name}")
                    };
                    let mut st = self.state.lock().unwrap();
                    if st.files.contains_key(&dest_rel) {
                        send_transfer_err(channel, session, id, "destination_exists", "exists");
                    } else {
                        let tid = st.alloc_id();
                        st.uploads.insert(
                            tid.clone(),
                            UploadRec {
                                dest_rel,
                                size: params["size"].as_i64().unwrap(),
                                mtime_ns: params["source_mtime_ns"].as_i64().unwrap(),
                                data: Vec::new(),
                                state: "open".into(),
                            },
                        );
                        send_transfer_ok(
                            channel,
                            session,
                            id,
                            json!({
                                "transfer_id": tid,
                                "chunk_size": CHUNK_SIZE,
                                "limits": {
                                    "max_data_bytes": MAX_DATA_PAYLOAD,
                                    "max_path_bytes": 2048,
                                    "rename_noreplace": true,
                                    "transfer_v1": true
                                }
                            }),
                        );
                    }
                    *expected_id += 1;
                }
                "resume" => {
                    let tid = params["transfer_id"].as_str().unwrap();
                    let ssize = params["source_size"].as_i64().unwrap();
                    let smtime = params["source_mtime_ns"].as_i64().unwrap();
                    let st = self.state.lock().unwrap();
                    match st.uploads.get(tid) {
                        None => send_transfer_err(channel, session, id, "transfer_not_found", "gone"),
                        Some(rec) if rec.size != ssize || rec.mtime_ns != smtime => {
                            send_transfer_err(channel, session, id, "source_changed", "changed");
                        }
                        Some(rec) => {
                            send_transfer_ok(
                                channel,
                                session,
                                id,
                                json!({
                                    "transfer_id": tid,
                                    "bytes_committed": rec.data.len() as i64,
                                    "chunk_size": CHUNK_SIZE,
                                    "prefix_sha256": sha256_hex(&rec.data)
                                }),
                            );
                        }
                    }
                    *expected_id += 1;
                }
                "write" => {
                    let tid = params["transfer_id"].as_str().unwrap().to_string();
                    let offset = params["offset"].as_i64().unwrap();
                    let len = params["length"].as_i64().unwrap();
                    *pending_write = Some((tid, offset, len));
                    // Wait for following FrameData before incrementing expected_id.
                }
                "commit" => {
                    let tid = params["transfer_id"].as_str().unwrap();
                    let mut st = self.state.lock().unwrap();
                    let Some(rec) = st.uploads.get_mut(tid) else {
                        send_transfer_err(channel, session, id, "transfer_not_found", "gone");
                        *expected_id += 1;
                        continue;
                    };
                    if rec.data.len() as i64 != rec.size {
                        send_transfer_err(channel, session, id, "invalid_state", "incomplete");
                    } else {
                        let digest = sha256_hex(&rec.data);
                        let committed = rec.size;
                        let dest_rel = rec.dest_rel.clone();
                        let data = rec.data.clone();
                        let mtime_ns = rec.mtime_ns;
                        rec.state = "committed".into();
                        st.files.insert(dest_rel, RemoteFile { data, mtime_ns });
                        send_transfer_ok(
                            channel,
                            session,
                            id,
                            json!({
                                "transfer_id": tid,
                                "committed_bytes": committed,
                                "sha256": digest
                            }),
                        );
                    }
                    *expected_id += 1;
                }
                "abort" => {
                    let tid = params["transfer_id"].as_str().unwrap();
                    let mut st = self.state.lock().unwrap();
                    st.upload_aborts.fetch_add(1, Ordering::SeqCst);
                    if let Some(rec) = st.uploads.get_mut(tid) {
                        rec.state = "aborted".into();
                        send_transfer_ok(
                            channel,
                            session,
                            id,
                            json!({ "transfer_id": tid, "state": "aborted" }),
                        );
                    } else {
                        send_transfer_err(channel, session, id, "transfer_not_found", "gone");
                    }
                    *expected_id += 1;
                }
                "status" => {
                    let tid = params["transfer_id"].as_str().unwrap();
                    let st = self.state.lock().unwrap();
                    if let Some(rec) = st.uploads.get(tid) {
                        send_transfer_ok(
                            channel,
                            session,
                            id,
                            json!({
                                "transfer_id": tid,
                                "state": rec.state,
                                "bytes_committed": rec.data.len() as i64,
                                "size": rec.size
                            }),
                        );
                    } else {
                        send_transfer_err(channel, session, id, "transfer_not_found", "gone");
                    }
                    *expected_id += 1;
                }
                "download_begin" => {
                    let path = params["path"].as_str().unwrap();
                    let mut st = self.state.lock().unwrap();
                    let Some(rf) = st.files.get(path).cloned() else {
                        send_transfer_err(channel, session, id, "not_found", "missing");
                        *expected_id += 1;
                        continue;
                    };
                    if let Some(exp_size) = params.get("expected_size").and_then(JsonValue::as_i64) {
                        if rf.data.len() as i64 != exp_size {
                            send_transfer_err(channel, session, id, "source_changed", "size");
                            *expected_id += 1;
                            continue;
                        }
                    }
                    if let Some(exp_mtime) = params.get("expected_mtime_ns").and_then(JsonValue::as_i64) {
                        if rf.mtime_ns != exp_mtime {
                            send_transfer_err(channel, session, id, "source_changed", "mtime");
                            *expected_id += 1;
                            continue;
                        }
                    }
                    let compute = params.get("compute_sha256").and_then(JsonValue::as_bool).unwrap_or(false);
                    let exp_sha = params.get("expected_sha256").and_then(JsonValue::as_str);
                    let digest = if compute || exp_sha.is_some() {
                        let d = sha256_hex(&rf.data);
                        if let Some(e) = exp_sha {
                            if d != e {
                                send_transfer_err(channel, session, id, "digest_mismatch", "bad sha");
                                *expected_id += 1;
                                continue;
                            }
                        }
                        Some(d)
                    } else {
                        None
                    };
                    let tid = st.alloc_id();
                    let root_hash = st.root_hash.clone();
                    st.downloads.insert(
                        tid.clone(),
                        DownloadRec {
                            path: path.to_string(),
                            size: rf.data.len() as i64,
                            mtime_ns: rf.mtime_ns,
                            data: rf.data.clone(),
                            hash_valid: true,
                            hash_offset: 0,
                            hasher: Vec::new(),
                        },
                    );
                    let mut res = json!({
                        "transfer_id": tid,
                        "size": rf.data.len() as i64,
                        "chunk_size": CHUNK_SIZE,
                        "mtime_ns": rf.mtime_ns,
                        "root_hash": root_hash,
                        "offset_supported": true
                    });
                    if let Some(d) = digest {
                        res["sha256"] = json!(d);
                    }
                    send_transfer_ok(channel, session, id, res);
                    *expected_id += 1;
                }
                "download_read" => {
                    let tid = params["transfer_id"].as_str().unwrap();
                    let offset = params["offset"].as_i64().unwrap();
                    let len = params["length"].as_i64().unwrap();
                    let mut st = self.state.lock().unwrap();
                    if st.error_on_download_offset == Some(offset) {
                        st.error_on_download_offset = None;
                        // On error: send FrameResponse ONLY (no FrameData!).
                        send_transfer_err(channel, session, id, "offset_mismatch", "injected-error");
                        *expected_id += 1;
                        continue;
                    }
                    st.read_count += 1;
                    if st.fail_after_reads.is_some_and(|n| st.read_count >= n) {
                        let _ = session.close(channel);
                        return;
                    }
                    let corrupt = st.corrupt_next_download;
                    if corrupt {
                        st.corrupt_next_download = false;
                    }
                    let Some(dl) = st.downloads.get_mut(tid) else {
                        send_transfer_err(channel, session, id, "transfer_not_found", "gone");
                        *expected_id += 1;
                        continue;
                    };
                    if offset < 0 || offset > dl.size {
                        send_transfer_err(channel, session, id, "offset_mismatch", "past eof");
                        *expected_id += 1;
                        continue;
                    }
                    let want = (dl.size - offset).min(len);
                    let mut chunk = dl.data[offset as usize..(offset + want) as usize].to_vec();
                    // Mirror download.go: only hash sequentially from offset 0.
                    if offset == 0 {
                        dl.hasher.clear();
                        dl.hash_offset = 0;
                        dl.hash_valid = true;
                    }
                    if dl.hash_valid && offset == dl.hash_offset {
                        dl.hasher.extend_from_slice(&chunk);
                        dl.hash_offset += want;
                    } else if offset != dl.hash_offset {
                        dl.hash_valid = false;
                    }
                    let next_offset = offset + want;
                    let eof = next_offset == dl.size;
                    let mut res = json!({
                        "transfer_id": tid,
                        "offset": offset,
                        "next_offset": next_offset,
                        "length": want,
                        "eof": eof
                    });
                    if eof && dl.hash_valid && dl.hash_offset == dl.size {
                        res["sha256"] = json!(sha256_hex(&dl.hasher));
                    }
                    if corrupt && !chunk.is_empty() {
                        chunk[0] ^= 0xff;
                    }
                    drop(st);
                    // On success: FrameResponse FIRST, then 1 FrameData (even for 0-byte EOF!).
                    send_transfer_ok(channel, session, id, res);
                    send_transfer_frame(channel, session, FRAME_DATA, &chunk);
                    *expected_id += 1;
                }
                "download_close" => {
                    let tid = params["transfer_id"].as_str().unwrap();
                    let mut st = self.state.lock().unwrap();
                    st.download_closes.fetch_add(1, Ordering::SeqCst);
                    let _ = st.downloads.remove(tid);
                    send_transfer_ok(
                        channel,
                        session,
                        id,
                        json!({ "transfer_id": tid, "state": "closed" }),
                    );
                    *expected_id += 1;
                }
                other => {
                    send_transfer_err(channel, session, id, "unknown_op", other);
                    *expected_id += 1;
                }
            }
        }
    }

    fn process_fileop(&self, channel: ChannelId, session: &mut Session, data: &[u8]) {
        let req: JsonValue = serde_json::from_slice(data).unwrap();
        let op = req["op"].as_str().unwrap();
        let mut st = self.state.lock().unwrap();
        let resp = match op {
            "mkdir" => {
                assert!(req.as_object().unwrap().len() == 2);
                let path = req["path"].as_str().unwrap();
                json!({ "ok": true, "result": { "path": path } })
            }
            "rename" => {
                let src = req["src"].as_str().unwrap();
                let dst = req["dst"].as_str().unwrap();
                if let Some(rf) = st.files.remove(src) {
                    st.files.insert(dst.to_string(), rf);
                    json!({ "ok": true, "result": { "src": src, "dst": dst } })
                } else {
                    json!({ "ok": false, "error": { "code": "not_found", "message": "raw-secret-path" } })
                }
            }
            "copy" => {
                let src = req["src"].as_str().unwrap();
                let dst = req["dst"].as_str().unwrap();
                if let Some(rf) = st.files.get(src).cloned() {
                    let digest = sha256_hex(&rf.data);
                    let bytes = rf.data.len() as i64;
                    st.files.insert(dst.to_string(), rf);
                    json!({ "ok": true, "result": { "src": src, "dst": dst, "bytes": bytes, "sha256": digest } })
                } else {
                    json!({ "ok": false, "error": { "code": "not_found", "message": "missing" } })
                }
            }
            "delete" => {
                let path = req["path"].as_str().unwrap();
                if st.files.remove(path).is_some() {
                    json!({ "ok": true, "result": { "path": path } })
                } else {
                    json!({ "ok": false, "error": { "code": "not_found", "message": "missing" } })
                }
            }
            "trash" => {
                let path = req["path"].as_str().unwrap();
                if let Some(rf) = st.files.remove(path) {
                    let tok = format!("trash_{}", st.alloc_id());
                    st.trash.insert(tok.clone(), (path.to_string(), "file".to_string(), rf.data));
                    json!({ "ok": true, "result": { "trash_id": tok, "original_path": path } })
                } else {
                    json!({ "ok": false, "error": { "code": "not_found", "message": "missing" } })
                }
            }
            "list_trash" => {
                let entries: Vec<JsonValue> = st
                    .trash
                    .iter()
                    .map(|(tok, (orig, kind, _))| {
                        json!({
                            "trash_id": tok,
                            "original_name": orig.rsplit('/').next().unwrap_or(orig),
                            "trashed_at": "2026-01-01T00:05:00Z",
                            "kind": kind
                        })
                    })
                    .collect();
                json!({ "ok": true, "result": { "entries": entries } })
            }
            "restore" => {
                let tok = req["trash_id"].as_str().unwrap();
                if let Some((orig, _, data)) = st.trash.remove(tok) {
                    st.files.insert(orig.clone(), RemoteFile { data, mtime_ns: 100 });
                    json!({ "ok": true, "result": { "trash_id": tok, "path": orig } })
                } else {
                    json!({ "ok": false, "error": { "code": "not_found", "message": "raw-secret" } })
                }
            }
            _ => json!({ "ok": false, "error": { "code": "invalid_params", "message": "unknown" } }),
        };
        let bytes = serde_json::to_vec(&resp).unwrap();
        let _ = session.data(channel, CryptoVec::from(bytes));
        let _ = session.eof(channel);
        let _ = session.close(channel);
    }
}

impl server::Handler for FakeTransferAgent {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        _public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        if public_key.to_bytes().ok() == self.allowed_key.to_bytes().ok() {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject { proceed_with_methods: None, partial_success: false })
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        match name {
            "ownmesh-transfer" => {
                self.channels
                    .lock()
                    .unwrap()
                    .insert(channel, (ChannelMode::Transfer, Vec::new(), 1, None));
                let _ = session.channel_success(channel);
            }
            "sftp" => {
                self.state.lock().unwrap().sftp_opens.fetch_add(1, Ordering::SeqCst);
                self.channels
                    .lock()
                    .unwrap()
                    .insert(channel, (ChannelMode::Sftp, Vec::new(), 1, None));
                let _ = session.channel_success(channel);
            }
            _ => {
                let _ = session.channel_failure(channel);
            }
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if data == b"ownmesh-fileop-v1" {
            self.channels
                .lock()
                .unwrap()
                .insert(channel, (ChannelMode::FileOp, Vec::new(), 1, None));
            let _ = session.channel_success(channel);
        } else {
            let _ = session.channel_failure(channel);
        }
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let mode_and_state = {
            let mut map = self.channels.lock().unwrap();
            let Some(entry) = map.get_mut(&channel) else {
                return Ok(());
            };
            entry.1.extend_from_slice(data);
            match entry.0 {
                ChannelMode::Transfer => {
                    let mut buf = std::mem::take(&mut entry.1);
                    let mut exp = entry.2;
                    let mut pw = entry.3.take();
                    drop(map);
                    self.process_transfer(channel, session, &mut buf, &mut exp, &mut pw);
                    let mut map = self.channels.lock().unwrap();
                    if let Some(e) = map.get_mut(&channel) {
                        e.1 = buf;
                        e.2 = exp;
                        e.3 = pw;
                    }
                    return Ok(());
                }
                ChannelMode::FileOp => return Ok(()),
                ChannelMode::Sftp => {
                    // Reply with SSH_FXP_VERSION = 3 once init packet arrives.
                    if entry.1.len() >= 9 {
                        entry.1.clear();
                        Some(vec![0, 0, 0, 5, 2, 0, 0, 0, 3])
                    } else {
                        None
                    }
                }
            }
        };
        if let Some(reply) = mode_and_state {
            let _ = session.data(channel, CryptoVec::from(reply));
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let fileop_buf = {
            let mut map = self.channels.lock().unwrap();
            match map.get_mut(&channel) {
                Some((ChannelMode::FileOp, buf, _, _)) => Some(std::mem::take(buf)),
                _ => None,
            }
        };
        if let Some(buf) = fileop_buf {
            self.process_fileop(channel, session, &buf);
        }
        Ok(())
    }
}

struct RunningTransferAgent {
    port: u16,
    fingerprint: String,
    state: Arc<Mutex<TransferServerState>>,
    allow_write: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl Drop for RunningTransferAgent {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl RunningTransferAgent {
    async fn start(signer: &SoftwareP256Signer) -> Self {
        let host_key = PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519).unwrap();
        let blob = host_key.public_key().to_bytes().unwrap();
        let fingerprint = format!(
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&blob))
        );
        let allowed_key = PublicKey::from_openssh(&signer.public_key_openssh()).unwrap();
        let state = Arc::new(Mutex::new(TransferServerState {
            root_hash: "a".repeat(64),
            ..Default::default()
        }));
        let allow_write = Arc::new(AtomicBool::new(true));
        let mut agent = FakeTransferAgent {
            allowed_key,
            state: state.clone(),
            channels: Arc::new(Mutex::new(HashMap::new())),
            allow_write: allow_write.clone(),
        };
        let config = Arc::new(server::Config {
            keys: vec![host_key],
            auth_rejection_time: Duration::from_millis(1),
            auth_rejection_time_initial: Some(Duration::ZERO),
            inactivity_timeout: Some(Duration::from_secs(30)),
            ..Default::default()
        });
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let _ = agent.run_on_socket(config, &listener).await;
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        RunningTransferAgent {
            port,
            fingerprint,
            state,
            allow_write,
            task,
        }
    }
}

// ---------------------------------------------------------------------------------------
// Framing tests
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn framing_header_contract_and_validation() {
    let hdr = encode_header(FRAME_REQUEST, 128).unwrap();
    assert_eq!(&hdr[0..4], &128u32.to_be_bytes());
    assert_eq!(hdr[4], 1);
    assert_eq!(hdr[5], FRAME_REQUEST);
    assert_eq!(&hdr[6..8], &[0, 0]);
    assert_eq!(decode_header(&hdr).unwrap(), (FRAME_REQUEST, 128));

    assert!(encode_header(FRAME_REQUEST, MAX_CONTROL_PAYLOAD + 1).is_err());
    assert!(encode_header(FRAME_DATA, MAX_DATA_PAYLOAD + 1).is_err());
    assert!(encode_header(99, 0).is_err());

    let mut bad_ver = hdr;
    bad_ver[4] = 2;
    assert_eq!(decode_header(&bad_ver).unwrap_err().code(), "TRANSFER_PROTOCOL_ERROR");

    let mut bad_res = hdr;
    bad_res[7] = 1;
    assert_eq!(decode_header(&bad_res).unwrap_err().code(), "TRANSFER_PROTOCOL_ERROR");

    let (mut a, mut b) = tokio::io::duplex(256 * 1024);
    write_frame(&mut a, FRAME_DATA, &[]).await.unwrap();
    let (ft, payload) = read_frame(&mut b).await.unwrap();
    assert_eq!(ft, FRAME_DATA);
    assert!(payload.is_empty());

    // Host error message must never leak into CommandError.message or details.
    let err = TransferError::from_host_code("grant_denied").to_command_error();
    assert_eq!(err.code, "GRANT_DENIED");
    let weird = TransferError::from_host_code("bad/code:secret").to_command_error();
    assert_eq!(weird.code, "TRANSFER_ERROR");
    assert_eq!(weird.details.unwrap()["reason"], "host_error");
}

// ---------------------------------------------------------------------------------------
// End-to-end SSH transfer tests: download, resume, 0-byte, errors, no-replace, upload
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn transfer_download_resume_integrity_and_no_replace_over_ssh() {
    let dir = tempfile::tempdir().unwrap();
    let local_root = dir.path().join("local");
    std::fs::create_dir_all(&local_root).unwrap();
    let store = JournalStore::open(dir.path().join("transfers-v1")).unwrap();
    let key = JournalKey::from_bytes([0x33; 32]);
    let mut registry = RootRegistry::new();
    registry.register("root_local", &local_root).unwrap();

    let signer = Arc::new(SoftwareP256Signer::from_seed(SIGNER_SEED).unwrap());
    let agent = RunningTransferAgent::start(&signer).await;

    let payload: Vec<u8> = (0..(CHUNK_SIZE * 2 + 12345))
        .map(|i| ((i * 31 + 7) & 0xff) as u8)
        .collect();
    let expected_sha = sha256_hex(&payload);
    let root_hash = "a".repeat(64);
    agent.state.lock().unwrap().files.insert(
        "Docs/big.bin".into(),
        RemoteFile {
            data: payload.clone(),
            mtime_ns: 1_767_225_600_123_456_789,
        },
    );
    agent.state.lock().unwrap().files.insert(
        "empty.txt".into(),
        RemoteFile {
            data: Vec::new(),
            mtime_ns: 1_767_225_600_000_000_000,
        },
    );

    let mut cfg = SshClientConfig::new("127.0.0.1", DEVICE_ID, &agent.fingerprint);
    cfg.port = agent.port;
    let mut ssh = connect_with_signer(&cfg, signer.clone()).await.unwrap();

    // 1. Fresh multi-chunk download.
    let ch = ssh.open_ownmesh_transfer().await.unwrap();
    let mut client = TransferClient::new(ch.into_stream());
    let req = DownloadRequest {
        peer_id: TARGET_ID,
        account: "alice",
        host_key_fingerprint: &agent.fingerprint,
        local_root_id: "root_local",
        local_rel_path: "downloaded.bin",
        remote_root_id: "remote_r1",
        remote_rel_path: "Docs/big.bin",
        expected_root_hash: Some(&root_hash),
        expected_sha256: None,
        resume_journal_id: None,
    };
    let limiter = TokenBucketLimiter::new(RateLimitPreset::Unlimited);
    let mut progress_count = 0usize;
    let out = download_file(
        &mut client,
        &store,
        &key,
        &registry,
        &req,
        &limiter,
        || Ok(()),
        || LoopSignal::Continue,
        |_| progress_count += 1,
        now_unix,
    )
    .await
    .unwrap();
    assert_eq!(out.bytes, payload.len() as i64);
    assert_eq!(out.sha256, expected_sha);
    assert_eq!(out.resumed_from, 0);
    assert!(progress_count >= 2);
    assert_eq!(std::fs::read(local_root.join("downloaded.bin")).unwrap(), payload);
    assert!(store.scan().unwrap().0.is_empty(), "journal deleted on completion");
    assert!(agent.state.lock().unwrap().download_closes.load(Ordering::SeqCst) >= 1);

    // 2. Existing destination MUST never be overwritten.
    let err = download_file(
        &mut client,
        &store,
        &key,
        &registry,
        &req,
        &limiter,
        || Ok(()),
        || LoopSignal::Continue,
        |_| {},
        now_unix,
    )
    .await
    .unwrap_err();
    assert_eq!(err, TransferError::DestinationExists);

    // 3. Direct rename_no_replace check.
    let src_nr = local_root.join("nr_src");
    std::fs::write(&src_nr, b"new").unwrap();
    let dst_nr = local_root.join("downloaded.bin");
    assert_eq!(rename_no_replace(&src_nr, &dst_nr), Err(TransferError::DestinationExists));
    assert_eq!(std::fs::read(&dst_nr).unwrap(), payload);

    // 4. 0-byte EOF download (server still emits 0-byte FrameData!).
    let empty_req = DownloadRequest {
        local_rel_path: "empty.txt",
        remote_rel_path: "empty.txt",
        ..req.clone()
    };
    let empty_out = download_file(
        &mut client,
        &store,
        &key,
        &registry,
        &empty_req,
        &limiter,
        || Ok(()),
        || LoopSignal::Continue,
        |_| {},
        now_unix,
    )
    .await
    .unwrap();
    assert_eq!(empty_out.bytes, 0);
    assert_eq!(empty_out.sha256, sha256_hex(b""));
    assert_eq!(std::fs::read(local_root.join("empty.txt")).unwrap(), b"");

    // 5. Error on download_read returns FrameResponse ONLY (no FrameData hang/desync).
    agent.state.lock().unwrap().error_on_download_offset = Some(0);
    let err_req = DownloadRequest {
        local_rel_path: "err.bin",
        remote_rel_path: "Docs/big.bin",
        ..req.clone()
    };
    let err = download_file(
        &mut client,
        &store,
        &key,
        &registry,
        &err_req,
        &limiter,
        || Ok(()),
        || LoopSignal::Continue,
        |_| {},
        now_unix,
    )
    .await
    .unwrap_err();
    assert_eq!(err, TransferError::OffsetMismatch);

    // 6. Corrupt chunk fails SHA-256 verification and cleans up staging file + journal.
    agent.state.lock().unwrap().corrupt_next_download = true;
    let corrupt_req = DownloadRequest {
        local_rel_path: "corrupt.bin",
        remote_rel_path: "Docs/big.bin",
        ..req.clone()
    };
    let err = download_file(
        &mut client,
        &store,
        &key,
        &registry,
        &corrupt_req,
        &limiter,
        || Ok(()),
        || LoopSignal::Continue,
        |_| {},
        now_unix,
    )
    .await
    .unwrap_err();
    assert_eq!(err, TransferError::DigestMismatch);
    assert!(!local_root.join("corrupt.bin").exists());
    let leftovers: Vec<_> = std::fs::read_dir(&local_root)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with(".ownmesh-dl-"))
        .collect();
    assert!(leftovers.is_empty(), "corrupt temp must be deleted");

    // 7. Pause after first chunk -> verify Download journal schema (no transfer_id,
    // has local_temp_name, no plaintext path on disk) -> Resume verifying prefix + tail!
    let dl_calls = AtomicUsize::new(0);
    let pause_req = DownloadRequest {
        local_rel_path: "resumed.bin",
        remote_rel_path: "Docs/big.bin",
        ..req.clone()
    };
    let err = download_file(
        &mut client,
        &store,
        &key,
        &registry,
        &pause_req,
        &limiter,
        || Ok(()),
        || {
            if dl_calls.fetch_add(1, Ordering::SeqCst) >= 2 {
                LoopSignal::Pause
            } else {
                LoopSignal::Continue
            }
        },
        |_| {},
        now_unix,
    )
    .await
    .unwrap_err();
    assert_eq!(err, TransferError::Paused);
    let (valid, corrupt_j) = store.scan().unwrap();
    assert!(corrupt_j.is_empty());
    assert_eq!(valid.len(), 1);
    let j = &valid[0];
    assert_eq!(j.direction, Direction::Download);
    assert!(j.transfer_id.is_none());
    let temp_name = j.local_temp_name.clone().unwrap();
    assert!(temp_name.starts_with(".ownmesh-dl-"));
    assert_eq!(j.bytes_committed, CHUNK_SIZE as i64);
    let raw_json = std::fs::read_to_string(store.path_for(&j.journal_id).unwrap()).unwrap();
    assert!(!raw_json.contains("resumed.bin"));
    assert!(!raw_json.contains("big.bin"));
    assert!(!raw_json.contains("Docs"));
    assert!(!raw_json.contains("transfer_id"));

    // Verify tampered prefix triggers RestartRequired without appending.
    let mut bad_store_rec = j.clone();
    let bad_path = local_root.join(&temp_name);
    let orig_prefix = std::fs::read(&bad_path).unwrap();
    let mut flipped = orig_prefix.clone();
    flipped[0] ^= 0x01;
    std::fs::write(&bad_path, &flipped).unwrap();
    // Copy journal to a temp store so we keep the original valid one for the real resume test.
    let tamper_store = JournalStore::open(dir.path().join("tamper-v1")).unwrap();
    tamper_store.save(&bad_store_rec).unwrap();
    let tamper_req = DownloadRequest {
        resume_journal_id: Some(&j.journal_id),
        ..pause_req.clone()
    };
    let tamper_err = download_file(
        &mut client,
        &tamper_store,
        &key,
        &registry,
        &tamper_req,
        &limiter,
        || Ok(()),
        || LoopSignal::Continue,
        |_| {},
        now_unix,
    )
    .await
    .unwrap_err();
    assert_eq!(tamper_err, TransferError::RestartRequired("prefix_digest_mismatch"));

    // Restore valid prefix and verify missing root -> NeedsReselect.
    std::fs::write(&bad_path, &orig_prefix).unwrap();
    let empty_registry = RootRegistry::new();
    let reselect_err = download_file(
        &mut client,
        &store,
        &key,
        &empty_registry,
        &tamper_req,
        &limiter,
        || Ok(()),
        || LoopSignal::Continue,
        |_| {},
        now_unix,
    )
    .await
    .unwrap_err();
    assert_eq!(reselect_err, TransferError::NeedsReselect("missing_local_root"));

    // Now actually resume with valid registry & valid prefix (eof.sha256 is omitted by server
    // when resuming from offset > 0, so client verifies prefix+tail against begin.sha256!).
    bad_store_rec.state = JournalState::Active;
    store.save(&bad_store_rec).unwrap();
    let resumed_out = download_file(
        &mut client,
        &store,
        &key,
        &registry,
        &tamper_req,
        &limiter,
        || Ok(()),
        || LoopSignal::Continue,
        |_| {},
        now_unix,
    )
    .await
    .unwrap();
    assert_eq!(resumed_out.resumed_from, CHUNK_SIZE as i64);
    assert_eq!(resumed_out.sha256, expected_sha);
    assert_eq!(std::fs::read(local_root.join("resumed.bin")).unwrap(), payload);

    // 8. Cancel removes staging file and journal.
    let cancel_req = DownloadRequest {
        local_rel_path: "cancelled.bin",
        remote_rel_path: "Docs/big.bin",
        ..req
    };
    let cancel_err = download_file(
        &mut client,
        &store,
        &key,
        &registry,
        &cancel_req,
        &limiter,
        || Ok(()),
        || LoopSignal::Cancel,
        |_| {},
        now_unix,
    )
    .await
    .unwrap_err();
    assert_eq!(cancel_err, TransferError::Cancelled);
    assert!(!local_root.join("cancelled.bin").exists());
    assert!(store.scan().unwrap().0.is_empty());

    // 9. Upload: fresh multi-chunk, pause + resume, journal schema, abort, read-only deny.
    let src_data: Vec<u8> = (0..(CHUNK_SIZE * 2 + 512)).map(|i| (i % 251) as u8).collect();
    let src_path = local_root.join("upload.bin");
    std::fs::write(&src_path, &src_data).unwrap();
    let up_req = UploadRequest {
        peer_id: TARGET_ID,
        account: "alice",
        host_key_fingerprint: &agent.fingerprint,
        local_root_id: "root_local",
        local_rel_path: "upload.bin",
        remote_root_id: "remote_r1",
        remote_rel_path: "Inbox/upload.bin",
        resume_journal_id: None,
    };
    let up_calls = AtomicUsize::new(0);
    let pause_up = upload_file(
        &mut client,
        &store,
        &key,
        &registry,
        &up_req,
        &limiter,
        || Ok(()),
        || {
            if up_calls.fetch_add(1, Ordering::SeqCst) >= 2 {
                LoopSignal::Pause
            } else {
                LoopSignal::Continue
            }
        },
        |_| {},
        now_unix,
    )
    .await
    .unwrap_err();
    assert_eq!(pause_up, TransferError::Paused);
    let (up_journals, _) = store.scan().unwrap();
    assert_eq!(up_journals.len(), 1);
    let uj = &up_journals[0];
    assert_eq!(uj.direction, Direction::Upload);
    assert!(uj.transfer_id.is_some());
    assert!(uj.local_temp_name.is_none());

    let resume_up = UploadRequest {
        resume_journal_id: Some(&uj.journal_id),
        ..up_req.clone()
    };
    let up_out = upload_file(
        &mut client,
        &store,
        &key,
        &registry,
        &resume_up,
        &limiter,
        || Ok(()),
        || LoopSignal::Continue,
        |_| {},
        now_unix,
    )
    .await
    .unwrap();
    assert_eq!(up_out.bytes, src_data.len() as i64);
    assert_eq!(up_out.sha256, sha256_hex(&src_data));
    assert_eq!(
        agent.state.lock().unwrap().files.get("Inbox/upload.bin").unwrap().data,
        src_data
    );
    assert_eq!(
        file_mtime_ns(&src_path),
        agent.state.lock().unwrap().files.get("Inbox/upload.bin").unwrap().mtime_ns
    );
    let status = client.upload_status(&up_out.host_transfer_id).await.unwrap();
    assert_eq!(status.state, "committed");

    // Read-only grant denies upload & fileop.
    assert_eq!(require_write_access(&FileAccess::Read), Err(TransferError::GrantDenied));
    assert_eq!(require_write_access(&FileAccess::Deny), Err(TransferError::GrantDenied));
    assert!(require_write_access(&FileAccess::Write).is_ok());

    agent.allow_write.store(false, Ordering::SeqCst);
    let deny_err = upload_file(
        &mut client,
        &store,
        &key,
        &registry,
        &UploadRequest {
            remote_rel_path: "Inbox/denied.bin",
            ..up_req
        },
        &limiter,
        || Ok(()),
        || LoopSignal::Continue,
        |_| {},
        now_unix,
    )
    .await
    .unwrap_err();
    assert_eq!(deny_err, TransferError::GrantDenied);

    let _ = ssh.disconnect().await;
    let _ = CHECKPOINT_INTERVAL_BYTES;
    let _: fn(&JournalRecord) = |_| {};
}

// ---------------------------------------------------------------------------------------
// ownmesh-fileop-v1 typed client over real russh fixed exec channel
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn fileop_v1_round_trips_and_validates_paths() {
    let signer = Arc::new(SoftwareP256Signer::from_seed(SIGNER_SEED).unwrap());
    let agent = RunningTransferAgent::start(&signer).await;
    agent.state.lock().unwrap().files.insert(
        "notes.txt".into(),
        RemoteFile {
            data: b"hello fileop".to_vec(),
            mtime_ns: 123,
        },
    );

    let mut cfg = SshClientConfig::new("127.0.0.1", DEVICE_ID, &agent.fingerprint);
    cfg.port = agent.port;
    let mut ssh = connect_with_signer(&cfg, signer).await.unwrap();

    // Client-side path & action validation.
    for bad in ["../escape", ".hidden", "CON.txt", "a\\b", "a/b ", ""] {
        assert!(validate_relative_file_path(bad).is_err(), "expected reject for {bad:?}");
    }
    assert!(FileOpRequest::from_action_payload("mkdir", Some(&json!({ "path": "../x" }))).is_err());
    assert!(FileOpRequest::from_action_payload("shell", Some(&json!({ "cmd": "ls" }))).is_err());

    async fn run_fileop(
        ssh: &mut ownmesh_ssh::client::SshConnection,
        req: FileOpRequest,
    ) -> Result<FileOpResult, TransferError> {
        let ch = ssh.exec_fixed(FixedExec::FileOp).await.unwrap();
        execute_fileop(ch.into_stream(), &req).await
    }

    assert_eq!(
        run_fileop(&mut ssh, FileOpRequest::Mkdir { path: "Docs/2026".into() }).await.unwrap(),
        FileOpResult::Mkdir { path: "Docs/2026".into() }
    );
    assert_eq!(
        run_fileop(&mut ssh, FileOpRequest::Copy { src: "notes.txt".into(), dst: "notes-copy.txt".into() }).await.unwrap(),
        FileOpResult::Copy {
            src: "notes.txt".into(),
            dst: "notes-copy.txt".into(),
            bytes: 12,
            sha256: sha256_hex(b"hello fileop"),
        }
    );
    assert_eq!(
        run_fileop(&mut ssh, FileOpRequest::Rename { src: "notes-copy.txt".into(), dst: "renamed.txt".into() }).await.unwrap(),
        FileOpResult::Rename { src: "notes-copy.txt".into(), dst: "renamed.txt".into() }
    );
    let FileOpResult::Trash { trash_id, original_path } =
        run_fileop(&mut ssh, FileOpRequest::Trash { path: "renamed.txt".into() }).await.unwrap()
    else {
        panic!("expected trash result");
    };
    assert_eq!(original_path, "renamed.txt");
    let FileOpResult::ListTrash { entries } =
        run_fileop(&mut ssh, FileOpRequest::ListTrash { dir: String::new() }).await.unwrap()
    else {
        panic!("expected list_trash result");
    };
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].original_name, "renamed.txt");
    assert_eq!(
        run_fileop(&mut ssh, FileOpRequest::Restore { trash_id }).await.unwrap().to_owned(),
        run_restore_check(&entries[0].trash_id)
    );
    assert_eq!(
        run_fileop(&mut ssh, FileOpRequest::Delete { path: "renamed.txt".into() }).await.unwrap(),
        FileOpResult::Delete { path: "renamed.txt".into() }
    );
    let err = run_fileop(&mut ssh, FileOpRequest::Delete { path: "missing.txt".into() }).await.unwrap_err();
    assert_eq!(err, TransferError::NotFound);

    let _ = ssh.disconnect().await;
}

fn run_restore_check(trash_id: &str) -> FileOpResult {
    FileOpResult::Restore {
        trash_id: trash_id.to_string(),
        path: "renamed.txt".to_string(),
    }
}

// ---------------------------------------------------------------------------------------
// Queue, concurrency, rate limiter, throttle
// ---------------------------------------------------------------------------------------

#[test]
fn queue_bounds_concurrency_rate_limits_and_throttle() {
    let mut q = TransferQueue::new();
    for i in 0..MAX_QUEUE_DEPTH {
        let dir = if i % 2 == 0 {
            TransferDirection::Download
        } else {
            TransferDirection::Upload
        };
        q.enqueue(
            format!("t_{i}"),
            dir,
            format!("file_{i}.bin"),
            TARGET_ID.into(),
            "root_1".into(),
            1024,
            RateLimitPreset::Unlimited,
            None,
            100,
        )
        .unwrap();
    }
    assert_eq!(q.non_terminal_count(), MAX_QUEUE_DEPTH);
    let overflow = q.enqueue(
        "t_overflow".into(),
        TransferDirection::Download,
        "x.bin".into(),
        TARGET_ID.into(),
        "root_1".into(),
        10,
        RateLimitPreset::Unlimited,
        None,
        100,
    );
    assert_eq!(overflow.unwrap_err(), TransferError::QueueFull);

    // At most 1 active download + 1 active upload concurrently.
    let first = q.next_dispatchable(101).unwrap();
    assert_eq!(first.transfer_id, "t_0");
    assert_eq!(first.direction, TransferDirection::Download);
    let second = q.next_dispatchable(101).unwrap();
    assert_eq!(second.transfer_id, "t_1");
    assert_eq!(second.direction, TransferDirection::Upload);
    assert!(q.next_dispatchable(101).is_none());

    // Pause/resume/cancel/retry lifecycle.
    assert_eq!(q.control("t_0", ControlAction::Pause, 102).unwrap().state, TransferState::Paused);
    assert_eq!(q.next_dispatchable(102).unwrap().transfer_id, "t_2");
    assert_eq!(q.control("t_0", ControlAction::Resume, 103).unwrap().state, TransferState::Queued);
    assert_eq!(q.control("t_2", ControlAction::Cancel, 103).unwrap().state, TransferState::Cancelled);
    q.set_error("t_1", TransferState::Failed, &TransferError::TransportLost, 104);
    assert_eq!(q.control("t_1", ControlAction::Retry, 105).unwrap().state, TransferState::Queued);

    // Dynamic rate-limit presets.
    assert_eq!(RateLimitPreset::Unlimited.bytes_per_second(), None);
    assert_eq!(RateLimitPreset::Kbps256.bytes_per_second(), Some(256 * 1024));
    assert_eq!(RateLimitPreset::Mbps1.bytes_per_second(), Some(1024 * 1024));
    assert_eq!(RateLimitPreset::Mbps4.bytes_per_second(), Some(4 * 1024 * 1024));
    assert_eq!(RateLimitPreset::Mbps10.bytes_per_second(), Some(10 * 1024 * 1024));
    assert!(RateLimitPreset::parse("99g").is_err());

    let t0 = Instant::now();
    let limiter = TokenBucketLimiter::new_at(RateLimitPreset::Kbps256, t0);
    // Initial capacity = 256 KiB = 4 * 64 KiB chunks.
    for _ in 0..4 {
        assert_eq!(limiter.acquire_delay_at(CHUNK_SIZE, t0), Duration::ZERO);
    }
    let wait = limiter.acquire_delay_at(CHUNK_SIZE, t0);
    assert!((wait.as_millis() as i64 - 250).abs() <= 5, "wait={wait:?}");
    assert_eq!(limiter.acquire_delay_at(CHUNK_SIZE, t0 + Duration::from_millis(250)), Duration::ZERO);
    limiter.set_preset_at(RateLimitPreset::Unlimited, t0 + Duration::from_millis(250));
    assert_eq!(limiter.acquire_delay_at(CHUNK_SIZE, t0 + Duration::from_millis(250)), Duration::ZERO);

    // Progress throttle: <= 8 snapshots/s.
    let mut throttle = ProgressThrottle::new(MIN_PROGRESS_INTERVAL);
    assert!(throttle.should_emit(t0, false));
    assert!(!throttle.should_emit(t0 + Duration::from_millis(50), false));
    assert!(!throttle.should_emit(t0 + Duration::from_millis(124), false));
    assert!(throttle.should_emit(t0 + Duration::from_millis(125), false));
    assert!(throttle.should_emit(t0 + Duration::from_millis(126), true));

    // EnqueueRequest validation.
    let ctrl = TransferController::new();
    let enq = EnqueueRequest {
        session_id: "files_abc".into(),
        direction: TransferDirection::Download,
        local_root_id: "root_1".into(),
        local_rel_path: "sub/doc.pdf".into(),
        remote_rel_path: "Docs/doc.pdf".into(),
        rate_limit: Some(RateLimitPreset::Mbps1),
        expected_sha256: None,
        journal_id: None,
    };
    let (item, _) = ctrl.enqueue(&enq, TARGET_ID, 4096, 200).unwrap();
    assert_eq!(item.display_name, "doc.pdf");
    assert_eq!(item.rate_limit, "1m");
    assert_eq!(ctrl.set_rate_limit(&item.transfer_id, "4m", 201).unwrap().rate_limit, "4m");
}

#[tokio::test]
async fn upload_cancel_respects_the_commit_boundary_and_a_lost_receipt() {
    let ctrl = TransferController::new();
    let request = EnqueueRequest {
        session_id: "files_abc".into(),
        direction: TransferDirection::Upload,
        local_root_id: "root_1".into(),
        local_rel_path: "doc.pdf".into(),
        remote_rel_path: "doc.pdf".into(),
        rate_limit: None,
        expected_sha256: None,
        journal_id: None,
    };
    let start = || {
        ctrl.enqueue(&request, TARGET_ID, 4096, 1).unwrap();
        ctrl.next_dispatchable(2).unwrap().transfer_id
    };
    let verify = |id: &str| ctrl.update_progress(id, 4096, 4096, Some(TransferState::Verifying), None, 3);
    let early = start();
    ctrl.control(&early, "cancel", 3).unwrap();
    assert!(verify(&early).is_none());
    assert_eq!(ctrl.get(&early).unwrap().state, TransferState::Cancelled);
    let late = start();
    verify(&late).unwrap();
    assert!(ctrl.control(&late, "cancel", 4).is_err());
    assert_eq!(ctrl.mark_completed(&late, 4096, 5).unwrap().state, TransferState::Completed);

    let lost = start();
    verify(&lost).unwrap();
    let (client, mut host) = tokio::io::duplex(4096);
    let mut client = TransferClient::new(client);
    let server = async move {
        let (kind, frame) = read_frame(&mut host).await.unwrap();
        assert_eq!(kind, FRAME_REQUEST);
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&frame).unwrap()["op"], "commit");
        // No acknowledgement after the peer consumed the entire frame.
    };
    let (result, _) = tokio::join!(client.upload_commit("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), server);
    let err = result.unwrap_err();
    assert_eq!(err, TransferError::UploadUnconfirmed);
    ctrl.mark_error(&lost, TransferState::Failed, &err, 6).unwrap();
    for action in ["cancel", "retry"] {
        assert!(ctrl.control(&lost, action, 7).is_err());
    }
}

// ---------------------------------------------------------------------------------------
// core/files.rs read_only reflects target.grant.files != FileAccess::Write
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn files_connect_enforces_read_only_and_resumes_interrupted_writes_after_reconnect() {
    let signer = SoftwareP256Signer::from_seed(SIGNER_SEED).unwrap();
    let agent = RunningTransferAgent::start(&signer).await;

    for (grant_files, expected_read_only) in [("read", true), ("write", false)] {
        let dir = tempfile::tempdir().unwrap();
        let admin = TestServer::start(|_| TestResponse::empty(404)).await;
        let portal = TestServer::start(|_| TestResponse::empty(404)).await;
        let internal = TestServer::start(|_| TestResponse::empty(404)).await;
        let bundle = build_bundle(
            &admin.origin,
            &portal.origin,
            &internal.origin,
            DEVICE_ID,
            DEVICE_NAME,
            "target",
        );
        let harness = TestHarness::new(
            dir.path().to_path_buf(),
            now_s(),
            SIGNER_SEED,
            TEST_PASSPHRASE,
            true,
            Some(agent.port),
        );
        harness.core.bundle_apply_trust(&bundle, true, None, false).await.unwrap();
        let mut spec = InventorySpec::base(&agent.fingerprint);
        spec.grant_files = grant_files.to_string();
        if expected_read_only {
            spec.expires = now_s() + 2;
        }
        harness.core.inventory_verify(&spec.envelope()).await.unwrap();

        let conn = harness.core.files_connect(TARGET_ID).await.unwrap();
        assert_eq!(conn.read_only, expected_read_only, "grant={grant_files}");
        let root = harness.core.files_register_root(dir.path().to_str().unwrap()).unwrap();
        let upload = EnqueueRequest {
            session_id: conn.session_id.clone(),
            direction: TransferDirection::Upload,
            local_root_id: root.root_id,
            local_rel_path: "local.bin".into(),
            remote_rel_path: "Inbox/remote.bin".into(),
            rate_limit: None,
            expected_sha256: None,
            journal_id: None,
        };
        if expected_read_only {
            spec.sequence += 1;
            spec.issued_at = now_s();
            spec.expires = now_s() + 60;
            harness.core.inventory_verify(&spec.envelope()).await.unwrap();
            harness.clock.advance(2);
            tokio::time::sleep(Duration::from_millis(2200)).await;
            let denied = harness.core.files_enqueue(upload, |_| {}).await.unwrap_err();
            assert_eq!(denied.code, "GRANT_DENIED");
            assert!(harness.vault.get(VAULT_KEY_JOURNAL_AEAD).unwrap().is_none());
        } else {
            exercise_interrupted_upload(&harness, &agent, dir.path(), upload).await;
            continue;
        }
        harness.core.files_disconnect(&conn.session_id).unwrap();
    }
}

async fn exercise_interrupted_upload(
    harness: &TestHarness,
    agent: &RunningTransferAgent,
    dir: &std::path::Path,
    request: EnqueueRequest,
) {
    let core = &harness.core;
    let data = vec![0x5a; CHUNK_SIZE * 2 + 17];
    std::fs::write(dir.join("local.bin"), &data).unwrap();
    agent.state.lock().unwrap().fail_after_writes = Some(2);
    let (tx, mut events) = tokio::sync::mpsc::unbounded_channel();
    let terminal = move |item: transfer::TransferItemView| {
        if item.state.is_terminal() || item.state == TransferState::NeedsReselect {
            tx.send(item).unwrap();
        }
    };
    let wait = Duration::from_secs(15);
    assert!(harness.vault.get(VAULT_KEY_JOURNAL_AEAD).unwrap().is_none());
    core.files_enqueue(request.clone(), terminal.clone()).await.unwrap();
    let stopped = tokio::time::timeout(wait, events.recv()).await.unwrap().unwrap();
    assert_eq!(stopped.state, TransferState::Failed);
    let journal = core.journal_scan().unwrap().journals.pop().unwrap();
    assert_eq!(journal.bytes_committed, CHUNK_SIZE as i64);
    assert_eq!(journal.local_root_id, request.local_root_id);
    let key = harness.vault.get(VAULT_KEY_JOURNAL_AEAD).unwrap().unwrap();
    harness.vault.delete(VAULT_KEY_JOURNAL_AEAD).unwrap();
    let err = core.files_enqueue(request.clone(), |_| {}).await.unwrap_err();
    assert_eq!(err.code, "JOURNAL_KEY_MISSING");
    assert!(harness.vault.get(VAULT_KEY_JOURNAL_AEAD).unwrap().is_none());
    harness.vault.set(VAULT_KEY_JOURNAL_AEAD, key.as_str()).unwrap();

    core.files_disconnect(&request.session_id).unwrap();
    agent.state.lock().unwrap().fail_after_writes = None;
    let next = core.files_connect(TARGET_ID).await.unwrap();
    assert_ne!(next.session_id, request.session_id);
    core.files_remove_root(&request.local_root_id).unwrap();
    assert_eq!(core.journal_scan().unwrap().journals[0].state, "needs_reselect");
    core.files_reselect_root(&request.local_root_id, dir.to_str().unwrap()).unwrap();
    core.files_resume_journal(
        &next.session_id, &journal.journal_id, RateLimitPreset::Unlimited, terminal.clone(),
    ).await.unwrap();
    let resumed = tokio::time::timeout(wait, events.recv()).await.unwrap().unwrap();
    assert_eq!(resumed.state, TransferState::Completed, "{:?}", resumed.error_code);
    assert_eq!(agent.state.lock().unwrap().uploads.len(), 1);
    assert!(core.journal_scan().unwrap().journals.is_empty());

    core.files_enqueue(EnqueueRequest {
        direction: TransferDirection::Download,
        session_id: next.session_id.clone(),
        local_rel_path: "readback.bin".into(),
        ..request
    }, terminal).await.unwrap();
    let downloaded = tokio::time::timeout(wait, events.recv()).await.unwrap().unwrap();
    assert_eq!(downloaded.state, TransferState::Completed, "{:?}", downloaded.error_code);
    assert!(std::fs::read(dir.join("readback.bin")).unwrap() == data);
    assert!(core.journal_scan().unwrap().journals.is_empty());
    core.files_disconnect(&next.session_id).unwrap();
}
