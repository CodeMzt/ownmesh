//! Framed binary RPC client for `ownmesh-transfer` v1.
//!
//! Wire format mirrors `services/host-agent/internal/transfer/{framing,server,download}.go`:
//! * 8-byte header: `[u32be length][u8 version=1][u8 type][u16be reserved=0]`
//! * `FRAME_REQUEST = 1` (max 16 KiB), `FRAME_RESPONSE = 2` (max 16 KiB),
//!   `FRAME_DATA = 3` (max 64 KiB), `CHUNK_SIZE = 65536`.
//! * Request ids start at `1` per channel and increment strictly by `1`.
//! * `write` sends `FrameRequest` immediately followed by one `FrameData` of exact
//!   `params.length` bytes, then receives one `FrameResponse`.
//! * `download_read` sends `FrameRequest` and receives `FrameResponse` FIRST; on success
//!   it immediately receives one `FrameData` of `result.length` bytes (including a 0-byte
//!   `FrameData` on 0-byte EOF). On error it receives only `FrameResponse`.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::CommandError;

pub const HEADER_BYTES: usize = 8;
pub const PROTOCOL_VERSION: u8 = 1;

pub const FRAME_REQUEST: u8 = 1;
pub const FRAME_RESPONSE: u8 = 2;
pub const FRAME_DATA: u8 = 3;

pub const MAX_CONTROL_PAYLOAD: usize = 16_384;
pub const MAX_DATA_PAYLOAD: usize = 65_536;
pub const CHUNK_SIZE: usize = 65_536;

/// Stable, non-sensitive error taxonomy shared by framing, transfer engine, queue, and fileop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferError {
    Host { reason: &'static str, code: String },
    Protocol(&'static str),
    TransportLost,
    UploadUnconfirmed,
    InvalidInput(&'static str),
    PathRejected,
    TooLarge(&'static str),
    DestinationExists,
    SourceChanged,
    DigestMismatch,
    OffsetMismatch,
    NoSpace,
    TransferExpired,
    GrantDenied,
    NotFound,
    ReplayRejected,
    InvalidState,
    NeedsReselect(&'static str),
    RestartRequired(&'static str),
    QueueFull,
    Io(&'static str),
    Cancelled,
    Paused,
}

impl TransferError {
    pub fn from_host_code(raw: &str) -> Self {
        let code = sanitize_host_code(raw);
        match code.as_str() {
            "unauthorized_binding" | "permission_denied" | "grant_denied"
            | "transfer_forbidden" => TransferError::GrantDenied,
            "transfer_expired" | "expired" => TransferError::TransferExpired,
            "path_invalid" | "symlink_rejected" | "not_regular" => TransferError::PathRejected,
            "not_found" | "transfer_not_found" => TransferError::NotFound,
            "destination_exists" => TransferError::DestinationExists,
            "source_changed" => TransferError::SourceChanged,
            "digest_mismatch" => TransferError::DigestMismatch,
            "offset_mismatch" => TransferError::OffsetMismatch,
            "no_space" => TransferError::NoSpace,
            "replay_rejected" => TransferError::ReplayRejected,
            "invalid_state" => TransferError::InvalidState,
            "frame_too_large" | "size_exceeded" => TransferError::TooLarge("transfer_payload"),
            "invalid_params"
            | "invalid_request"
            | "chunk_size_unsupported"
            | "unknown_op"
            | "directory_copy_unsupported" => TransferError::InvalidInput("host_rejected_params"),
            "unsupported_version" | "frame_sequence_error" | "unexpected_frame" => {
                TransferError::Protocol("frame_protocol_error")
            }
            "io_error" => TransferError::Io("host_io_error"),
            _ => TransferError::Host {
                reason: "host_error",
                code,
            },
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            TransferError::Host { .. } => "TRANSFER_ERROR",
            TransferError::Protocol(_) => "TRANSFER_PROTOCOL_ERROR",
            TransferError::TransportLost => "TRANSPORT_LOST",
            TransferError::UploadUnconfirmed => "UPLOAD_UNCONFIRMED",
            TransferError::InvalidInput(_) => "INVALID_INPUT",
            TransferError::PathRejected => "PATH_REJECTED",
            TransferError::TooLarge(_) => "INPUT_TOO_LARGE",
            TransferError::DestinationExists => "DESTINATION_EXISTS",
            TransferError::SourceChanged => "SOURCE_CHANGED",
            TransferError::DigestMismatch => "DIGEST_MISMATCH",
            TransferError::OffsetMismatch => "OFFSET_MISMATCH",
            TransferError::NoSpace => "NO_SPACE",
            TransferError::TransferExpired => "TRANSFER_EXPIRED",
            TransferError::GrantDenied => "GRANT_DENIED",
            TransferError::NotFound => "NOT_FOUND",
            TransferError::ReplayRejected => "REPLAY_REJECTED",
            TransferError::InvalidState => "INVALID_STATE",
            TransferError::NeedsReselect(_) => "JOURNAL_RESELECT_REQUIRED",
            TransferError::RestartRequired(_) => "TRANSFER_RESTART_REQUIRED",
            TransferError::QueueFull => "QUEUE_FULL",
            TransferError::Io(_) => "IO_ERROR",
            TransferError::Cancelled => "TRANSFER_CANCELLED",
            TransferError::Paused => "TRANSFER_PAUSED",
        }
    }

    pub fn reason(&self) -> &str {
        match self {
            TransferError::Host { code, .. } => code.as_str(),
            TransferError::Protocol(r)
            | TransferError::InvalidInput(r)
            | TransferError::TooLarge(r)
            | TransferError::NeedsReselect(r)
            | TransferError::RestartRequired(r)
            | TransferError::Io(r) => r,
            TransferError::TransportLost => "transport_lost",
            TransferError::UploadUnconfirmed => "upload_unconfirmed",
            TransferError::PathRejected => "path_rejected",
            TransferError::DestinationExists => "destination_exists",
            TransferError::SourceChanged => "source_changed",
            TransferError::DigestMismatch => "digest_mismatch",
            TransferError::OffsetMismatch => "offset_mismatch",
            TransferError::NoSpace => "no_space",
            TransferError::TransferExpired => "transfer_expired",
            TransferError::GrantDenied => "grant_denied",
            TransferError::NotFound => "not_found",
            TransferError::ReplayRejected => "replay_rejected",
            TransferError::InvalidState => "invalid_state",
            TransferError::QueueFull => "queue_full",
            TransferError::Cancelled => "cancelled",
            TransferError::Paused => "paused",
        }
    }

    pub fn to_command_error(&self) -> CommandError {
        let retryable = matches!(self, TransferError::TransportLost | TransferError::Io(_));
        let err = match self {
            TransferError::GrantDenied
            | TransferError::TransferExpired
            | TransferError::PathRejected
            | TransferError::NotFound
            | TransferError::InvalidInput(_)
            | TransferError::TooLarge(_)
            | TransferError::TransportLost
            | TransferError::Io(_)
            | TransferError::NeedsReselect(_) => CommandError::coded(self.code(), retryable),
            TransferError::DestinationExists => {
                CommandError::new(self.code(), "The destination already exists.", false)
            }
            TransferError::UploadUnconfirmed => CommandError::new(
                self.code(), "Check the destination before uploading again.", false,
            ),
            TransferError::SourceChanged => {
                CommandError::new(self.code(), "The source file changed during transfer.", false)
            }
            TransferError::DigestMismatch => CommandError::new(
                self.code(),
                "The transferred file failed SHA-256 verification.",
                false,
            ),
            TransferError::OffsetMismatch => {
                CommandError::new(self.code(), "The transfer offset did not match.", false)
            }
            TransferError::NoSpace => {
                CommandError::new(self.code(), "Not enough storage space.", false)
            }
            TransferError::ReplayRejected => {
                CommandError::new(self.code(), "This transfer is already closed.", false)
            }
            TransferError::InvalidState => CommandError::new(
                self.code(),
                "The transfer state does not allow this action.",
                false,
            ),
            TransferError::RestartRequired(_) => CommandError::new(
                self.code(),
                "The transfer must be restarted from the beginning.",
                false,
            ),
            TransferError::QueueFull => {
                CommandError::new(self.code(), "The transfer queue is full.", true)
            }
            TransferError::Cancelled => {
                CommandError::new(self.code(), "The transfer was cancelled.", false)
            }
            TransferError::Paused => {
                CommandError::new(self.code(), "The transfer is paused.", false)
            }
            TransferError::Protocol(_) | TransferError::Host { .. } => {
                CommandError::new(self.code(), "The transfer protocol exchange failed.", false)
            }
        };
        err.with_details(json!({ "reason": self.reason() }))
    }
}

impl std::fmt::Display for TransferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code(), self.reason())
    }
}

impl std::error::Error for TransferError {}

fn sanitize_host_code(raw: &str) -> String {
    if !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        raw.to_string()
    } else {
        "host_error".to_string()
    }
}

pub fn is_transfer_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn max_payload_for(frame_type: u8) -> Result<usize, TransferError> {
    match frame_type {
        FRAME_REQUEST | FRAME_RESPONSE => Ok(MAX_CONTROL_PAYLOAD),
        FRAME_DATA => Ok(MAX_DATA_PAYLOAD),
        _ => Err(TransferError::Protocol("unknown_frame_type")),
    }
}

pub fn encode_header(frame_type: u8, payload_len: usize) -> Result<[u8; HEADER_BYTES], TransferError> {
    let limit = max_payload_for(frame_type)?;
    if payload_len > limit {
        return Err(TransferError::TooLarge("frame_payload"));
    }
    let mut hdr = [0u8; HEADER_BYTES];
    hdr[0..4].copy_from_slice(&(payload_len as u32).to_be_bytes());
    hdr[4] = PROTOCOL_VERSION;
    hdr[5] = frame_type;
    hdr[6] = 0;
    hdr[7] = 0;
    Ok(hdr)
}

pub fn decode_header(hdr: &[u8; HEADER_BYTES]) -> Result<(u8, usize), TransferError> {
    let length = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    let version = hdr[4];
    let frame_type = hdr[5];
    let reserved = u16::from_be_bytes([hdr[6], hdr[7]]);
    if version != PROTOCOL_VERSION {
        return Err(TransferError::Protocol("unsupported_version"));
    }
    if reserved != 0 {
        return Err(TransferError::Protocol("nonzero_reserved"));
    }
    let limit = max_payload_for(frame_type)?;
    if length > limit {
        return Err(TransferError::Protocol("frame_too_large"));
    }
    Ok((frame_type, length))
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame_type: u8,
    payload: &[u8],
) -> Result<(), TransferError> {
    let hdr = encode_header(frame_type, payload.len())?;
    writer
        .write_all(&hdr)
        .await
        .map_err(|_| TransferError::TransportLost)?;
    if !payload.is_empty() {
        writer
            .write_all(payload)
            .await
            .map_err(|_| TransferError::TransportLost)?;
    }
    writer
        .flush()
        .await
        .map_err(|_| TransferError::TransportLost)?;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(u8, Vec<u8>), TransferError> {
    let mut hdr = [0u8; HEADER_BYTES];
    reader
        .read_exact(&mut hdr)
        .await
        .map_err(|_| TransferError::TransportLost)?;
    let (frame_type, length) = decode_header(&hdr)?;
    let mut payload = vec![0u8; length];
    if length > 0 {
        reader
            .read_exact(&mut payload)
            .await
            .map_err(|_| TransferError::TransportLost)?;
    }
    Ok((frame_type, payload))
}

// ---------------------------------------------------------------------------------------
// Wire envelopes and typed request/response payloads
// ---------------------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct RequestEnvelope<'a, P: Serialize> {
    id: i64,
    op: &'a str,
    params: P,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponseEnvelope {
    id: i64,
    ok: bool,
    #[serde(default)]
    result: Option<JsonValue>,
    #[serde(default)]
    error: Option<ResponseError>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponseError {
    code: String,
    #[serde(default)]
    #[allow(dead_code)]
    message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UploadBeginParams<'a> {
    pub dest_rel_dir: &'a str,
    pub dest_name: &'a str,
    pub size: i64,
    pub source_mtime_ns: i64,
    pub chunk_size: usize,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UploadLimits {
    pub max_data_bytes: i64,
    pub max_path_bytes: i64,
    pub rename_noreplace: bool,
    pub transfer_v1: bool,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UploadBeginResult {
    pub transfer_id: String,
    pub chunk_size: usize,
    pub limits: UploadLimits,
}

#[derive(Debug, Clone, Serialize)]
pub struct UploadResumeParams<'a> {
    pub transfer_id: &'a str,
    pub source_size: i64,
    pub source_mtime_ns: i64,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UploadResumeResult {
    pub transfer_id: String,
    pub bytes_committed: i64,
    pub chunk_size: usize,
    pub prefix_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
struct UploadWriteParams<'a> {
    transfer_id: &'a str,
    offset: i64,
    length: i64,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UploadWriteResult {
    pub transfer_id: String,
    pub bytes_committed: i64,
}

#[derive(Debug, Clone, Serialize)]
struct TransferIdParams<'a> {
    transfer_id: &'a str,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UploadCommitResult {
    pub transfer_id: String,
    pub committed_bytes: i64,
    pub sha256: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TransferStateResult {
    pub transfer_id: String,
    pub state: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UploadStatusResult {
    pub transfer_id: String,
    pub state: String,
    pub bytes_committed: i64,
    pub size: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DownloadBeginParams<'a> {
    pub path: &'a str,
    pub chunk_size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_hash: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_size: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_mtime_ns: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compute_sha256: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<&'a str>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DownloadBeginResult {
    pub transfer_id: String,
    pub size: i64,
    pub chunk_size: usize,
    pub mtime_ns: i64,
    pub root_hash: String,
    pub offset_supported: bool,
    #[serde(default)]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct DownloadReadParams<'a> {
    transfer_id: &'a str,
    offset: i64,
    length: i64,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DownloadReadResult {
    pub transfer_id: String,
    pub offset: i64,
    pub next_offset: i64,
    pub length: i64,
    pub eof: bool,
    #[serde(default)]
    pub sha256: Option<String>,
}

// ---------------------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------------------

pub struct TransferClient<S> {
    stream: S,
    next_id: i64,
}

impl<S: AsyncRead + AsyncWrite + Unpin> TransferClient<S> {
    pub fn new(stream: S) -> Self {
        TransferClient { stream, next_id: 1 }
    }

    pub fn into_inner(self) -> S {
        self.stream
    }

    async fn send_request<P: Serialize>(&mut self, op: &str, params: P) -> Result<i64, TransferError> {
        let id = self.next_id;
        let payload = serde_json::to_vec(&RequestEnvelope { id, op, params })
            .map_err(|_| TransferError::InvalidInput("request_not_serializable"))?;
        if payload.len() > MAX_CONTROL_PAYLOAD {
            return Err(TransferError::TooLarge("control_request"));
        }
        write_frame(&mut self.stream, FRAME_REQUEST, &payload).await?;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or(TransferError::Protocol("request_id_overflow"))?;
        Ok(id)
    }

    async fn read_response(&mut self, expected_id: i64) -> Result<JsonValue, TransferError> {
        let (frame_type, payload) = read_frame(&mut self.stream).await?;
        if frame_type != FRAME_RESPONSE {
            return Err(TransferError::Protocol("expected_response_frame"));
        }
        let env: ResponseEnvelope = serde_json::from_slice(&payload)
            .map_err(|_| TransferError::Protocol("malformed_response"))?;
        if env.id != expected_id {
            return Err(TransferError::Protocol("response_id_mismatch"));
        }
        if env.ok {
            if env.error.is_some() {
                return Err(TransferError::Protocol("unexpected_error_on_ok"));
            }
            let result = env
                .result
                .ok_or(TransferError::Protocol("missing_result"))?;
            if !result.is_object() {
                return Err(TransferError::Protocol("result_not_object"));
            }
            Ok(result)
        } else {
            let err = env
                .error
                .ok_or(TransferError::Protocol("missing_error"))?;
            Err(TransferError::from_host_code(&err.code))
        }
    }

    async fn call<P: Serialize, R: for<'de> Deserialize<'de>>(
        &mut self,
        op: &str,
        params: P,
    ) -> Result<R, TransferError> {
        let id = self.send_request(op, params).await?;
        let result = self.read_response(id).await?;
        serde_json::from_value(result).map_err(|_| TransferError::Protocol("invalid_result_shape"))
    }

    // --- Upload ops (`files=write`) ---

    pub async fn upload_begin(
        &mut self,
        params: &UploadBeginParams<'_>,
    ) -> Result<UploadBeginResult, TransferError> {
        if params.chunk_size != CHUNK_SIZE || params.size < 0 || params.source_mtime_ns < 0 {
            return Err(TransferError::InvalidInput("invalid_upload_begin"));
        }
        let res: UploadBeginResult = self.call("begin", params).await?;
        if !is_transfer_id(&res.transfer_id)
            || res.chunk_size != CHUNK_SIZE
            || res.limits.max_data_bytes != MAX_DATA_PAYLOAD as i64
            || !res.limits.rename_noreplace
            || !res.limits.transfer_v1
        {
            return Err(TransferError::Protocol("invalid_upload_begin_result"));
        }
        Ok(res)
    }

    pub async fn upload_resume(
        &mut self,
        params: &UploadResumeParams<'_>,
    ) -> Result<UploadResumeResult, TransferError> {
        if !is_transfer_id(params.transfer_id)
            || params.source_size < 0
            || params.source_mtime_ns < 0
        {
            return Err(TransferError::InvalidInput("invalid_upload_resume"));
        }
        let res: UploadResumeResult = self.call("resume", params).await?;
        if res.transfer_id != params.transfer_id
            || res.chunk_size != CHUNK_SIZE
            || res.bytes_committed < 0
            || res.bytes_committed > params.source_size
            || !is_sha256_hex(&res.prefix_sha256)
        {
            return Err(TransferError::Protocol("invalid_upload_resume_result"));
        }
        Ok(res)
    }

    pub async fn upload_write(
        &mut self,
        transfer_id: &str,
        offset: i64,
        data: &[u8],
    ) -> Result<UploadWriteResult, TransferError> {
        if !is_transfer_id(transfer_id)
            || offset < 0
            || data.is_empty()
            || data.len() > MAX_DATA_PAYLOAD
        {
            return Err(TransferError::InvalidInput("invalid_upload_write"));
        }
        let expected_committed = offset
            .checked_add(data.len() as i64)
            .ok_or(TransferError::InvalidInput("offset_overflow"))?;
        let id = self
            .send_request(
                "write",
                UploadWriteParams {
                    transfer_id,
                    offset,
                    length: data.len() as i64,
                },
            )
            .await?;
        write_frame(&mut self.stream, FRAME_DATA, data).await?;
        let result = self.read_response(id).await?;
        let res: UploadWriteResult = serde_json::from_value(result)
            .map_err(|_| TransferError::Protocol("invalid_write_result"))?;
        if res.transfer_id != transfer_id || res.bytes_committed != expected_committed {
            return Err(TransferError::Protocol("write_ack_mismatch"));
        }
        Ok(res)
    }

    pub async fn upload_commit(
        &mut self,
        transfer_id: &str,
    ) -> Result<UploadCommitResult, TransferError> {
        if !is_transfer_id(transfer_id) {
            return Err(TransferError::InvalidInput("invalid_transfer_id"));
        }
        // If the connection drops after sending commit, the file may already
        // exist. Preserve explicit host rejections; never replay a lost receipt.
        let res: UploadCommitResult = self.call("commit", TransferIdParams { transfer_id }).await
            .map_err(|err| match err {
                TransferError::TransportLost | TransferError::Protocol(_) => TransferError::UploadUnconfirmed,
                other => other,
            })?;
        if res.transfer_id != transfer_id || res.committed_bytes < 0 || !is_sha256_hex(&res.sha256)
        {
            return Err(TransferError::UploadUnconfirmed);
        }
        Ok(res)
    }

    pub async fn upload_abort(
        &mut self,
        transfer_id: &str,
    ) -> Result<TransferStateResult, TransferError> {
        if !is_transfer_id(transfer_id) {
            return Err(TransferError::InvalidInput("invalid_transfer_id"));
        }
        let res: TransferStateResult = self.call("abort", TransferIdParams { transfer_id }).await?;
        if res.transfer_id != transfer_id || res.state != "aborted" {
            return Err(TransferError::Protocol("invalid_abort_result"));
        }
        Ok(res)
    }

    pub async fn upload_status(
        &mut self,
        transfer_id: &str,
    ) -> Result<UploadStatusResult, TransferError> {
        if !is_transfer_id(transfer_id) {
            return Err(TransferError::InvalidInput("invalid_transfer_id"));
        }
        let res: UploadStatusResult = self.call("status", TransferIdParams { transfer_id }).await?;
        if res.transfer_id != transfer_id
            || res.size < 0
            || res.bytes_committed < 0
            || res.bytes_committed > res.size
            || !matches!(res.state.as_str(), "open" | "committed" | "aborted" | "expired")
        {
            return Err(TransferError::Protocol("invalid_status_result"));
        }
        Ok(res)
    }

    // --- Download ops (`files=read|write`) ---

    pub async fn download_begin(
        &mut self,
        params: &DownloadBeginParams<'_>,
    ) -> Result<DownloadBeginResult, TransferError> {
        if params.chunk_size != CHUNK_SIZE || params.path.is_empty() {
            return Err(TransferError::InvalidInput("invalid_download_begin"));
        }
        if params.expected_size.is_some_and(|s| s < 0) {
            return Err(TransferError::InvalidInput("invalid_expected_size"));
        }
        if params.expected_mtime_ns.is_some_and(|m| m < 0) {
            return Err(TransferError::InvalidInput("invalid_expected_mtime"));
        }
        if params.expected_sha256.is_some_and(|s| !is_sha256_hex(s)) {
            return Err(TransferError::InvalidInput("invalid_expected_sha256"));
        }
        let res: DownloadBeginResult = self.call("download_begin", params).await?;
        if !is_transfer_id(&res.transfer_id)
            || res.chunk_size != CHUNK_SIZE
            || res.size < 0
            || res.mtime_ns < 0
            || res.root_hash.is_empty()
            || !res.offset_supported
            || res.sha256.as_deref().is_some_and(|s| !is_sha256_hex(s))
        {
            return Err(TransferError::Protocol("invalid_download_begin_result"));
        }
        Ok(res)
    }

    /// Reads one chunk at `offset`.
    ///
    /// Wire order: `FrameResponse` is read FIRST. On error no `FrameData` frame is sent by
    /// the host and we return immediately. On success exactly one `FrameData` frame is read
    /// immediately after the response, even when `result.length == 0` (0-byte EOF).
    pub async fn download_read(
        &mut self,
        transfer_id: &str,
        offset: i64,
        length: i64,
    ) -> Result<(DownloadReadResult, Vec<u8>), TransferError> {
        if !is_transfer_id(transfer_id)
            || offset < 0
            || length < 1
            || length > MAX_DATA_PAYLOAD as i64
        {
            return Err(TransferError::InvalidInput("invalid_download_read"));
        }
        let id = self
            .send_request(
                "download_read",
                DownloadReadParams {
                    transfer_id,
                    offset,
                    length,
                },
            )
            .await?;
        let result = self.read_response(id).await?;
        let res: DownloadReadResult = serde_json::from_value(result)
            .map_err(|_| TransferError::Protocol("invalid_download_read_result"))?;
        let expected_next = offset
            .checked_add(res.length)
            .ok_or(TransferError::Protocol("download_offset_overflow"))?;
        if res.transfer_id != transfer_id
            || res.offset != offset
            || res.length < 0
            || res.length > length
            || res.next_offset != expected_next
            || res.sha256.as_deref().is_some_and(|s| !is_sha256_hex(s))
        {
            return Err(TransferError::Protocol("download_read_mismatch"));
        }
        let (data_type, data) = read_frame(&mut self.stream).await?;
        if data_type != FRAME_DATA {
            return Err(TransferError::Protocol("expected_data_frame"));
        }
        if data.len() as i64 != res.length {
            return Err(TransferError::Protocol("data_length_mismatch"));
        }
        Ok((res, data))
    }

    pub async fn download_close(
        &mut self,
        transfer_id: &str,
    ) -> Result<TransferStateResult, TransferError> {
        if !is_transfer_id(transfer_id) {
            return Err(TransferError::InvalidInput("invalid_transfer_id"));
        }
        let res: TransferStateResult = self
            .call("download_close", TransferIdParams { transfer_id })
            .await?;
        if res.transfer_id != transfer_id || res.state != "closed" {
            return Err(TransferError::Protocol("invalid_download_close_result"));
        }
        Ok(res)
    }
}
