//! Typed client for the fixed SSH exec command `ownmesh-fileop-v1`.
//!
//! Matches `services/host-agent/internal/execops/{protocol,fileop}.go`:
//! * Request is a single strict JSON object written to stdin followed by EOF.
//! * Response is a single canonical JSON object `{ ok, result?, error? }` read until EOF.
//! * Every operation is validated client-side against portable relative-path rules before
//!   hitting the wire; the host re-checks authorization and confines paths to its root.

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::download::{validate_relative_dir_path, validate_relative_file_path};
use super::framing::{is_sha256_hex, TransferError};

pub const MAX_FILEOP_REQUEST_BYTES: usize = 256 * 1024;
pub const MAX_FILEOP_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileOpRequest {
    Mkdir { path: String },
    Rename { src: String, dst: String },
    Copy { src: String, dst: String },
    Delete { path: String },
    Trash { path: String },
    Restore { trash_id: String },
    ListTrash { dir: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrashEntry {
    pub trash_id: String,
    pub original_name: String,
    pub trashed_at: String,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum FileOpResult {
    Mkdir {
        path: String,
    },
    Rename {
        src: String,
        dst: String,
    },
    Copy {
        src: String,
        dst: String,
        bytes: i64,
        sha256: String,
    },
    Delete {
        path: String,
    },
    Trash {
        trash_id: String,
        original_path: String,
    },
    Restore {
        trash_id: String,
        path: String,
    },
    ListTrash {
        entries: Vec<TrashEntry>,
    },
}

#[derive(Debug, Serialize)]
struct WireMkdir<'a> {
    op: &'static str,
    path: &'a str,
}

#[derive(Debug, Serialize)]
struct WirePair<'a> {
    op: &'static str,
    src: &'a str,
    dst: &'a str,
}

#[derive(Debug, Serialize)]
struct WireRestore<'a> {
    op: &'static str,
    trash_id: &'a str,
}

#[derive(Debug, Serialize)]
struct WireListTrash<'a> {
    op: &'static str,
    #[serde(skip_serializing_if = "str::is_empty")]
    dir: &'a str,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireResponse {
    ok: bool,
    #[serde(default)]
    result: Option<JsonValue>,
    #[serde(default)]
    error: Option<WireError>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireError {
    code: String,
    #[serde(default)]
    #[allow(dead_code)]
    message: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PathOnlyResult {
    path: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RenameResult {
    src: String,
    dst: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CopyResult {
    src: String,
    dst: String,
    bytes: i64,
    sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrashResult {
    trash_id: String,
    original_path: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreResult {
    trash_id: String,
    path: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListTrashResult {
    entries: Vec<TrashEntry>,
}

fn valid_trash_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 256
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl FileOpRequest {
    pub fn from_action_payload(
        action: &str,
        payload: Option<&JsonValue>,
    ) -> Result<Self, TransferError> {
        let obj = payload
            .and_then(JsonValue::as_object)
            .ok_or(TransferError::InvalidInput("fileop_payload_required"))?;
        let req_str = |key: &str| -> Result<String, TransferError> {
            obj.get(key)
                .and_then(JsonValue::as_str)
                .map(str::to_string)
                .ok_or(TransferError::InvalidInput("missing_fileop_field"))
        };
        let req = match action {
            "mkdir" => FileOpRequest::Mkdir {
                path: req_str("path")?,
            },
            "rename" => FileOpRequest::Rename {
                src: req_str("src")?,
                dst: req_str("dst")?,
            },
            "copy" => FileOpRequest::Copy {
                src: req_str("src")?,
                dst: req_str("dst")?,
            },
            "delete" => FileOpRequest::Delete {
                path: req_str("path")?,
            },
            "trash" => FileOpRequest::Trash {
                path: req_str("path")?,
            },
            "restore" => FileOpRequest::Restore {
                trash_id: req_str("trash_id")?,
            },
            "list_trash" => FileOpRequest::ListTrash {
                dir: obj
                    .get("dir")
                    .map(|v| {
                        v.as_str()
                            .map(str::to_string)
                            .ok_or(TransferError::InvalidInput("invalid_dir_field"))
                    })
                    .transpose()?
                    .unwrap_or_default(),
            },
            _ => return Err(TransferError::InvalidInput("unknown_fileop_action")),
        };
        req.validate()?;
        Ok(req)
    }

    pub fn validate(&self) -> Result<(), TransferError> {
        match self {
            FileOpRequest::Mkdir { path }
            | FileOpRequest::Delete { path }
            | FileOpRequest::Trash { path } => {
                validate_relative_file_path(path)?;
            }
            FileOpRequest::Rename { src, dst } | FileOpRequest::Copy { src, dst } => {
                validate_relative_file_path(src)?;
                validate_relative_file_path(dst)?;
            }
            FileOpRequest::Restore { trash_id } => {
                if !valid_trash_token(trash_id) {
                    return Err(TransferError::InvalidInput("invalid_trash_id"));
                }
            }
            FileOpRequest::ListTrash { dir } => {
                validate_relative_dir_path(dir)?;
            }
        }
        Ok(())
    }

    fn encode(&self) -> Result<Vec<u8>, TransferError> {
        self.validate()?;
        let bytes = match self {
            FileOpRequest::Mkdir { path } => serde_json::to_vec(&WireMkdir { op: "mkdir", path }),
            FileOpRequest::Delete { path } => {
                serde_json::to_vec(&WireMkdir { op: "delete", path })
            }
            FileOpRequest::Trash { path } => serde_json::to_vec(&WireMkdir { op: "trash", path }),
            FileOpRequest::Rename { src, dst } => {
                serde_json::to_vec(&WirePair { op: "rename", src, dst })
            }
            FileOpRequest::Copy { src, dst } => {
                serde_json::to_vec(&WirePair { op: "copy", src, dst })
            }
            FileOpRequest::Restore { trash_id } => serde_json::to_vec(&WireRestore {
                op: "restore",
                trash_id,
            }),
            FileOpRequest::ListTrash { dir } => serde_json::to_vec(&WireListTrash {
                op: "list_trash",
                dir,
            }),
        }
        .map_err(|_| TransferError::InvalidInput("fileop_not_serializable"))?;
        if bytes.len() > MAX_FILEOP_REQUEST_BYTES {
            return Err(TransferError::TooLarge("fileop_request"));
        }
        Ok(bytes)
    }

    fn parse_result(&self, value: JsonValue) -> Result<FileOpResult, TransferError> {
        match self {
            FileOpRequest::Mkdir { .. } => {
                let r: PathOnlyResult = serde_json::from_value(value)
                    .map_err(|_| TransferError::Protocol("invalid_fileop_result"))?;
                Ok(FileOpResult::Mkdir { path: r.path })
            }
            FileOpRequest::Delete { .. } => {
                let r: PathOnlyResult = serde_json::from_value(value)
                    .map_err(|_| TransferError::Protocol("invalid_fileop_result"))?;
                Ok(FileOpResult::Delete { path: r.path })
            }
            FileOpRequest::Rename { .. } => {
                let r: RenameResult = serde_json::from_value(value)
                    .map_err(|_| TransferError::Protocol("invalid_fileop_result"))?;
                Ok(FileOpResult::Rename {
                    src: r.src,
                    dst: r.dst,
                })
            }
            FileOpRequest::Copy { .. } => {
                let r: CopyResult = serde_json::from_value(value)
                    .map_err(|_| TransferError::Protocol("invalid_fileop_result"))?;
                if r.bytes < 0 || !is_sha256_hex(&r.sha256) {
                    return Err(TransferError::Protocol("invalid_copy_result"));
                }
                Ok(FileOpResult::Copy {
                    src: r.src,
                    dst: r.dst,
                    bytes: r.bytes,
                    sha256: r.sha256,
                })
            }
            FileOpRequest::Trash { .. } => {
                let r: TrashResult = serde_json::from_value(value)
                    .map_err(|_| TransferError::Protocol("invalid_fileop_result"))?;
                if !valid_trash_token(&r.trash_id) {
                    return Err(TransferError::Protocol("invalid_trash_id"));
                }
                Ok(FileOpResult::Trash {
                    trash_id: r.trash_id,
                    original_path: r.original_path,
                })
            }
            FileOpRequest::Restore { .. } => {
                let r: RestoreResult = serde_json::from_value(value)
                    .map_err(|_| TransferError::Protocol("invalid_fileop_result"))?;
                if !valid_trash_token(&r.trash_id) {
                    return Err(TransferError::Protocol("invalid_trash_id"));
                }
                Ok(FileOpResult::Restore {
                    trash_id: r.trash_id,
                    path: r.path,
                })
            }
            FileOpRequest::ListTrash { .. } => {
                let r: ListTrashResult = serde_json::from_value(value)
                    .map_err(|_| TransferError::Protocol("invalid_fileop_result"))?;
                for entry in &r.entries {
                    if !valid_trash_token(&entry.trash_id)
                        || !matches!(entry.kind.as_str(), "file" | "dir")
                    {
                        return Err(TransferError::Protocol("invalid_trash_entry"));
                    }
                }
                Ok(FileOpResult::ListTrash { entries: r.entries })
            }
        }
    }
}

/// Execute one `ownmesh-fileop-v1` request on a dedicated SSH fixed-exec channel stream.
pub async fn execute_fileop<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    req: &FileOpRequest,
) -> Result<FileOpResult, TransferError> {
    let encoded = req.encode()?;
    stream
        .write_all(&encoded)
        .await
        .map_err(|_| TransferError::TransportLost)?;
    stream
        .flush()
        .await
        .map_err(|_| TransferError::TransportLost)?;
    // Go's execops.ReadRequest reads until EOF on stdin before dispatching.
    stream
        .shutdown()
        .await
        .map_err(|_| TransferError::TransportLost)?;

    let mut resp_bytes = Vec::new();
    let read = stream
        .take((MAX_FILEOP_RESPONSE_BYTES + 1) as u64)
        .read_to_end(&mut resp_bytes)
        .await
        .map_err(|_| TransferError::TransportLost)?;
    if read > MAX_FILEOP_RESPONSE_BYTES {
        return Err(TransferError::TooLarge("fileop_response"));
    }
    if resp_bytes.is_empty() {
        return Err(TransferError::Protocol("empty_fileop_response"));
    }
    let env: WireResponse = serde_json::from_slice(&resp_bytes)
        .map_err(|_| TransferError::Protocol("malformed_fileop_response"))?;
    if env.ok {
        if env.error.is_some() {
            return Err(TransferError::Protocol("unexpected_error_on_ok"));
        }
        let result = env
            .result
            .ok_or(TransferError::Protocol("missing_fileop_result"))?;
        req.parse_result(result)
    } else {
        let err = env
            .error
            .ok_or(TransferError::Protocol("missing_fileop_error"))?;
        Err(TransferError::from_host_code(&err.code))
    }
}
