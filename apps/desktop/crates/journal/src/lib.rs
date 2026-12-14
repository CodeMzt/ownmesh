//! OwnMesh desktop transfer journal (`ownmesh-journal`): AEAD-encrypted locator fields,
//! local root registry, strict resume-journal record, and `needs_reselect` logic
//! (`03` §7.3, `contracts/protocol/transfer-journal.schema.json`).
//!
//! Journals never contain plaintext path components or host temp paths. `*_enc` values are
//! app-local AES-256-GCM ciphertexts (`nonce(12) || ciphertext || tag(16)`, unpadded
//! base64url) whose AAD binds the journal id, root id, and field name. The AEAD key lives
//! only in the OS vault (here behind `VaultKeyProvider`; `MemoryVaultKeyProvider` is a
//! test-only backend).

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use ownmesh_trust::crypto::sha256_hex;
use ownmesh_trust::json::{parse_json_int64, schema, to_canonical_string, Value};

pub const JOURNAL_VERSION: i64 = 1;
pub const CHUNK_SIZE: i64 = 65_536;
pub const JOURNAL_TTL_DAYS: i64 = 7;
const SAFE_MAX: i64 = 9_007_199_254_740_991;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JournalError {
    #[error("journal is corrupt or violates the schema: {0}")]
    Corrupt(String),
    #[error("journal encryption/decryption failed")]
    Crypto,
    #[error("journal not found: {0}")]
    NotFound(String),
    #[error("invalid journal input: {0}")]
    InvalidInput(String),
    #[error("root not registered: {0}")]
    MissingRoot(String),
    #[error("vault key unavailable: {0}")]
    VaultUnavailable(String),
    #[error("io error: {0}")]
    Io(String),
}

impl JournalError {
    pub fn code(&self) -> &'static str {
        match self {
            JournalError::Corrupt(_) => "JOURNAL_CORRUPT",
            JournalError::Crypto => "JOURNAL_DECRYPT_FAILED",
            JournalError::NotFound(_) => "JOURNAL_NOT_FOUND",
            JournalError::InvalidInput(_) => "INVALID_INPUT",
            JournalError::MissingRoot(_) => "JOURNAL_RESELECT_REQUIRED",
            JournalError::VaultUnavailable(_) => "VAULT_UNAVAILABLE",
            JournalError::Io(_) => "IO_ERROR",
        }
    }
}

impl From<std::io::Error> for JournalError {
    fn from(e: std::io::Error) -> Self {
        JournalError::Io(e.to_string())
    }
}

/// 256-bit app-local journal AEAD key. Zeroized on drop; `Debug` is redacted.
pub struct JournalKey {
    bytes: Zeroizing<[u8; 32]>,
}

impl JournalKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        JournalKey {
            bytes: Zeroizing::new(bytes),
        }
    }
    pub fn generate() -> Result<Self, JournalError> {
        let mut b = [0u8; 32];
        getrandom::getrandom(&mut b).map_err(|e| JournalError::VaultUnavailable(e.to_string()))?;
        Ok(Self::from_bytes(b))
    }
}

impl Clone for JournalKey {
    fn clone(&self) -> Self {
        JournalKey::from_bytes(*self.bytes)
    }
}

impl fmt::Debug for JournalKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JournalKey([REDACTED])")
    }
}

/// OS vault abstraction for the journal AEAD key.
pub trait VaultKeyProvider: Send + Sync {
    fn journal_key(&self) -> Result<JournalKey, JournalError>;
}

/// Test-only in-memory vault key provider.
#[derive(Clone)]
pub struct MemoryVaultKeyProvider {
    key: Arc<JournalKey>,
}

impl MemoryVaultKeyProvider {
    pub fn new(key: JournalKey) -> Self {
        MemoryVaultKeyProvider {
            key: Arc::new(key),
        }
    }
}

impl VaultKeyProvider for MemoryVaultKeyProvider {
    fn journal_key(&self) -> Result<JournalKey, JournalError> {
        Ok((*self.key).clone())
    }
}

fn field_aad(journal_id: &str, root_id: &str, field: &str) -> Vec<u8> {
    format!("OwnMesh transfer journal v1\n{journal_id}\n{root_id}\n{field}").into_bytes()
}

fn encrypt_field(
    key: &JournalKey,
    journal_id: &str,
    root_id: &str,
    field: &str,
    plaintext: &str,
) -> Result<String, JournalError> {
    let cipher = Aes256Gcm::new_from_slice(&key.bytes[..]).map_err(|_| JournalError::Crypto)?;
    let mut nonce_bytes = [0u8; 12];
    getrandom::getrandom(&mut nonce_bytes).map_err(|e| JournalError::VaultUnavailable(e.to_string()))?;
    let aad = field_aad(journal_id, root_id, field);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| JournalError::Crypto)?;
    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(URL_SAFE_NO_PAD.encode(out))
}

fn decrypt_field(
    key: &JournalKey,
    journal_id: &str,
    root_id: &str,
    field: &str,
    encoded: &str,
) -> Result<Zeroizing<String>, JournalError> {
    let raw = URL_SAFE_NO_PAD
        .decode(encoded.as_bytes())
        .map_err(|_| JournalError::Crypto)?;
    if raw.len() < 12 + 16 {
        return Err(JournalError::Crypto);
    }
    let cipher = Aes256Gcm::new_from_slice(&key.bytes[..]).map_err(|_| JournalError::Crypto)?;
    let aad = field_aad(journal_id, root_id, field);
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&raw[..12]),
            Payload {
                msg: &raw[12..],
                aad: &aad,
            },
        )
        .map_err(|_| JournalError::Crypto)?;
    let s = String::from_utf8(plaintext).map_err(|_| JournalError::Crypto)?;
    Ok(Zeroizing::new(s))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Upload,
    Download,
}

impl Direction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Direction::Upload => "upload",
            Direction::Download => "download",
        }
    }
    pub fn parse(s: &str) -> Result<Self, JournalError> {
        match s {
            "upload" => Ok(Direction::Upload),
            "download" => Ok(Direction::Download),
            _ => Err(JournalError::Corrupt(format!("invalid direction {s:?}"))),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalState {
    Active,
    Verifying,
    NeedsReselect,
}

impl JournalState {
    pub fn as_str(&self) -> &'static str {
        match self {
            JournalState::Active => "active",
            JournalState::Verifying => "verifying",
            JournalState::NeedsReselect => "needs_reselect",
        }
    }
    pub fn parse(s: &str) -> Result<Self, JournalError> {
        match s {
            "active" => Ok(JournalState::Active),
            "verifying" => Ok(JournalState::Verifying),
            "needs_reselect" => Ok(JournalState::NeedsReselect),
            _ => Err(JournalError::Corrupt(format!("invalid state {s:?}"))),
        }
    }
}

/// Logical resume binding (`03` §7.3). Canonical JSON of this object is hashed to
/// `binding_hash = journal_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub peer_id: String,
    pub account: String,
    pub host_key_fingerprint: String,
    pub direction: Direction,
    pub local_root_id: String,
    pub local_rel_path: String,
    pub remote_root_id: String,
    pub remote_rel_path: String,
}

impl Binding {
    pub fn to_value(&self) -> Result<Value, JournalError> {
        validate_binding_fields(self)?;
        Ok(Value::object([
            ("peer_id", Value::str(&self.peer_id)),
            ("account", Value::str(&self.account)),
            ("host_key_fingerprint", Value::str(&self.host_key_fingerprint)),
            ("direction", Value::str(self.direction.as_str())),
            ("local_root_id", Value::str(&self.local_root_id)),
            ("local_rel_path", Value::str(&self.local_rel_path)),
            ("remote_root_id", Value::str(&self.remote_root_id)),
            ("remote_rel_path", Value::str(&self.remote_rel_path)),
        ]))
    }

    /// `SHA-256(RFC8785-style canonical binding)` lowercase hex.
    pub fn binding_hash(&self) -> Result<String, JournalError> {
        let canonical = to_canonical_string(&self.to_value()?);
        Ok(sha256_hex(canonical.as_bytes()))
    }
}

fn validate_binding_fields(b: &Binding) -> Result<(), JournalError> {
    let non_empty = |s: &str, name: &str, max: usize| -> Result<(), JournalError> {
        if s.is_empty() || s.len() > max {
            Err(JournalError::InvalidInput(format!("{name} must be 1..={max} bytes")))
        } else {
            Ok(())
        }
    };
    non_empty(&b.peer_id, "peer_id", 128)?;
    non_empty(&b.account, "account", 256)?;
    non_empty(&b.local_root_id, "local_root_id", 128)?;
    non_empty(&b.remote_root_id, "remote_root_id", 128)?;
    non_empty(&b.local_rel_path, "local_rel_path", 4096)?;
    non_empty(&b.remote_rel_path, "remote_rel_path", 4096)?;
    // Host key fingerprint: SHA256:<base64> (shape checked, digest validity is trust-layer).
    if !b.host_key_fingerprint.starts_with("SHA256:") || b.host_key_fingerprint.len() > 128 {
        return Err(JournalError::InvalidInput("invalid host_key_fingerprint".into()));
    }
    Ok(())
}

/// Input for creating a journal record. Plaintext relative paths are used transiently to
/// compute the binding and the AAD-bound ciphertexts; they are never stored.
pub struct JournalDraft<'a> {
    pub peer_id: &'a str,
    pub account: &'a str,
    pub host_key_fingerprint: &'a str,
    pub direction: Direction,
    pub local_root_id: &'a str,
    pub local_rel_path: &'a str,
    pub remote_root_id: &'a str,
    pub remote_rel_path: &'a str,
    pub transfer_id: Option<&'a str>,
    pub local_temp_name: Option<&'a str>,
    pub total_size: i64,
    pub source_mtime_ns: i64,
    pub source_size: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalRecord {
    pub v: i64,
    pub journal_id: String,
    pub binding_hash: String,
    pub peer_id: String,
    pub account: String,
    pub host_key_fingerprint: String,
    pub direction: Direction,
    pub local_root_id: String,
    pub local_rel_path_enc: String,
    pub remote_root_id: String,
    pub remote_rel_path_enc: String,
    pub transfer_id: Option<String>,
    pub local_temp_name: Option<String>,
    pub chunk_size: i64,
    pub total_size: i64,
    pub source_mtime_ns: i64,
    pub source_size: i64,
    pub bytes_committed: i64,
    pub chunk_ranges: Vec<(i64, i64)>,
    pub prefix_sha256: String,
    pub state: JournalState,
    pub updated_at: i64,
}

impl JournalRecord {
    /// Create a new active journal for a transfer. Encrypts both relative paths with AAD
    /// bound to `journal_id`, the respective root id, and field name.
    pub fn create(draft: JournalDraft<'_>, key: &JournalKey, now_s: i64) -> Result<Self, JournalError> {
        let binding = Binding {
            peer_id: draft.peer_id.to_string(),
            account: draft.account.to_string(),
            host_key_fingerprint: draft.host_key_fingerprint.to_string(),
            direction: draft.direction,
            local_root_id: draft.local_root_id.to_string(),
            local_rel_path: draft.local_rel_path.to_string(),
            remote_root_id: draft.remote_root_id.to_string(),
            remote_rel_path: draft.remote_rel_path.to_string(),
        };
        let binding_hash = binding.binding_hash()?;
        if draft.total_size < 0 || draft.total_size > SAFE_MAX {
            return Err(JournalError::InvalidInput("total_size out of range".into()));
        }
        if draft.source_size < 0 || draft.source_size > SAFE_MAX {
            return Err(JournalError::InvalidInput("source_size out of range".into()));
        }
        if draft.source_mtime_ns < 0 {
            return Err(JournalError::InvalidInput("source_mtime_ns must be non-negative".into()));
        }
        match draft.direction {
            Direction::Upload => {
                let tid = draft.transfer_id.ok_or_else(|| {
                    JournalError::InvalidInput("upload journal requires transfer_id".into())
                })?;
                if tid.len() < 16 || tid.len() > 64 || !tid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
                    return Err(JournalError::InvalidInput("invalid transfer_id".into()));
                }
                if draft.local_temp_name.is_some() {
                    return Err(JournalError::InvalidInput(
                        "upload journal must not carry local_temp_name".into(),
                    ));
                }
            }
            Direction::Download => {
                if draft.transfer_id.is_some() {
                    return Err(JournalError::InvalidInput(
                        "download journal must not carry transfer_id".into(),
                    ));
                }
                if let Some(name) = draft.local_temp_name {
                    if name.is_empty()
                        || name.len() > 128
                        || !name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                    {
                        return Err(JournalError::InvalidInput("invalid local_temp_name".into()));
                    }
                }
            }
        }
        let local_rel_path_enc = encrypt_field(
            key,
            &binding_hash,
            &binding.local_root_id,
            "local_rel_path",
            &binding.local_rel_path,
        )?;
        let remote_rel_path_enc = encrypt_field(
            key,
            &binding_hash,
            &binding.remote_root_id,
            "remote_rel_path",
            &binding.remote_rel_path,
        )?;
        let record = JournalRecord {
            v: JOURNAL_VERSION,
            journal_id: binding_hash.clone(),
            binding_hash,
            peer_id: binding.peer_id,
            account: binding.account,
            host_key_fingerprint: binding.host_key_fingerprint,
            direction: binding.direction,
            local_root_id: binding.local_root_id,
            local_rel_path_enc,
            remote_root_id: binding.remote_root_id,
            remote_rel_path_enc,
            transfer_id: draft.transfer_id.map(str::to_string),
            local_temp_name: draft.local_temp_name.map(str::to_string),
            chunk_size: CHUNK_SIZE,
            total_size: draft.total_size,
            source_mtime_ns: draft.source_mtime_ns,
            source_size: draft.source_size,
            bytes_committed: 0,
            chunk_ranges: Vec::new(),
            prefix_sha256: sha256_hex(b""),
            state: JournalState::Active,
            updated_at: now_s,
        };
        record.validate_self()?;
        Ok(record)
    }

    pub fn local_rel_path(&self, key: &JournalKey) -> Result<Zeroizing<String>, JournalError> {
        decrypt_field(
            key,
            &self.journal_id,
            &self.local_root_id,
            "local_rel_path",
            &self.local_rel_path_enc,
        )
    }

    pub fn remote_rel_path(&self, key: &JournalKey) -> Result<Zeroizing<String>, JournalError> {
        decrypt_field(
            key,
            &self.journal_id,
            &self.remote_root_id,
            "remote_rel_path",
            &self.remote_rel_path_enc,
        )
    }

    /// Decrypt both paths and recompute the binding hash; detects any tampering or
    /// path/root mismatch.
    pub fn decrypt_binding(&self, key: &JournalKey) -> Result<Binding, JournalError> {
        let local_rel_path = self.local_rel_path(key)?;
        let remote_rel_path = self.remote_rel_path(key)?;
        let binding = Binding {
            peer_id: self.peer_id.clone(),
            account: self.account.clone(),
            host_key_fingerprint: self.host_key_fingerprint.clone(),
            direction: self.direction,
            local_root_id: self.local_root_id.clone(),
            local_rel_path: (*local_rel_path).clone(),
            remote_root_id: self.remote_root_id.clone(),
            remote_rel_path: (*remote_rel_path).clone(),
        };
        let recomputed = binding.binding_hash()?;
        if recomputed != self.binding_hash || recomputed != self.journal_id {
            return Err(JournalError::Crypto);
        }
        Ok(binding)
    }

    /// Record committed progress and state, validating ranges/prefix digest.
    pub fn update_progress(
        &mut self,
        chunk_ranges: Vec<(i64, i64)>,
        bytes_committed: i64,
        prefix_sha256: &str,
        state: JournalState,
        updated_at: i64,
    ) -> Result<(), JournalError> {
        self.chunk_ranges = chunk_ranges;
        self.bytes_committed = bytes_committed;
        self.prefix_sha256 = prefix_sha256.to_string();
        self.state = state;
        self.updated_at = updated_at;
        self.validate_self()
    }

    pub fn mark_needs_reselect(&mut self, updated_at: i64) {
        self.state = JournalState::NeedsReselect;
        self.updated_at = updated_at;
    }

    /// Journals expire after `JOURNAL_TTL_DAYS` by default.
    pub fn is_expired(&self, now_s: i64, ttl_days: i64) -> bool {
        now_s.saturating_sub(self.updated_at) > ttl_days.saturating_mul(86_400)
    }

    fn validate_self(&self) -> Result<(), JournalError> {
        let corrupt = |msg: &str| JournalError::Corrupt(msg.to_string());
        if self.v != JOURNAL_VERSION {
            return Err(corrupt("unsupported journal version"));
        }
        if !is_hex_len(&self.journal_id, 64) || self.journal_id != self.binding_hash {
            return Err(corrupt("journal_id must equal binding_hash (64 lowercase hex)"));
        }
        if self.chunk_size != CHUNK_SIZE {
            return Err(corrupt("chunk_size must be 65536"));
        }
        for (name, val) in [
            ("total_size", self.total_size),
            ("source_size", self.source_size),
            ("bytes_committed", self.bytes_committed),
            ("updated_at", self.updated_at),
        ] {
            if !(0..=SAFE_MAX).contains(&val) {
                return Err(corrupt(&format!("{name} out of range")));
            }
        }
        if self.source_mtime_ns < 0 {
            return Err(corrupt("source_mtime_ns out of range"));
        }
        if self.bytes_committed > self.total_size {
            return Err(corrupt("bytes_committed exceeds total_size"));
        }
        if !is_hex_len(&self.prefix_sha256, 64) {
            return Err(corrupt("prefix_sha256 must be 64 lowercase hex"));
        }
        // chunk_ranges: contiguous committed/verified [start, end) ranges ending at bytes_committed.
        let mut expected_start = 0i64;
        for (start, end) in &self.chunk_ranges {
            if *start != expected_start || *end <= *start {
                return Err(corrupt("chunk_ranges must be contiguous [start,end) ranges"));
            }
            expected_start = *end;
        }
        if expected_start != self.bytes_committed {
            return Err(corrupt("chunk_ranges must cover bytes 0..bytes_committed"));
        }
        if self.bytes_committed == 0 && self.prefix_sha256 != sha256_hex(b"") {
            return Err(corrupt("empty prefix digest mismatch"));
        }
        match self.direction {
            Direction::Upload => {
                if self.transfer_id.is_none() || self.local_temp_name.is_some() {
                    return Err(corrupt("upload journal requires transfer_id and forbids local_temp_name"));
                }
            }
            Direction::Download => {
                if self.transfer_id.is_some() {
                    return Err(corrupt("download journal must not carry transfer_id"));
                }
            }
        }
        if self.local_rel_path_enc.len() < 16
            || self.local_rel_path_enc.len() > 4096
            || self.remote_rel_path_enc.len() < 16
            || self.remote_rel_path_enc.len() > 4096
            || !self
                .local_rel_path_enc
                .bytes()
                .chain(self.remote_rel_path_enc.bytes())
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(corrupt("encrypted path fields are malformed"));
        }
        Ok(())
    }

    pub fn to_value(&self) -> Value {
        let mut obj = BTreeMap::new();
        obj.insert("v".into(), Value::Int(self.v));
        obj.insert("journal_id".into(), Value::str(&self.journal_id));
        obj.insert("binding_hash".into(), Value::str(&self.binding_hash));
        obj.insert("peer_id".into(), Value::str(&self.peer_id));
        obj.insert("account".into(), Value::str(&self.account));
        obj.insert("host_key_fingerprint".into(), Value::str(&self.host_key_fingerprint));
        obj.insert("direction".into(), Value::str(self.direction.as_str()));
        obj.insert("local_root_id".into(), Value::str(&self.local_root_id));
        obj.insert("local_rel_path_enc".into(), Value::str(&self.local_rel_path_enc));
        obj.insert("remote_root_id".into(), Value::str(&self.remote_root_id));
        obj.insert("remote_rel_path_enc".into(), Value::str(&self.remote_rel_path_enc));
        if let Some(t) = &self.transfer_id {
            obj.insert("transfer_id".into(), Value::str(t));
        }
        if let Some(t) = &self.local_temp_name {
            obj.insert("local_temp_name".into(), Value::str(t));
        }
        obj.insert("chunk_size".into(), Value::Int(self.chunk_size));
        obj.insert("total_size".into(), Value::Int(self.total_size));
        obj.insert("source_mtime_ns".into(), Value::Int(self.source_mtime_ns));
        obj.insert("source_size".into(), Value::Int(self.source_size));
        obj.insert("bytes_committed".into(), Value::Int(self.bytes_committed));
        obj.insert(
            "chunk_ranges".into(),
            Value::Array(
                self.chunk_ranges
                    .iter()
                    .map(|(a, b)| Value::Array(vec![Value::Int(*a), Value::Int(*b)]))
                    .collect(),
            ),
        );
        obj.insert("prefix_sha256".into(), Value::str(&self.prefix_sha256));
        obj.insert("state".into(), Value::str(self.state.as_str()));
        obj.insert("updated_at".into(), Value::Int(self.updated_at));
        Value::Object(obj)
    }

    pub fn to_json(&self) -> String {
        to_canonical_string(&self.to_value())
    }

    pub fn from_value(value: &Value) -> Result<Self, JournalError> {
        let obj = value
            .as_object()
            .ok_or_else(|| JournalError::Corrupt("root must be an object".into()))?;
        schema::only_fields(
            obj,
            &[
                "v",
                "journal_id",
                "binding_hash",
                "peer_id",
                "account",
                "host_key_fingerprint",
                "direction",
                "local_root_id",
                "local_rel_path_enc",
                "remote_root_id",
                "remote_rel_path_enc",
                "transfer_id",
                "local_temp_name",
                "chunk_size",
                "total_size",
                "source_mtime_ns",
                "source_size",
                "bytes_committed",
                "chunk_ranges",
                "prefix_sha256",
                "state",
                "updated_at",
            ],
        )
        .map_err(|e| JournalError::Corrupt(e.to_string()))?;
        let c = |e: ownmesh_trust::TrustError| JournalError::Corrupt(e.to_string());
        let opt_str = |field: &str| -> Result<Option<String>, JournalError> {
            match obj.get(field) {
                None => Ok(None),
                Some(Value::Str(s)) => Ok(Some(s.clone())),
                Some(_) => Err(JournalError::Corrupt(format!("{field} must be a string"))),
            }
        };
        let mut ranges = Vec::new();
        for item in schema::array(obj, "chunk_ranges").map_err(c)? {
            let Value::Array(pair) = item else {
                return Err(JournalError::Corrupt("chunk range must be [start,end]".into()));
            };
            if pair.len() != 2 {
                return Err(JournalError::Corrupt("chunk range must be [start,end]".into()));
            }
            match (&pair[0], &pair[1]) {
                (Value::Int(a), Value::Int(b)) => ranges.push((*a, *b)),
                _ => return Err(JournalError::Corrupt("chunk range values must be integers".into())),
            }
        }
        let record = JournalRecord {
            v: schema::int(obj, "v").map_err(c)?,
            journal_id: schema::str(obj, "journal_id").map_err(c)?.to_string(),
            binding_hash: schema::str(obj, "binding_hash").map_err(c)?.to_string(),
            peer_id: schema::str(obj, "peer_id").map_err(c)?.to_string(),
            account: schema::str(obj, "account").map_err(c)?.to_string(),
            host_key_fingerprint: schema::str(obj, "host_key_fingerprint").map_err(c)?.to_string(),
            direction: Direction::parse(schema::str(obj, "direction").map_err(c)?)?,
            local_root_id: schema::str(obj, "local_root_id").map_err(c)?.to_string(),
            local_rel_path_enc: schema::str(obj, "local_rel_path_enc").map_err(c)?.to_string(),
            remote_root_id: schema::str(obj, "remote_root_id").map_err(c)?.to_string(),
            remote_rel_path_enc: schema::str(obj, "remote_rel_path_enc").map_err(c)?.to_string(),
            transfer_id: opt_str("transfer_id")?,
            local_temp_name: opt_str("local_temp_name")?,
            chunk_size: schema::int(obj, "chunk_size").map_err(c)?,
            total_size: schema::int(obj, "total_size").map_err(c)?,
            source_mtime_ns: schema::int(obj, "source_mtime_ns").map_err(c)?,
            source_size: schema::int(obj, "source_size").map_err(c)?,
            bytes_committed: schema::int(obj, "bytes_committed").map_err(c)?,
            chunk_ranges: ranges,
            prefix_sha256: schema::str(obj, "prefix_sha256").map_err(c)?.to_string(),
            state: JournalState::parse(schema::str(obj, "state").map_err(c)?)?,
            updated_at: schema::int(obj, "updated_at").map_err(c)?,
        };
        record.validate_self()?;
        Ok(record)
    }

    pub fn from_json(json: &str) -> Result<Self, JournalError> {
        let value = parse_json_int64(json).map_err(|e| JournalError::Corrupt(e.to_string()))?;
        Self::from_value(&value)
    }
}

fn is_hex_len(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Desktop root registry (opaque root id -> user-selected folder path). Stored outside
/// journals in app-protected storage; never embedded in a journal record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RootRegistry {
    roots: BTreeMap<String, PathBuf>,
}

impl RootRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, root_id: &str, path: impl Into<PathBuf>) -> Result<(), JournalError> {
        if root_id.is_empty() || root_id.len() > 128 {
            return Err(JournalError::InvalidInput("invalid root id".into()));
        }
        self.roots.insert(root_id.to_string(), path.into());
        Ok(())
    }

    pub fn resolve(&self, root_id: &str) -> Option<&Path> {
        self.roots.get(root_id).map(PathBuf::as_path)
    }

    pub fn remove(&mut self, root_id: &str) -> Option<PathBuf> {
        self.roots.remove(root_id)
    }

    pub fn len(&self) -> usize {
        self.roots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }
}

/// Outcome of resume validation after restart or after the user re-selected folders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResumeOutcome {
    Ready {
        local_root: PathBuf,
        remote_root: PathBuf,
        local_rel_path: String,
        remote_rel_path: String,
        /// Verified prefix length `bytes_committed` from which to resume.
        offset: i64,
    },
    NeedsReselect {
        record: JournalRecord,
        reason: ReselectReason,
    },
    RestartRequired {
        record: JournalRecord,
        reason: RestartReason,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReselectReason {
    MissingLocalRoot(String),
    MissingRemoteRoot(String),
    UndecryptablePath,
    BindingMismatch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestartReason {
    SourceMissing,
    SourceSizeChanged { expected: i64, actual: i64 },
    SourceMtimeChanged { expected: i64, actual: i64 },
    PrefixDigestMismatch { expected: String, actual: String },
}

/// Validate a journal for resume: resolve root ids, decrypt paths, recompute the binding
/// hash, then verify the local file size/mtime and the prefix digest. Any missing root,
/// undecryptable path, or binding mismatch marks the journal `needs_reselect` (UI asks the
/// user to re-select the folder/file). A source change or prefix mismatch requires
/// restarting from zero and never appends to a wrong file.
pub fn validate_for_resume(
    record: &JournalRecord,
    registry: &RootRegistry,
    key: &JournalKey,
    local_source: impl FnOnce(&Path) -> Result<(i64, i64, Vec<u8>), std::io::Error>,
    now_s: i64,
) -> ResumeOutcome {
    let mut record = record.clone();
    let Some(local_root) = registry.resolve(&record.local_root_id).map(Path::to_path_buf) else {
        let missing = record.local_root_id.clone();
        record.mark_needs_reselect(now_s);
        return ResumeOutcome::NeedsReselect {
            record,
            reason: ReselectReason::MissingLocalRoot(missing),
        };
    };
    let Some(remote_root) = registry.resolve(&record.remote_root_id).map(Path::to_path_buf) else {
        let missing = record.remote_root_id.clone();
        record.mark_needs_reselect(now_s);
        return ResumeOutcome::NeedsReselect {
            record,
            reason: ReselectReason::MissingRemoteRoot(missing),
        };
    };
    let binding = match record.decrypt_binding(key) {
        Ok(b) => b,
        Err(JournalError::Crypto) => {
            record.mark_needs_reselect(now_s);
            return ResumeOutcome::NeedsReselect {
                record,
                reason: ReselectReason::UndecryptablePath,
            };
        }
        Err(JournalError::Io(_)) => {
            record.mark_needs_reselect(now_s);
            return ResumeOutcome::NeedsReselect {
                record,
                reason: ReselectReason::BindingMismatch,
            };
        }
        Err(_) => {
            record.mark_needs_reselect(now_s);
            return ResumeOutcome::NeedsReselect {
                record,
                reason: ReselectReason::BindingMismatch,
            };
        }
    };
    let local_path = local_root.join(&binding.local_rel_path);
    let (actual_size, actual_mtime_ns, data) = match local_source(&local_path) {
        Ok(v) => v,
        Err(_) => {
            return ResumeOutcome::RestartRequired {
                record,
                reason: RestartReason::SourceMissing,
            }
        }
    };
    if actual_size != record.source_size {
        let expected = record.source_size;
        return ResumeOutcome::RestartRequired {
            record,
            reason: RestartReason::SourceSizeChanged {
                expected,
                actual: actual_size,
            },
        };
    }
    if actual_mtime_ns != record.source_mtime_ns {
        let expected = record.source_mtime_ns;
        return ResumeOutcome::RestartRequired {
            record,
            reason: RestartReason::SourceMtimeChanged {
                expected,
                actual: actual_mtime_ns,
            },
        };
    }
    let offset = record.bytes_committed as usize;
    if data.len() < offset {
        let expected = record.source_size;
        return ResumeOutcome::RestartRequired {
            record,
            reason: RestartReason::SourceSizeChanged {
                expected,
                actual: data.len() as i64,
            },
        };
    }
    let actual_digest = sha256_hex(&data[..offset]);
    if actual_digest != record.prefix_sha256 {
        let expected = record.prefix_sha256.clone();
        return ResumeOutcome::RestartRequired {
            record,
            reason: RestartReason::PrefixDigestMismatch {
                expected,
                actual: actual_digest,
            },
        };
    }
    record.state = JournalState::Active;
    record.updated_at = now_s;
    ResumeOutcome::Ready {
        local_root,
        remote_root,
        local_rel_path: binding.local_rel_path,
        remote_rel_path: binding.remote_rel_path,
        offset: record.bytes_committed,
    }
}

/// Convenience file-backed source reader: size, mtime (ns since Unix epoch), and content.
pub fn read_source_file(path: &Path) -> Result<(i64, i64, Vec<u8>), std::io::Error> {
    let meta = std::fs::metadata(path)?;
    let mtime_ns = meta
        .modified()?
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0);
    let data = std::fs::read(path)?;
    Ok((meta.len() as i64, mtime_ns, data))
}

/// App-private journal store (`transfers-v1/<journal_id>.json`). Writes are atomic
/// (temp + fsync + rename via the shared trust-core helper).
#[derive(Clone, Debug)]
pub struct JournalStore {
    dir: PathBuf,
}

impl JournalStore {
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, JournalError> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        Ok(JournalStore { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn path_for(&self, journal_id: &str) -> Result<PathBuf, JournalError> {
        if !is_hex_len(journal_id, 64) {
            return Err(JournalError::InvalidInput("invalid journal id".into()));
        }
        Ok(self.dir.join(format!("{journal_id}.json")))
    }

    pub fn save(&self, record: &JournalRecord) -> Result<PathBuf, JournalError> {
        record.validate_self()?;
        let path = self.path_for(&record.journal_id)?;
        let mut json = record.to_json();
        json.push('\n');
        ownmesh_trust::pin_state::atomic_write(&path, json.as_bytes())
            .map_err(|e| JournalError::Io(e.to_string()))?;
        Ok(path)
    }

    pub fn load(&self, journal_id: &str) -> Result<JournalRecord, JournalError> {
        let path = self.path_for(journal_id)?;
        let text = std::fs::read_to_string(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                JournalError::NotFound(journal_id.to_string())
            } else {
                JournalError::Io(e.to_string())
            }
        })?;
        JournalRecord::from_json(&text)
    }

    /// Load all valid journals; corrupt records are reported separately (quarantined by
    /// callers) and never silently deleted.
    pub fn scan(&self) -> Result<(Vec<JournalRecord>, Vec<(PathBuf, JournalError)>), JournalError> {
        let mut valid = Vec::new();
        let mut corrupt = Vec::new();
        if !self.dir.exists() {
            return Ok((valid, corrupt));
        }
        for entry in std::fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            match std::fs::read_to_string(&path)
                .map_err(|e| JournalError::Io(e.to_string()))
                .and_then(|t| JournalRecord::from_json(&t))
            {
                Ok(rec) => valid.push(rec),
                Err(e) => corrupt.push((path, e)),
            }
        }
        Ok((valid, corrupt))
    }

    /// Delete expired journals (older than `ttl_days`); returns removed journal ids.
    pub fn cleanup_expired(&self, now_s: i64, ttl_days: i64) -> Result<Vec<String>, JournalError> {
        let (valid, _corrupt) = self.scan()?;
        let mut removed = Vec::new();
        for rec in valid {
            if rec.is_expired(now_s, ttl_days) {
                let path = self.path_for(&rec.journal_id)?;
                if std::fs::remove_file(&path).is_ok() {
                    removed.push(rec.journal_id);
                }
            }
        }
        Ok(removed)
    }
}

/// Compute SHA-256 over the verified prefix of a byte slice (journal progress helper).
pub fn prefix_sha256(data: &[u8]) -> String {
    sha256_hex(data)
}

/// Digest helper for chunk-range tests.
pub fn sha256_bytes(data: &[u8]) -> String {
    sha256_hex(data)
}

#[allow(dead_code)]
fn _sha2_usage() -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"");
    h.finalize().into()
}
