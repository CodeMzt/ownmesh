//! Durable host key pins (`policy-keys.json`, G3-03 / ADR-0011).
//!
//! Managed hosts persist immutable host-policy and password-ticket public-key bindings,
//! retirement tombstones, and the last verified `policy_revision` (display only). Grants,
//! peer lists, and leases are never persisted. The file is local state protected by OS
//! ACLs (not secret key material). Writes are temp + fsync + atomic rename (+ directory
//! fsync on Unix).
//!
//! Initial installation pins are accepted only on genuine first boot: neither the state
//! file nor its initialization marker may exist. Once initialized, a missing state file
//! fails closed and never falls back to stale installation pins.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::encoding::{format_timestamp, parse_timestamp};
use crate::error::TrustError;
use crate::json::{parse_json, schema, to_canonical_string, Value};
use crate::keys::{
    parse_key_list, KeyBinding, PURPOSE_HOST_POLICY, PURPOSE_PASSWORD_TICKET,
};

pub const PIN_STATE_SCHEMA: i64 = 1;
/// Linux state path (`04` §5.6, G3-03): owner root/service UID, `0600`, directory `0700`.
pub const LINUX_PIN_PATH: &str = "/var/lib/ownmesh/host-agent/policy-keys.json";
/// Windows relative path under `%ProgramData%`.
pub const WINDOWS_PIN_REL_PATH: &str = r"OwnMesh\host-agent\policy-keys.json";

/// Linux state path. Returned on every platform so tests can assert the contract path.
pub fn linux_pin_path() -> PathBuf {
    PathBuf::from(LINUX_PIN_PATH)
}

/// Windows state path given `%ProgramData%` (defaults to `C:\ProgramData` when unset/empty).
/// Returned on every platform so tests can assert the contract path.
pub fn windows_pin_path(program_data: Option<&OsStr>) -> PathBuf {
    let base = program_data
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    // PathBuf::join would insert the build host's separator on Unix.
    let mut path = base.into_os_string();
    if !matches!(path.as_encoded_bytes().last(), Some(b'\\' | b'/')) {
        path.push(r"\");
    }
    path.push(WINDOWS_PIN_REL_PATH);
    PathBuf::from(path)
}

/// Default state path for the current platform.
pub fn default_pin_path() -> PathBuf {
    #[cfg(windows)]
    {
        windows_pin_path(std::env::var_os("ProgramData").as_deref())
    }
    #[cfg(not(windows))]
    {
        linux_pin_path()
    }
}

/// Companion initialization marker path (same directory as the state file).
pub fn marker_path(state_path: &Path) -> PathBuf {
    let mut name = state_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "policy-keys.json".into());
    name.push(".initialized");
    state_path.with_file_name(name)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinStatus {
    Current,
    Retired,
}

impl PinStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            PinStatus::Current => "current",
            PinStatus::Retired => "retired",
        }
    }
    pub fn parse(s: &str) -> Result<Self, TrustError> {
        match s {
            "current" => Ok(PinStatus::Current),
            "retired" => Ok(PinStatus::Retired),
            _ => Err(TrustError::PinStateCorrupt(format!(
                "unknown pin status {s:?}"
            ))),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinRecord {
    pub key: KeyBinding,
    pub status: PinStatus,
}

/// A purpose-specific pinned key set (host-policy or password-ticket). Ordering is by
/// `kid` so serialization is deterministic.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinSet {
    pub records: BTreeMap<String, PinRecord>,
}

impl PinSet {
    pub fn from_bindings(bindings: impl IntoIterator<Item = KeyBinding>) -> Result<Self, TrustError> {
        let mut records = BTreeMap::new();
        for key in bindings {
            if records.contains_key(&key.kid) {
                return Err(TrustError::DuplicateKid {
                    kid: key.kid.clone(),
                });
            }
            records.insert(
                key.kid.clone(),
                PinRecord {
                    key,
                    status: PinStatus::Current,
                },
            );
        }
        Ok(Self { records })
    }

    pub fn current(&self, kid: &str) -> Option<&KeyBinding> {
        self.records
            .get(kid)
            .filter(|r| r.status == PinStatus::Current)
            .map(|r| &r.key)
    }

    pub fn get(&self, kid: &str) -> Option<&PinRecord> {
        self.records.get(kid)
    }

    pub fn current_kids(&self) -> Vec<&str> {
        self.records
            .values()
            .filter(|r| r.status == PinStatus::Current)
            .map(|r| r.key.kid.as_str())
            .collect()
    }

    pub fn retired_kids(&self) -> Vec<&str> {
        self.records
            .values()
            .filter(|r| r.status == PinStatus::Retired)
            .map(|r| r.key.kid.as_str())
            .collect()
    }

    /// Apply a signed key announcement from a verified host-policy payload.
    ///
    /// * new kids are pinned as `current`;
    /// * existing kids must keep an identical immutable binding;
    /// * previously retired kids are permanent tombstones and may never be re-announced;
    /// * currently pinned kids missing from the announcement become `retired` tombstones
    ///   (retained forever, never removed).
    pub fn merge_announced(&self, announced: &[KeyBinding]) -> Result<PinSet, TrustError> {
        let announced_map: BTreeMap<&str, &KeyBinding> =
            announced.iter().map(|k| (k.kid.as_str(), k)).collect();
        let mut out = self.records.clone();
        for (kid, binding) in &announced_map {
            match out.get(*kid) {
                Some(existing) => {
                    if !existing.key.same_material(binding) {
                        return Err(TrustError::PinStateBindingConflict {
                            kid: (*kid).to_string(),
                        });
                    }
                    if existing.status == PinStatus::Retired {
                        return Err(TrustError::RetiredKeyReannounced {
                            kid: (*kid).to_string(),
                        });
                    }
                }
                None => {
                    out.insert(
                        (*kid).to_string(),
                        PinRecord {
                            key: (*binding).clone(),
                            status: PinStatus::Current,
                        },
                    );
                }
            }
        }
        for (kid, rec) in out.iter_mut() {
            if !announced_map.contains_key(kid.as_str()) {
                rec.status = PinStatus::Retired;
            }
        }
        Ok(PinSet { records: out })
    }

    fn to_value(&self) -> Value {
        let items = self
            .records
            .values()
            .map(|rec| {
                let mut m = match rec.key.to_value() {
                    Value::Object(m) => m,
                    _ => unreachable!(),
                };
                m.insert("status".into(), Value::str(rec.status.as_str()));
                Value::Object(m)
            })
            .collect();
        Value::Array(items)
    }

    fn from_value(v: &Value, expected_purpose: &str) -> Result<Self, TrustError> {
        let arr = v
            .as_array_value()
            .ok_or_else(|| TrustError::PinStateCorrupt("key list must be an array".into()))?;
        let mut records = BTreeMap::new();
        for item in arr {
            let obj = item
                .as_object()
                .ok_or_else(|| TrustError::PinStateCorrupt("key entry must be an object".into()))?;
            schema::only_fields(
                obj,
                &[
                    "kid",
                    "purpose",
                    "public_key",
                    "not_before",
                    "not_after",
                    "status",
                ],
            )
            .map_err(|e| TrustError::PinStateCorrupt(e.to_string()))?;
            // Parse binding via a temporary status-less copy.
            let mut binding_obj = obj.clone();
            let status_s = match binding_obj.remove("status") {
                Some(Value::Str(s)) => s,
                _ => {
                    return Err(TrustError::PinStateCorrupt(
                        "pin entry status must be a string".into(),
                    ))
                }
            };
            let status = PinStatus::parse(&status_s)?;
            let key = KeyBinding::parse(&Value::Object(binding_obj), expected_purpose)
                .map_err(|e| TrustError::PinStateCorrupt(format!("invalid pinned key: {e}")))?;
            if records.contains_key(&key.kid) {
                return Err(TrustError::PinStateCorrupt(format!(
                    "duplicate pinned kid {}",
                    key.kid
                )));
            }
            records.insert(key.kid.clone(), PinRecord { key, status });
        }
        Ok(PinSet { records })
    }
}

/// Initial pins supplied by installation config only on genuine first boot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InitialPins {
    pub host_policy_keys: Vec<KeyBinding>,
    pub password_ticket_keys: Vec<KeyBinding>,
}

/// Whole persisted file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinState {
    pub schema: i64,
    pub host_policy_keys: PinSet,
    pub password_ticket_keys: PinSet,
    /// Display only; never used as an authorization input.
    pub last_verified_policy_revision: Option<u64>,
}

impl PinState {
    pub fn from_initial_pins(initial: &InitialPins) -> Result<Self, TrustError> {
        let host = PinSet::from_bindings(initial.host_policy_keys.clone())?;
        let ticket = PinSet::from_bindings(initial.password_ticket_keys.clone())?;
        if host.records.is_empty() {
            return Err(TrustError::PinStateUninitialized);
        }
        Ok(PinState {
            schema: PIN_STATE_SCHEMA,
            host_policy_keys: host,
            password_ticket_keys: ticket,
            last_verified_policy_revision: None,
        })
    }

    pub fn to_value(&self) -> Value {
        Value::object([
            ("schema", Value::Int(self.schema)),
            ("host_policy_keys", self.host_policy_keys.to_value()),
            ("password_ticket_keys", self.password_ticket_keys.to_value()),
            (
                "last_verified_policy_revision",
                self.last_verified_policy_revision
                    .map(|r| Value::Int(r as i64))
                    .unwrap_or(Value::Null),
            ),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self, TrustError> {
        let obj = v
            .as_object()
            .ok_or_else(|| TrustError::PinStateCorrupt("root must be an object".into()))?;
        schema::only_fields(
            obj,
            &[
                "schema",
                "host_policy_keys",
                "password_ticket_keys",
                "last_verified_policy_revision",
            ],
        )
        .map_err(|e| TrustError::PinStateCorrupt(e.to_string()))?;
        let schema_v = match schema::need(obj, "schema") {
            Ok(Value::Int(i)) => *i,
            _ => return Err(TrustError::PinStateCorrupt("schema must be an integer".into())),
        };
        if schema_v != PIN_STATE_SCHEMA {
            return Err(TrustError::PinStateVersionUnsupported(schema_v));
        }
        let host_policy_keys = PinSet::from_value(
            schema::need(obj, "host_policy_keys")
                .map_err(|e| TrustError::PinStateCorrupt(e.to_string()))?,
            PURPOSE_HOST_POLICY,
        )?;
        let password_ticket_keys = PinSet::from_value(
            schema::need(obj, "password_ticket_keys")
                .map_err(|e| TrustError::PinStateCorrupt(e.to_string()))?,
            PURPOSE_PASSWORD_TICKET,
        )?;
        let last_verified_policy_revision = match schema::need(obj, "last_verified_policy_revision")
            .map_err(|e| TrustError::PinStateCorrupt(e.to_string()))?
        {
            Value::Null => None,
            Value::Int(i) if *i >= 0 => Some(*i as u64),
            _ => {
                return Err(TrustError::PinStateCorrupt(
                    "last_verified_policy_revision must be null or non-negative integer".into(),
                ))
            }
        };
        if host_policy_keys.records.is_empty() {
            return Err(TrustError::PinStateCorrupt(
                "host_policy_keys must not be empty".into(),
            ));
        }
        Ok(PinState {
            schema: schema_v,
            host_policy_keys,
            password_ticket_keys,
            last_verified_policy_revision,
        })
    }

    pub fn from_json(json: &str) -> Result<Self, TrustError> {
        let value = parse_json(json).map_err(|e| TrustError::PinStateCorrupt(e.to_string()))?;
        Self::from_value(&value)
    }

    pub fn to_canonical_json(&self) -> String {
        let mut s = to_canonical_string(&self.to_value());
        s.push('\n');
        s
    }
}

/// Result of loading or first-boot initialization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedPinState {
    pub state: PinState,
    /// True when the state file was created from initial pins on this call.
    pub initialized_now: bool,
}

/// Load persisted pin state. A missing or corrupt file fails closed.
pub fn load_pin_state(path: &Path) -> Result<PinState, TrustError> {
    let bytes = fs::read(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            TrustError::PinStateMissing(path.display().to_string())
        } else {
            TrustError::Io(format!("{}: {e}", path.display()))
        }
    })?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| TrustError::PinStateCorrupt("not valid UTF-8".into()))?;
    PinState::from_json(text)
}

/// Open persisted pin state, initializing from installation pins only on genuine first
/// boot (no state file and no initialization marker). Once initialized, a missing or
/// corrupt state file fails closed and never falls back to installation pins.
pub fn open_or_initialize_pin_state(
    path: &Path,
    initial: Option<&InitialPins>,
) -> Result<LoadedPinState, TrustError> {
    if path.exists() {
        return Ok(LoadedPinState {
            state: load_pin_state(path)?,
            initialized_now: false,
        });
    }
    let marker = marker_path(path);
    if marker.exists() {
        return Err(TrustError::PinStateMissing(format!(
            "{} (initialization marker exists; refusing stale installation pins)",
            path.display()
        )));
    }
    let Some(initial) = initial else {
        return Err(TrustError::PinStateUninitialized);
    };
    let state = PinState::from_initial_pins(initial)?;
    persist_pin_state(path, &state)?;
    // Marker is written after the state file. If the process crashes between the two
    // writes, the state file exists and is loaded on next boot.
    atomic_write(&marker, b"ownmesh-host-agent-policy-keys-v1\n")?;
    Ok(LoadedPinState {
        state,
        initialized_now: true,
    })
}

/// Persist updated pin state atomically (temp + fsync + rename + directory fsync).
pub fn persist_pin_state(path: &Path, state: &PinState) -> Result<(), TrustError> {
    atomic_write(path, state.to_canonical_json().as_bytes())
}

/// Temp + fsync + atomic rename (+ directory fsync on Unix). Creates missing parent
/// directories with mode `0700` on Unix; files are created with mode `0600` on Unix.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), TrustError> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).ok_or_else(|| {
        TrustError::Persistence(format!("path has no parent directory: {}", path.display()))
    })?;
    if !dir.exists() {
        fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| TrustError::Persistence("path has no file name".into()))?
        .to_string_lossy()
        .into_owned();
    let tmp = dir.join(format!(".{file_name}.tmp-{}", random_hex(8)));

    let write_result = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file: File = opts.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        // Directory fsync so the rename is durable on Unix. Windows does not support
        // fsync on a directory handle through std; FlushFileBuffers on the file above plus
        // MoveFileEx(MOVEFILE_REPLACE_EXISTING) is the supported durability path there.
        #[cfg(unix)]
        {
            let d = File::open(dir)?;
            d.sync_all()?;
        }
        Ok(())
    })();

    if let Err(e) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(TrustError::Io(format!("atomic write {}: {e}", path.display())));
    }
    Ok(())
}

fn random_hex(n_bytes: usize) -> String {
    let mut buf = vec![0u8; n_bytes];
    if getrandom::getrandom(&mut buf).is_err() {
        // Extremely unlikely; fall back to a process/time-derived nonce.
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        for (i, b) in buf.iter_mut().enumerate() {
            *b = ((t >> ((i % 8) * 8)) as u8) ^ (std::process::id() as u8).wrapping_add(i as u8);
        }
    }
    crate::encoding::hex_lower(&buf)
}

trait ValueArrayExt {
    fn as_array_value(&self) -> Option<&Vec<Value>>;
}
impl ValueArrayExt for Value {
    fn as_array_value(&self) -> Option<&Vec<Value>> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }
}

/// Format a timestamp for tests that build pin fixtures.
pub fn ts(s: &str) -> i64 {
    parse_timestamp(s).expect("valid timestamp")
}

/// Display helper for diagnostics (never includes secret material; keys are public).
pub fn describe_pins(state: &PinState) -> String {
    format!(
        "schema={} hp_current={:?} hp_retired={:?} pt_current={:?} pt_retired={:?} rev={:?}",
        state.schema,
        state.host_policy_keys.current_kids(),
        state.host_policy_keys.retired_kids(),
        state.password_ticket_keys.current_kids(),
        state.password_ticket_keys.retired_kids(),
        state.last_verified_policy_revision
    )
}

/// Fixture-friendly helper: convert vector `pins` object into `(PinSet, PinSet)`.
pub fn pins_from_vector_fixture(
    fixture: &Value,
) -> Result<(Vec<KeyBinding>, Vec<KeyBinding>), TrustError> {
    let obj = schema::object(fixture, "pins")?;
    schema::only_fields(obj, &["host_policy_keys", "password_ticket_keys"])?;
    let hp = parse_key_list(schema::array(obj, "host_policy_keys")?, PURPOSE_HOST_POLICY)?;
    let pt = parse_key_list(schema::array(obj, "password_ticket_keys")?, PURPOSE_PASSWORD_TICKET)?;
    Ok((hp, pt))
}

/// Human-readable canonical timestamp (used in error/diagnostic messages and tests).
pub fn format_ts(secs: i64) -> String {
    format_timestamp(secs)
}
