//! Signed inventory verification and persisted trust state (`04` §3.3/§4.4, ADR-0011,
//! G2-01/G2-03/G3-02).
//!
//! Security properties enforced here:
//! * envelope `signatures` are witness carriers only; trust eligibility comes solely from
//!   the client's **pre-existing** persisted trust state (`active`/`retiring` keys);
//! * unknown/`next`/`verify_only`/`retired` signatures never add or expand trust;
//! * a payload authenticated by a pre-existing eligible signer may introduce unseen keys
//!   directly (authenticated catch-up, G3-02); seen keys only move forward and
//!   `verify_only`/`retired` are permanent tombstones;
//! * every announced `active`/`retiring` authority key must sign (mandatory multi-signing);
//! * per-subject `sequence`/`revision`/`content_digest` high-water rules are fail-closed;
//! * embedded target certificates verify under `active`/`retiring`/`verify_only` keys with
//!   per-target monotonic `revision`;
//! * the whole document is rejected atomically; state advances only on success.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::VerifyingKey;

use crate::crypto::{sha256_hex, verify_raw, INVENTORY_PREFIX};
use crate::encoding::{format_timestamp, parse_timestamp, validate_kid};
use crate::envelope::{Envelope, EnvelopeSignature};
use crate::error::TrustError;
use crate::json::{schema, to_canonical_string, Value};
use crate::keys::{
    parse_authority_key_list, parse_key_list, AuthorityKey, AuthorityStatus,
    KeyBinding, PURPOSE_HOST_POLICY, PURPOSE_PASSWORD_TICKET, PURPOSE_TARGET_AUTHORITY,
};
pub use crate::target_cert::AcceptedCertificate;
use crate::target_cert::{
    check_certificate_monotonic, verify_embedded_certificate, TargetCertificate,
    VerifiedCertificate,
};

/// A persisted authority key: immutable binding + current status + the revision at which
/// the key was first learned (None when loaded from a legacy/vector fixture).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedKey {
    pub key: AuthorityKey,
    pub added_revision: Option<u64>,
}

/// Client trust state for one inventory subject (plus the shared authority key state).
/// Only advanced after a complete document verifies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustState {
    pub highest_sequence: Option<u64>,
    pub highest_revision: Option<u64>,
    pub content_digest: Option<String>,
    /// SHA-256 of the canonical payload bytes of the highest accepted sequence; used for
    /// the "equal sequence with different canonical payload bytes" rejection.
    pub last_payload_sha256: Option<String>,
    pub keys: BTreeMap<String, TrustedKey>,
    /// Per-target last accepted certificate (`target_id` -> revision/certificate_id/doc hash).
    pub certificates: BTreeMap<String, AcceptedCertificate>,
}

impl TrustState {
    /// Load a `trust_state` fixture from `contracts/protocol/vectors/inventory.json`.
    pub fn from_fixture(value: &Value) -> Result<Self, TrustError> {
        let obj = schema::object(value, "trust_state")?;
        schema::only_fields(
            obj,
            &[
                "content_digest",
                "highest_revision",
                "highest_sequence",
                "keys",
            ],
        )?;
        let highest_sequence = opt_u64(obj, "highest_sequence")?;
        let highest_revision = opt_u64(obj, "highest_revision")?;
        let content_digest = opt_string(obj, "content_digest")?;
        let keys_arr = schema::array(obj, "keys")?;
        let keys = parse_authority_key_list(keys_arr, PURPOSE_TARGET_AUTHORITY)?;
        let mut map = BTreeMap::new();
        for key in keys {
            map.insert(
                key.binding.kid.clone(),
                TrustedKey {
                    key,
                    added_revision: None,
                },
            );
        }
        Ok(TrustState {
            highest_sequence,
            highest_revision,
            content_digest,
            last_payload_sha256: None,
            keys: map,
            certificates: BTreeMap::new(),
        })
    }

    /// Seed initial authority trust from a verified bootstrap bundle. The caller must have
    /// verified the bundle signature under an included `active`/`retiring` key first.
    pub fn seed_from_authority_keys(keys: &[AuthorityKey]) -> Result<Self, TrustError> {
        let mut state = TrustState::default();
        for key in keys {
            if state
                .keys
                .insert(
                    key.binding.kid.clone(),
                    TrustedKey {
                        key: key.clone(),
                        added_revision: None,
                    },
                )
                .is_some()
            {
                return Err(TrustError::DuplicateKid {
                    kid: key.binding.kid.clone(),
                });
            }
        }
        Ok(state)
    }

    pub fn trusted_key(&self, kid: &str) -> Option<&TrustedKey> {
        self.keys.get(kid)
    }

    pub fn eligible_signer(&self, kid: &str) -> Option<&KeyBinding> {
        self.keys
            .get(kid)
            .filter(|k| k.key.status.can_sign_inventory())
            .map(|k| &k.key.binding)
    }

    /// Serialize persisted trust state (non-secret metadata).
    pub fn to_persisted_value(&self) -> Value {
        let keys = self
            .keys
            .values()
            .map(|tk| {
                let mut m = match tk.key.to_value() {
                    Value::Object(m) => m,
                    _ => unreachable!(),
                };
                m.insert(
                    "added_revision".into(),
                    tk.added_revision
                        .map(|r| Value::Int(r as i64))
                        .unwrap_or(Value::Null),
                );
                Value::Object(m)
            })
            .collect();
        let certs = self
            .certificates
            .iter()
            .map(|(target_id, c)| {
                (
                    target_id.clone(),
                    Value::object([
                        ("revision", Value::Int(c.revision as i64)),
                        ("certificate_id", Value::str(&c.certificate_id)),
                        ("document_sha256", Value::str(&c.document_sha256)),
                        ("kid", Value::str(&c.kid)),
                    ]),
                )
            })
            .collect::<BTreeMap<_, _>>();
        Value::object([
            ("schema", Value::Int(1)),
            (
                "highest_sequence",
                self.highest_sequence
                    .map(|v| Value::Int(v as i64))
                    .unwrap_or(Value::Null),
            ),
            (
                "highest_revision",
                self.highest_revision
                    .map(|v| Value::Int(v as i64))
                    .unwrap_or(Value::Null),
            ),
            (
                "content_digest",
                self.content_digest
                    .as_ref()
                    .map(Value::str)
                    .unwrap_or(Value::Null),
            ),
            (
                "last_payload_sha256",
                self.last_payload_sha256
                    .as_ref()
                    .map(Value::str)
                    .unwrap_or(Value::Null),
            ),
            ("keys", Value::Array(keys)),
            ("certificates", Value::Object(certs)),
        ])
    }

    /// Parse persisted trust state strictly (duplicate/unknown fields and malformed key
    /// bindings fail closed).
    pub fn from_persisted_value(value: &Value) -> Result<Self, TrustError> {
        let obj = schema::object(value, "trust_state")?;
        schema::only_fields(
            obj,
            &[
                "schema",
                "highest_sequence",
                "highest_revision",
                "content_digest",
                "last_payload_sha256",
                "keys",
                "certificates",
            ],
        )?;
        if schema::int(obj, "schema")? != 1 {
            return Err(TrustError::InvalidField {
                field: "schema".into(),
                detail: "unsupported trust state schema".into(),
            });
        }
        let highest_sequence = opt_u64(obj, "highest_sequence")?;
        let highest_revision = opt_u64(obj, "highest_revision")?;
        let content_digest = opt_string(obj, "content_digest")?;
        let last_payload_sha256 = opt_string(obj, "last_payload_sha256")?;
        let mut keys = BTreeMap::new();
        for (i, item) in schema::array(obj, "keys")?.iter().enumerate() {
            let ko = schema::object(item, "keys[]")?;
            schema::only_fields(
                ko,
                &[
                    "kid",
                    "purpose",
                    "public_key",
                    "not_before",
                    "not_after",
                    "status",
                    "added_revision",
                ],
            )?;
            // AuthorityKey::parse rejects `added_revision` as an unknown field, so strip the
            // persistence-only field before parsing the status-bearing key object.
            let mut key_only = ko.clone();
            key_only.remove("added_revision");
            let authority = AuthorityKey::parse(&Value::Object(key_only), PURPOSE_TARGET_AUTHORITY)?;
            let added_revision = match schema::need(ko, "added_revision")? {
                Value::Null => None,
                Value::Int(v) if *v >= 0 => Some(*v as u64),
                _ => {
                    return Err(TrustError::InvalidField {
                        field: format!("keys[{i}].added_revision"),
                        detail: "expected null or non-negative integer".into(),
                    })
                }
            };
            if keys
                .insert(
                    authority.binding.kid.clone(),
                    TrustedKey {
                        key: authority,
                        added_revision,
                    },
                )
                .is_some()
            {
                return Err(TrustError::DuplicateKid {
                    kid: schema::str(ko, "kid")?.to_string(),
                });
            }
        }
        let mut certificates = BTreeMap::new();
        for (target_id, cval) in schema::object(schema::need(obj, "certificates")?, "certificates")? {
            let co = schema::object(cval, "certificates[]")?;
            schema::only_fields(co, &["revision", "certificate_id", "document_sha256", "kid"])?;
            let revision = req_u64(co, "revision")?;
            if revision == 0 {
                return Err(TrustError::InvalidField {
                    field: format!("certificates.{target_id}.revision"),
                    detail: "must be positive".into(),
                });
            }
            let certificate_id = schema::str(co, "certificate_id")?.to_string();
            if !crate::encoding::is_lower_hex(&certificate_id, 32) {
                return Err(TrustError::InvalidField {
                    field: format!("certificates.{target_id}.certificate_id"),
                    detail: "must be 32 lowercase hex".into(),
                });
            }
            let document_sha256 = schema::str(co, "document_sha256")?.to_string();
            if !crate::encoding::is_lower_hex(&document_sha256, 64) {
                return Err(TrustError::InvalidField {
                    field: format!("certificates.{target_id}.document_sha256"),
                    detail: "must be 64 lowercase hex".into(),
                });
            }
            let kid = schema::str(co, "kid")?.to_string();
            validate_kid(&kid)?;
            certificates.insert(
                target_id.clone(),
                AcceptedCertificate {
                    revision,
                    certificate_id,
                    document_sha256,
                    kid,
                },
            );
        }
        Ok(TrustState {
            highest_sequence,
            highest_revision,
            content_digest,
            last_payload_sha256,
            keys,
            certificates,
        })
    }
}

fn opt_u64(obj: &BTreeMap<String, Value>, field: &str) -> Result<Option<u64>, TrustError> {
    match schema::need(obj, field)? {
        Value::Null => Ok(None),
        Value::Int(v) if *v >= 0 => Ok(Some(*v as u64)),
        _ => Err(TrustError::InvalidField {
            field: field.to_string(),
            detail: "expected null or non-negative integer".into(),
        }),
    }
}

fn req_u64(obj: &BTreeMap<String, Value>, field: &str) -> Result<u64, TrustError> {
    match schema::need(obj, field)? {
        Value::Int(v) if *v >= 0 => Ok(*v as u64),
        _ => Err(TrustError::InvalidField {
            field: field.to_string(),
            detail: "expected non-negative integer".into(),
        }),
    }
}

fn opt_string(obj: &BTreeMap<String, Value>, field: &str) -> Result<Option<String>, TrustError> {
    match schema::need(obj, field)? {
        Value::Null => Ok(None),
        Value::Str(s) => Ok(Some(s.clone())),
        _ => Err(TrustError::InvalidField {
            field: field.to_string(),
            detail: "expected null or string".into(),
        }),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemoteAccess {
    Deny,
    View,
    Control,
}

impl RemoteAccess {
    pub fn parse(s: &str) -> Result<Self, TrustError> {
        match s {
            "deny" => Ok(RemoteAccess::Deny),
            "view" => Ok(RemoteAccess::View),
            "control" => Ok(RemoteAccess::Control),
            _ => Err(TrustError::InvalidField {
                field: "remote".into(),
                detail: format!("invalid remote access {s:?}"),
            }),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            RemoteAccess::Deny => "deny",
            RemoteAccess::View => "view",
            RemoteAccess::Control => "control",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileAccess {
    Deny,
    Read,
    Write,
}

impl FileAccess {
    pub fn parse(s: &str) -> Result<Self, TrustError> {
        match s {
            "deny" => Ok(FileAccess::Deny),
            "read" => Ok(FileAccess::Read),
            "write" => Ok(FileAccess::Write),
            _ => Err(TrustError::InvalidField {
                field: "files".into(),
                detail: format!("invalid files access {s:?}"),
            }),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            FileAccess::Deny => "deny",
            FileAccess::Read => "read",
            FileAccess::Write => "write",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub remote: RemoteAccess,
    pub files: FileAccess,
    pub clipboard: bool,
}

impl Grant {
    pub fn parse(v: &Value) -> Result<Self, TrustError> {
        let obj = schema::object(v, "grant")?;
        schema::only_fields(obj, &["remote", "files", "clipboard"])?;
        let remote = RemoteAccess::parse(schema::str(obj, "remote")?)?;
        let files = FileAccess::parse(schema::str(obj, "files")?)?;
        let clipboard = schema::bool(obj, "clipboard")?;
        if clipboard && remote != RemoteAccess::Control {
            return Err(TrustError::InvalidField {
                field: "clipboard".into(),
                detail: "clipboard=true requires remote=control".into(),
            });
        }
        Ok(Grant {
            remote,
            files,
            clipboard,
        })
    }

    pub fn to_value(&self) -> Value {
        Value::object([
            ("remote", Value::str(self.remote.as_str())),
            ("files", Value::str(self.files.as_str())),
            ("clipboard", Value::Bool(self.clipboard)),
        ])
    }
}

/// Parsed inventory target entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InventoryTarget {
    pub target_id: String,
    pub name: String,
    pub addresses: Vec<String>,
    pub transport: String,
    pub ssh_host_fingerprint: String,
    pub certificate_value: Value,
    pub grant: Grant,
}

#[derive(Clone, Debug)]
pub struct InventoryPayload {
    pub v: i64,
    pub revision: u64,
    pub sequence: u64,
    pub issued_at: i64,
    pub expires: i64,
    pub subject_device_id: String,
    pub targets: Vec<InventoryTarget>,
    /// IDs of revoked targets in signed wire order. Each wire entry is
    /// `{target_id, revoked_at}` and is fully validated during parse; the UI
    /// keeps receiving only the ID list.
    pub revoked_targets: Vec<String>,
    pub authority_keys: Vec<AuthorityKey>,
    pub host_policy_keys: Vec<KeyBinding>,
    pub password_ticket_keys: Vec<KeyBinding>,
    /// SHA-256(canonical(payload without sequence, issued_at, expires)).
    pub content_digest: String,
}

impl InventoryPayload {
    pub fn parse(payload: &Value) -> Result<Self, TrustError> {
        let obj = schema::object(payload, "payload")?;
        schema::only_fields(
            obj,
            &[
                "v",
                "revision",
                "sequence",
                "issued_at",
                "expires",
                "subject_device_id",
                "targets",
                "revoked_targets",
                "authority_keys",
                "host_policy_keys",
                "password_ticket_keys",
            ],
        )?;
        let v = schema::int(obj, "v")?;
        if v != 1 {
            return Err(TrustError::InvalidField {
                field: "v".into(),
                detail: "inventory v must equal 1".into(),
            });
        }
        let revision = req_u64(obj, "revision")?;
        let sequence = req_u64(obj, "sequence")?;
        if sequence < 1 {
            return Err(TrustError::InvalidField {
                field: "sequence".into(),
                detail: "sequence minimum is 1".into(),
            });
        }
        let issued_at = parse_timestamp(schema::str(obj, "issued_at")?).map_err(|_| {
            TrustError::InvalidField {
                field: "issued_at".into(),
                detail: "invalid canonical UTC timestamp".into(),
            }
        })?;
        let expires = parse_timestamp(schema::str(obj, "expires")?).map_err(|_| {
            TrustError::InvalidField {
                field: "expires".into(),
                detail: "invalid canonical UTC timestamp".into(),
            }
        })?;
        if expires <= issued_at {
            return Err(TrustError::InvalidField {
                field: "expires".into(),
                detail: "expires must be after issued_at".into(),
            });
        }
        let subject_device_id = schema::str(obj, "subject_device_id")?.to_string();
        if !crate::encoding::is_valid_device_id(&subject_device_id) {
            return Err(TrustError::InvalidField {
                field: "subject_device_id".into(),
                detail: "invalid device id".into(),
            });
        }
        let mut targets = Vec::new();
        let mut seen_targets = BTreeSet::new();
        for t in schema::array(obj, "targets")? {
            let target = parse_target(t)?;
            if !seen_targets.insert(target.target_id.clone()) {
                return Err(TrustError::InvalidField {
                    field: "targets".into(),
                    detail: format!("duplicate target_id {}", target.target_id),
                });
            }
            targets.push(target);
        }
        let mut revoked_targets = Vec::new();
        let mut seen_revoked = BTreeSet::new();
        for r in schema::array(obj, "revoked_targets")? {
            let revoked = r.as_object().ok_or_else(|| {
                TrustError::InvalidPayload(
                    "revoked_targets entries must be objects with target_id and revoked_at".into(),
                )
            })?;
            schema::only_fields(revoked, &["target_id", "revoked_at"])?;
            let target_id = match schema::need(revoked, "target_id")? {
                Value::Str(s) if crate::encoding::is_valid_device_id(s) => s.as_str(),
                _ => {
                    return Err(TrustError::InvalidPayload(
                        "revoked target_id is malformed".into(),
                    ))
                }
            };
            if seen_targets.contains(target_id) {
                return Err(TrustError::InvalidPayload(
                    "target is listed in both targets and revoked_targets".into(),
                ));
            }
            if !seen_revoked.insert(target_id.to_string()) {
                return Err(TrustError::InvalidPayload(
                    "duplicate target_id in revoked_targets".into(),
                ));
            }
            let revoked_at = match schema::need(revoked, "revoked_at")? {
                Value::Str(s) => s.as_str(),
                _ => {
                    return Err(TrustError::InvalidTimestamp {
                        field: "revoked_at".into(),
                        detail: "expected canonical UTC timestamp string".into(),
                    })
                }
            };
            parse_timestamp(revoked_at).map_err(|_| TrustError::InvalidTimestamp {
                field: "revoked_at".into(),
                detail: "invalid canonical UTC timestamp".into(),
            })?;
            revoked_targets.push(target_id.to_string());
        }
        let authority_keys =
            parse_authority_key_list(schema::array(obj, "authority_keys")?, PURPOSE_TARGET_AUTHORITY)?;
        if authority_keys.is_empty() {
            return Err(TrustError::AuthorityKeySetEmpty);
        }
        if !authority_keys
            .iter()
            .any(|k| k.status == AuthorityStatus::Active)
        {
            return Err(TrustError::InvalidField {
                field: "authority_keys".into(),
                detail: "at least one active authority key is required".into(),
            });
        }
        let host_policy_keys = parse_key_list(
            schema::array(obj, "host_policy_keys")?,
            PURPOSE_HOST_POLICY,
        )?;
        let password_ticket_keys = parse_key_list(
            schema::array(obj, "password_ticket_keys")?,
            PURPOSE_PASSWORD_TICKET,
        )?;

        let digest_value = content_digest_input(payload)?;
        let content_digest = sha256_hex(digest_value.as_bytes());

        Ok(InventoryPayload {
            v,
            revision,
            sequence,
            issued_at,
            expires,
            subject_device_id,
            targets,
            revoked_targets,
            authority_keys,
            host_policy_keys,
            password_ticket_keys,
            content_digest,
        })
    }

    pub fn authority_map(&self) -> BTreeMap<String, (KeyBinding, AuthorityStatus)> {
        self.authority_keys
            .iter()
            .map(|k| (k.binding.kid.clone(), (k.binding.clone(), k.status)))
            .collect()
    }
}

fn parse_target(v: &Value) -> Result<InventoryTarget, TrustError> {
    let obj = schema::object(v, "target")?;
    schema::only_fields(
        obj,
        &[
            "target_id",
            "name",
            "addresses",
            "transport",
            "ssh_host_fingerprint",
            "certificate",
            "grant",
        ],
    )?;
    let target_id = schema::str(obj, "target_id")?.to_string();
    if !crate::encoding::is_valid_device_id(&target_id) {
        return Err(TrustError::InvalidField {
            field: "target_id".into(),
            detail: "invalid device id".into(),
        });
    }
    let name = schema::str(obj, "name")?.to_string();
    if name.is_empty() || name.len() > 128 {
        return Err(TrustError::InvalidField {
            field: "name".into(),
            detail: "display name must be 1..=128 bytes".into(),
        });
    }
    let addresses: Vec<String> = schema::string_array(obj, "addresses")?
        .into_iter()
        .map(str::to_string)
        .collect();
    if addresses.is_empty()
        || addresses
            .iter()
            .any(|a| a.is_empty() || a.len() > 253 || a.chars().any(char::is_whitespace))
    {
        return Err(TrustError::InvalidField {
            field: "addresses".into(),
            detail: "addresses must be non-empty host addresses".into(),
        });
    }
    let transport = schema::str(obj, "transport")?.to_string();
    if !crate::target_cert::TRANSPORTS.contains(&transport.as_str()) {
        return Err(TrustError::InvalidField {
            field: "transport".into(),
            detail: "transport must be exchange or linux-ssh".into(),
        });
    }
    let ssh_host_fingerprint = schema::str(obj, "ssh_host_fingerprint")?.to_string();
    if crate::target_cert::ssh_fingerprint_digest(&ssh_host_fingerprint).is_none() {
        return Err(TrustError::InvalidField {
            field: "ssh_host_fingerprint".into(),
            detail: "expected SHA256:<base64 digest>".into(),
        });
    }
    let certificate_value = schema::need(obj, "certificate")?.clone();
    let grant = Grant::parse(schema::need(obj, "grant")?)?;
    Ok(InventoryTarget {
        target_id,
        name,
        addresses,
        transport,
        ssh_host_fingerprint,
        certificate_value,
        grant,
    })
}

/// Canonical digest input: payload object minus `sequence`, `issued_at`, `expires`.
pub fn content_digest_input(payload: &Value) -> Result<String, TrustError> {
    let mut obj = schema::object(payload, "payload")?.clone();
    obj.remove("sequence");
    obj.remove("issued_at");
    obj.remove("expires");
    Ok(to_canonical_string(&Value::Object(obj)))
}

/// One key transition applied from a verified payload (`from` -> `to`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyTransition {
    pub kid: String,
    pub from: AuthorityStatus,
    pub to: AuthorityStatus,
}

/// A previously unseen key learned through authenticated catch-up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LearnedKey {
    pub kid: String,
    pub status: AuthorityStatus,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCertificateInfo {
    pub target_id: String,
    pub kid: String,
    pub revision: u64,
}

/// Result of a successful inventory verification. `new_state` is the only state that may
/// be persisted; the caller's `TrustState` is left untouched on any error.
#[derive(Clone, Debug)]
pub struct VerifiedInventory {
    pub payload: InventoryPayload,
    pub canonical_payload: String,
    pub payload_sha256: String,
    /// Pre-existing eligible signers (`active`/`retiring`) whose signatures verified.
    pub authenticated_kids: Vec<String>,
    /// Signatures from keys that were not pre-existing eligible signers (ignored as
    /// witnesses, whether valid or invalid).
    pub ignored_witness_kids: Vec<String>,
    pub key_transitions: Vec<KeyTransition>,
    pub learned_keys: Vec<LearnedKey>,
    pub certificates_verified: Vec<VerifiedCertificateInfo>,
    pub new_state: TrustState,
}

fn verify_sig_with_binding(
    binding: &KeyBinding,
    prefix: &str,
    payload_canonical: &str,
    sig: &EnvelopeSignature,
) -> Result<(), TrustError> {
    let key: VerifyingKey = binding.verifying_key()?;
    let mut message = Vec::with_capacity(prefix.len() + payload_canonical.len());
    message.extend_from_slice(prefix.as_bytes());
    message.extend_from_slice(payload_canonical.as_bytes());
    if verify_raw(&key, &message, &sig.signature_bytes) {
        Ok(())
    } else {
        Err(TrustError::SignatureVerificationFailed {
            kid: sig.kid.clone(),
        })
    }
}

/// Verify an inventory envelope against pre-existing trust.
///
/// This is the unbound entry point; when the caller knows the local trusted subject device,
/// use [`verify_inventory_for_subject`]. `now`, when provided, additionally enforces freshness
/// (`issued_at <= now + 300 s`, `expires > now`, so `expires == now` is already expired).
/// Structural, signature, high-water and status-transition checks always run. On error no
/// state is modified and no partial transition is reported.
pub fn verify_inventory(
    envelope: &Envelope,
    state: &TrustState,
    now: Option<i64>,
) -> Result<VerifiedInventory, TrustError> {
    let payload = InventoryPayload::parse(&envelope.payload)?;
    let canonical_payload = to_canonical_string(&envelope.payload);
    if canonical_payload != envelope.payload_canonical {
        return Err(TrustError::ContentDigestMismatch);
    }
    let payload_sha256 = sha256_hex(canonical_payload.as_bytes());
    let digest_input = content_digest_input(&envelope.payload)?;
    if sha256_hex(digest_input.as_bytes()) != payload.content_digest {
        return Err(TrustError::ContentDigestMismatch);
    }
    if let Some(now) = now {
        if payload.issued_at > now + 300 {
            return Err(TrustError::InventoryNotYetValid);
        }
        if payload.expires <= now {
            return Err(TrustError::InventoryExpired);
        }
    }

    // Index payload authority bindings for witness/unknown classification.
    let payload_keys: BTreeMap<&str, &AuthorityKey> = payload
        .authority_keys
        .iter()
        .map(|k| (k.binding.kid.as_str(), k))
        .collect();

    // --- 1. Signature authentication using ONLY pre-existing trust ---
    let mut authenticated_kids = Vec::new();
    let mut ignored_witness_kids = Vec::new();
    for sig in &envelope.signatures {
        if let Some(existing) = state.keys.get(&sig.kid) {
            if existing.key.status.can_sign_inventory() {
                // A pre-existing eligible signer's signature must verify; a corrupted
                // signature is malformed, not a witness.
                verify_sig_with_binding(
                    &existing.key.binding,
                    INVENTORY_PREFIX,
                    &canonical_payload,
                    sig,
                )?;
                authenticated_kids.push(sig.kid.clone());
            } else {
                // next / verify_only / retired: witness only, ignored whether valid or not.
                ignored_witness_kids.push(sig.kid.clone());
            }
        } else if let Some(announced) = payload_keys.get(sig.kid.as_str()) {
            // Seen only in the (not yet trusted) payload: never authenticates, ignored.
            let _ = announced;
            ignored_witness_kids.push(sig.kid.clone());
        } else {
            // Binding absent from both persisted trust state and verified payload.
            return Err(TrustError::UnknownSignatureKid {
                kid: sig.kid.clone(),
            });
        }
    }
    if authenticated_kids.is_empty() {
        return Err(TrustError::NoPreExistingEligibleSigner);
    }

    // --- 2. Per-subject sequence / revision / content_digest high-water marks ---
    let is_replay = match state.highest_sequence {
        None => false,
        Some(hs) => {
            if payload.sequence < hs {
                return Err(TrustError::SequenceRollback {
                    got: payload.sequence,
                    highest: hs,
                });
            }
            if payload.sequence == hs {
                match &state.last_payload_sha256 {
                    Some(prev) if *prev == payload_sha256 => true,
                    // Fixtures may omit the canonical-bytes hash; then equality of the
                    // digest/revision is not enough to prove identical bytes -> reject.
                    _ => {
                        return Err(TrustError::EqualSequenceConflict {
                            sequence: payload.sequence,
                        })
                    }
                }
            } else {
                // Higher sequence.
                if let Some(hr) = state.highest_revision {
                    if payload.revision < hr {
                        return Err(TrustError::RevisionRollback {
                            got: payload.revision,
                            highest: hr,
                        });
                    }
                    if payload.revision == hr {
                        match &state.content_digest {
                            Some(prev) if *prev == payload.content_digest => {}
                            _ => {
                                return Err(TrustError::EqualRevisionDigestMismatch {
                                    revision: payload.revision,
                                })
                            }
                        }
                    } else if state.content_digest.as_deref() == Some(payload.content_digest.as_str())
                    {
                        return Err(TrustError::RevisionDigestUnchanged);
                    }
                }
                false
            }
        }
    };

    // --- 3. Authority key transitions FROM THE VERIFIED PAYLOAD (forward-only) ---
    let mut new_state = state.clone();
    let mut key_transitions = Vec::new();
    let mut learned_keys = Vec::new();
    let mut announcing: BTreeSet<&str> = BTreeSet::new();
    for announced in &payload.authority_keys {
        let kid = announced.binding.kid.as_str();
        announcing.insert(kid);
        match state.keys.get(kid) {
            Some(existing) => {
                if !existing.key.binding.same_material(&announced.binding) {
                    return Err(TrustError::KeyBindingConflict {
                        kid: kid.to_string(),
                    });
                }
                let from = existing.key.status;
                let to = announced.status;
                if from != to {
                    if !from.can_transition_to(to) {
                        if from.is_tombstone() && matches!(to, AuthorityStatus::Active | AuthorityStatus::Next | AuthorityStatus::Retiring) {
                            return Err(TrustError::KeyStatusResurrection {
                                kid: kid.to_string(),
                            });
                        }
                        if from == AuthorityStatus::Retired {
                            return Err(TrustError::KeyStatusResurrection {
                                kid: kid.to_string(),
                            });
                        }
                        return Err(TrustError::KeyTransitionForbidden {
                            kid: kid.to_string(),
                            from: from.as_str().into(),
                            to: to.as_str().into(),
                        });
                    }
                    key_transitions.push(KeyTransition {
                        kid: kid.to_string(),
                        from,
                        to,
                    });
                }
                new_state.keys.insert(
                    kid.to_string(),
                    TrustedKey {
                        key: announced.clone(),
                        added_revision: new_state
                            .keys
                            .get(kid)
                            .and_then(|k| k.added_revision)
                            .or(existing.added_revision),
                    },
                );
            }
            None => {
                // G3-02 authenticated catch-up: the payload is authenticated by a
                // pre-existing eligible signer, so unseen bindings/statuses may be learned.
                learned_keys.push(LearnedKey {
                    kid: kid.to_string(),
                    status: announced.status,
                });
                new_state.keys.insert(
                    kid.to_string(),
                    TrustedKey {
                        key: announced.clone(),
                        added_revision: Some(payload.revision),
                    },
                );
            }
        }
    }
    // Still-valid active/retiring signers cannot silently disappear from the key set.
    // Keys are iterated in deterministic kid order.
    let mut missing: Vec<&str> = state
        .keys
        .iter()
        .filter(|(kid, tk)| {
            tk.key.status.can_sign_inventory() && !announcing.contains(kid.as_str())
        })
        .map(|(kid, _)| kid.as_str())
        .collect();
    missing.sort_unstable();
    if let Some(kid) = missing.first() {
        return Err(TrustError::AuthorityKeyMissing {
            kid: (*kid).to_string(),
        });
    }

    // --- 4. Mandatory multi-signing: every announced active/retiring key must sign ---
    for announced in &payload.authority_keys {
        if !announced.status.can_sign_inventory() {
            continue;
        }
        let kid = announced.binding.kid.as_str();
        let sig = envelope
            .signatures
            .iter()
            .find(|s| s.kid == kid)
            .ok_or_else(|| TrustError::RequiredSignerMissing {
                kid: kid.to_string(),
            })?;
        verify_sig_with_binding(&announced.binding, INVENTORY_PREFIX, &canonical_payload, sig)
            .map_err(|_| TrustError::SignatureVerificationFailed {
                kid: kid.to_string(),
            })?;
    }

    // --- 5. Target certificates under the verified post-transition authority set ---
    let authority_map: BTreeMap<String, (KeyBinding, AuthorityStatus)> = new_state
        .keys
        .iter()
        .map(|(kid, tk)| (kid.clone(), (tk.key.binding.clone(), tk.key.status)))
        .collect();
    let mut certificates_verified = Vec::new();
    let mut new_certificates = state.certificates.clone();
    for target in &payload.targets {
        let verified: VerifiedCertificate =
            verify_embedded_certificate(&target.certificate_value, &authority_map, now)?;
        let cert: &TargetCertificate = &verified.certificate;
        let mismatch = |detail: &str| TrustError::TargetCertMismatch {
            target_id: target.target_id.clone(),
            detail: detail.to_string(),
        };
        if cert.target_id != target.target_id {
            return Err(mismatch("certificate target_id differs from target entry"));
        }
        if cert.addresses != target.addresses {
            return Err(mismatch("certificate addresses differ from target entry"));
        }
        if cert.transport != target.transport {
            return Err(mismatch("certificate transport differs from target entry"));
        }
        if cert.ssh_host_digest()
            != crate::target_cert::ssh_fingerprint_digest(&target.ssh_host_fingerprint)
                .expect("validated")
        {
            return Err(mismatch(
                "certificate ssh_host_fingerprint differs from target entry",
            ));
        }
        // Monotonic comparison is done against the highest accepted certificate for this
        // target; an exact identical replay is accepted, stale or conflicting revisions are
        // rejected. `is_replay` documents that the payload bytes are identical to the
        // previously accepted sequence.
        let _ = is_replay;
        let previous = new_certificates.get(&target.target_id).cloned();
        check_certificate_monotonic(&verified, previous.as_ref())?;
        let accepted = match previous {
            Some(prev)
                if prev.revision == cert.revision
                    && prev.certificate_id == cert.certificate_id
                    && prev.document_sha256 == verified.document_sha256 =>
            {
                prev
            }
            _ => AcceptedCertificate {
                revision: cert.revision,
                certificate_id: cert.certificate_id.clone(),
                document_sha256: verified.document_sha256.clone(),
                kid: verified.kid.clone(),
            },
        };
        new_certificates.insert(target.target_id.clone(), accepted);
        certificates_verified.push(VerifiedCertificateInfo {
            target_id: target.target_id.clone(),
            kid: verified.kid,
            revision: cert.revision,
        });
    }
    new_state.certificates = new_certificates;

    // --- 6. Advance high-water marks (only after everything verified) ---
    if !is_replay {
        new_state.highest_sequence = Some(payload.sequence);
        new_state.highest_revision = Some(payload.revision);
        new_state.content_digest = Some(payload.content_digest.clone());
        new_state.last_payload_sha256 = Some(payload_sha256.clone());
    }

    Ok(VerifiedInventory {
        payload,
        canonical_payload,
        payload_sha256,
        authenticated_kids,
        ignored_witness_kids,
        key_transitions,
        learned_keys,
        certificates_verified,
        new_state,
    })
}

/// Verify an inventory envelope and bind its signed subject to the expected local device.
///
/// Runs the same verification and freshness rules as [`verify_inventory`], including
/// `expires > now`, and only returns success when the authenticated payload's
/// `subject_device_id` equals `expected_subject_device_id`. A validly signed document for
/// another subject fails with `TrustError::SubjectMismatch` (`reason_code = "subject_mismatch"`,
/// stable code `TRUST_ANCHOR_MISMATCH`) without advancing or mutating `state`.
pub fn verify_inventory_for_subject(
    envelope: &Envelope,
    state: &TrustState,
    expected_subject_device_id: &str,
    now: Option<i64>,
) -> Result<VerifiedInventory, TrustError> {
    let verified = verify_inventory(envelope, state, now)?;
    if verified.payload.subject_device_id != expected_subject_device_id {
        return Err(TrustError::SubjectMismatch {
            expected: expected_subject_device_id.to_string(),
            got: verified.payload.subject_device_id.clone(),
        });
    }
    Ok(verified)
}

/// Convenience helper for tooling: find a target by `target_id` in a verified payload.
pub fn find_target<'a>(
    inventory: &'a VerifiedInventory,
    target_id: &str,
) -> Option<&'a InventoryTarget> {
    inventory
        .payload
        .targets
        .iter()
        .find(|t| t.target_id == target_id)
}

/// Format a timeline helper for tests/debug output.
pub fn describe_high_water(state: &TrustState) -> String {
    format!(
        "seq={:?} rev={:?} digest={:?}",
        state.highest_sequence, state.highest_revision, state.content_digest
    )
}

/// Parse a time string into Unix seconds (re-export convenience for callers).
pub fn timestamp_or_err(s: &str) -> Result<i64, TrustError> {
    parse_timestamp(s).map_err(|_| TrustError::InvalidField {
        field: "timestamp".into(),
        detail: format!("invalid UTC timestamp {s:?}"),
    })
}

/// Format Unix seconds as canonical timestamp.
pub fn timestamp_string(secs: i64) -> String {
    format_timestamp(secs)
}
