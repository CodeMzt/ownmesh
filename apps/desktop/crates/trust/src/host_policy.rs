//! Host-policy verification (G2-03/G2-04/G3-03, `04` §5.6, ADR-0011).
//!
//! One acceptance rule is shared with password tickets: at least one valid Ed25519
//! signature under a key in the persisted, pre-existing pinned set for that purpose
//! (current, not retired). Unknown/unpinned witness signatures are ignored; malformed
//! signature encodings, duplicate `kid`s, unknown fields, invalid key objects, pinned-kid
//! signatures that fail verification, and irreversible key announcements fail closed.
//! The signed payload has no `kid` field; key-object lists carry no signer status.

use std::sync::Arc;

use crate::crypto::{verify_raw, HOST_POLICY_PREFIX};
use crate::encoding::{b64url_decode, is_lower_hex, validate_kid};
use crate::envelope::Envelope;
use crate::error::TrustError;
use crate::inventory::{FileAccess, Grant, RemoteAccess};
use crate::json::{schema, Value};
use crate::keys::{
    parse_key_list, KeyBinding, PURPOSE_HOST_POLICY, PURPOSE_PASSWORD_TICKET,
};
use crate::pin_state::{PinSet, PinState};

pub const HOST_POLICY_TTL_MAX_S: i64 = 300;
pub const HOST_POLICY_TTL_DEFAULT_S: i64 = 120;
pub const HOST_POLICY_FUTURE_SKEW_S: i64 = 300;

/// Result of pinned-witness verification for both host policy and password tickets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedWitnessResult {
    /// Pinned, current kids whose signatures verified.
    pub authenticated_kids: Vec<String>,
    /// Unpinned witness kids (ignored whether their signatures are valid or invalid).
    pub ignored_witness_kids: Vec<String>,
    /// Pinned but retired kids whose signatures were valid and ignored for authentication.
    pub retired_kids: Vec<String>,
}

/// The single host acceptance rule (`04` §3.3/§5.6, G3-03).
pub fn verify_pinned_envelope(
    envelope: &Envelope,
    prefix: &str,
    pins: &PinSet,
) -> Result<PinnedWitnessResult, TrustError> {
    let mut authenticated_kids = Vec::new();
    let mut ignored_witness_kids = Vec::new();
    let mut retired_kids = Vec::new();
    let mut message = Vec::with_capacity(prefix.len() + envelope.payload_canonical.len());
    message.extend_from_slice(prefix.as_bytes());
    message.extend_from_slice(envelope.payload_canonical.as_bytes());

    for sig in &envelope.signatures {
        if let Some(rec) = pins.get(&sig.kid) {
            // A signature under a known pinned kid must verify, otherwise the whole
            // envelope fails closed (even if another pinned signature is valid).
            let key = rec.key.verifying_key()?;
            if !verify_raw(&key, &message, &sig.signature_bytes) {
                return Err(TrustError::SignatureVerificationFailed {
                    kid: sig.kid.clone(),
                });
            }
            match rec.status {
                crate::pin_state::PinStatus::Current => authenticated_kids.push(sig.kid.clone()),
                crate::pin_state::PinStatus::Retired => retired_kids.push(sig.kid.clone()),
            }
        } else {
            // Unpinned witness (unknown kid): ignored, never an error for valid-shape
            // signature entries.
            ignored_witness_kids.push(sig.kid.clone());
        }
    }
    if authenticated_kids.is_empty() {
        return Err(TrustError::NoPinnedSignature);
    }
    Ok(PinnedWitnessResult {
        authenticated_kids,
        ignored_witness_kids,
        retired_kids,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostPolicyPeer {
    pub id: String,
    pub name: String,
    pub addresses: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostPolicyGrant {
    pub source_id: String,
    pub name: String,
    /// Unpadded base64url of the complete uncompressed SEC1 P-256 point.
    /// The legacy 32-byte form is exclusively an Ed25519 key.
    pub public_key: String,
    pub remote: RemoteAccess,
    pub files: FileAccess,
    pub clipboard: bool,
}

fn validate_grant_key(value: &str) -> Result<(), TrustError> {
    let raw = b64url_decode(value)?;
    let valid = match raw.as_slice() {
        [4, rest @ ..] if rest.len() == 64 => p256::PublicKey::from_sec1_bytes(&raw).is_ok(),
        bytes if bytes.len() == 32 => ed25519_dalek::VerifyingKey::try_from(bytes)
            .is_ok_and(|key| !key.is_weak()),
        _ => false,
    };
    if !valid {
        return Err(TrustError::InvalidField {
            field: "grants[].public_key".into(),
            detail: "expected an uncompressed P-256 point or legacy Ed25519 public key".into(),
        });
    }
    Ok(())
}

#[test]
fn grant_point_encoding_is_unambiguous() {
    use crate::encoding::b64url_encode;
    use p256::elliptic_curve::sec1::ToEncodedPoint;

    let p256 = p256::SecretKey::from_slice(&[9; 32]).unwrap().public_key();
    let point = b64url_encode(p256.to_encoded_point(false).as_bytes());
    assert!(validate_grant_key(&point).is_ok());
    assert!(validate_grant_key(&(point + "=")).is_err());
    assert!(validate_grant_key(&b64url_encode(p256.to_encoded_point(true).as_bytes())).is_err());
    let mut invalid = [0; 65];
    invalid[0] = 4;
    assert!(validate_grant_key(&b64url_encode(&invalid)).is_err());
    let legacy = ed25519_dalek::SigningKey::from_bytes(&[3; 32]).verifying_key();
    assert!(validate_grant_key(&b64url_encode(legacy.as_bytes())).is_ok());
}

impl HostPolicyGrant {
    pub fn grant(&self) -> Grant {
        Grant {
            remote: self.remote.clone(),
            files: self.files.clone(),
            clipboard: self.clipboard,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostPolicyPayload {
    pub v: i64,
    pub target_id: String,
    pub target: String,
    pub nonce: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub policy_revision: u64,
    pub peers: Vec<HostPolicyPeer>,
    pub grants: Vec<HostPolicyGrant>,
    pub host_policy_keys: Vec<KeyBinding>,
    pub password_ticket_keys: Vec<KeyBinding>,
    /// Signed duration `expires_at - issued_at` in seconds.
    pub signed_duration_s: i64,
}

impl HostPolicyPayload {
    pub fn parse(payload: &Value, ttl_max_s: i64) -> Result<Self, TrustError> {
        let obj = schema::object(payload, "payload")?;
        schema::only_fields(
            obj,
            &[
                "v",
                "target_id",
                "target",
                "nonce",
                "issued_at",
                "expires_at",
                "policy_revision",
                "peers",
                "grants",
                "host_policy_keys",
                "password_ticket_keys",
            ],
        )?;
        let v = schema::int(obj, "v")?;
        if v != 1 {
            return Err(TrustError::InvalidField {
                field: "v".into(),
                detail: "host policy v must equal 1".into(),
            });
        }
        let target_id = schema::str(obj, "target_id")?.to_string();
        if !crate::encoding::is_valid_device_id(&target_id) {
            return Err(TrustError::InvalidField {
                field: "target_id".into(),
                detail: "invalid device id".into(),
            });
        }
        let target = schema::str(obj, "target")?.to_string();
        if target.is_empty() || target.len() > 128 {
            return Err(TrustError::InvalidField {
                field: "target".into(),
                detail: "target must be 1..=128 bytes".into(),
            });
        }
        let nonce = schema::str(obj, "nonce")?.to_string();
        if !is_lower_hex(&nonce, 32) {
            return Err(TrustError::InvalidField {
                field: "nonce".into(),
                detail: "nonce must be 32 lowercase hex characters".into(),
            });
        }
        let issued_at = crate::encoding::parse_timestamp(schema::str(obj, "issued_at")?).map_err(
            |_| TrustError::InvalidField {
                field: "issued_at".into(),
                detail: "invalid canonical UTC timestamp".into(),
            },
        )?;
        let expires_at =
            crate::encoding::parse_timestamp(schema::str(obj, "expires_at")?).map_err(|_| {
                TrustError::InvalidField {
                    field: "expires_at".into(),
                    detail: "invalid canonical UTC timestamp".into(),
                }
            })?;
        let duration = expires_at - issued_at;
        if !(ttl_max_s <= HOST_POLICY_TTL_MAX_S && ttl_max_s > 0) {
            return Err(TrustError::PolicyDurationInvalid { seconds: duration });
        }
        if duration <= 0 || duration > ttl_max_s {
            return Err(TrustError::PolicyDurationInvalid { seconds: duration });
        }
        let policy_revision_i = schema::int(obj, "policy_revision")?;
        if policy_revision_i < 0 {
            return Err(TrustError::InvalidField {
                field: "policy_revision".into(),
                detail: "must be non-negative".into(),
            });
        }
        let policy_revision = policy_revision_i as u64;

        let mut peers = Vec::new();
        let mut peer_ids = std::collections::BTreeSet::new();
        for p in schema::array(obj, "peers")? {
            let po = schema::object(p, "peer")?;
            schema::only_fields(po, &["id", "name", "addresses"])?;
            let id = schema::str(po, "id")?.to_string();
            if !crate::encoding::is_valid_device_id(&id) {
                return Err(TrustError::InvalidField {
                    field: "peers[].id".into(),
                    detail: "invalid device id".into(),
                });
            }
            if !peer_ids.insert(id.clone()) {
                return Err(TrustError::InvalidField {
                    field: "peers".into(),
                    detail: format!("duplicate peer id {id}"),
                });
            }
            let name = schema::str(po, "name")?.to_string();
            if name.is_empty() || name.len() > 128 {
                return Err(TrustError::InvalidField {
                    field: "peers[].name".into(),
                    detail: "name must be 1..=128 bytes".into(),
                });
            }
            let addresses: Vec<String> = schema::string_array(po, "addresses")?
                .into_iter()
                .map(str::to_string)
                .collect();
            if addresses.is_empty()
                || addresses
                    .iter()
                    .any(|a| a.is_empty() || a.len() > 253 || a.chars().any(char::is_whitespace))
            {
                return Err(TrustError::InvalidField {
                    field: "peers[].addresses".into(),
                    detail: "addresses must be non-empty host addresses".into(),
                });
            }
            peers.push(HostPolicyPeer { id, name, addresses });
        }

        let mut grants = Vec::new();
        let mut grant_sources = std::collections::BTreeSet::new();
        let mut grant_keys = std::collections::BTreeSet::new();
        for g in schema::array(obj, "grants")? {
            let go = schema::object(g, "grant")?;
            schema::only_fields(
                go,
                &[
                    "source_id",
                    "name",
                    "public_key",
                    "remote",
                    "files",
                    "clipboard",
                ],
            )?;
            let source_id = schema::str(go, "source_id")?.to_string();
            if !crate::encoding::is_valid_device_id(&source_id) {
                return Err(TrustError::InvalidField {
                    field: "grants[].source_id".into(),
                    detail: "invalid device id".into(),
                });
            }
            if !grant_sources.insert(source_id.clone()) {
                return Err(TrustError::InvalidField {
                    field: "grants".into(),
                    detail: format!("duplicate grant source_id {source_id}"),
                });
            }
            if !peer_ids.contains(&source_id) {
                return Err(TrustError::InvalidField {
                    field: "grants[].source_id".into(),
                    detail: "grant source_id must be listed in peers".into(),
                });
            }
            let name = schema::str(go, "name")?.to_string();
            if name.is_empty() || name.len() > 128 {
                return Err(TrustError::InvalidField {
                    field: "grants[].name".into(),
                    detail: "name must be 1..=128 bytes".into(),
                });
            }
            let public_key = schema::str(go, "public_key")?.to_string();
            validate_grant_key(&public_key)?;
            if !grant_keys.insert(public_key.clone())
                || !peers.iter().any(|p| p.id == source_id && p.name == name)
            {
                return Err(TrustError::InvalidField {
                    field: "grants".into(),
                    detail: "duplicate SSH key or inconsistent peer binding".into(),
                });
            }
            let remote = RemoteAccess::parse(schema::str(go, "remote")?)?;
            let files = FileAccess::parse(schema::str(go, "files")?)?;
            let clipboard = schema::bool(go, "clipboard")?;
            if remote == RemoteAccess::Deny && files == FileAccess::Deny {
                return Err(TrustError::InvalidField {
                    field: "grants".into(),
                    detail: "grant has no permitted channel".into(),
                });
            }
            if clipboard && remote != RemoteAccess::Control {
                return Err(TrustError::InvalidField {
                    field: "grants[].clipboard".into(),
                    detail: "clipboard=true requires remote=control".into(),
                });
            }
            grants.push(HostPolicyGrant {
                source_id,
                name,
                public_key,
                remote,
                files,
                clipboard,
            });
        }

        let host_policy_keys =
            parse_key_list(schema::array(obj, "host_policy_keys")?, PURPOSE_HOST_POLICY)?;
        if host_policy_keys.is_empty() {
            return Err(TrustError::InvalidField {
                field: "host_policy_keys".into(),
                detail: "at least one host-policy key must be announced".into(),
            });
        }
        let password_ticket_keys = parse_key_list(
            schema::array(obj, "password_ticket_keys")?,
            PURPOSE_PASSWORD_TICKET,
        )?;

        Ok(HostPolicyPayload {
            v,
            target_id,
            target,
            nonce,
            issued_at,
            expires_at,
            policy_revision,
            peers,
            grants,
            host_policy_keys,
            password_ticket_keys,
            signed_duration_s: duration,
        })
    }

    pub fn peer_ids(&self) -> Vec<&str> {
        self.peers.iter().map(|p| p.id.as_str()).collect()
    }

    pub fn grant_for(&self, source_id: &str) -> Option<&HostPolicyGrant> {
        self.grants.iter().find(|g| g.source_id == source_id)
    }
}

/// Verification context supplied by the host agent.
#[derive(Clone, Debug)]
pub struct HostPolicyContext<'a> {
    pub expected_nonce: Option<&'a str>,
    pub expected_target_id: Option<&'a str>,
    pub now: Option<i64>,
    /// Highest `policy_revision` already applied in memory (never loaded from disk as an
    /// authorization input). A lower revision fails closed.
    pub last_applied_policy_revision: Option<u64>,
    pub ttl_max_s: i64,
}

impl<'a> HostPolicyContext<'a> {
    pub fn new(nonce: &'a str, now: i64) -> Self {
        HostPolicyContext {
            expected_nonce: Some(nonce),
            expected_target_id: None,
            now: Some(now),
            last_applied_policy_revision: None,
            ttl_max_s: HOST_POLICY_TTL_MAX_S,
        }
    }
}

#[derive(Clone, Debug)]
pub struct VerifiedHostPolicy {
    pub payload: HostPolicyPayload,
    pub canonical_payload: String,
    pub authenticated_kids: Vec<String>,
    pub ignored_witness_kids: Vec<String>,
    pub signed_duration_s: i64,
    /// Pin state after applying the signed key announcements. Persist this atomically
    /// **before** applying any authorization from the policy.
    pub updated_pins: PinState,
}

/// Verify a host-policy envelope under persisted pre-existing pins. Does not persist the
/// updated pins; the caller must do so before using grants/lease.
pub fn verify_host_policy(
    envelope_json: &str,
    pins: &PinState,
    ctx: &HostPolicyContext<'_>,
) -> Result<VerifiedHostPolicy, TrustError> {
    let envelope = Envelope::parse_str(envelope_json)?;
    verify_host_policy_envelope(&envelope, pins, ctx)
}

pub fn verify_host_policy_value(
    envelope_value: &Value,
    pins: &PinState,
    ctx: &HostPolicyContext<'_>,
) -> Result<VerifiedHostPolicy, TrustError> {
    let envelope = Envelope::from_value(envelope_value)?;
    verify_host_policy_envelope(&envelope, pins, ctx)
}

pub fn verify_host_policy_envelope(
    envelope: &Envelope,
    pins: &PinState,
    ctx: &HostPolicyContext<'_>,
) -> Result<VerifiedHostPolicy, TrustError> {
    let witness = verify_pinned_envelope(
        envelope,
        HOST_POLICY_PREFIX,
        &pins.host_policy_keys,
    )?;
    let payload = HostPolicyPayload::parse(&envelope.payload, ctx.ttl_max_s)?;
    // Context binding.
    if let Some(expected) = ctx.expected_nonce {
        if payload.nonce != expected {
            return Err(TrustError::NonceMismatch);
        }
    }
    if let Some(expected_target) = ctx.expected_target_id {
        if payload.target_id != expected_target {
            return Err(TrustError::TargetMismatch {
                expected: expected_target.to_string(),
                got: payload.target_id.clone(),
            });
        }
    }
    if let Some(now) = ctx.now {
        if payload.issued_at > now + HOST_POLICY_FUTURE_SKEW_S {
            return Err(TrustError::PolicyNotYetValid);
        }
        if payload.expires_at < now {
            return Err(TrustError::PolicyExpired);
        }
    }
    if let Some(last) = ctx.last_applied_policy_revision {
        if payload.policy_revision < last {
            return Err(TrustError::PolicyRevisionRollback {
                got: payload.policy_revision,
                highest: last,
            });
        }
    }
    // Learn only from the verified payload, after verification.
    let new_host = pins.host_policy_keys.merge_announced(&payload.host_policy_keys)?;
    let new_ticket = pins
        .password_ticket_keys
        .merge_announced(&payload.password_ticket_keys)?;
    let mut updated_pins = pins.clone();
    updated_pins.host_policy_keys = new_host;
    updated_pins.password_ticket_keys = new_ticket;
    updated_pins.last_verified_policy_revision = Some(payload.policy_revision);

    Ok(VerifiedHostPolicy {
        canonical_payload: envelope.payload_canonical.clone(),
        payload,
        authenticated_kids: witness.authenticated_kids,
        ignored_witness_kids: witness.ignored_witness_kids,
        signed_duration_s: envelope
            .payload
            .get("expires_at")
            .and_then(|v| v.as_str())
            .and_then(|s| crate::encoding::parse_timestamp(s).ok())
            .zip(
                envelope
                    .payload
                    .get("issued_at")
                    .and_then(|v| v.as_str())
                    .and_then(|s| crate::encoding::parse_timestamp(s).ok()),
            )
            .map(|(e, i)| e - i)
            .unwrap_or(0),
        updated_pins,
    })
}

/// Shared callback type for diagnostics/tests.
pub type VerifiedPolicyHook = Arc<dyn Fn(&VerifiedHostPolicy) + Send + Sync>;

/// Validate that `kid` is well-formed (helper for callers).
pub fn validate_policy_kid(kid: &str) -> Result<(), TrustError> {
    validate_kid(kid)
}
