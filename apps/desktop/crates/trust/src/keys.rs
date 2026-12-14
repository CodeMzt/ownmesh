//! Authority, host-policy and password-ticket key objects and the authority key status
//! state machine (`04` §3.3/§4.4, ADR-0011, G3-02).

use std::collections::BTreeMap;

use ed25519_dalek::VerifyingKey;

use crate::crypto::parse_ed25519_public_key;
use crate::encoding::{format_timestamp, is_valid_kid, parse_timestamp, validate_kid};
use crate::error::TrustError;
use crate::json::{schema, Value};

pub const PURPOSE_TARGET_AUTHORITY: &str = "target-authority";
pub const PURPOSE_HOST_POLICY: &str = "host-policy";
pub const PURPOSE_PASSWORD_TICKET: &str = "password-ticket";

/// Canonical key binding without signer status (`{kid, purpose, public_key, not_before,
/// not_after}`). Once learned, a binding is immutable for its `kid`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyBinding {
    pub kid: String,
    pub purpose: String,
    pub public_key: String,
    pub not_before: i64,
    pub not_after: i64,
}

impl KeyBinding {
    pub fn parse(v: &Value, expected_purpose: &str) -> Result<Self, TrustError> {
        let obj = schema::object(v, "key")?;
        schema::only_fields(
            obj,
            &["kid", "purpose", "public_key", "not_before", "not_after"],
        )?;
        Self::from_map(obj, expected_purpose)
    }

    fn from_map(
        obj: &BTreeMap<String, Value>,
        expected_purpose: &str,
    ) -> Result<Self, TrustError> {
        let kid = schema::str(obj, "kid")?.to_string();
        validate_kid(&kid)?;
        let purpose = schema::str(obj, "purpose")?.to_string();
        if purpose != expected_purpose {
            return Err(TrustError::InvalidField {
                field: "purpose".into(),
                detail: format!("expected {expected_purpose}, got {purpose}"),
            });
        }
        let public_key = schema::str(obj, "public_key")?.to_string();
        parse_ed25519_public_key(&public_key, "public_key")?;
        if public_key.len() != 43 {
            return Err(TrustError::InvalidEncoding {
                field: "public_key".into(),
                detail: "expected 43-char unpadded base64url".into(),
            });
        }
        let not_before_s = schema::str(obj, "not_before")?;
        let not_after_s = schema::str(obj, "not_after")?;
        let not_before = parse_timestamp(not_before_s).map_err(|_| TrustError::InvalidField {
            field: "not_before".into(),
            detail: "invalid canonical UTC timestamp".into(),
        })?;
        let not_after = parse_timestamp(not_after_s).map_err(|_| TrustError::InvalidField {
            field: "not_after".into(),
            detail: "invalid canonical UTC timestamp".into(),
        })?;
        if not_after <= not_before {
            return Err(TrustError::InvalidField {
                field: "not_before".into(),
                detail: "not_before must be strictly before not_after".into(),
            });
        }
        Ok(KeyBinding {
            kid,
            purpose,
            public_key,
            not_before,
            not_after,
        })
    }

    pub fn to_value(&self) -> Value {
        Value::object([
            ("kid", Value::str(&self.kid)),
            ("purpose", Value::str(&self.purpose)),
            ("public_key", Value::str(&self.public_key)),
            ("not_before", Value::str(format_timestamp(self.not_before))),
            ("not_after", Value::str(format_timestamp(self.not_after))),
        ])
    }

    pub fn verifying_key(&self) -> Result<VerifyingKey, TrustError> {
        parse_ed25519_public_key(&self.public_key, "public_key")
    }

    /// All fields except `kid`/`purpose` (key material and validity) must be identical.
    pub fn same_material(&self, other: &KeyBinding) -> bool {
        self.kid == other.kid
            && self.purpose == other.purpose
            && self.public_key == other.public_key
            && self.not_before == other.not_before
            && self.not_after == other.not_after
    }

    pub fn current_at(&self, now: i64) -> bool {
        self.not_before <= now && now <= self.not_after
    }
}

/// Authority signer status. `verify_only` and `retired` are permanent tombstones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityStatus {
    Active,
    Next,
    Retiring,
    VerifyOnly,
    Retired,
}

impl AuthorityStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthorityStatus::Active => "active",
            AuthorityStatus::Next => "next",
            AuthorityStatus::Retiring => "retiring",
            AuthorityStatus::VerifyOnly => "verify_only",
            AuthorityStatus::Retired => "retired",
        }
    }

    pub fn parse(s: &str) -> Result<Self, TrustError> {
        match s {
            "active" => Ok(AuthorityStatus::Active),
            "next" => Ok(AuthorityStatus::Next),
            "retiring" => Ok(AuthorityStatus::Retiring),
            "verify_only" => Ok(AuthorityStatus::VerifyOnly),
            "retired" => Ok(AuthorityStatus::Retired),
            _ => Err(TrustError::InvalidField {
                field: "status".into(),
                detail: format!("unknown authority status {s:?}"),
            }),
        }
    }

    /// Only `active` and `retiring` may sign inventory envelopes.
    pub fn can_sign_inventory(&self) -> bool {
        matches!(self, AuthorityStatus::Active | AuthorityStatus::Retiring)
    }

    /// `active`, `retiring`, and retained `verify_only` keys verify target certificates.
    pub fn can_verify_certificate(&self) -> bool {
        matches!(
            self,
            AuthorityStatus::Active | AuthorityStatus::Retiring | AuthorityStatus::VerifyOnly
        )
    }

    pub fn is_tombstone(&self) -> bool {
        matches!(self, AuthorityStatus::VerifyOnly | AuthorityStatus::Retired)
    }

    /// Forward-only state machine from ADR-0011/G3-02.
    pub fn can_transition_to(&self, next: AuthorityStatus) -> bool {
        use AuthorityStatus::*;
        if *self == next {
            return true;
        }
        matches!(
            (self, next),
            (Next, Active)
                | (Next, Retired)
                | (Active, Retiring)
                | (Active, VerifyOnly)
                | (Active, Retired)
                | (Retiring, VerifyOnly)
                | (Retiring, Retired)
                | (VerifyOnly, Retired)
        )
    }
}

/// Status-bearing authority key object (`{kid, purpose:"target-authority", public_key,
/// not_before, not_after, status}`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityKey {
    pub binding: KeyBinding,
    pub status: AuthorityStatus,
}

impl AuthorityKey {
    pub fn parse(v: &Value, expected_purpose: &str) -> Result<Self, TrustError> {
        let obj = schema::object(v, "authority_key")?;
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
        )?;
        let binding = KeyBinding::from_map(obj, expected_purpose)?;
        let status = AuthorityStatus::parse(schema::str(obj, "status")?)?;
        Ok(AuthorityKey { binding, status })
    }

    pub fn to_value(&self) -> Value {
        let mut obj = match self.binding.to_value() {
            Value::Object(m) => m,
            _ => unreachable!(),
        };
        obj.insert("status".into(), Value::str(self.status.as_str()));
        Value::Object(obj)
    }
}

/// Parse a list of canonical (status-less) keys for a fixed purpose, rejecting duplicate
/// `kid`s and any non-canonical entries.
pub fn parse_key_list(
    arr: &[Value],
    expected_purpose: &str,
) -> Result<Vec<KeyBinding>, TrustError> {
    let mut out = Vec::with_capacity(arr.len());
    let mut seen = std::collections::BTreeSet::new();
    for item in arr {
        let binding = KeyBinding::parse(item, expected_purpose)?;
        if !seen.insert(binding.kid.clone()) {
            return Err(TrustError::DuplicateKid {
                kid: binding.kid,
            });
        }
        out.push(binding);
    }
    Ok(out)
}

/// Parse an authority key list, rejecting duplicate `kid`s.
pub fn parse_authority_key_list(
    arr: &[Value],
    expected_purpose: &str,
) -> Result<Vec<AuthorityKey>, TrustError> {
    let mut out = Vec::with_capacity(arr.len());
    let mut seen = std::collections::BTreeSet::new();
    for item in arr {
        let key = AuthorityKey::parse(item, expected_purpose)?;
        if !seen.insert(key.binding.kid.clone()) {
            return Err(TrustError::DuplicateKid {
                kid: key.binding.kid,
            });
        }
        out.push(key);
    }
    Ok(out)
}

/// Validate a raw kid string (helper for parsers that read signatures).
pub fn check_kid(s: &str) -> Result<(), TrustError> {
    if is_valid_kid(s) {
        Ok(())
    } else {
        Err(TrustError::InvalidKid { kid: s.to_string() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_state_machine() {
        use AuthorityStatus::*;
        assert!(Active.can_sign_inventory());
        assert!(Retiring.can_sign_inventory());
        assert!(!Next.can_sign_inventory());
        assert!(!VerifyOnly.can_sign_inventory());
        assert!(!Retired.can_sign_inventory());
        assert!(VerifyOnly.can_verify_certificate());
        assert!(!Retired.can_verify_certificate());
        assert!(!Next.can_verify_certificate());

        assert!(Next.can_transition_to(Active));
        assert!(Active.can_transition_to(Retiring));
        assert!(Active.can_transition_to(VerifyOnly));
        assert!(Retiring.can_transition_to(VerifyOnly));
        assert!(Next.can_transition_to(Retired));
        assert!(Active.can_transition_to(Retired));
        assert!(Retiring.can_transition_to(Retired));
        assert!(VerifyOnly.can_transition_to(Retired));

        assert!(!Retired.can_transition_to(Active));
        assert!(!Retired.can_transition_to(Next));
        assert!(!Retired.can_transition_to(Retiring));
        assert!(!Retired.can_transition_to(VerifyOnly));
        assert!(!VerifyOnly.can_transition_to(Active));
        assert!(!VerifyOnly.can_transition_to(Next));
        assert!(!VerifyOnly.can_transition_to(Retiring));
        assert!(!Next.can_transition_to(VerifyOnly));
        assert!(!Retiring.can_transition_to(Active));
        assert!(!Active.can_transition_to(Next));
        for s in [Active, Next, Retiring, VerifyOnly, Retired] {
            assert!(s.can_transition_to(s));
        }
    }
}
