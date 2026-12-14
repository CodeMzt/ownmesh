//! Shared signed-envelope format `{payload:<object>, signatures:[{kid, signature}]}`
//! (`04` §3.3, ADR-0011).

use crate::encoding::{b64url_decode_64, validate_kid};
use crate::error::TrustError;
use crate::json::{schema, to_canonical_string, Value};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeSignature {
    pub kid: String,
    /// Unpadded base64url signature exactly as received (verified to be canonical).
    pub signature: String,
    pub signature_bytes: [u8; 64],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    /// Verified to be a JSON object.
    pub payload: Value,
    /// Canonical `rfc8785-style-v1` bytes of `payload` (signing input suffix).
    pub payload_canonical: String,
    pub signatures: Vec<EnvelopeSignature>,
}

impl Envelope {
    /// Parse an envelope from an already-parsed JSON value. Enforces exact fields,
    /// well-formed `kid`s, canonical unpadded base64url 64-byte signatures, and unique
    /// `kid`s across the signature list (duplicates fail before any verification).
    pub fn from_value(root: &Value) -> Result<Self, TrustError> {
        let obj = schema::object(root, "envelope")?;
        schema::only_fields(obj, &["payload", "signatures"])?;
        let payload = schema::need(obj, "payload")?.clone();
        if payload.as_object().is_none() {
            return Err(TrustError::InvalidField {
                field: "payload".into(),
                detail: "payload must be a JSON object".into(),
            });
        }
        let sig_values = schema::array(obj, "signatures")?;
        if sig_values.is_empty() {
            return Err(TrustError::NoSignatures);
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut signatures = Vec::with_capacity(sig_values.len());
        for item in sig_values {
            let so = schema::object(item, "signature")?;
            schema::only_fields(so, &["kid", "signature"])?;
            let kid = schema::str(so, "kid")?.to_string();
            validate_kid(&kid)?;
            let sig_str = match schema::need(so, "signature")? {
                Value::Str(s) => s.clone(),
                _ => {
                    return Err(TrustError::InvalidSignatureEncoding {
                        detail: "signature must be a string".into(),
                    })
                }
            };
            let signature_bytes = b64url_decode_64(&sig_str, "signature")?;
            if !seen.insert(kid.clone()) {
                return Err(TrustError::DuplicateKid { kid });
            }
            signatures.push(EnvelopeSignature {
                kid,
                signature: sig_str,
                signature_bytes,
            });
        }
        let payload_canonical = to_canonical_string(&payload);
        Ok(Envelope {
            payload,
            payload_canonical,
            signatures,
        })
    }

    pub fn parse_str(json: &str) -> Result<Self, TrustError> {
        let value = crate::json::parse_json(json)?;
        Self::from_value(&value)
    }

    /// Reconstruct the envelope JSON value (canonical field order is applied on serialization).
    pub fn to_value(&self) -> Value {
        Value::object([
            ("payload", self.payload.clone()),
            (
                "signatures",
                Value::Array(
                    self.signatures
                        .iter()
                        .map(|s| {
                            Value::object([
                                ("kid", Value::str(&s.kid)),
                                ("signature", Value::str(&s.signature)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }
}
