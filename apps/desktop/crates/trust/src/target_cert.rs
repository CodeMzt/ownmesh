//! Target certificates (`04` §3.3/§5.8, ADR-0011): canonical signed target descriptor
//! binding `target_id`, addresses, transport, SSH host fingerprint, validity, monotonic
//! revision, and random 128-bit `certificate_id`.

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;

use crate::crypto::{sha256, sha256_hex, verify_raw, TARGET_CERTIFICATE_PREFIX};
use crate::encoding::{b64url_decode_64, format_timestamp, is_lower_hex, is_valid_device_id, parse_timestamp, validate_kid};
use crate::error::TrustError;
use crate::json::{schema, to_canonical_string, Value};
use crate::keys::{AuthorityStatus, KeyBinding};

pub const TRANSPORTS: [&str; 2] = ["exchange", "linux-ssh"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetCertificate {
    pub v: i64,
    pub target_id: String,
    pub addresses: Vec<String>,
    pub transport: String,
    pub ssh_host_fingerprint: String,
    pub not_before: i64,
    pub not_after: i64,
    pub revision: u64,
    pub certificate_id: String,
}

impl TargetCertificate {
    pub fn parse(v: &Value) -> Result<Self, TrustError> {
        let obj = schema::object(v, "target_certificate")?;
        schema::only_fields(
            obj,
            &[
                "v",
                "target_id",
                "addresses",
                "transport",
                "ssh_host_fingerprint",
                "not_before",
                "not_after",
                "revision",
                "certificate_id",
            ],
        )?;
        let invalid = |detail: &str| TrustError::CertificateInvalid {
            target_id: obj
                .get("target_id")
                .and_then(|v| v.as_str().map(|s| s.to_string()))
                .unwrap_or_else(|| "<unknown>".into()),
            detail: detail.to_string(),
        };
        let v_num = schema::int(obj, "v").map_err(|_| invalid("v must be integer 1"))?;
        if v_num != 1 {
            return Err(invalid("v must equal 1"));
        }
        let target_id = schema::str(obj, "target_id")
            .map_err(|_| invalid("target_id must be a string"))?
            .to_string();
        if !is_valid_device_id(&target_id) {
            return Err(invalid("target_id is not a valid device id"));
        }
        let addresses = schema::string_array(obj, "addresses")
            .map_err(|_| invalid("addresses must be an array of strings"))?;
        if addresses.is_empty()
            || addresses
                .iter()
                .any(|a| a.is_empty() || a.len() > 253 || a.chars().any(|c| c.is_whitespace()))
        {
            return Err(invalid("addresses must be non-empty host addresses"));
        }
        let addresses: Vec<String> = addresses.into_iter().map(|s| s.to_string()).collect();
        let transport = schema::str(obj, "transport")
            .map_err(|_| invalid("transport must be a string"))?
            .to_string();
        if !TRANSPORTS.contains(&transport.as_str()) {
            return Err(invalid("transport must be exchange or linux-ssh"));
        }
        let ssh_host_fingerprint = schema::str(obj, "ssh_host_fingerprint")
            .map_err(|_| invalid("ssh_host_fingerprint must be a string"))?
            .to_string();
        if ssh_fingerprint_digest(&ssh_host_fingerprint).is_none() {
            return Err(invalid("ssh_host_fingerprint must be SHA256:<base64 32-byte digest>"));
        }
        let not_before_s = schema::str(obj, "not_before").map_err(|_| invalid("not_before"))?;
        let not_after_s = schema::str(obj, "not_after").map_err(|_| invalid("not_after"))?;
        let not_before = parse_timestamp(not_before_s).map_err(|_| invalid("not_before timestamp"))?;
        let not_after = parse_timestamp(not_after_s).map_err(|_| invalid("not_after timestamp"))?;
        if not_after <= not_before {
            return Err(invalid("not_before must be before not_after"));
        }
        let revision_i = schema::int(obj, "revision").map_err(|_| invalid("revision must be integer"))?;
        if revision_i < 1 || revision_i > crate::json::MAX_SAFE_INTEGER {
            return Err(invalid("revision must be a positive safe integer"));
        }
        let revision = revision_i as u64;
        let certificate_id = schema::str(obj, "certificate_id")
            .map_err(|_| invalid("certificate_id must be a string"))?
            .to_string();
        if !is_lower_hex(&certificate_id, 32) {
            return Err(invalid("certificate_id must be 32 lowercase hex characters"));
        }
        Ok(TargetCertificate {
            v: v_num,
            target_id,
            addresses,
            transport,
            ssh_host_fingerprint,
            not_before,
            not_after,
            revision,
            certificate_id,
        })
    }

    pub fn to_value(&self) -> Value {
        Value::object([
            ("v", Value::Int(self.v)),
            ("target_id", Value::str(&self.target_id)),
            (
                "addresses",
                Value::Array(self.addresses.iter().map(Value::str).collect()),
            ),
            ("transport", Value::str(&self.transport)),
            ("ssh_host_fingerprint", Value::str(&self.ssh_host_fingerprint)),
            ("not_before", Value::str(format_timestamp(self.not_before))),
            ("not_after", Value::str(format_timestamp(self.not_after))),
            ("revision", Value::Int(self.revision as i64)),
            ("certificate_id", Value::str(&self.certificate_id)),
        ])
    }

    /// Parsed 32-byte digest from `SHA256:<base64>`.
    pub fn ssh_host_digest(&self) -> [u8; 32] {
        ssh_fingerprint_digest(&self.ssh_host_fingerprint).expect("validated at parse")
    }

    pub fn valid_at(&self, now: i64) -> bool {
        self.not_before <= now && now <= self.not_after
    }
}

/// Parse `SHA256:<standard base64 of 32 bytes>` (padding required). Returns the 32-byte
/// digest.
pub fn ssh_fingerprint_digest(fingerprint: &str) -> Option<[u8; 32]> {
    let b64 = fingerprint.strip_prefix("SHA256:")?;
    if b64.is_empty() || b64.len() > 44 || b64.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let bytes = STANDARD.decode(b64.as_bytes()).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

/// Canonical `SHA256:<std base64 with padding>` fingerprint for an SSH public-key blob.
pub fn ssh_fingerprint_for_key_blob(key_blob: &[u8]) -> String {
    format!("SHA256:{}", STANDARD.encode(sha256(key_blob)))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCertificate {
    pub certificate: TargetCertificate,
    pub kid: String,
    pub canonical_document: String,
    pub document_sha256: String,
}

/// Last accepted certificate for a target (persisted high-water mark).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptedCertificate {
    pub revision: u64,
    pub certificate_id: String,
    pub document_sha256: String,
    pub kid: String,
}

/// Verify an embedded `certificate:{document, signature, kid}` object. The signer must be
/// an `active`, `retiring`, or retained `verify_only` authority key (`next`, `retired`, and
/// unknown keys never verify certificates).
pub fn verify_embedded_certificate(
    embedded: &Value,
    authorities: &BTreeMap<String, (KeyBinding, AuthorityStatus)>,
    now: Option<i64>,
) -> Result<VerifiedCertificate, TrustError> {
    let obj = schema::object(embedded, "certificate")?;
    schema::only_fields(obj, &["document", "signature", "kid"])?;
    let kid = schema::str(obj, "kid")?.to_string();
    validate_kid(&kid)?;
    let sig_b64 = schema::str(obj, "signature")?;
    let signature = b64url_decode_64(sig_b64, "signature")?;
    let document_value = schema::need(obj, "document")?;
    let cert = TargetCertificate::parse(document_value).map_err(|e| match e {
        TrustError::CertificateInvalid { detail, .. } => TrustError::CertificateInvalid {
            target_id: document_value
                .get("target_id")
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_else(|| "<unknown>".into()),
            detail,
        },
        other => other,
    })?;
    let (binding, status) = authorities
        .get(&kid)
        .ok_or_else(|| TrustError::CertificateSignatureInvalid {
            target_id: cert.target_id.clone(),
            kid: kid.clone(),
        })?;
    if !status.can_verify_certificate() {
        return Err(TrustError::CertificateSignatureInvalid {
            target_id: cert.target_id.clone(),
            kid: kid.clone(),
        });
    }
    if let Some(now) = now {
        if now < binding.not_before {
            return Err(TrustError::CertificateNotYetValid {
                target_id: cert.target_id.clone(),
                kid: kid.clone(),
            });
        }
        if now > binding.not_after {
            return Err(TrustError::CertificateExpired {
                target_id: cert.target_id.clone(),
                kid: kid.clone(),
            });
        }
        if now < cert.not_before {
            return Err(TrustError::CertificateNotYetValid {
                target_id: cert.target_id.clone(),
                kid: kid.clone(),
            });
        }
        if now > cert.not_after {
            return Err(TrustError::CertificateExpired {
                target_id: cert.target_id.clone(),
                kid: kid.clone(),
            });
        }
    }
    let verifying_key = binding.verifying_key()?;
    let canonical_document = to_canonical_string(document_value);
    let mut message = Vec::with_capacity(TARGET_CERTIFICATE_PREFIX.len() + canonical_document.len());
    message.extend_from_slice(TARGET_CERTIFICATE_PREFIX.as_bytes());
    message.extend_from_slice(canonical_document.as_bytes());
    if !verify_raw(&verifying_key, &message, &signature) {
        return Err(TrustError::CertificateSignatureInvalid {
            target_id: cert.target_id.clone(),
            kid: kid.clone(),
        });
    }
    let document_sha256 = sha256_hex(canonical_document.as_bytes());
    Ok(VerifiedCertificate {
        certificate: cert,
        kid,
        canonical_document,
        document_sha256,
    })
}

/// Enforce strictly increasing per-target revision (or an identical-document replay).
pub fn check_certificate_monotonic(
    accepted: &VerifiedCertificate,
    previous: Option<&AcceptedCertificate>,
) -> Result<(), TrustError> {
    let Some(prev) = previous else { return Ok(()) };
    let cert = &accepted.certificate;
    if cert.revision < prev.revision {
        return Err(TrustError::CertificateStaleRevision {
            target_id: cert.target_id.clone(),
            got: cert.revision,
            highest: prev.revision,
        });
    }
    if cert.revision == prev.revision
        && (cert.certificate_id != prev.certificate_id
            || accepted.document_sha256 != prev.document_sha256)
    {
        return Err(TrustError::CertificateRevisionConflict {
            target_id: cert.target_id.clone(),
            revision: cert.revision,
        });
    }
    Ok(())
}

/// Standalone target certificate verification for tests/tooling: `(kid, public_key)` is a
/// single authority key; signature is checked over the document with the registered prefix.
pub fn verify_standalone(
    document: &Value,
    kid: &str,
    public_key_b64: &str,
    signature_b64: &str,
) -> Result<VerifiedCertificate, TrustError> {
    validate_kid(kid)?;
    let certificate = TargetCertificate::parse(document)?;
    let key = crate::crypto::parse_ed25519_public_key(public_key_b64, "public_key")?;
    let signature = b64url_decode_64(signature_b64, "signature")?;
    let canonical_document = to_canonical_string(document);
    let mut message = Vec::with_capacity(TARGET_CERTIFICATE_PREFIX.len() + canonical_document.len());
    message.extend_from_slice(TARGET_CERTIFICATE_PREFIX.as_bytes());
    message.extend_from_slice(canonical_document.as_bytes());
    if !verify_raw(&key, &message, &signature) {
        return Err(TrustError::CertificateSignatureInvalid {
            target_id: certificate.target_id.clone(),
            kid: kid.to_string(),
        });
    }
    let document_sha256 = sha256_hex(canonical_document.as_bytes());
    Ok(VerifiedCertificate {
        certificate,
        kid: kid.to_string(),
        canonical_document,
        document_sha256,
    })
}
