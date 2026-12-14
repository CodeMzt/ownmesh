//! Ed25519 domain-separated signing/verification and SHA-256 helpers.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::encoding::{b64url_decode_32, b64url_decode_64, b64url_encode, hex_lower};
use crate::error::TrustError;

/// Signing prefixes (`04` §3.3, `contracts/version.json`). Each is followed directly by
/// the canonical JSON of the payload; there is no trailing newline after the payload.
pub const INVENTORY_PREFIX: &str = "OwnMesh inventory v1\n";
pub const HOST_POLICY_PREFIX: &str = "OwnMesh host policy v1\n";
pub const DESKTOP_PASSWORD_PREFIX: &str = "OwnMesh desktop password v1\n";
pub const TARGET_CERTIFICATE_PREFIX: &str = "OwnMesh target-certificate v1\n";
/// Bootstrap bundles sign `canonical_json(bundle without signature)` with **no prefix**.
pub const BOOTSTRAP_SIGNING_PREFIX: &str = "";
/// Bootstrap fingerprints hash `"OwnMesh bootstrap v1\n" || canonical_json(complete bundle)`.
pub const BOOTSTRAP_FINGERPRINT_PREFIX: &str = "OwnMesh bootstrap v1\n";

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_lower(&sha256(data))
}

/// Parse an Ed25519 public key from canonical unpadded base64url.
pub fn parse_ed25519_public_key(
    public_key_b64: &str,
    field: &str,
) -> Result<VerifyingKey, TrustError> {
    let bytes = b64url_decode_32(public_key_b64, field)?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| TrustError::InvalidEncoding {
        field: field.to_string(),
        detail: format!("invalid Ed25519 public key: {e}"),
    })
}

/// Verify a raw 64-byte Ed25519 signature over `message`.
pub fn verify_raw(key: &VerifyingKey, message: &[u8], signature: &[u8; 64]) -> bool {
    let sig = Signature::from_bytes(signature);
    key.verify_strict(message, &sig).is_ok()
}

/// Verify an unpadded base64url 64-byte Ed25519 signature over `prefix || canonical_payload`.
pub fn verify_prefixed_b64(
    key: &VerifyingKey,
    prefix: &str,
    canonical_payload: &str,
    signature_b64: &str,
) -> Result<(), TrustError> {
    let sig = b64url_decode_64(signature_b64, "signature")?;
    let mut message = Vec::with_capacity(prefix.len() + canonical_payload.len());
    message.extend_from_slice(prefix.as_bytes());
    message.extend_from_slice(canonical_payload.as_bytes());
    if verify_raw(key, &message, &sig) {
        Ok(())
    } else {
        Err(TrustError::InvalidSignatureEncoding {
            detail: "signature does not verify".into(),
        })
    }
}

/// Sign `prefix || canonical_payload` with a raw 32-byte Ed25519 seed, returning unpadded
/// base64url. Used by tests and host-side fixture tooling; production private keys never
/// live in this crate.
pub fn sign_prefixed_b64(seed: &[u8; 32], prefix: &str, canonical_payload: &str) -> String {
    let signing = SigningKey::from_bytes(seed);
    let mut message = Vec::with_capacity(prefix.len() + canonical_payload.len());
    message.extend_from_slice(prefix.as_bytes());
    message.extend_from_slice(canonical_payload.as_bytes());
    b64url_encode(&signing.sign(&message).to_bytes())
}

/// Derive the unpadded base64url Ed25519 public key for a raw 32-byte seed.
pub fn ed25519_public_key_b64(seed: &[u8; 32]) -> String {
    let signing = SigningKey::from_bytes(seed);
    b64url_encode(signing.verifying_key().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_roundtrip() {
        let seed = [7u8; 32];
        let pk_b64 = ed25519_public_key_b64(&seed);
        let key = parse_ed25519_public_key(&pk_b64, "public_key").unwrap();
        let sig = sign_prefixed_b64(&seed, INVENTORY_PREFIX, "{\"v\":1}");
        verify_prefixed_b64(&key, INVENTORY_PREFIX, "{\"v\":1}", &sig).unwrap();
        // Wrong prefix fails.
        assert!(verify_prefixed_b64(&key, HOST_POLICY_PREFIX, "{\"v\":1}", &sig).is_err());
        // Wrong message fails.
        assert!(verify_prefixed_b64(&key, INVENTORY_PREFIX, "{\"v\":2}", &sig).is_err());
    }
}
