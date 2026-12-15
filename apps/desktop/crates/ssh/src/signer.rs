//! Device SSH signer abstraction (`G1-15`, `04` §4.7, `08` §9.1).
//!
//! The SSH client only ever sees a `DeviceSigner` trait object. Production backends hold a
//! non-exportable P-256 key (Windows CNG) or load it into zeroized memory from the Linux
//! Secret Service. No system OpenSSH, no ssh-agent fallback, and no temporary key files
//! are used. `SoftwareP256Signer` is a deterministic test signer (P-256 ECDSA, RFC 6979).

use std::sync::Arc;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::SshError;

pub const SSH_ECDSA_P256_ALGORITHM: &str = "ecdsa-sha2-nistp256";
pub const SSH_ECDSA_P256_CURVE: &str = "nistp256";

/// Current desktop pairing uses P-256 ECDSA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SshKeyAlgorithm {
    EcdsaP256,
}

impl SshKeyAlgorithm {
    pub fn ssh_name(&self) -> &'static str {
        match self {
            SshKeyAlgorithm::EcdsaP256 => SSH_ECDSA_P256_ALGORITHM,
        }
    }
}

/// Pluggable device signer. Implementations must never expose raw private key bytes to
/// callers, IPC, or disk.
pub trait DeviceSigner: Send + Sync {
    fn algorithm(&self) -> SshKeyAlgorithm;
    /// OpenSSH public key line (`ecdsa-sha2-nistp256 AAAA...`).
    fn public_key_openssh(&self) -> String;
    /// Complete 65-byte SEC1 P-256 point as canonical unpadded base64url (the value
    /// carried in signed host-policy grant `public_key` fields).
    fn public_key_b64url(&self) -> String;
    /// Produce an SSH signature blob `string(alg) || string(sig)` over `data`.
    fn sign_ssh(&self, data: &[u8]) -> Result<Vec<u8>, SshError>;
    fn backend_name(&self) -> &'static str;
}

/// SSH wire `string` encoding (u32 big-endian length + bytes).
pub fn ssh_write_string(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

/// SSH wire `mpint` encoding of an unsigned big-endian integer: strip leading zeros, add
/// a leading 0x00 when the high bit is set, encode as `string`; zero encodes as length 0.
pub fn ssh_write_mpint(out: &mut Vec<u8>, unsigned_be: &[u8]) {
    let mut i = 0;
    while i < unsigned_be.len() && unsigned_be[i] == 0 {
        i += 1;
    }
    let v = &unsigned_be[i..];
    if v.is_empty() {
        out.extend_from_slice(&0u32.to_be_bytes());
        return;
    }
    let pad = (v[0] & 0x80) != 0;
    out.extend_from_slice(&((v.len() + usize::from(pad)) as u32).to_be_bytes());
    if pad {
        out.push(0);
    }
    out.extend_from_slice(v);
}

/// Build the ECDSA P-256 public key blob and OpenSSH line for an uncompressed point.
pub fn p256_public_key_blob(uncompressed_point: &[u8]) -> Result<Vec<u8>, SshError> {
    if uncompressed_point.len() != 65
        || uncompressed_point[0] != 0x04
        || p256::PublicKey::from_sec1_bytes(uncompressed_point).is_err()
    {
        return Err(SshError::Signer("P-256 point must be 65-byte uncompressed SEC1".into()));
    }
    let mut blob = Vec::with_capacity(104);
    ssh_write_string(&mut blob, SSH_ECDSA_P256_ALGORITHM.as_bytes());
    ssh_write_string(&mut blob, SSH_ECDSA_P256_CURVE.as_bytes());
    ssh_write_string(&mut blob, uncompressed_point);
    Ok(blob)
}

/// Verify that vault metadata and the OpenSSH wire identity refer to exactly
/// the same P-256 point before presenting either to a peer.
pub(crate) fn verify_key_binding(point: &str, openssh: &str) -> Result<(), SshError> {
    let raw = URL_SAFE_NO_PAD
        .decode(point)
        .map_err(|_| SshError::Signer("invalid device key encoding".into()))?;
    let blob = p256_public_key_blob(&raw)?;
    let expected = format!("{SSH_ECDSA_P256_ALGORITHM} {}", STANDARD.encode(blob));
    if expected != openssh || URL_SAFE_NO_PAD.encode(raw) != point {
        return Err(SshError::Signer("inconsistent device key binding".into()));
    }
    Ok(())
}

/// Encode a raw 64-byte ECDSA signature (`r || s`) as an SSH ECDSA signature blob:
/// `string("ecdsa-sha2-nistp256") || string(mpint(r) || mpint(s))`.
pub fn encode_ecdsa_p256_signature_blob(raw_rs: &[u8; 64]) -> Vec<u8> {
    let mut sig_inner = Vec::with_capacity(72);
    ssh_write_mpint(&mut sig_inner, &raw_rs[..32]);
    ssh_write_mpint(&mut sig_inner, &raw_rs[32..]);
    let mut out = Vec::with_capacity(4 + SSH_ECDSA_P256_ALGORITHM.len() + 4 + sig_inner.len());
    ssh_write_string(&mut out, SSH_ECDSA_P256_ALGORITHM.as_bytes());
    ssh_write_string(&mut out, &sig_inner);
    out
}

/// Deterministic software P-256 test signer. Holds the seed in zeroized memory and
/// reconstructs the signing key per signature. Never use for production device keys.
pub struct SoftwareP256Signer {
    seed: Zeroizing<[u8; 32]>,
    public_key_openssh: String,
    public_key_b64url: String,
    public_key_blob: Vec<u8>,
}

impl std::fmt::Debug for SoftwareP256Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SoftwareP256Signer")
            .field("backend", &"software-test-only")
            .field("public_key_b64url", &self.public_key_b64url)
            .finish()
    }
}

impl SoftwareP256Signer {
    pub fn from_seed(seed: [u8; 32]) -> Result<Self, SshError> {
        let seed = Zeroizing::new(seed);
        let signing = SigningKey::from_slice(&seed[..])
            .map_err(|e| SshError::Signer(format!("invalid P-256 seed: {e}")))?;
        let public = signing.verifying_key().to_encoded_point(false);
        let point = public.as_bytes();
        let blob = p256_public_key_blob(point)?;
        let public_key_openssh = format!(
            "{SSH_ECDSA_P256_ALGORITHM} {}",
            STANDARD.encode(&blob)
        );
        let public_key_b64url = URL_SAFE_NO_PAD.encode(point);
        Ok(SoftwareP256Signer {
            seed,
            public_key_openssh,
            public_key_b64url,
            public_key_blob: blob,
        })
    }

    pub fn generate() -> Result<Self, SshError> {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        Self::from_seed(seed)
    }

    pub fn public_key_blob(&self) -> &[u8] {
        &self.public_key_blob
    }

    fn signing_key(&self) -> Result<SigningKey, SshError> {
        SigningKey::from_slice(&self.seed[..])
            .map_err(|e| SshError::Signer(format!("invalid P-256 seed: {e}")))
    }
}

impl DeviceSigner for SoftwareP256Signer {
    fn algorithm(&self) -> SshKeyAlgorithm {
        SshKeyAlgorithm::EcdsaP256
    }

    fn public_key_openssh(&self) -> String {
        self.public_key_openssh.clone()
    }

    fn public_key_b64url(&self) -> String {
        self.public_key_b64url.clone()
    }

    fn sign_ssh(&self, data: &[u8]) -> Result<Vec<u8>, SshError> {
        let signing = self.signing_key()?;
        let signature: Signature = signing.sign(data);
        let raw: [u8; 64] = signature.to_bytes().into();
        Ok(encode_ecdsa_p256_signature_blob(&raw))
    }

    fn backend_name(&self) -> &'static str {
        "software-p256-test"
    }
}

/// Adapter that lets a `DeviceSigner` sign through the OS vault abstraction without
/// exposing private bytes. `OsVaultSigner` is what production call sites use; tests use
/// `SoftwareP256Signer` directly or through `MemoryVaultBackend`.
pub type SharedSigner = Arc<dyn DeviceSigner>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p256_public_key_format() {
        let signer = SoftwareP256Signer::from_seed([7u8; 32]).unwrap();
        let openssh = signer.public_key_openssh();
        let (alg, b64) = openssh.split_once(' ').unwrap();
        assert_eq!(alg, "ecdsa-sha2-nistp256");
        let blob = STANDARD.decode(b64).unwrap();
        assert_eq!(blob, signer.public_key_blob());
        // Parse as an actual ssh-key public key and compare fingerprints.
        let parsed = russh::keys::PublicKey::from_openssh(&openssh).unwrap();
        assert_eq!(parsed.to_bytes().unwrap(), blob);
        assert_eq!(signer.public_key_b64url().len(), 87);
        let point = URL_SAFE_NO_PAD.decode(signer.public_key_b64url()).unwrap();
        assert_eq!(point[0], 4);
        assert_eq!(p256_public_key_blob(&point).unwrap(), signer.public_key_blob);
        verify_key_binding(&signer.public_key_b64url(), &openssh).unwrap();
        let other = SoftwareP256Signer::from_seed([8u8; 32]).unwrap();
        assert!(verify_key_binding(&other.public_key_b64url(), &openssh).is_err());
        assert!(verify_key_binding(&URL_SAFE_NO_PAD.encode(&point[1..33]), &openssh).is_err());
        let mut invalid = [0u8; 65];
        invalid[0] = 4;
        assert!(p256_public_key_blob(&invalid).is_err());
        // Deterministic for the same seed, different across seeds.
        let again = SoftwareP256Signer::from_seed([7u8; 32]).unwrap();
        assert_eq!(again.public_key_b64url(), signer.public_key_b64url());
        let other = SoftwareP256Signer::generate().unwrap();
        assert_ne!(other.public_key_b64url(), signer.public_key_b64url());
        assert_ne!(other.public_key_openssh(), signer.public_key_openssh());
    }

    #[test]
    fn ssh_signature_blob_structure_and_rfc6979_determinism() {
        let signer = SoftwareP256Signer::from_seed([9u8; 32]).unwrap();
        let sig1 = signer.sign_ssh(b"user-auth-data").unwrap();
        let sig2 = signer.sign_ssh(b"user-auth-data").unwrap();
        assert_eq!(sig1, sig2, "p256 crate uses deterministic RFC6979 signing");
        // Parse SSH signature blob: string alg + string sig.
        let mut r = &sig1[..];
        let alg_len = u32::from_be_bytes(r[..4].try_into().unwrap()) as usize;
        r = &r[4..];
        assert_eq!(&r[..alg_len], b"ecdsa-sha2-nistp256");
        r = &r[alg_len..];
        let inner_len = u32::from_be_bytes(r[..4].try_into().unwrap()) as usize;
        let inner = &r[4..4 + inner_len];
        assert_eq!(r.len(), 4 + inner_len);
        // Decode mpint r and mpint s and verify with ssh-key's verifier.
        let (r_bytes, rest) = read_mpint(inner);
        let (s_bytes, rest2) = read_mpint(rest);
        assert!(rest2.is_empty());
        let mut raw = [0u8; 64];
        raw[32 - r_bytes.len()..32].copy_from_slice(&r_bytes);
        raw[64 - s_bytes.len()..].copy_from_slice(&s_bytes);
        let sig: Signature = Signature::from_slice(&raw).unwrap();
        let parsed = russh::keys::PublicKey::from_openssh(&signer.public_key_openssh()).unwrap();
        // Verify through ssh-key's ECDSA P-256 verification using the SSH blob.
        use p256::ecdsa::signature::Verifier;
        use russh::keys::ssh_key;
        // Reconstruct verifying key from the raw point inside the parsed SSH key.
        let ssh_key::public::KeyData::Ecdsa(ecdsa) = parsed.key_data() else {
            panic!("expected ecdsa key");
        };
        assert_eq!(ecdsa.curve(), ssh_key::EcdsaCurve::NistP256);
        let point = ecdsa.as_sec1_bytes();
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).unwrap();
        vk.verify(b"user-auth-data", &sig).unwrap();
        assert!(vk.verify(b"other-data", &sig).is_err());

        // Decode and verify through the same ssh-key implementation russh uses.
        use russh::keys::ssh_encoding::Decode as _;
        let parsed_pub = russh::keys::PublicKey::from_openssh(&signer.public_key_openssh()).unwrap();
        let mut slice = &sig1[..];
        let decoded = russh::keys::ssh_key::Signature::decode(&mut slice)
            .expect("ssh-key Signature::decode");
        assert!(slice.is_empty(), "signature blob must be fully consumed");
        <russh::keys::PublicKey as russh::keys::signature::Verifier<
            russh::keys::ssh_key::Signature,
        >>::verify(&parsed_pub, b"user-auth-data", &decoded)
        .expect("ssh-key verifies our signature blob");
    }

    fn read_mpint<'a>(input: &'a [u8]) -> (Vec<u8>, &'a [u8]) {
        let len = u32::from_be_bytes(input[..4].try_into().unwrap()) as usize;
        let mut bytes = input[4..4 + len].to_vec();
        while bytes.first() == Some(&0) {
            bytes.remove(0);
        }
        (bytes, &input[4 + len..])
    }

    #[test]
    fn mpint_encoding_rules() {
        let mut out = Vec::new();
        ssh_write_mpint(&mut out, &[0, 0]);
        assert_eq!(out, vec![0, 0, 0, 0]);
        out.clear();
        ssh_write_mpint(&mut out, &[0x00, 0x80]);
        assert_eq!(out, vec![0, 0, 0, 2, 0x00, 0x80]);
        out.clear();
        ssh_write_mpint(&mut out, &[0x7f, 0x01]);
        assert_eq!(out, vec![0, 0, 0, 2, 0x7f, 0x01]);
    }
}
