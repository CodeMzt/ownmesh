//! Desktop VncAuth credential derivation and VncAuth DES response (`03` §6.2, `04` §3.3).
//!
//! Credentials exist only in Rust core memory and the OS vault abstraction. They are never
//! formatted into logs (`Debug` prints `[REDACTED]`), never cross IPC to the WebView, and
//! memory is zeroized on drop via `zeroize::Zeroizing`.

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use des::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use des::Des;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::RfbError;

pub const PBKDF2_ITERATIONS: u32 = 600_000;
pub const DERIVED_DKLEN: usize = 6;
pub const DERIVATION_LABEL_PREFIX: &str = "ownmesh/desktop/v1/";
pub const MAX_PASSPHRASE_BYTES: usize = 1024;

/// 8-byte VncAuth credential. Memory is zeroized on drop; `Debug` never prints the bytes.
pub struct Credential {
    bytes: Zeroizing<[u8; 8]>,
}

impl Credential {
    pub(crate) fn from_bytes(bytes: [u8; 8]) -> Self {
        Credential {
            bytes: Zeroizing::new(bytes),
        }
    }

    /// Raw DES key material. Only the Rust RFB core calls this.
    pub fn as_bytes(&self) -> &[u8; 8] {
        &self.bytes
    }
}

impl Clone for Credential {
    fn clone(&self) -> Self {
        Credential::from_bytes(*self.bytes)
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credential([REDACTED])")
    }
}

/// Validate a passphrase per `03` §6.2: valid UTF-8 (guaranteed by `&str`), <= 1024 bytes,
/// no NUL, non-blank after trimming.
pub fn validate_passphrase(passphrase: &str) -> Result<(), RfbError> {
    let bytes = passphrase.as_bytes();
    if bytes.is_empty() {
        return Err(RfbError::InvalidPassphrase("empty passphrase"));
    }
    if bytes.len() > MAX_PASSPHRASE_BYTES {
        return Err(RfbError::InvalidPassphrase("passphrase exceeds 1024 bytes"));
    }
    if bytes.contains(&0) {
        return Err(RfbError::InvalidPassphrase("passphrase contains NUL"));
    }
    if passphrase.trim().is_empty() {
        return Err(RfbError::InvalidPassphrase("passphrase is blank"));
    }
    Ok(())
}

fn validate_peer_id(peer_id: &str) -> Result<(), RfbError> {
    let bytes = peer_id.as_bytes();
    let ok = (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(RfbError::InvalidPeerId)
    }
}

/// Derive the 8-byte VncAuth credential:
/// * an exactly 8-byte printable-ASCII (`0x20..=0x7E`) input is used unchanged;
/// * otherwise `base64url_nopad(PBKDF2-HMAC-SHA256(passphrase, "ownmesh/desktop/v1/" ||
///   target_id, 600000, dkLen=6))`.
pub fn derive_credential(passphrase: &str, peer_id: &str) -> Result<Credential, RfbError> {
    validate_passphrase(passphrase)?;
    validate_peer_id(peer_id)?;
    let pass_bytes = Zeroizing::new(passphrase.as_bytes().to_vec());
    if pass_bytes.len() == 8 && pass_bytes.iter().all(|b| (0x20..=0x7e).contains(b)) {
        let mut out = [0u8; 8];
        out.copy_from_slice(&pass_bytes);
        return Ok(Credential::from_bytes(out));
    }
    let mut salt = Vec::with_capacity(DERIVATION_LABEL_PREFIX.len() + peer_id.len());
    salt.extend_from_slice(DERIVATION_LABEL_PREFIX.as_bytes());
    salt.extend_from_slice(peer_id.as_bytes());
    let dk = pbkdf2_hmac_sha256(&pass_bytes, &salt, PBKDF2_ITERATIONS, DERIVED_DKLEN);
    let encoded = URL_SAFE_NO_PAD.encode(&dk[..]);
    debug_assert_eq!(encoded.len(), 8);
    let mut out = [0u8; 8];
    out.copy_from_slice(encoded.as_bytes());
    Ok(Credential::from_bytes(out))
}

/// PBKDF2-HMAC-SHA256 (RFC 8018) over `hmac` + `sha2`. `dk_len` is small (6 bytes here).
pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    dk_len: usize,
) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(dk_len));
    let mut block_index: u32 = 1;
    while out.len() < dk_len {
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(password).expect("HMAC accepts any key length");
        mac.update(salt);
        mac.update(&block_index.to_be_bytes());
        let mut u = mac.finalize().into_bytes();
        let mut t = u;
        for _ in 1..iterations {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(password)
                .expect("HMAC accepts any key length");
            mac.update(&u);
            u = mac.finalize().into_bytes();
            for (a, b) in t.iter_mut().zip(u.iter()) {
                *a ^= *b;
            }
        }
        let take = (dk_len - out.len()).min(t.len());
        out.extend_from_slice(&t[..take]);
        block_index = block_index.wrapping_add(1);
    }
    out
}

/// Reverse the bits of every key byte (classic VNC `d3des` key convention used by
/// TightVNC/TigerVNC and noVNC).
fn vnc_des_key(credential: &[u8; 8]) -> Zeroizing<[u8; 8]> {
    let mut key = Zeroizing::new([0u8; 8]);
    for i in 0..8 {
        key[i] = credential[i].reverse_bits();
    }
    key
}

/// Compute the 16-byte VncAuth response: DES-ECB encryption of the 16-byte server challenge
/// under the 8-byte credential (VNC bit-order convention).
pub fn vnc_auth_response(credential: &Credential, challenge: &[u8; 16]) -> Zeroizing<[u8; 16]> {
    let key = vnc_des_key(credential.as_bytes());
    let cipher = Des::new(GenericArray::from_slice(&key[..]));
    let mut out = Zeroizing::new([0u8; 16]);
    for chunk in 0..2 {
        let mut block = GenericArray::clone_from_slice(&challenge[chunk * 8..chunk * 8 + 8]);
        cipher.encrypt_block(&mut block);
        out[chunk * 8..chunk * 8 + 8].copy_from_slice(&block);
    }
    out
}

/// Convenience: derive and compute the response straight from a passphrase. The derived
/// credential is zeroized when the function returns.
pub fn vnc_auth_response_for_passphrase(
    passphrase: &str,
    peer_id: &str,
    challenge: &[u8; 16],
) -> Result<Zeroizing<[u8; 16]>, RfbError> {
    let credential = derive_credential(passphrase, peer_id)?;
    Ok(vnc_auth_response(&credential, challenge))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RfbError;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn vnc_auth_matches_novnc_reference_vectors() {
        // Reference responses computed independently with noVNC 1.7.0's core/crypto/des.js
        // (DESECBCipher, DES-ECB, raw password bytes as key).
        let cases: [(&str, [u8; 16], &str); 4] = [
            ("password", [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], "b866924125c8eebb9debc1db61c538e2"),
            ("12345678", [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], "8b9603ea1b649430d595c4247bd2bb95"),
            ("abcdefgh", [0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00], "db98e29833d7f4eaaadb15f10cf5142a"),
            ("OwnMesh!", [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08], "56c46b75a5a1a1a1bcb96af9286e4d2d"),
        ];
        for (password, challenge, expected_hex) in cases {
            // Use the raw 8-byte credential directly (these cases are all 8-byte passwords).
            let raw: [u8; 8] = password.as_bytes().try_into().unwrap();
            let cred = Credential::from_bytes(raw);
            let response = vnc_auth_response(&cred, &challenge);
            assert_eq!(
                response.to_vec(),
                hex(expected_hex),
                "VncAuth response for {password}"
            );
        }
    }

    #[test]
    fn eight_byte_printable_passphrase_is_used_unchanged() {
        let cred = derive_credential("Ab3!xyZ?", "dev_work_pc").unwrap();
        assert_eq!(cred.as_bytes(), b"Ab3!xyZ?");
        // 8 bytes but not printable-ASCII (contains a non-ASCII char or space?) -> derived.
        let cred2 = derive_credential("pässwörd", "dev_work_pc").unwrap();
        assert_eq!(cred2.as_bytes().len(), 8);
        assert_ne!(cred2.as_bytes(), "pässwörd".as_bytes());
        // 8 bytes containing a tab/control char is not printable ASCII -> derived.
        let cred3 = derive_credential("abc\tdefg", "dev_work_pc").unwrap();
        assert_eq!(cred3.as_bytes().len(), 8);
        assert_ne!(cred3.as_bytes(), b"abc\tdefg");
    }

    #[test]
    fn pbkdf2_derivation_matches_node_crypto_reference_vectors() {
        // Reference credentials computed independently with Node v24 crypto.pbkdf2Sync
        // (sha256, 600000 iterations, 6 bytes, base64url unpadded) over
        // "ownmesh/desktop/v1/" + peer_id.
        let cases = [
            ("correct horse battery staple", "dev_work_pc", "kJSq2u96"),
            ("p@ssw0rd-long", "dev_phone_a", "h7IZs50m"),
            ("密码密码密码密码", "dev_work_pc", "DBLXqO53"),
        ];
        for (pass, peer, expected) in cases {
            let cred = derive_credential(pass, peer).unwrap();
            assert_eq!(
                std::str::from_utf8(cred.as_bytes()).unwrap(),
                expected,
                "derived credential for {pass:?}/{peer}"
            );
            assert!(cred.as_bytes().iter().all(|b| (0x20..=0x7e).contains(b)));
        }
    }

    #[test]
    fn passphrase_validation() {
        assert!(matches!(derive_credential("", "dev"), Err(RfbError::InvalidPassphrase(_))));
        assert!(matches!(derive_credential("   \t ", "dev"), Err(RfbError::InvalidPassphrase(_))));
        assert!(matches!(derive_credential("abc\0def", "dev"), Err(RfbError::InvalidPassphrase(_))));
        assert!(matches!(derive_credential(&"a".repeat(1025), "dev"), Err(RfbError::InvalidPassphrase(_))));
        assert!(derive_credential(&"a".repeat(1024), "dev").is_ok());
        assert_eq!(derive_credential("secret", "../bad").unwrap_err().code(), "invalid_peer_id");
        assert_eq!(derive_credential("secret", "").unwrap_err().code(), "invalid_peer_id");
    }

    #[test]
    fn credential_debug_is_redacted() {
        let cred = derive_credential("Ab3!xyZ?", "dev_work_pc").unwrap();
        let s = format!("{cred:?}");
        assert_eq!(s, "Credential([REDACTED])");
        assert!(!s.contains("Ab3"));
        let cloned = cred.clone();
        assert_eq!(cloned.as_bytes(), cred.as_bytes());
    }
}
