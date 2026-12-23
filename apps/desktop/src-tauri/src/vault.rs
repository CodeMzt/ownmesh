//! OS vault abstraction (04 §4.6/§4.7, 08 §9.2/§9.4).
//!
//! Secret material (subscription URL/token, journal AEAD key, sealed device P-256 seed,
//! stored VNC credential) lives only in the OS vault:
//! * Windows: Credential Manager generic credentials (per-user, DPAPI-protected by the OS).
//! * Linux: Secret Service via system `libsecret-1.so.0` (loaded dynamically; no `secret-tool`
//!   CLI and no plaintext file fallback). Locked/missing daemon fails closed with
//!   [`VaultError::Unavailable`], distinct from missing keys (`Ok(None)`).
//!
//! [`MemoryVault`] and [`StaticSignerProvider`] exist only as explicitly-constructed test
//! providers; the production wiring in [`crate::AppCore::new`] never uses them.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use ownmesh_ssh::{SharedSigner, SoftwareP256Signer};

use crate::error::CommandError;
use crate::validate::require_device_id;

/// Vault key for the subscription URL (contains the 43-char subscription token).
pub const VAULT_KEY_SUBSCRIPTION_URL: &str = "instance/subscription_url";
/// Vault key for the durable subscription token.
pub const VAULT_KEY_SUBSCRIPTION_TOKEN: &str = "instance/subscription_token";
/// Vault key for the 256-bit transfer-journal AEAD key (unpadded base64url).
pub const VAULT_KEY_JOURNAL_AEAD: &str = "journal/aead_key_v1";

/// Maximum secret size accepted by the vault layer (Credential Manager blob limit is 2560
/// bytes on Windows).
pub const MAX_SECRET_BYTES: usize = 2560;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VaultError {
    #[error("OS secret vault is unavailable")]
    Unavailable,
    #[error("vault operation failed")]
    OperationFailed,
    #[error("invalid vault key")]
    InvalidKey,
    #[error("secret is too large for the vault")]
    TooLarge,
}

/// Secret storage boundary. Implementations never log or format secret values.
pub trait SecretVault: Send + Sync {
    fn backend_name(&self) -> &'static str;
    /// Returns `Ok(None)` when the key does not exist. Unavailable/locked vaults return
    /// `Err(VaultError::Unavailable)` (never a plaintext fallback).
    fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>, VaultError>;
    fn set(&self, key: &str, value: &str) -> Result<(), VaultError>;
    /// Delete a key; deleting a missing key succeeds.
    fn delete(&self, key: &str) -> Result<(), VaultError>;
}

pub fn is_valid_vault_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 128
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':'))
}

/// Vault key for the sealed device P-256 seed (32 bytes, hex or unpadded base64url).
pub fn device_seed_vault_key(device_id: &str) -> String {
    format!("signer/p256_seed/{device_id}")
}

/// Vault key for a stored VNC credential bound to target, host key and client key.
pub fn vnc_credential_vault_key(
    target_id: &str,
    host_key_fingerprint: &str,
    signer_public_b64url: &str,
) -> String {
    let binding = format!("{host_key_fingerprint}\n{signer_public_b64url}");
    let digest = ownmesh_trust::crypto::sha256_hex(binding.as_bytes());
    format!("vnc/credential/{target_id}/{}", &digest[..32])
}

// ---------------------------------------------------------------------------------------
// Test / development providers (explicit construction only; never wired by default).
// ---------------------------------------------------------------------------------------

/// In-memory vault for tests and injected test harnesses. Values are zeroized on drop.
#[derive(Default)]
pub struct MemoryVault {
    entries: Mutex<BTreeMap<String, Zeroizing<String>>>,
}

impl MemoryVault {
    pub fn new() -> Self {
        Self::default()
    }
}

impl std::fmt::Debug for MemoryVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryVault").field("backend", &"memory-test").finish()
    }
}

impl SecretVault for MemoryVault {
    fn backend_name(&self) -> &'static str {
        "memory-test-vault"
    }

    fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>, VaultError> {
        if !is_valid_vault_key(key) {
            return Err(VaultError::InvalidKey);
        }
        let guard = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        Ok(guard.get(key).cloned())
    }

    fn set(&self, key: &str, value: &str) -> Result<(), VaultError> {
        if !is_valid_vault_key(key) {
            return Err(VaultError::InvalidKey);
        }
        if value.len() > MAX_SECRET_BYTES {
            return Err(VaultError::TooLarge);
        }
        let mut guard = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        guard.insert(key.to_string(), Zeroizing::new(value.to_string()));
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<(), VaultError> {
        if !is_valid_vault_key(key) {
            return Err(VaultError::InvalidKey);
        }
        let mut guard = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        guard.remove(key);
        Ok(())
    }
}

/// Vault that always fails closed (Linux/unsupported platforms and tests of unavailability).
#[derive(Debug, Default)]
pub struct UnavailableVault {
    backend: &'static str,
}

impl UnavailableVault {
    pub fn new(backend: &'static str) -> Self {
        UnavailableVault { backend }
    }
}

impl SecretVault for UnavailableVault {
    fn backend_name(&self) -> &'static str {
        self.backend
    }
    fn get(&self, _key: &str) -> Result<Option<Zeroizing<String>>, VaultError> {
        Err(VaultError::Unavailable)
    }
    fn set(&self, _key: &str, _value: &str) -> Result<(), VaultError> {
        Err(VaultError::Unavailable)
    }
    fn delete(&self, _key: &str) -> Result<(), VaultError> {
        Err(VaultError::Unavailable)
    }
}

// ---------------------------------------------------------------------------------------
// Windows Credential Manager (per-user generic credentials).
// ---------------------------------------------------------------------------------------

#[cfg(windows)]
pub struct WindowsCredentialVault;

#[cfg(windows)]
impl std::fmt::Debug for WindowsCredentialVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsCredentialVault").finish()
    }
}

#[cfg(windows)]
impl SecretVault for WindowsCredentialVault {
    fn backend_name(&self) -> &'static str {
        "windows-credential-manager"
    }

    fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>, VaultError> {
        use windows_sys::Win32::Foundation::GetLastError;
        use windows_sys::Win32::Security::Credentials::{
            CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC,
        };
        if !is_valid_vault_key(key) {
            return Err(VaultError::InvalidKey);
        }
        const ERROR_NOT_FOUND: u32 = 1168;
        let target = to_wide(&credential_target(key));
        let mut cred_ptr: *mut CREDENTIALW = std::ptr::null_mut();
        // SAFETY: FFI call with a valid NUL-terminated wide string and out-pointer.
        let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            return if code == ERROR_NOT_FOUND {
                Ok(None)
            } else {
                Err(VaultError::OperationFailed)
            };
        }
        if cred_ptr.is_null() {
            return Err(VaultError::OperationFailed);
        }
        // SAFETY: cred_ptr is a valid CREDENTIALW allocated by CredReadW until CredFree.
        let result = unsafe {
            let cred = &*cred_ptr;
            let len = cred.CredentialBlobSize as usize;
            if cred.CredentialBlob.is_null() && len > 0 {
                Err(VaultError::OperationFailed)
            } else if len > MAX_SECRET_BYTES {
                Err(VaultError::TooLarge)
            } else if len == 0 {
                Ok(Some(Zeroizing::new(String::new())))
            } else {
                let bytes = std::slice::from_raw_parts(cred.CredentialBlob, len);
                match std::str::from_utf8(bytes) {
                    Ok(s) => Ok(Some(Zeroizing::new(s.to_string()))),
                    Err(_) => Err(VaultError::OperationFailed),
                }
            }
        };
        unsafe { CredFree(cred_ptr as *const core::ffi::c_void) };
        result
    }

    fn set(&self, key: &str, value: &str) -> Result<(), VaultError> {
        use windows_sys::Win32::Security::Credentials::{
            CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
        };
        if !is_valid_vault_key(key) {
            return Err(VaultError::InvalidKey);
        }
        if value.len() > MAX_SECRET_BYTES {
            return Err(VaultError::TooLarge);
        }
        let mut target = to_wide(&credential_target(key));
        let mut username = to_wide("ownmesh-desktop");
        let mut blob = value.as_bytes().to_vec();
        let cred = CREDENTIALW {
            Flags: 0,
            Type: CRED_TYPE_GENERIC,
            TargetName: target.as_mut_ptr(),
            Comment: std::ptr::null_mut(),
            LastWritten: Default::default(),
            CredentialBlobSize: blob.len() as u32,
            CredentialBlob: blob.as_mut_ptr(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            AttributeCount: 0,
            Attributes: std::ptr::null_mut(),
            TargetAlias: std::ptr::null_mut(),
            UserName: username.as_mut_ptr(),
        };
        // SAFETY: FFI call with a fully-initialised CREDENTIALW borrowing live buffers.
        let ok = unsafe { CredWriteW(&cred, 0) };
        // Best-effort wipe of the temporary blob copy.
        blob.iter_mut().for_each(|b| *b = 0);
        if ok == 0 {
            Err(VaultError::OperationFailed)
        } else {
            Ok(())
        }
    }

    fn delete(&self, key: &str) -> Result<(), VaultError> {
        use windows_sys::Win32::Foundation::GetLastError;
        use windows_sys::Win32::Security::Credentials::{CredDeleteW, CRED_TYPE_GENERIC};
        if !is_valid_vault_key(key) {
            return Err(VaultError::InvalidKey);
        }
        const ERROR_NOT_FOUND: u32 = 1168;
        let target = to_wide(&credential_target(key));
        // SAFETY: FFI call with a valid NUL-terminated wide string.
        let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_NOT_FOUND {
                Ok(())
            } else {
                Err(VaultError::OperationFailed)
            }
        } else {
            Ok(())
        }
    }
}

#[cfg(windows)]
fn credential_target(key: &str) -> String {
    format!("OwnMesh.Desktop.Vault/{key}")
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub use linux::LinuxSecretServiceVault;

/// Select the production OS vault backend for the current platform.
pub fn os_vault() -> Arc<dyn SecretVault> {
    #[cfg(windows)]
    {
        Arc::new(WindowsCredentialVault)
    }
    #[cfg(target_os = "linux")]
    {
        Arc::new(LinuxSecretServiceVault::new())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Arc::new(UnavailableVault::new("os-vault-unwired"))
    }
}

// ---------------------------------------------------------------------------------------
// Device signer providers.
// ---------------------------------------------------------------------------------------

/// Resolves the device P-256 SSH signer for a device id. Signing happens only inside Rust.
pub trait SignerProvider: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn signer_for(&self, device_id: &str) -> Result<SharedSigner, CommandError>;
}

/// Production provider: reads the 32-byte P-256 seed sealed in the OS vault into zeroized
/// memory and builds a `SoftwareP256Signer`.
///
/// Tracked gap: Windows CNG non-exportable handles (`ownmesh_ssh::platform::windows_cng`)
/// are not wired in `ownmesh-ssh` yet; until then this vault-sealed-key path is used and
/// the seed never touches disk except inside the OS vault. Missing key -> `DEVICE_KEY_MISSING`.
pub struct VaultSignerProvider {
    vault: Arc<dyn SecretVault>,
}

impl VaultSignerProvider {
    pub fn new(vault: Arc<dyn SecretVault>) -> Self {
        VaultSignerProvider { vault }
    }
}

impl SignerProvider for VaultSignerProvider {
    fn backend_name(&self) -> &'static str {
        "os-vault-sealed-p256"
    }

    fn signer_for(&self, device_id: &str) -> Result<SharedSigner, CommandError> {
        require_device_id("device_id", device_id)?;
        let key = device_seed_vault_key(device_id);
        let secret = match self.vault.get(&key) {
            Ok(Some(s)) => s,
            Ok(None) => return Err(CommandError::coded("DEVICE_KEY_MISSING", false)),
            Err(_) => return Err(CommandError::vault_unavailable()),
        };
        let seed = parse_seed(&secret)?;
        let seed = Zeroizing::new(seed);
        let signer = SoftwareP256Signer::from_seed(*seed)
            .map_err(|_| CommandError::coded("SIGNER_ERROR", false))?;
        let signer: SharedSigner = Arc::new(signer);
        Ok(signer)
    }
}

fn parse_seed(secret: &str) -> Result<[u8; 32], CommandError> {
    let s = secret.trim();
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            let hi = (s.as_bytes()[i * 2] as char).to_digit(16).unwrap_or(0) as u8;
            let lo = (s.as_bytes()[i * 2 + 1] as char).to_digit(16).unwrap_or(0) as u8;
            *b = (hi << 4) | lo;
        }
        return Ok(out);
    }
    let bytes = ownmesh_trust::encoding::b64url_decode(s)
        .map_err(|_| CommandError::coded("DEVICE_KEY_MISSING", false))?;
    if bytes.len() != 32 {
        return Err(CommandError::coded("DEVICE_KEY_MISSING", false));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Explicit test/development signer provider returning one pre-built signer.
pub struct StaticSignerProvider {
    signer: SharedSigner,
}

impl StaticSignerProvider {
    pub fn new(signer: SharedSigner) -> Self {
        StaticSignerProvider { signer }
    }
}

impl SignerProvider for StaticSignerProvider {
    fn backend_name(&self) -> &'static str {
        self.signer.backend_name()
    }

    fn signer_for(&self, _device_id: &str) -> Result<SharedSigner, CommandError> {
        Ok(self.signer.clone())
    }
}

/// Convenience helper used by tests/tooling to seal a seed in a vault.
pub fn seal_device_seed(vault: &dyn SecretVault, device_id: &str, seed: &[u8; 32]) -> Result<(), CommandError> {
    require_device_id("device_id", device_id)?;
    vault
        .set(&device_seed_vault_key(device_id), &ownmesh_trust::encoding::hex_lower(seed))
        .map_err(|_| CommandError::vault_unavailable())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ownmesh_ssh::DeviceSigner;

    #[test]
    fn memory_vault_roundtrip_and_limits() {
        let vault = MemoryVault::new();
        assert_eq!(vault.backend_name(), "memory-test-vault");
        assert!(vault.get("missing/key").unwrap().is_none());
        vault.set("journal/aead_key_v1", "c2VjcmV0").unwrap();
        assert_eq!(*vault.get("journal/aead_key_v1").unwrap().unwrap(), "c2VjcmV0");
        vault.delete("journal/aead_key_v1").unwrap();
        assert!(vault.get("journal/aead_key_v1").unwrap().is_none());
        assert!(vault.set("k", &"x".repeat(MAX_SECRET_BYTES + 1)).is_err());
        assert!(matches!(vault.get("bad key"), Err(VaultError::InvalidKey)));
        assert!(matches!(vault.get("bad key!"), Err(VaultError::InvalidKey)));
    }

    #[test]
    fn unavailable_vault_fails_closed_and_never_falls_back() {
        let vault = UnavailableVault::new("linux-secret-service");
        assert_eq!(vault.get("signer/p256_seed/dev_a"), Err(VaultError::Unavailable));
        assert_eq!(vault.set("signer/p256_seed/dev_a", "00"), Err(VaultError::Unavailable));
        let provider = VaultSignerProvider::new(Arc::new(vault));
        let err = match provider.signer_for("dev_a") {
            Err(e) => e,
            Ok(_) => panic!("unavailable vault must fail closed"),
        };
        assert_eq!(err.code, "VAULT_UNAVAILABLE");
    }

    #[test]
    fn vault_signs_with_sealed_seed_and_fails_when_missing() {
        let vault = Arc::new(MemoryVault::new());
        let seed = [7u8; 32];
        seal_device_seed(vault.as_ref(), "dev_client", &seed).unwrap();
        let provider = VaultSignerProvider::new(vault.clone());
        let signer = provider.signer_for("dev_client").unwrap();
        let expected = SoftwareP256Signer::from_seed(seed).unwrap();
        assert_eq!(signer.public_key_openssh(), expected.public_key_openssh());
        assert_eq!(signer.public_key_b64url(), expected.public_key_b64url());
        assert_eq!(signer.sign_ssh(b"data").unwrap(), expected.sign_ssh(b"data").unwrap());

        let err = match provider.signer_for("dev_other") {
            Err(e) => e,
            Ok(_) => panic!("missing seed must fail closed"),
        };
        assert_eq!(err.code, "DEVICE_KEY_MISSING");
        // Error output never contains seed bytes.
        let debug = format!("{err:?} {err}");
        assert!(!debug.contains(&"07".repeat(32)));
        // The vault signer reports the documented backend name through a trait object.
        assert_eq!(provider.backend_name(), "os-vault-sealed-p256");
    }
}
