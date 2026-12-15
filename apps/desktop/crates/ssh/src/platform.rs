//! OS-vault signer architecture (`G1-15`, `04` §4.6/§4.7, `08` §9.1).
//!
//! Production device keys never enter the WebView and are never exported to disk or IPC:
//! * Windows: non-exportable P-256 key handle in CNG (platform credential vault); signing
//!   happens inside the backend handle.
//! * Linux: P-256 key material is read from Secret Service into zeroized memory and used
//!   through `SoftwareP256Signer`-style ephemeral signing; nothing is written to files.
//!
//! This milestone delivers the trait boundary, the platform cfg modules, and compile-time
//! `VaultUnavailable` fail-closed behavior for the native CNG / Secret Service backends
//! (live OS vault verification is tracked as remaining platform work). No code path writes
//! a private key to a temporary or permanent file.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::signer::{DeviceSigner, SshKeyAlgorithm, SoftwareP256Signer};
use crate::SshError;

/// OS vault backend boundary. Implementations map a stable key id to a non-exportable
/// (or zeroized-memory) P-256 signing key.
pub trait VaultSignerBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn public_key_openssh(&self, key_id: &str) -> Result<String, SshError>;
    fn public_key_b64url(&self, key_id: &str) -> Result<String, SshError>;
    fn sign_ssh(&self, key_id: &str, data: &[u8]) -> Result<Vec<u8>, SshError>;
}

/// `DeviceSigner` backed by a `VaultSignerBackend`. Public key metadata is cached at open
/// time; signing delegates to the backend for the key id.
pub struct OsVaultSigner<B: VaultSignerBackend> {
    backend: B,
    key_id: String,
    public_key_openssh: String,
    public_key_b64url: String,
}

impl<B: VaultSignerBackend> std::fmt::Debug for OsVaultSigner<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsVaultSigner")
            .field("backend", &self.backend.backend_name())
            .field("key_id", &self.key_id)
            .field("public_key_b64url", &self.public_key_b64url)
            .finish()
    }
}

impl<B: VaultSignerBackend> OsVaultSigner<B> {
    pub fn open(backend: B, key_id: impl Into<String>) -> Result<Self, SshError> {
        let key_id = key_id.into();
        if key_id.is_empty() {
            return Err(SshError::InvalidInput("empty vault key id".into()));
        }
        let public_key_openssh = backend.public_key_openssh(&key_id)?;
        let public_key_b64url = backend.public_key_b64url(&key_id)?;
        crate::signer::verify_key_binding(&public_key_b64url, &public_key_openssh)?;
        Ok(OsVaultSigner {
            backend,
            key_id,
            public_key_openssh,
            public_key_b64url,
        })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn backend_name(&self) -> &'static str {
        self.backend.backend_name()
    }
}

impl<B: VaultSignerBackend> DeviceSigner for OsVaultSigner<B> {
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
        self.backend.sign_ssh(&self.key_id, data)
    }

    fn backend_name(&self) -> &'static str {
        self.backend.backend_name()
    }
}

/// Test-only in-memory vault backend (never used in production builds of the app). Keeps
/// software signers keyed by id so the OS-vault architecture can be exercised end to end.
#[derive(Default)]
pub struct MemoryVaultBackend {
    keys: BTreeMap<String, Arc<SoftwareP256Signer>>,
}

impl MemoryVaultBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_software(&mut self, key_id: impl Into<String>, signer: Arc<SoftwareP256Signer>) {
        self.keys.insert(key_id.into(), signer);
    }
}

impl VaultSignerBackend for MemoryVaultBackend {
    fn backend_name(&self) -> &'static str {
        "memory-vault-test"
    }

    fn public_key_openssh(&self, key_id: &str) -> Result<String, SshError> {
        self.keys
            .get(key_id)
            .map(|s| s.public_key_openssh())
            .ok_or_else(|| SshError::VaultUnavailable(format!("key {key_id} not found")))
    }

    fn public_key_b64url(&self, key_id: &str) -> Result<String, SshError> {
        self.keys
            .get(key_id)
            .map(|s| s.public_key_b64url())
            .ok_or_else(|| SshError::VaultUnavailable(format!("key {key_id} not found")))
    }

    fn sign_ssh(&self, key_id: &str, data: &[u8]) -> Result<Vec<u8>, SshError> {
        self.keys
            .get(key_id)
            .ok_or_else(|| SshError::VaultUnavailable(format!("key {key_id} not found")))?
            .sign_ssh(data)
    }
}

#[cfg(windows)]
pub mod windows_cng {
    //! Windows CNG non-exportable P-256 signer backend.
    //!
    //! Planned implementation: open the persisted CNG key with `NCryptOpenKey` from the
    //! machine/user storage provider, export only the public blob for `public_key_*`, and
    //! sign the SSH auth payload with `NCryptSignHash(NCRYPT_SILENT_FLAG)` so the private
    //! key never leaves the CNG handle. Until that wiring lands, opening fails closed with
    //! `VaultUnavailable`; the desktop never falls back to a temporary key file or OpenSSH.
    use super::VaultSignerBackend;
    use crate::SshError;

    #[derive(Debug, Default)]
    pub struct WindowsCngBackend;

    const UNAVAILABLE: &str =
        "Windows CNG non-exportable P-256 signer is not wired in this milestone (no temporary key files exist)";

    impl VaultSignerBackend for WindowsCngBackend {
        fn backend_name(&self) -> &'static str {
            "windows-cng"
        }
        fn public_key_openssh(&self, _key_id: &str) -> Result<String, SshError> {
            Err(SshError::VaultUnavailable(UNAVAILABLE.into()))
        }
        fn public_key_b64url(&self, _key_id: &str) -> Result<String, SshError> {
            Err(SshError::VaultUnavailable(UNAVAILABLE.into()))
        }
        fn sign_ssh(&self, _key_id: &str, _data: &[u8]) -> Result<Vec<u8>, SshError> {
            Err(SshError::VaultUnavailable(UNAVAILABLE.into()))
        }
    }
}

#[cfg(target_os = "linux")]
pub mod linux_secret_service {
    //! Linux Secret Service signer backend.
    //!
    //! Planned implementation: fetch the P-256 private scalar from Secret Service into
    //! zeroized memory (libsecret), construct an ephemeral `SoftwareP256Signer`, and zero
    //! it on drop. No plaintext fallback file is permitted; locked/unavailable keyring
    //! returns `VaultUnavailable`. Native keyring wiring is tracked as platform work.
    use super::VaultSignerBackend;
    use crate::SshError;

    #[derive(Debug, Default)]
    pub struct LinuxSecretServiceBackend;

    const UNAVAILABLE: &str =
        "Linux Secret Service P-256 signer is not wired in this milestone (no temporary key files exist)";

    impl VaultSignerBackend for LinuxSecretServiceBackend {
        fn backend_name(&self) -> &'static str {
            "linux-secret-service"
        }
        fn public_key_openssh(&self, _key_id: &str) -> Result<String, SshError> {
            Err(SshError::VaultUnavailable(UNAVAILABLE.into()))
        }
        fn public_key_b64url(&self, _key_id: &str) -> Result<String, SshError> {
            Err(SshError::VaultUnavailable(UNAVAILABLE.into()))
        }
        fn sign_ssh(&self, _key_id: &str, _data: &[u8]) -> Result<Vec<u8>, SshError> {
            Err(SshError::VaultUnavailable(UNAVAILABLE.into()))
        }
    }
}

/// Compile-time platform backend selection name.
pub fn platform_vault_backend_name() -> &'static str {
    #[cfg(windows)]
    {
        "windows-cng"
    }
    #[cfg(target_os = "linux")]
    {
        "linux-secret-service"
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        "unsupported"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_vault_backend_drives_os_vault_signer_architecture() {
        let software = Arc::new(SoftwareP256Signer::from_seed([3u8; 32]).unwrap());
        let mut backend = MemoryVaultBackend::new();
        backend.insert_software("device-1", software.clone());
        let signer = OsVaultSigner::open(backend, "device-1").unwrap();
        assert_eq!(signer.backend_name(), "memory-vault-test");
        assert_eq!(signer.public_key_openssh(), software.public_key_openssh());
        assert_eq!(signer.public_key_b64url(), software.public_key_b64url());
        assert_eq!(
            signer.sign_ssh(b"hello").unwrap(),
            software.sign_ssh(b"hello").unwrap()
        );
        // Unknown key id fails closed.
        let mut backend2 = MemoryVaultBackend::new();
        backend2.insert_software("other", software.clone());
        assert!(matches!(
            OsVaultSigner::open(backend2, "missing").unwrap_err(),
            SshError::VaultUnavailable(_)
        ));
    }

    #[test]
    fn platform_backend_selection_and_fail_closed() {
        let name = platform_vault_backend_name();
        #[cfg(windows)]
        {
            assert_eq!(name, "windows-cng");
            let err = OsVaultSigner::open(windows_cng::WindowsCngBackend, "device-1").unwrap_err();
            assert_eq!(err.code(), "VAULT_UNAVAILABLE");
            assert!(matches!(err, SshError::VaultUnavailable(_)));
        }
        #[cfg(target_os = "linux")]
        {
            assert_eq!(name, "linux-secret-service");
            let err = OsVaultSigner::open(linux_secret_service::LinuxSecretServiceBackend, "device-1").unwrap_err();
            assert_eq!(err.code(), "VAULT_UNAVAILABLE");
        }
    }
}
