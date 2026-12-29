//! Linux Secret Service backend built on the safe `libsecret` (0.9) Rust binding.
//!
//! Never shells out to `secret-tool`, contains no `unsafe` code, and never falls back to
//! plaintext files. Reuse libsecret's default service, but search and check lock state on
//! each operation.

use std::collections::HashMap;
use std::sync::Mutex;

use gtk::gio::Cancellable;
use libsecret::prelude::{CollectionExt, CollectionExtManual, ItemExt, ServiceExt};
use libsecret::{
    password_store_sync, Collection, CollectionFlags, Error as SecretError, Item, Schema,
    SchemaAttributeType, SchemaFlags, SearchFlags, Service, ServiceFlags, COLLECTION_DEFAULT,
};
use zeroize::Zeroizing;

use super::{is_valid_vault_key, SecretVault, VaultError, MAX_SECRET_BYTES};

const BACKEND_NAME: &str = "linux-secret-service";
const SCHEMA_NAME: &str = "app.ownmesh.desktop.vault";
const ATTR_APPLICATION: &str = "application";
const ATTR_KEY: &str = "key";
const APPLICATION_VALUE: &str = "ownmesh-desktop";
const NO_CANCEL: Option<&Cancellable> = None;

fn vault_schema() -> Schema {
    let attrs = HashMap::from([
        (ATTR_APPLICATION, SchemaAttributeType::String),
        (ATTR_KEY, SchemaAttributeType::String),
    ]);
    Schema::new(SCHEMA_NAME, SchemaFlags::NONE, attrs)
}

fn item_attrs(key: &str) -> HashMap<&'static str, &str> {
    HashMap::from([(ATTR_APPLICATION, APPLICATION_VALUE), (ATTR_KEY, key)])
}

fn item_label(key: &str) -> String {
    format!("OwnMesh.Desktop.Vault/{key}")
}

fn map_error(err: &gtk::glib::Error, fallback: VaultError) -> VaultError {
    if err.matches(SecretError::IsLocked) {
        VaultError::Unavailable
    } else {
        fallback
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SearchDecision {
    Missing,
    FoundUnlocked,
    LockedOrUnavailable,
}

fn classify_search(item_locked: &[bool], default_locked: Option<bool>) -> SearchDecision {
    if item_locked.iter().any(|&locked| locked) {
        return SearchDecision::LockedOrUnavailable;
    }
    if !item_locked.is_empty() {
        return SearchDecision::FoundUnlocked;
    }
    match default_locked {
        Some(false) => SearchDecision::Missing,
        Some(true) | None => SearchDecision::LockedOrUnavailable,
    }
}

fn open_service() -> Result<Service, VaultError> {
    // Collections hold weak service references. Keep the same default service as
    // password_store_sync alive while GLib dispatches delayed item notifications.
    Service::sync(
        ServiceFlags::OPEN_SESSION | ServiceFlags::LOAD_COLLECTIONS,
        NO_CANCEL,
    )
    .map_err(|_| VaultError::Unavailable)
}

fn default_collection_locked(service: &Service) -> Result<Option<bool>, VaultError> {
    let coll = Collection::for_alias_sync(
        Some(service),
        COLLECTION_DEFAULT.as_str(),
        CollectionFlags::NONE,
        NO_CANCEL,
    )
    .map_err(|_| VaultError::Unavailable)?;
    Ok(coll.map(|c| c.is_locked()))
}

fn search_all(service: &Service, schema: &Schema, key: &str) -> Result<Vec<Item>, VaultError> {
    let mut found = Vec::new();
    for coll in service.collections() {
        let items = coll
            .search_sync(Some(schema), item_attrs(key), SearchFlags::ALL, NO_CANCEL)
            .map_err(|_| VaultError::Unavailable)?;
        found.extend(items);
    }
    Ok(found)
}

/// Linux Secret Service vault (`org.freedesktop.secrets` via `libsecret`).
#[derive(Default)]
pub struct LinuxSecretServiceVault {
    lock: Mutex<()>,
}

impl LinuxSecretServiceVault {
    pub fn new() -> Self {
        Self::default()
    }
}

impl std::fmt::Debug for LinuxSecretServiceVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxSecretServiceVault")
            .field("backend", &BACKEND_NAME)
            .finish()
    }
}

impl SecretVault for LinuxSecretServiceVault {
    fn backend_name(&self) -> &'static str {
        BACKEND_NAME
    }

    fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>, VaultError> {
        if !is_valid_vault_key(key) {
            return Err(VaultError::InvalidKey);
        }
        let _guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let service = open_service()?;
        let items = search_all(&service, &vault_schema(), key)?;
        let states: Vec<bool> = items.iter().map(ItemExt::is_locked).collect();
        let default_locked = if states.is_empty() {
            default_collection_locked(&service)?
        } else {
            None
        };
        match classify_search(&states, default_locked) {
            SearchDecision::Missing => return Ok(None),
            SearchDecision::LockedOrUnavailable => return Err(VaultError::Unavailable),
            SearchDecision::FoundUnlocked => {}
        }
        let item = &items[0];
        item.load_secret_sync(NO_CANCEL)
            .map_err(|e| map_error(&e, VaultError::OperationFailed))?;
        let secret = item.secret().ok_or(VaultError::Unavailable)?;
        let bytes = Zeroizing::new(secret.get());
        if bytes.len() > MAX_SECRET_BYTES {
            return Err(VaultError::TooLarge);
        }
        std::str::from_utf8(&bytes)
            .map(|s| Some(Zeroizing::new(s.to_string())))
            .map_err(|_| VaultError::OperationFailed)
    }

    fn set(&self, key: &str, value: &str) -> Result<(), VaultError> {
        if !is_valid_vault_key(key) {
            return Err(VaultError::InvalidKey);
        }
        if value.len() > MAX_SECRET_BYTES {
            return Err(VaultError::TooLarge);
        }
        let _guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let service = open_service()?;
        if default_collection_locked(&service)? != Some(false) {
            return Err(VaultError::Unavailable);
        }
        password_store_sync(
            Some(&vault_schema()),
            item_attrs(key),
            Some(COLLECTION_DEFAULT.as_str()),
            &item_label(key),
            value,
            NO_CANCEL,
        )
        .map_err(|e| map_error(&e, VaultError::OperationFailed))
    }

    fn delete(&self, key: &str) -> Result<(), VaultError> {
        if !is_valid_vault_key(key) {
            return Err(VaultError::InvalidKey);
        }
        let _guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let service = open_service()?;
        let items = search_all(&service, &vault_schema(), key)?;
        let states: Vec<bool> = items.iter().map(ItemExt::is_locked).collect();
        let default_locked = if states.is_empty() {
            default_collection_locked(&service)?
        } else {
            None
        };
        match classify_search(&states, default_locked) {
            SearchDecision::Missing => return Ok(()),
            SearchDecision::LockedOrUnavailable => return Err(VaultError::Unavailable),
            SearchDecision::FoundUnlocked => {}
        }
        for item in &items {
            item.delete_sync(NO_CANCEL)
                .map_err(|e| map_error(&e, VaultError::OperationFailed))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_search_separates_missing_from_locked_or_unavailable() {
        assert_eq!(classify_search(&[], Some(false)), SearchDecision::Missing);
        assert_eq!(
            classify_search(&[], Some(true)),
            SearchDecision::LockedOrUnavailable
        );
        assert_eq!(
            classify_search(&[], None),
            SearchDecision::LockedOrUnavailable
        );
        assert_eq!(
            classify_search(&[true], Some(false)),
            SearchDecision::LockedOrUnavailable
        );
        assert_eq!(
            classify_search(&[false, true], None),
            SearchDecision::LockedOrUnavailable
        );
        assert_eq!(
            classify_search(&[false], None),
            SearchDecision::FoundUnlocked
        );
    }

    #[test]
    fn validates_key_and_size_before_calling_secret_service() {
        let vault = LinuxSecretServiceVault::new();
        assert_eq!(vault.backend_name(), "linux-secret-service");
        assert_eq!(vault.get("bad key"), Err(VaultError::InvalidKey));
        assert_eq!(vault.delete("bad key!"), Err(VaultError::InvalidKey));
        assert_eq!(
            vault.set("journal/aead_key_v1", &"x".repeat(MAX_SECRET_BYTES + 1)),
            Err(VaultError::TooLarge)
        );
        assert_eq!(
            format!("{vault:?}"),
            "LinuxSecretServiceVault { backend: \"linux-secret-service\" }"
        );
    }

    #[test]
    #[ignore = "requires a disposable, unlocked Secret Service and G_DEBUG=fatal-criticals"]
    fn dispatches_item_notifications_after_vault_calls() {
        assert_eq!(
            std::env::var("OWNMESH_TEST_PRIVATE_KEYRING").as_deref(),
            Ok("1")
        );
        assert_eq!(std::env::var("G_DEBUG").as_deref(), Ok("fatal-criticals"));
        // Match the GUI: GLib dispatches collection changes while a worker uses the vault.
        gtk::glib::MainContext::default()
            .block_on(gtk::gio::spawn_blocking(|| {
                let keys = ["membership", "url", "subscription", "signer"]
                    .map(|name| format!("test/{}/{name}", std::process::id()));
                let vault = LinuxSecretServiceVault::new();
                for _ in 0..3 {
                    for key in &keys {
                        assert!(vault.get(key).unwrap().is_none());
                        vault.set(key, "test-only").unwrap();
                    }
                    for key in &keys {
                        assert_eq!(vault.get(key).unwrap().unwrap().as_str(), "test-only");
                    }
                    for key in &keys {
                        vault.delete(key).unwrap();
                        assert!(vault.get(key).unwrap().is_none());
                    }
                }
            }))
            .unwrap();
    }
}
