//! OwnMesh desktop trusted core (`ownmesh-trust`).
//!
//! Pure Rust, no Tauri/OS-UI dependencies. Implements:
//! * strict RFC 8785-style canonical JSON (`json`);
//! * unpadded base64url / `kid` / UUID-free UTC timestamp encodings (`encoding`);
//! * Ed25519 domain-separated signatures (`crypto`);
//! * signed envelope parsing (`envelope`), status-bearing authority keys and forward-only
//!   status state machine (`keys`);
//! * inventory verification with witness-only signatures, authenticated catch-up,
//!   mandatory multi-signing, per-subject sequence/revision/content-digest high-water marks
//!   and per-target certificate monotonicity (`inventory`);
//! * target certificates (`target_cert`);
//! * bootstrap bundles, fingerprints, and locators (`bootstrap`);
//! * host-policy and desktop-password ticket verification under persisted pre-existing pins
//!   (`host_policy`, `desktop_password`);
//! * durable `policy-keys.json` host pins with first-boot-only initialization and atomic
//!   writes (`pin_state`);
//! * suspend-inclusive monotonic clock trait + lease tracker (`lease`).

pub mod bootstrap;
pub mod crypto;
pub mod desktop_password;
pub mod encoding;
pub mod envelope;
pub mod error;
pub mod host_policy;
pub mod inventory;
pub mod json;
pub mod keys;
pub mod lease;
pub mod pin_state;
pub mod target_cert;

pub use bootstrap::{
    build_locator, fingerprint_display, parse_locator, verify_bundle, verify_bundle_for_locator,
    Bundle, BundleOptions, ParsedLocator, VerifiedBundle,
};
pub use crypto::{
    sha256, sha256_hex, DESKTOP_PASSWORD_PREFIX, HOST_POLICY_PREFIX, INVENTORY_PREFIX,
    TARGET_CERTIFICATE_PREFIX,
};
pub use desktop_password::{
    verify_password_ticket, TicketContext, TicketPayload, TicketReplayGuard, VerifiedPasswordTicket,
};
pub use encoding::{format_timestamp, parse_timestamp};
pub use envelope::{Envelope, EnvelopeSignature};
pub use error::{ErrorCode, LocatorError, TrustError};
pub use host_policy::{
    verify_host_policy, verify_host_policy_value, HostPolicyContext, HostPolicyGrant,
    HostPolicyPayload, HostPolicyPeer, VerifiedHostPolicy,
};
pub use inventory::{
    verify_inventory, verify_inventory_for_subject, VerifiedInventory, TrustState, TrustedKey,
    InventoryPayload, Grant, RemoteAccess, FileAccess,
};
pub use keys::{
    AuthorityKey, AuthorityStatus, KeyBinding, PURPOSE_HOST_POLICY, PURPOSE_PASSWORD_TICKET,
    PURPOSE_TARGET_AUTHORITY,
};
pub use lease::{
    lease_deadline_ms, LeaseCallbacks, LeasePhase, LeaseStatus, LeaseTracker, ManualClock,
    MonotonicClock, SystemMonotonicClock,
};
pub use pin_state::{
    atomic_write, load_pin_state, open_or_initialize_pin_state, persist_pin_state, InitialPins,
    LoadedPinState, PinRecord, PinSet, PinState, PinStatus,
};
pub use target_cert::{AcceptedCertificate, TargetCertificate, VerifiedCertificate};
