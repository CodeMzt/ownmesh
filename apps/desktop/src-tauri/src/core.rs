//! Tauri-independent application core: instance/trust state, Rust-side admin HTTP session,
//! signed inventory verification, host-policy verification + pin persistence, remote desktop
//! orchestration, local root registry and encrypted transfer journal integration.
//!
//! Every Tauri command in `commands.rs` is a thin wrapper over a method on [`AppCore`];
//! all logic here is unit/integration testable without a Tauri runtime or WebView.

pub mod files;
pub mod remote_ops;
pub mod system;
mod onboarding;
mod device_key;
pub use device_key::Pairing;
pub mod transfer;
mod enrollment;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use tokio::sync::watch;
use tokio::time::Instant;
use zeroize::Zeroizing;

use ownmesh_journal::{
    read_source_file, validate_for_resume, JournalKey, JournalStore, ResumeOutcome, RestartReason,
    ReselectReason, RootRegistry, JOURNAL_TTL_DAYS,
};
use ownmesh_rfb::bridge::default_tauri_origins;
use ownmesh_ssh::signer::SharedSigner;
use ownmesh_trust::bootstrap::{
    parse_locator, verify_bundle, verify_bundle_for_locator, BundleOptions, ParsedLocator,
    VerifiedBundle, BUNDLE_MAX_BYTES, LOCATOR_MAX_BYTES,
};
use ownmesh_trust::encoding::{
    format_timestamp, is_valid_device_id, validate_origin,
};
use ownmesh_trust::envelope::Envelope;
use ownmesh_trust::error::ErrorCode;
use ownmesh_trust::host_policy::{
    verify_host_policy, HostPolicyContext, VerifiedHostPolicy, HOST_POLICY_TTL_MAX_S,
};
use ownmesh_trust::inventory::{
    verify_inventory_for_subject, Grant, RemoteAccess, TrustState, VerifiedInventory,
};
use ownmesh_trust::keys::AuthorityKey;
use ownmesh_trust::pin_state::{
    atomic_write, load_pin_state, open_or_initialize_pin_state, persist_pin_state, PinState,
};
use ownmesh_trust::target_cert::TargetCertificate;
use ownmesh_trust::TrustError;

use crate::error::CommandError;
use crate::http::{
    build_http_client, extract_session_cookie, json_to_om, om_to_json, parse_problem,
    parse_server_timestamp, send_raw, ApiOutcome, Problem, RawResponse,
};
use crate::remote::{
    ConnectOutcome, ConnectPlan, CredentialContext, CredentialProvider, DisconnectOutcome,
    PolicyView, QualityOutcome, RemoteManager, RemoteMode, SessionEnded, SessionSummary,
    StartRfbOutcome, TestPassphraseCredentialProvider, VaultCredentialProvider,
};
use crate::validate::{
    require_device_id, require_idempotency_key, require_nonce, require_path_segment,
    AUTH_BODY_LIMIT_BYTES, MAX_API_BODY_BYTES, MAX_BUNDLE_BYTES, MAX_HOST_POLICY_BYTES,
    MAX_PASSWORD_BYTES, MAX_ROOT_PATH_BYTES, MAX_TOTP_CODE_BYTES,
};
use crate::vault::{
    device_seed_vault_key, os_vault, seal_device_seed, vnc_credential_vault_key, MemoryVault,
    SecretVault, SignerProvider, StaticSignerProvider, VaultSignerProvider,
    VAULT_KEY_JOURNAL_AEAD, VAULT_KEY_SUBSCRIPTION_TOKEN, VAULT_KEY_SUBSCRIPTION_URL,
};

pub const MAX_INVENTORY_BYTES: usize = 512 * 1024;
pub const MAX_API_RESPONSE_BYTES: usize = 1024 * 1024;
pub const MAX_PREFS_BYTES: usize = 16 * 1024;
pub const INSTANCE_SCHEMA: u32 = 1;

// ---------------------------------------------------------------------------------------
// Clock
// ---------------------------------------------------------------------------------------

pub trait Clock: Send + Sync {
    fn now_unix(&self) -> i64;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
}

/// Manually-advanced clock for tests.
pub struct ManualClock {
    now: AtomicI64,
}

impl ManualClock {
    pub fn new(now: i64) -> Self {
        ManualClock { now: AtomicI64::new(now) }
    }
    pub fn set(&self, now: i64) {
        self.now.store(now, Ordering::SeqCst);
    }
    pub fn advance(&self, seconds: i64) {
        self.now.fetch_add(seconds, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_unix(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
    }
}

// ---------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct CoreConfig {
    pub app_data_dir: PathBuf,
    /// Development-only: allow `http://127.0.0.1` / `http://localhost` origins and
    /// loopback locators. Never enabled by default in release builds.
    pub allow_insecure_loopback_http: bool,
    /// Optional operator-configured TLS certificate pins (lowercase hex SHA-256 of server
    /// certificate DER) applied to the instance's admin/internal/portal origins.
    pub tls_pins_sha256: Vec<String>,
    pub bridge_origins: Vec<String>,
    /// Test-only override of the host-agent SSH port (production always uses 22380).
    pub ssh_port_override: Option<u16>,
    pub ssh_timeout: Option<Duration>,
    pub client_version: String,
    pub vault_backend_override: Option<&'static str>,
}

impl CoreConfig {
    /// Production configuration rooted at the app-data directory. No compiled deployment
    /// identity: instance origins arrive only from a verified bootstrap bundle.
    pub fn new(app_data_dir: impl Into<PathBuf>) -> Self {
        let dev_http = cfg!(debug_assertions)
            && std::env::var("OWNMESH_DESKTOP_DEV_HTTP").ok().as_deref() == Some("1");
        let pins = std::env::var("OWNMESH_DESKTOP_TLS_PINS_SHA256")
            .map(|v| {
                v.split(',')
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        CoreConfig {
            app_data_dir: app_data_dir.into(),
            allow_insecure_loopback_http: dev_http,
            tls_pins_sha256: pins,
            bridge_origins: default_tauri_origins(),
            ssh_port_override: None,
            ssh_timeout: None,
            client_version: env!("CARGO_PKG_VERSION").to_string(),
            vault_backend_override: None,
        }
    }
}

// ---------------------------------------------------------------------------------------
// Persisted non-secret instance metadata
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceRecord {
    pub id: String,
    pub name: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InstanceRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    overlay: Option<onboarding::Overlay>,
    schema: u32,
    instance_id: String,
    origin: String,
    portal_origin: String,
    internal_origin: String,
    headscale_url: Option<String>,
    device: DeviceRecord,
    bootstrap_id: String,
    fingerprint: String,
    /// Persisted `TrustState::to_persisted_value()` (non-secret trust metadata only).
    trust_state: JsonValue,
    host_policy_key_kids: Vec<String>,
    password_ticket_key_kids: Vec<String>,
    updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SessionState {
    #[serde(skip)]
    cookie: Zeroizing<String>,
    #[serde(skip)]
    csrf: Option<Zeroizing<String>>,
    fresh_until: Option<i64>,
    auth_method: String,
    device: Option<JsonValue>,
    totp_required: Option<bool>,
    expires_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FailClosed {
    pub code: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailClosedView {
    pub code: String,
    pub reason: String,
}

#[derive(Clone)]
struct TargetSnapshot {
    target_id: String,
    name: String,
    addresses: Vec<String>,
    transport: String,
    ssh_host_fingerprint: String,
    grant: Grant,
    certificate: TargetCertificate,
}

impl TargetSnapshot {
    fn relevant_eq(&self, other: &TargetSnapshot) -> bool {
        self.target_id == other.target_id
            && self.addresses == other.addresses
            && self.ssh_host_fingerprint == other.ssh_host_fingerprint
            && self.grant.remote == other.grant.remote
            && self.grant.files == other.grant.files
            && self.grant.clipboard == other.grant.clipboard
            && self.certificate.revision == other.certificate.revision
            && self.certificate.certificate_id == other.certificate.certificate_id
            && self.certificate.addresses == other.certificate.addresses
            && self.certificate.ssh_host_fingerprint == other.certificate.ssh_host_fingerprint
            && self.certificate.not_before == other.certificate.not_before
            && self.certificate.not_after == other.certificate.not_after
    }
}

#[derive(Clone)]
struct InventorySnapshot {
    revision: u64,
    sequence: u64,
    issued_at: i64,
    expires: i64,
    subject_device_id: String,
    targets: Vec<TargetSnapshot>,
    revoked_targets: Vec<String>,
}

impl InventorySnapshot {
    fn target(&self, target_id: &str) -> Option<&TargetSnapshot> {
        self.targets.iter().find(|t| t.target_id == target_id)
    }
    fn is_revoked(&self, target_id: &str) -> bool {
        self.revoked_targets.iter().any(|t| t == target_id)
    }
}

/// Only the trusted inventory verifier publishes deadlines. Each connection
/// retains a separate hard stop at its original certificate expiry.
struct SessionExpiry {
    inventory: watch::Receiver<Instant>,
    certificate: Instant,
}

struct RemoteAuthorization {
    session_epoch: u64,
    revision: u64,
    target: TargetSnapshot,
    expiry: SessionExpiry,
}

impl SessionExpiry {
    async fn elapsed(mut self, active: impl Fn() -> bool) -> bool {
        while active() {
            let deadline = (*self.inventory.borrow_and_update()).min(self.certificate);
            tokio::select! {
                biased;
                changed = self.inventory.changed() => {
                    // Clearing trust also closes all sessions synchronously in
                    // the caller. Do not race its explicit disconnect reason.
                    if changed.is_err() { return false; }
                }
                _ = tokio::time::sleep_until(deadline) => return true,
            }
        }
        false
    }
}

#[derive(Default)]
struct Runtime {
    files: files::FileState,
    password: Option<remote_ops::PasswordAttempt>,
    // Reject late replies from a previous login or a superseded grant.
    session_epoch: u64,
    inventory_epoch: u64,
    instance: Option<InstanceRecord>,
    trust_state: TrustState,
    overlay_node: Option<onboarding::Node>,
    admin_client: Option<reqwest::Client>,
    internal_client: Option<reqwest::Client>,
    session: Option<SessionState>,
    verified_inventory: Option<InventorySnapshot>,
    inventory_deadline: Option<watch::Sender<Instant>>,
    host_last_revision: Option<u64>,
    host_policy: Option<HostPolicyLast>,
    fail_closed: Option<FailClosed>,
}

impl Runtime {
    /// Returns true if the previous authorization already lapsed. Even a
    /// valid replacement cannot revive a session across an authorization gap.
    fn update_inventory_deadline(&mut self, next: &InventorySnapshot, now: i64, start: Instant) -> bool {
        let mut until = start + Duration::from_secs(next.expires.saturating_sub(now).max(0) as u64);
        let mut expired = false;
        if let (Some(old), Some(sender)) = (&self.verified_inventory, &self.inventory_deadline) {
            let previous = *sender.borrow();
            expired = previous <= Instant::now() || old.expires <= now;
            if next.sequence <= old.sequence || next.expires <= old.expires {
                // Replaying the same signed expiry after a clock step never
                // buys more time. A shorter replacement takes effect at once.
                until = until.min(previous);
            } else if !expired {
                until = until.min(previous + Duration::from_secs((next.expires - old.expires) as u64));
            }
            if !expired {
                if previous != until { sender.send_replace(until); }
                return false;
            }
        }
        self.inventory_deadline = Some(watch::channel(until).0);
        expired
    }

    fn session_expiry(&self, cert_until: i64, now: i64) -> Option<SessionExpiry> {
        let inventory = self.inventory_deadline.as_ref()?.subscribe();
        let start = Instant::now();
        if cert_until <= now || *inventory.borrow() <= start { return None; }
        Some(SessionExpiry {
            inventory,
            certificate: start + Duration::from_secs((cert_until - now) as u64),
        })
    }

    fn clear_inventory(&mut self) {
        self.inventory_epoch = self.inventory_epoch.wrapping_add(1);
        self.verified_inventory = None;
        self.password = None;
        self.inventory_deadline = None;
        self.files.clear();
    }

    fn clear_session(&mut self) {
        self.session_epoch = self.session_epoch.wrapping_add(1);
        self.session = None;
        self.clear_inventory();
    }

    fn check_session(&self, expected: u64) -> Result<(), CommandError> {
        if expected != self.session_epoch {
            return Err(CommandError::coded("SESSION_CHANGED", false));
        }
        Ok(())
    }

    fn check_inventory(&self, expected: u64) -> Result<(), CommandError> {
        if expected != self.inventory_epoch {
            return Err(CommandError::coded("INVENTORY_CHANGED", false));
        }
        Ok(())
    }
}

#[derive(Clone)]
struct HostPolicyLast {
    target_id: String,
    policy_revision: u64,
    host_policy_kids: Vec<String>,
    password_ticket_kids: Vec<String>,
}

// ---------------------------------------------------------------------------------------
// Public views (serialized to the WebView; never contain secrets)
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionView {
    pub authenticated: bool,
    pub fresh: bool,
    pub fresh_until: Option<String>,
    pub auth_method: Option<String>,
    pub device: Option<JsonValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionRefView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRefView {
    pub expires_at: String,
}

enum SessionMetadataRefresh {
    Applied,
    Invalid,
    Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HostPinsSummary {
    pub initialized: bool,
    pub host_policy_kids: Vec<String>,
    pub retired_host_policy_kids: Vec<String>,
    pub password_ticket_kids: Vec<String>,
    pub retired_password_ticket_kids: Vec<String>,
    pub last_verified_policy_revision: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedInventorySummary {
    pub revision: u64,
    pub sequence: u64,
    pub issued_at: String,
    pub expires: String,
    pub subject_device_id: String,
    pub target_ids: Vec<String>,
    pub revoked_targets: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstanceView {
    pub configured: bool,
    pub instance_id: Option<String>,
    pub origin: Option<String>,
    pub portal_origin: Option<String>,
    pub internal_origin: Option<String>,
    pub headscale_url: Option<String>,
    pub device: Option<DeviceRecord>,
    pub bootstrap_id: Option<String>,
    pub fingerprint: Option<String>,
    pub updated_at: Option<String>,
    pub fail_closed: Option<FailClosedView>,
    pub session: SessionView,
    pub verified_inventory: Option<VerifiedInventorySummary>,
    pub host_pins: HostPinsSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorityKeySummary {
    pub kid: String,
    pub purpose: String,
    pub public_key: String,
    pub not_before: String,
    pub not_after: String,
    pub status: String,
}

fn authority_key_summary(key: &AuthorityKey) -> AuthorityKeySummary {
    AuthorityKeySummary {
        kid: key.binding.kid.clone(),
        purpose: key.binding.purpose.clone(),
        public_key: key.binding.public_key.clone(),
        not_before: format_timestamp(key.binding.not_before),
        not_after: format_timestamp(key.binding.not_after),
        status: key.status.as_str().to_string(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleSummary {
    pub valid: bool,
    pub fingerprint: String,
    pub fingerprint_display: String,
    pub signer_kid: String,
    pub signer_status: String,
    pub purpose: String,
    pub instance_id: String,
    pub origin: String,
    pub portal_origin: String,
    pub internal_origin: String,
    pub headscale_url: Option<String>,
    pub device: DeviceRecord,
    pub bootstrap_id: String,
    pub issued_at: String,
    pub expires: String,
    pub authority_keys: Vec<AuthorityKeySummary>,
    pub host_policy_key_kids: Vec<String>,
    pub password_ticket_key_kids: Vec<String>,
    pub locator: String,
    pub fetched: bool,
}

fn bundle_summary(verified: &VerifiedBundle, fetched: bool) -> Result<BundleSummary, CommandError> {
    let b = &verified.bundle;
    let locator = verified.locator().map_err(|e| CommandError::from_trust(&e))?;
    Ok(BundleSummary {
        valid: true,
        fingerprint: verified.fingerprint.clone(),
        fingerprint_display: verified.fingerprint_display.clone(),
        signer_kid: verified.signer_kid.clone(),
        signer_status: verified.signer_status.as_str().to_string(),
        purpose: b.purpose.clone(),
        instance_id: b.instance_id.clone(),
        origin: b.origin.clone(),
        portal_origin: b.portal_origin.clone(),
        internal_origin: b.internal_origin.clone(),
        headscale_url: b.headscale_url.clone(),
        device: DeviceRecord {
            id: b.device.id.clone(),
            name: b.device.name.clone(),
            kind: b.device.kind.clone(),
        },
        bootstrap_id: b.bootstrap_id.clone(),
        issued_at: format_timestamp(b.issued_at),
        expires: format_timestamp(b.expires),
        authority_keys: b.authority_keys.iter().map(authority_key_summary).collect(),
        host_policy_key_kids: b.host_policy_keys.iter().map(|k| k.kid.clone()).collect(),
        password_ticket_key_kids: b.password_ticket_keys.iter().map(|k| k.kid.clone()).collect(),
        locator,
        fetched,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleApplyOutcome {
    pub instance_id: String,
    pub fingerprint: String,
    pub fingerprint_display: String,
    pub device: DeviceRecord,
    pub origin: String,
    pub portal_origin: String,
    pub internal_origin: String,
    pub trust_seeded: bool,
    pub host_pins_initialized: bool,
    pub subscription_secrets_stored_in_vault: bool,
    /// Always false in this milestone: `/sub` consumption, join→final profile switching
    /// and local network-service configuration are NOT implemented.
    pub network_profile_applied: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantView {
    pub remote: String,
    pub files: String,
    pub clipboard: bool,
}

fn grant_view(g: &Grant) -> GrantView {
    GrantView {
        remote: g.remote.as_str().to_string(),
        files: g.files.as_str().to_string(),
        clipboard: g.clipboard,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetCertificateView {
    pub revision: u64,
    pub certificate_id: String,
    pub addresses: Vec<String>,
    pub transport: String,
    pub ssh_host_fingerprint: String,
    pub not_before: String,
    pub not_after: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetView {
    pub target_id: String,
    pub name: String,
    pub addresses: Vec<String>,
    pub transport: String,
    pub ssh_host_fingerprint: String,
    pub grant: GrantView,
    pub certificate: TargetCertificateView,
    pub certificate_valid_now: bool,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyTransitionView {
    pub kid: String,
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LearnedKeyView {
    pub kid: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateVerifiedView {
    pub target_id: String,
    pub kid: String,
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InventoryView {
    pub verified: bool,
    pub revision: u64,
    pub sequence: u64,
    pub issued_at: String,
    pub expires: String,
    pub subject_device_id: String,
    pub authenticated_kids: Vec<String>,
    pub ignored_witness_kids: Vec<String>,
    pub key_transitions: Vec<KeyTransitionView>,
    pub learned_keys: Vec<LearnedKeyView>,
    pub certificates_verified: Vec<CertificateVerifiedView>,
    pub targets: Vec<TargetView>,
    pub revoked_targets: Vec<String>,
    pub authority_keys: Vec<AuthorityKeySummary>,
    pub sessions_ended: Vec<SessionEnded>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedKeyView {
    pub kid: String,
    pub purpose: String,
    pub public_key: String,
    pub not_before: String,
    pub not_after: String,
    pub status: String,
    pub added_revision: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedCertificateView {
    pub target_id: String,
    pub revision: u64,
    pub certificate_id: String,
    pub kid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustStateView {
    pub highest_sequence: Option<u64>,
    pub highest_revision: Option<u64>,
    pub content_digest: Option<String>,
    pub keys: Vec<TrustedKeyView>,
    pub certificates: Vec<TrustedCertificateView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustStatusView {
    pub configured: bool,
    pub instance_id: Option<String>,
    pub origin: Option<String>,
    pub fail_closed: Option<FailClosedView>,
    pub trust_state: Option<TrustStateView>,
    pub verified_inventory: Option<VerifiedInventorySummary>,
    pub host_pins: HostPinsSummary,
    pub session: SessionView,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostPolicyPeerView {
    pub id: String,
    pub name: String,
    pub addresses: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostPolicyGrantView {
    pub source_id: String,
    pub name: String,
    pub remote: String,
    pub files: String,
    pub clipboard: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostPolicyView {
    pub verified: bool,
    pub target_id: String,
    pub target: String,
    pub policy_revision: u64,
    pub issued_at: String,
    pub expires_at: String,
    pub signed_duration_s: i64,
    pub authenticated_kids: Vec<String>,
    pub ignored_witness_kids: Vec<String>,
    pub peers: Vec<HostPolicyPeerView>,
    pub grants: Vec<HostPolicyGrantView>,
    pub pins_persisted: bool,
    pub host_policy_kids: Vec<String>,
    pub password_ticket_kids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSummaryView {
    pub configured: bool,
    pub instance_id: Option<String>,
    pub origin: Option<String>,
    pub fail_closed: Option<FailClosedView>,
    pub session: SessionView,
    pub remote_sessions: Vec<SessionSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrepareOutcome {
    pub target_id: String,
    pub mode: String,
    pub effective_mode: String,
    pub control_allowed: bool,
    pub clipboard_allowed: bool,
    pub host: String,
    pub certificate_revision: u64,
    pub certificate_id: String,
    pub inventory_expires: String,
    pub policy: PolicyView,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogoutOutcome {
    pub local_cleared: bool,
    pub server_status: Option<u16>,
    pub sessions_ended: Vec<SessionEnded>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgetPasswordOutcome {
    pub target_id: String,
    pub cleared: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootView {
    pub root_id: String,
    pub display_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalSummaryView {
    pub journal_id: String,
    pub local_root_id: String,
    pub direction: String,
    pub state: String,
    pub total_size: i64,
    pub bytes_committed: i64,
    pub updated_at: i64,
    pub peer_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalScanView {
    pub journals: Vec<JournalSummaryView>,
    pub corrupt_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalCleanupView {
    pub removed_journal_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalResumeView {
    /// `ready` | `needs_reselect` | `restart_required`
    pub outcome: String,
    pub reason: Option<String>,
    pub offset: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustResetOutcome {
    pub reset: bool,
    pub fail_closed_cleared: bool,
    pub sessions_ended: Vec<SessionEnded>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiRequest {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub body: Option<JsonValue>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

// ---------------------------------------------------------------------------------------
// AppCore
// ---------------------------------------------------------------------------------------

struct PendingTransfer {
    req: transfer::EnqueueRequest,
    // Single-file grants never enter the persistent directory registry.
    picked_upload: Option<Arc<dyn transfer::UploadSource>>,
    on_progress: Arc<dyn Fn(transfer::TransferItemView) + Send + Sync>,
    run_id: u64,
}

#[derive(Default)]
struct TransferJobs {
    next_run_id: u64,
    jobs: BTreeMap<String, PendingTransfer>,
}

pub struct AppCore {
    onboarding: tokio::sync::Mutex<Option<onboarding::Pending>>,
    cancel_resume: watch::Sender<()>,
    inventory_fetch: tokio::sync::Mutex<()>,
    files_connecting: tokio::sync::Mutex<()>,
    folder_picker: tokio::sync::Mutex<()>,
    password_writes: Mutex<()>,
    transfer_upload_slot: Arc<tokio::sync::Mutex<()>>,
    transfer_download_slot: Arc<tokio::sync::Mutex<()>>,
    transfer_jobs: Mutex<TransferJobs>,
    config: CoreConfig,
    clock: Arc<dyn Clock>,
    vault: Arc<dyn SecretVault>,
    signers: Arc<dyn SignerProvider>,
    credentials: Arc<dyn CredentialProvider>,
    runtime: Mutex<Runtime>,
    remotes: RemoteManager,
    transfers: transfer::SharedTransferController,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn fail_closed_error(fc: &FailClosed) -> CommandError {
    CommandError::coded("TRUST_FAIL_CLOSED", false)
        .with_details(json!({ "code": fc.code, "reason": fc.reason }))
}

fn problem_code_to_error_code(problem_code: &str, default_code: &str) -> String {
    match problem_code {
        "session_invalid" => "SESSION_INVALID",
        "fresh_login_required" => "FRESH_LOGIN_REQUIRED",
        "step_up_failed" => "STEP_UP_FAILED",
        "rate_limited" => "RATE_LIMITED",
        "restore_quarantined" => "RESTORE_QUARANTINE",
        "maintenance_in_progress" => "MAINTENANCE_IN_PROGRESS",
        "device_state_invalid" => "DEVICE_STATE_INVALID",
        "bootstrap_consumed" => "BUNDLE_CONSUMED",
        "bootstrap_required" | "bootstrap_invalid" => "BUNDLE_INVALID",
        "permission_denied" | "grant_denied" => "GRANT_DENIED",
        "transfer_expired" => "TRANSFER_EXPIRED",
        "transfer_forbidden" => "TRANSFER_FORBIDDEN",
        _ => default_code,
    }
    .to_string()
}

fn problem_to_error(problem: &Problem, default_code: &str) -> CommandError {
    let code = problem_code_to_error_code(&problem.code, default_code);
    let mut details = json!({ "problem_code": problem.code, "status": problem.status });
    if let Some(retry) = problem.retry_after_s {
        details["retry_after_s"] = json!(retry);
    }
    if let Some(recovery) = &problem.recovery {
        details["recovery"] = json!(recovery);
    }
    CommandError::coded(&code, problem.retryable).with_details(details)
}

fn session_invalid_problem() -> Problem {
    Problem {
        code: "session_invalid".to_string(),
        title: Some("Unauthorized".to_string()),
        status: Some(401),
        detail: None,
        retryable: false,
        retry_after_s: None,
        recovery: None,
        request_id: None,
    }
}

fn unconfirmed_response_problem(status: u16) -> Problem {
    Problem {
        code: "unavailable".to_string(),
        title: Some("Unconfirmed response".to_string()),
        status: Some(status),
        detail: None,
        retryable: true,
        retry_after_s: None,
        recovery: None,
        request_id: None,
    }
}

fn strip_sensitive_fields(value: &mut JsonValue) {
    match value {
        JsonValue::Object(map) => {
            // Only display data may leave the Rust HTTP boundary. Enrollment
            // material and server-side session credentials stay out of IPC.
            map.retain(|key, _| !matches!(
                key.to_ascii_lowercase().as_str(),
                "csrf" | "csrf_token" | "cookie" | "set-cookie" | "authorization"
                    | "token" | "auth_key" | "membership_key" | "subscription_url"
                    | "password" | "private_key" | "secret" | "bundle" | "bundle_json"
                    | "locator" | "bundle_locator" | "bootstrap_bundle" | "subscription_token" | "bootstrap_token" | "access_token"
            ));
            for (_, v) in map.iter_mut() {
                strip_sensitive_fields(v);
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                strip_sensitive_fields(item);
            }
        }
        _ => {}
    }
}

fn parse_session_metadata(value: &JsonValue) -> (Option<bool>, Option<i64>) {
    let totp_required = value.get("totp_required").and_then(JsonValue::as_bool);
    // GET /session returns the session ref nested under `session`; older responses
    // carried the absolute expiry at the top level. Prefer the current shape.
    let expires_at = value
        .get("session")
        .and_then(JsonValue::as_object)
        .and_then(|session| session.get("expires_at"))
        .and_then(parse_server_timestamp)
        .or_else(|| value.get("expires_at").and_then(parse_server_timestamp));
    (totp_required, expires_at)
}

fn whitelisted_device(value: Option<&JsonValue>) -> Option<JsonValue> {
    let device = value?.as_object()?;
    let mut out = serde_json::Map::new();
    for key in ["id", "name", "kind", "status"] {
        if let Some(JsonValue::String(text)) = device.get(key) {
            if !text.is_empty() && text.len() <= 256 {
                out.insert(key.to_string(), JsonValue::String(text.clone()));
            }
        }
    }
    (!out.is_empty()).then_some(JsonValue::Object(out))
}

fn session_view_payload(view: &SessionView) -> JsonValue {
    let mut map = serde_json::Map::new();
    map.insert("authenticated".to_string(), json!(view.authenticated));
    map.insert("fresh".to_string(), json!(view.fresh));
    map.insert(
        "fresh_until".to_string(),
        view.fresh_until.clone().map(JsonValue::String).unwrap_or(JsonValue::Null),
    );
    if let Some(device) = view.device.as_ref().and_then(|device| whitelisted_device(Some(device))) {
        map.insert("device".to_string(), device);
    }
    if let Some(totp_required) = view.totp_required {
        map.insert("totp_required".to_string(), json!(totp_required));
    }
    if let Some(session) = &view.session {
        map.insert("session".to_string(), json!({ "expires_at": session.expires_at }));
        // Keep the legacy top-level expiry on the login result alongside the
        // canonical nested session expiry.
        map.insert("expires_at".to_string(), json!(session.expires_at));
    }
    JsonValue::Object(map)
}

/// Build a safe response from a control-plane session payload. Only documented,
/// display-safe session fields are copied; untrusted server extras (session id,
/// CSRF, cookies, tokens, arbitrary nested objects) never cross IPC.
fn public_session_payload_from_server(value: &JsonValue) -> JsonValue {
    let authenticated = value.get("authenticated").and_then(JsonValue::as_bool) == Some(true);
    let (totp_required, expires_at) = parse_session_metadata(value);
    let mut map = serde_json::Map::new();
    map.insert("authenticated".to_string(), json!(authenticated));
    if authenticated {
        let fresh = value.get("fresh").and_then(JsonValue::as_bool).unwrap_or(false);
        let fresh_until = value
            .get("fresh_until")
            .and_then(parse_server_timestamp)
            .map(format_timestamp);
        map.insert("fresh".to_string(), json!(fresh));
        map.insert(
            "fresh_until".to_string(),
            fresh_until.map(JsonValue::String).unwrap_or(JsonValue::Null),
        );
        if let Some(device) = whitelisted_device(value.get("device")) {
            map.insert("device".to_string(), device);
        }
        if let Some(totp_required) = totp_required {
            map.insert("totp_required".to_string(), json!(totp_required));
        }
        if let Some(expires_at) = expires_at {
            let formatted = format_timestamp(expires_at);
            map.insert("session".to_string(), json!({ "expires_at": formatted }));
            // Preserve the legacy top-level expiry only when the server used that shape.
            if value.get("expires_at").is_some() {
                map.insert("expires_at".to_string(), json!(formatted));
            }
        }
    } else {
        map.insert("fresh".to_string(), json!(false));
        map.insert("fresh_until".to_string(), JsonValue::Null);
        if let Some(totp_required) = totp_required {
            map.insert("totp_required".to_string(), json!(totp_required));
        }
    }
    if let Some(https) = value.get("https").and_then(JsonValue::as_bool) {
        map.insert("https".to_string(), json!(https));
    }
    JsonValue::Object(map)
}

fn valid_opaque_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

impl AppCore {
    /// Production constructor: OS vault, vault-sealed device signer, vault-stored credential
    /// provider and the system clock. No development/test provider is ever wired here.
    pub fn new(config: CoreConfig) -> Arc<Self> {
        let vault: Arc<dyn SecretVault> = match config.vault_backend_override {
            Some(name) => Arc::new(crate::vault::UnavailableVault::new(name)),
            None => os_vault(),
        };
        let signers: Arc<dyn SignerProvider> = Arc::new(VaultSignerProvider::new(vault.clone()));
        let credentials: Arc<dyn CredentialProvider> =
            Arc::new(VaultCredentialProvider::new(vault.clone()));
        Self::with_providers(config, vault, signers, credentials, Arc::new(SystemClock))
    }

    /// Constructor with explicit providers (tests, injected harnesses).
    pub fn with_providers(
        config: CoreConfig,
        vault: Arc<dyn SecretVault>,
        signers: Arc<dyn SignerProvider>,
        credentials: Arc<dyn CredentialProvider>,
        clock: Arc<dyn Clock>,
    ) -> Arc<Self> {
        let remotes = RemoteManager::new(
            config.bridge_origins.clone(),
            config.ssh_port_override,
            config.ssh_timeout,
        );
        let mut runtime = Runtime::default();
        if let Err(reason) = load_persisted_instance(&config, &mut runtime) {
            tracing::warn!(code = "instance_state_corrupt", "persisted instance state could not be loaded; failing closed");
            runtime = Runtime {
                fail_closed: Some(FailClosed {
                    code: "TRUST_FAIL_CLOSED".to_string(),
                    reason: reason.to_string(),
                }),
                ..Runtime::default()
            };
        }
        Arc::new(AppCore {
            onboarding: tokio::sync::Mutex::new(None),
            cancel_resume: watch::channel(()).0,
            inventory_fetch: tokio::sync::Mutex::new(()),
            files_connecting: tokio::sync::Mutex::new(()),
            folder_picker: tokio::sync::Mutex::new(()),
            password_writes: Mutex::new(()),
            transfer_upload_slot: Arc::new(tokio::sync::Mutex::new(())),
            transfer_download_slot: Arc::new(tokio::sync::Mutex::new(())),
            transfer_jobs: Mutex::new(TransferJobs::default()),
            config,
            clock,
            vault,
            signers,
            credentials,
            runtime: Mutex::new(runtime),
            remotes,
            transfers: Arc::new(transfer::TransferController::new()),
        })
    }

    pub fn vault(&self) -> &Arc<dyn SecretVault> {
        &self.vault
    }

    pub fn now(&self) -> i64 {
        self.clock.now_unix()
    }

    fn instance_path(&self) -> PathBuf {
        self.config.app_data_dir.join("instance.json")
    }

    fn host_pins_path(&self) -> PathBuf {
        self.config.app_data_dir.join("host-agent").join("policy-keys.json")
    }

    fn roots_path(&self) -> PathBuf {
        self.config.app_data_dir.join("roots.json")
    }

    fn prefs_path(&self) -> PathBuf {
        self.config.app_data_dir.join("prefs.json")
    }

    fn journal_dir(&self) -> PathBuf {
        self.config.app_data_dir.join("transfers-v1")
    }

    fn persist_instance(&self, record: &InstanceRecord) -> Result<(), CommandError> {
        let bytes = serde_json::to_vec_pretty(record).map_err(|_| CommandError::internal())?;
        atomic_write(&self.instance_path(), &bytes).map_err(|e| map_io_trust(&e))
    }

    fn session_view(&self, rt: &Runtime) -> SessionView {
        let now = self.clock.now_unix();
        match &rt.session {
            Some(s) => SessionView {
                authenticated: true,
                fresh: s.fresh_until.map(|t| t > now).unwrap_or(false),
                fresh_until: s.fresh_until.map(format_timestamp),
                auth_method: Some(s.auth_method.clone()),
                device: s.device.clone(),
                totp_required: s.totp_required,
                session: s.expires_at.map(|expires_at| SessionRefView {
                    expires_at: format_timestamp(expires_at),
                }),
            },
            None => SessionView {
                authenticated: false,
                fresh: false,
                fresh_until: None,
                auth_method: None,
                device: None,
                totp_required: None,
                session: None,
            },
        }
    }

    fn host_pins_summary(&self) -> HostPinsSummary {
        match load_pin_state(&self.host_pins_path()) {
            Ok(state) => pin_summary(&state),
            Err(TrustError::PinStateMissing(_)) | Err(TrustError::PinStateUninitialized) => {
                HostPinsSummary::default()
            }
            Err(TrustError::PinStateCorrupt(_)) | Err(TrustError::PinStateVersionUnsupported(_)) => {
                HostPinsSummary {
                    error_code: Some("PIN_STATE_CORRUPT".to_string()),
                    ..HostPinsSummary::default()
                }
            }
            Err(e) => HostPinsSummary {
                error_code: Some(CommandError::from_trust(&e).code),
                ..HostPinsSummary::default()
            },
        }
    }

    fn verified_inventory_summary(&self, rt: &Runtime) -> Option<VerifiedInventorySummary> {
        rt.verified_inventory.as_ref().map(|s| VerifiedInventorySummary {
            revision: s.revision,
            sequence: s.sequence,
            issued_at: format_timestamp(s.issued_at),
            expires: format_timestamp(s.expires),
            subject_device_id: s.subject_device_id.clone(),
            target_ids: s.targets.iter().map(|t| t.target_id.clone()).collect(),
            revoked_targets: s.revoked_targets.clone(),
        })
    }

    // -----------------------------------------------------------------------------------
    // Instance
    // -----------------------------------------------------------------------------------

    pub fn instance_current(&self) -> InstanceView {
        let rt = lock(&self.runtime);
        let session = self.session_view(&rt);
        let verified_inventory = self.verified_inventory_summary(&rt);
        let fail_closed = rt.fail_closed.as_ref().map(|f| FailClosedView {
            code: f.code.clone(),
            reason: f.reason.clone(),
        });
        let host_pins = self.host_pins_summary();
        match &rt.instance {
            Some(inst) => InstanceView {
                configured: true,
                instance_id: Some(inst.instance_id.clone()),
                origin: Some(inst.origin.clone()),
                portal_origin: Some(inst.portal_origin.clone()),
                internal_origin: Some(inst.internal_origin.clone()),
                headscale_url: inst.headscale_url.clone(),
                device: Some(inst.device.clone()),
                bootstrap_id: Some(inst.bootstrap_id.clone()),
                fingerprint: Some(inst.fingerprint.clone()),
                updated_at: Some(format_timestamp(inst.updated_at)),
                fail_closed,
                session,
                verified_inventory,
                host_pins,
            },
            None => InstanceView {
                configured: false,
                instance_id: None,
                origin: None,
                portal_origin: None,
                internal_origin: None,
                headscale_url: None,
                device: None,
                bootstrap_id: None,
                fingerprint: None,
                updated_at: None,
                fail_closed,
                session,
                verified_inventory,
                host_pins,
            },
        }
    }

    pub fn session_state(&self) -> SessionSummaryView {
        let rt = lock(&self.runtime);
        SessionSummaryView {
            configured: rt.instance.is_some(),
            instance_id: rt.instance.as_ref().map(|i| i.instance_id.clone()),
            origin: rt.instance.as_ref().map(|i| i.origin.clone()),
            fail_closed: rt.fail_closed.as_ref().map(|f| FailClosedView {
                code: f.code.clone(),
                reason: f.reason.clone(),
            }),
            session: self.session_view(&rt),
            remote_sessions: self.remotes.summaries(),
        }
    }

    pub fn trust_status(&self) -> TrustStatusView {
        let rt = lock(&self.runtime);
        let trust_state = if rt.instance.is_some() {
            Some(trust_state_view(&rt.trust_state))
        } else {
            None
        };
        TrustStatusView {
            configured: rt.instance.is_some(),
            instance_id: rt.instance.as_ref().map(|i| i.instance_id.clone()),
            origin: rt.instance.as_ref().map(|i| i.origin.clone()),
            fail_closed: rt.fail_closed.as_ref().map(|f| FailClosedView {
                code: f.code.clone(),
                reason: f.reason.clone(),
            }),
            trust_state,
            verified_inventory: self.verified_inventory_summary(&rt),
            host_pins: self.host_pins_summary(),
            session: self.session_view(&rt),
        }
    }

    // -----------------------------------------------------------------------------------
    // Bootstrap bundle inspect / lookup / trust-seed apply
    // -----------------------------------------------------------------------------------

    fn bundle_options(&self, now: i64) -> BundleOptions<'_> {
        BundleOptions {
            now: Some(now),
            allow_insecure_http: self.config.allow_insecure_loopback_http,
            client_version: Some(&self.config.client_version),
        }
    }

    fn parse_locator_input(&self, locator: &str) -> Result<ParsedLocator, CommandError> {
        if locator.len() > LOCATOR_MAX_BYTES {
            return Err(CommandError::too_large("locator", LOCATOR_MAX_BYTES));
        }
        let parsed = parse_locator(locator).map_err(|e| {
            CommandError::coded("BUNDLE_INVALID", false)
                .with_details(json!({ "reason": e.code() }))
        })?;
        if parsed.development_only && !self.config.allow_insecure_loopback_http {
            return Err(CommandError::coded("BUNDLE_INVALID", false)
                .with_details(json!({ "reason": "non_https_origin" })));
        }
        Ok(parsed)
    }

    fn verify_bundle_input(
        &self,
        bundle_json: &str,
        locator: Option<&str>,
    ) -> Result<VerifiedBundle, CommandError> {
        if bundle_json.is_empty() || bundle_json.len() > BUNDLE_MAX_BYTES {
            return Err(CommandError::too_large("bundle", BUNDLE_MAX_BYTES));
        }
        let now = self.clock.now_unix();
        let opts = self.bundle_options(now);
        let result = match locator {
            Some(locator) => {
                let parsed = self.parse_locator_input(locator)?;
                verify_bundle_for_locator(&parsed, bundle_json, &opts)
            }
            None => verify_bundle(bundle_json, &opts),
        };
        // Every bundle verification failure surfaces as BUNDLE_INVALID with the stable
        // vector reason code (plus field/kid when attributable) and never persists trust.
        result.map_err(|e| {
            let mut details = json!({ "reason": e.reason_code() });
            if let Some(field) = e.offending_field() {
                details["field"] = json!(field);
            }
            if let Some(kid) = e.offending_kid() {
                details["kid"] = json!(kid);
            }
            CommandError::coded("BUNDLE_INVALID", false).with_details(details)
        })
    }

    /// Validate a bundle (and optionally its locator binding) without persisting anything.
    pub fn bundle_inspect(
        &self,
        bundle_json: &str,
        locator: Option<&str>,
    ) -> Result<BundleSummary, CommandError> {
        let verified = self.verify_bundle_input(bundle_json, locator)?;
        bundle_summary(&verified, false)
    }

    /// Parse a locator and return its non-secret fields.
    pub fn bootstrap_parse_locator(&self, locator: &str) -> Result<JsonValue, CommandError> {
        let parsed = self.parse_locator_input(locator)?;
        Ok(json!({
            "portal_origin": parsed.portal_origin,
            "bootstrap_id": parsed.bootstrap_id,
            "fingerprint": parsed.fingerprint,
            "development_only": parsed.development_only,
            "locator": parsed.to_locator_string(),
        }))
    }

    /// Non-consuming bootstrap lookup: `GET <s>/api/v1/bootstrap/<b>` with no cookie, token,
    /// body or redirect, ≤ 8 KiB response, then full signature + `s`/`b`/`f` verification.
    /// Nothing is persisted.
    pub async fn bootstrap_lookup(&self, locator: &str) -> Result<BundleSummary, CommandError> {
        let parsed = self.parse_locator_input(locator)?;
        let pins: Vec<String> = {
            let rt = lock(&self.runtime);
            let same_portal = rt
                .instance
                .as_ref()
                .map(|i| i.portal_origin == parsed.portal_origin)
                .unwrap_or(false);
            if same_portal {
                self.config.tls_pins_sha256.clone()
            } else {
                Vec::new()
            }
        };
        let client = build_http_client(&parsed.portal_origin, &pins)?;
        let url = parsed.bundle_fetch_url();
        let headers = vec![
            ("Accept".to_string(), "application/json".to_string()),
            ("Cache-Control".to_string(), "no-store".to_string()),
        ];
        let raw = send_raw(&client, Method::GET, &url, &headers, None, MAX_BUNDLE_BYTES).await?;
        match raw.status {
            200 => {
                let text = raw.body_text();
                let verified = self.verify_bundle_input(&text, Some(locator))?;
                bundle_summary(&verified, true)
            }
            404 => Err(CommandError::coded("BUNDLE_FETCH_FAILED", false)
                .with_details(json!({ "status": 404 }))),
            401 | 403 | 409 | 429 | 503 => {
                let problem = parse_problem(&raw).unwrap_or(Problem {
                    code: format!("http_{}", raw.status),
                    title: None,
                    status: Some(raw.status),
                    detail: None,
                    retryable: raw.status == 429 || raw.status == 503,
                    retry_after_s: raw
                        .retry_after
                        .as_deref()
                        .and_then(|v| v.trim().parse::<u64>().ok()),
                    recovery: None,
                    request_id: None,
                });
                Err(problem_to_error(&problem, "BUNDLE_FETCH_FAILED"))
            }
            _ => Err(CommandError::coded("BUNDLE_FETCH_FAILED", false)
                .with_details(json!({ "status": raw.status }))),
        }
    }

    /// Trust-seed step of `bundle.apply`: verifies the bundle, seeds authority trust state,
    /// initializes managed-host pin state, stores subscription URL/token in the OS vault and
    /// persists non-secret instance metadata. It does NOT consume `/sub`, fetch join/final
    /// profiles or configure the local network service. Interactive enrollment uses first_device_confirm.
    pub async fn bundle_apply_trust(
        &self,
        bundle_json: &str,
        confirm: bool,
        locator: Option<&str>,
        replace_existing: bool,
    ) -> Result<BundleApplyOutcome, CommandError> {
        let _guard = self.onboarding.try_lock().map_err(|_| CommandError::coded("BUSY", true))?;
        self.seed_instance(bundle_json, confirm, locator, replace_existing, None).await
    }

    async fn seed_instance(
        &self, bundle_json: &str, confirm: bool, locator: Option<&str>,
        replace_existing: bool, overlay: Option<onboarding::Overlay>,
    ) -> Result<BundleApplyOutcome, CommandError> {
        if !confirm {
            return Err(CommandError::coded("CONFIRMATION_REQUIRED", false)
                .with_details(json!({ "reason": "explicit_confirm_required" })));
        }
        let verified = self.verify_bundle_input(bundle_json, locator)?;
        {
            let rt = lock(&self.runtime);
            if rt.fail_closed.is_none() && rt.instance.is_some() && !replace_existing {
                return Err(CommandError::coded("INSTANCE_ALREADY_CONFIGURED", false));
            }
        }
        if self.remotes.active_count() > 0 {
            let _ = self.remotes.disconnect_all("reimport").await;
        }
        let bundle = &verified.bundle;
        let now = self.clock.now_unix();
        let seed_state = verified.seed_trust_state().map_err(|e| CommandError::from_trust(&e))?;
        let trust_state_json = om_to_json(&seed_state.to_persisted_value());
        let record = InstanceRecord {
            overlay,
            schema: INSTANCE_SCHEMA,
            instance_id: bundle.instance_id.clone(),
            origin: bundle.origin.clone(),
            portal_origin: bundle.portal_origin.clone(),
            internal_origin: bundle.internal_origin.clone(),
            headscale_url: bundle.headscale_url.clone(),
            device: DeviceRecord {
                id: bundle.device.id.clone(),
                name: bundle.device.name.clone(),
                kind: bundle.device.kind.clone(),
            },
            bootstrap_id: bundle.bootstrap_id.clone(),
            fingerprint: verified.fingerprint.clone(),
            trust_state: trust_state_json,
            host_policy_key_kids: bundle.host_policy_keys.iter().map(|k| k.kid.clone()).collect(),
            password_ticket_key_kids: bundle
                .password_ticket_keys
                .iter()
                .map(|k| k.kid.clone())
                .collect(),
            updated_at: now,
        };
        let (admin_client, internal_client) = record.clients(&self.config)?;

        // Secrets first: if the OS vault is unavailable, fail closed before writing anything.
        self.vault
            .set(VAULT_KEY_SUBSCRIPTION_TOKEN, &bundle.token)
            .map_err(|_| CommandError::vault_unavailable())?;
        if let Err(_) = self.vault.set(VAULT_KEY_SUBSCRIPTION_URL, &bundle.subscription_url) {
            let _ = self.vault.delete(VAULT_KEY_SUBSCRIPTION_TOKEN);
            return Err(CommandError::vault_unavailable());
        }

        // Managed-host pin state: initialize only on genuine first boot from bundle pins.
        let mut host_pins_initialized = false;
        let managed_host = bundle.device.kind == "target" && !bundle.host_policy_keys.is_empty();
        if managed_host {
            let initial = verified.initial_host_pins();
            match open_or_initialize_pin_state(&self.host_pins_path(), Some(&initial)) {
                Ok(loaded) => host_pins_initialized = loaded.initialized_now,
                Err(e) => {
                    let _ = self.vault.delete(VAULT_KEY_SUBSCRIPTION_TOKEN);
                    let _ = self.vault.delete(VAULT_KEY_SUBSCRIPTION_URL);
                    return Err(CommandError::from_trust(&e));
                }
            }
        }

        if let Err(e) = self.persist_instance(&record) {
            let _ = self.vault.delete(VAULT_KEY_SUBSCRIPTION_TOKEN);
            let _ = self.vault.delete(VAULT_KEY_SUBSCRIPTION_URL);
            return Err(e);
        }
        {
            let mut rt = lock(&self.runtime);
            rt.instance = Some(record.clone());
            rt.trust_state = seed_state;
            rt.overlay_node = None;
            rt.admin_client = admin_client;
            rt.internal_client = internal_client;
            rt.clear_session();
            rt.host_policy = None;
            rt.host_last_revision = None;
            rt.fail_closed = None;
        }
        let ended = self.remotes.disconnect_all("instance_reimported").await;
        let _ = ended;
        Ok(BundleApplyOutcome {
            instance_id: record.instance_id.clone(),
            fingerprint: record.fingerprint.clone(),
            fingerprint_display: verified.fingerprint_display.clone(),
            device: record.device.clone(),
            origin: record.origin.clone(),
            portal_origin: record.portal_origin.clone(),
            internal_origin: record.internal_origin.clone(),
            trust_seeded: true,
            host_pins_initialized,
            subscription_secrets_stored_in_vault: true,
            network_profile_applied: false,
            note: "Authority trust and instance metadata seeded. This operation does not join a network.".to_string(),
        })
    }

    // -----------------------------------------------------------------------------------
    // Inventory
    // -----------------------------------------------------------------------------------

    async fn verify_inventory_text(
        &self, envelope_json: &str, expected: u64,
    ) -> Result<InventoryView, CommandError> {
        if envelope_json.is_empty() || envelope_json.len() > MAX_INVENTORY_BYTES {
            return Err(CommandError::too_large("inventory", MAX_INVENTORY_BYTES));
        }
        let (subject_id, trust_state) = {
            let rt = lock(&self.runtime);
            rt.check_inventory(expected)?;
            if let Some(fc) = &rt.fail_closed {
                return Err(fail_closed_error(fc));
            }
            let instance = rt.instance.as_ref().ok_or_else(CommandError::not_configured)?;
            (instance.device.id.clone(), rt.trust_state.clone())
        };
        let start = Instant::now();
        let now = self.clock.now_unix();
        let parsed = match Envelope::parse_str(envelope_json) {
            Ok(e) => e,
            Err(e) => return Err(CommandError::from_trust(&e)),
        };
        let verified = match verify_inventory_for_subject(&parsed, &trust_state, &subject_id, Some(now)) {
            Ok(v) => v,
            Err(TrustError::SubjectMismatch { .. }) => {
                return Err(CommandError::coded("TRUST_ANCHOR_MISMATCH", false)
                    .with_details(json!({ "reason": "inventory_subject_mismatch" })));
            }
            Err(e) => {
                let code = e.stable_code();
                let critical = matches!(
                    code,
                    ErrorCode::TrustRollback
                        | ErrorCode::TrustEquivocation
                        | ErrorCode::TrustKeyUnknown
                        | ErrorCode::CertRevisionStale
                );
                let mut ended = Vec::new();
                if critical {
                    let ids: Vec<String> = {
                        let mut rt = lock(&self.runtime);
                        rt.check_inventory(expected)?;
                        rt.fail_closed = Some(FailClosed {
                            code: code.as_str().to_string(),
                            reason: e.reason_code().to_string(),
                        });
                        rt.clear_inventory();
                        rt.host_policy = None;
                        self.remotes
                            .active_target_ids()
                            .into_iter()
                            .map(|(sid, _)| sid)
                            .collect()
                    };
                    ended = self.remotes.disconnect_many(&ids, "trust_changed").await;
                }
                let mut details = json!({
                    "reason": e.reason_code(),
                    "fail_closed": critical,
                    "sessions_ended": ended,
                });
                if let Some(kid) = e.offending_kid() {
                    details["kid"] = json!(kid);
                }
                if let Some(field) = e.offending_field() {
                    details["field"] = json!(field);
                }
                return Err(CommandError::coded(code.as_str(), false).with_details(details));
            }
        };
        let snapshot = build_snapshot(&verified)?;
        let persisted = om_to_json(&verified.new_state.to_persisted_value());
        let mut close_ids: Vec<(String, &'static str)> = Vec::new();
        {
            let mut rt = lock(&self.runtime);
            rt.check_inventory(expected)?;
            // Persist advances before granting access. Replays still recheck live sessions.
            let instance = rt.instance.as_mut().ok_or_else(CommandError::not_configured)?;
            if instance.trust_state != persisted {
                let updated = InstanceRecord { trust_state: persisted, updated_at: now, ..instance.clone() };
                self.persist_instance(&updated)?;
                *instance = updated;
            }
            rt.inventory_epoch = rt.inventory_epoch.wrapping_add(1);
            let sessions_to_check = self.remotes.active_target_ids();
            let lapsed = rt.update_inventory_deadline(&snapshot, now, start);
            let old = rt.verified_inventory.replace(snapshot.clone());
            if lapsed { rt.files.clear(); }
            rt.files.recheck(&snapshot);
            if rt.password.as_ref().is_some_and(|attempt| {
                let target = &attempt.target;
                lapsed || snapshot.is_revoked(&target.target_id)
                    || !snapshot.target(&target.target_id).is_some_and(|t| t.relevant_eq(target))
            }) {
                rt.password = None;
            }
            rt.trust_state = verified.new_state.clone();
            for (session_id, target_id) in &sessions_to_check {
                let reason = if lapsed {
                    Some("inventory_expired")
                } else if snapshot.is_revoked(target_id) || snapshot.target(target_id).is_none() {
                    Some("grant_removed")
                } else {
                    match (old.as_ref().and_then(|o| o.target(target_id)), snapshot.target(target_id)) {
                        (Some(old_t), Some(new_t)) if old_t.relevant_eq(new_t) => None,
                        _ => Some("policy_changed"),
                    }
                };
                if let Some(reason) = reason {
                    close_ids.push((session_id.clone(), reason));
                }
            }
        }
        let mut sessions_ended = Vec::new();
        for (session_id, reason) in close_ids {
            sessions_ended.extend(self.remotes.disconnect_many(&[session_id], reason).await);
        }
        Ok(build_inventory_view(&verified, &snapshot, now, sessions_ended))
    }

    /// Verify a signed inventory envelope supplied by the caller (no network).
    pub async fn inventory_verify(&self, envelope_json: &str) -> Result<InventoryView, CommandError> {
        let expected = lock(&self.runtime).inventory_epoch;
        self.verify_inventory_text(envelope_json, expected).await
    }

    /// The WebView may not replay a cached, signed envelope after logout.
    pub async fn inventory_verify_for_session(&self, envelope_json: &str) -> Result<InventoryView, CommandError> {
        let expected = {
            let rt = lock(&self.runtime);
            if rt.session.is_none() {
                return Err(CommandError::coded("SESSION_INVALID", false));
            }
            rt.inventory_epoch
        };
        self.verify_inventory_text(envelope_json, expected).await
    }

    /// Fetch `GET /api/v1/inventory` through the Rust admin session, verify it under the
    /// persisted trust state and return verified display data + verification results.
    pub async fn inventory_fetch_verified(&self) -> Result<InventoryView, CommandError> {
        // A reconnect and a poll must not fetch against the same high-water
        // mark. Keep the existing epoch checks for logout and trust changes.
        let epoch = lock(&self.runtime).session_epoch;
        let _fetch = self.inventory_fetch.lock().await;
        let (client, origin, cookie, expected) = {
            let mut rt = lock(&self.runtime);
            rt.check_session(epoch)?;
            if let Some(fc) = &rt.fail_closed {
                return Err(fail_closed_error(fc));
            }
            let client = rt.admin_transport()?;
            let Some(instance) = &rt.instance else {
                return Err(CommandError::not_configured());
            };
            let Some(session) = &rt.session else {
                return Err(CommandError::coded("SESSION_INVALID", false));
            };
            (client, instance.origin.clone(), session.cookie.clone(), rt.inventory_epoch)
        };
        let headers = vec![
            ("Accept".to_string(), "application/json".to_string()),
            ("Cookie".to_string(), format!("mesh_admin_session={}", cookie.as_str())),
        ];
        let raw = send_raw(
            &client,
            Method::GET,
            &format!("{origin}/api/v1/inventory"),
            &headers,
            None,
            MAX_INVENTORY_BYTES,
        )
        .await?;
        if raw.status == 401 {
            let problem = parse_problem(&raw).unwrap_or_else(session_invalid_problem);
            self.expire_session(epoch).await?;
            return Err(CommandError::coded("SESSION_INVALID", false).with_details(json!({
                "problem_code": problem.code,
                "session_expired": true,
            })));
        }
        if raw.status != 200 {
            let problem = parse_problem(&raw).unwrap_or(Problem {
                code: format!("http_{}", raw.status),
                title: None,
                status: Some(raw.status),
                detail: None,
                retryable: raw.status == 429 || raw.status == 503,
                retry_after_s: raw
                    .retry_after
                    .as_deref()
                    .and_then(|v| v.trim().parse::<u64>().ok()),
                recovery: None,
                request_id: None,
            });
            // A denied inventory invalidates live capabilities even if the
            // login is still valid. Don't let a late response affect a new login.
            if matches!(raw.status, 403 | 410) || problem.code == "restore_quarantined" {
                let ids: Vec<_> = {
                    let mut rt = lock(&self.runtime);
                    rt.check_session(epoch)?;
                    rt.check_inventory(expected)?;
                    rt.clear_inventory();
                    self.remotes.active_target_ids().into_iter().map(|(id, _)| id).collect()
                };
                self.remotes.disconnect_many(&ids, "grant_removed").await;
            } else if matches!(raw.status, 408 | 429 | 500..=599) {
                return Err(CommandError::coded("INVENTORY_UNAVAILABLE", true)
                    .with_details(json!({"status":raw.status,"retry_after_s":problem.retry_after_s})));
            }
            return Err(problem_to_error(&problem, "INVENTORY_FETCH_FAILED"));
        }
        let text = raw.body_text();
        self.verify_inventory_text(&text, expected).await
    }

    pub async fn trust_reset(&self, confirm: bool) -> Result<TrustResetOutcome, CommandError> {
        if !confirm {
            return Err(CommandError::coded("CONFIRMATION_REQUIRED", false)
                .with_details(json!({ "reason": "explicit_confirm_required" })));
        }
        let fail_closed_cleared = {
            let mut rt = lock(&self.runtime);
            let had = rt.fail_closed.take().is_some();
            rt.clear_inventory();
            rt.host_policy = None;
            had
        };
        let sessions_ended = self.remotes.disconnect_all("trust_reset").await;
        Ok(TrustResetOutcome {
            reset: true,
            fail_closed_cleared,
            sessions_ended,
        })
    }

    // -----------------------------------------------------------------------------------
    // Host policy (desktop as managed host): verify under persisted pins + persist pins
    // -----------------------------------------------------------------------------------

    fn verify_and_persist_host_policy(
        &self,
        envelope_json: &str,
        expected_nonce: &str,
    ) -> Result<HostPolicyView, CommandError> {
        if envelope_json.is_empty() || envelope_json.len() > MAX_HOST_POLICY_BYTES {
            return Err(CommandError::too_large("host_policy", MAX_HOST_POLICY_BYTES));
        }
        require_nonce("expected_nonce", expected_nonce)?;
        let (device_id, last_rev) = {
            let rt = lock(&self.runtime);
            if let Some(fc) = &rt.fail_closed {
                return Err(fail_closed_error(fc));
            }
            let Some(instance) = &rt.instance else {
                return Err(CommandError::not_configured());
            };
            (instance.device.id.clone(), rt.host_last_revision)
        };
        let pins = load_pin_state(&self.host_pins_path()).map_err(|e| {
            if matches!(e, TrustError::Persistence(_) | TrustError::Io(_)) {
                map_io_trust(&e)
            } else {
                CommandError::from_trust(&e)
            }
        })?;
        let now = self.clock.now_unix();
        let ctx = HostPolicyContext {
            expected_nonce: Some(expected_nonce),
            expected_target_id: Some(&device_id),
            now: Some(now),
            last_applied_policy_revision: last_rev,
            ttl_max_s: HOST_POLICY_TTL_MAX_S,
        };
        let verified: VerifiedHostPolicy =
            verify_host_policy(envelope_json, &pins, &ctx).map_err(|e| CommandError::from_trust(&e))?;
        // Persist learned/retired pins atomically BEFORE exposing the policy as applied.
        persist_pin_state(&self.host_pins_path(), &verified.updated_pins).map_err(|e| map_io_trust(&e))?;
        let payload = &verified.payload;
        let policy_revision = payload.policy_revision;
        let view = HostPolicyView {
            verified: true,
            target_id: payload.target_id.clone(),
            target: payload.target.clone(),
            policy_revision,
            issued_at: format_timestamp(payload.issued_at),
            expires_at: format_timestamp(payload.expires_at),
            signed_duration_s: verified.signed_duration_s,
            authenticated_kids: verified.authenticated_kids.clone(),
            ignored_witness_kids: verified.ignored_witness_kids.clone(),
            peers: payload
                .peers
                .iter()
                .map(|p| HostPolicyPeerView {
                    id: p.id.clone(),
                    name: p.name.clone(),
                    addresses: p.addresses.clone(),
                })
                .collect(),
            grants: payload
                .grants
                .iter()
                .map(|g| HostPolicyGrantView {
                    source_id: g.source_id.clone(),
                    name: g.name.clone(),
                    remote: g.remote.as_str().to_string(),
                    files: g.files.as_str().to_string(),
                    clipboard: g.clipboard && g.remote == RemoteAccess::Control,
                })
                .collect(),
            pins_persisted: true,
            host_policy_kids: verified.updated_pins.host_policy_keys.current_kids().into_iter().map(str::to_string).collect(),
            password_ticket_kids: verified.updated_pins.password_ticket_keys.current_kids().into_iter().map(str::to_string).collect(),
        };
        let mut rt = lock(&self.runtime);
        rt.host_last_revision = Some(policy_revision);
        rt.host_policy = Some(HostPolicyLast {
            target_id: payload.target_id.clone(),
            policy_revision,
            host_policy_kids: view.host_policy_kids.clone(),
            password_ticket_kids: view.password_ticket_kids.clone(),
        });
        Ok(view)
    }

    /// Verify a host-policy envelope (fetched or supplied) under persisted pre-existing pins
    /// for this desktop's managed-host device id, then persist updated pins atomically.
    pub fn host_policy_verify(
        &self,
        envelope_json: &str,
        expected_nonce: &str,
    ) -> Result<HostPolicyView, CommandError> {
        self.verify_and_persist_host_policy(envelope_json, expected_nonce)
    }

    /// Managed-host fetch: `GET <internal_origin>/internal/v1/host-policy?nonce=<nonce>` (no
    /// session cookie), verify under persisted pins, persist pins atomically.
    pub async fn host_policy_fetch_verified(
        &self,
        nonce: &str,
    ) -> Result<HostPolicyView, CommandError> {
        require_nonce("nonce", nonce)?;
        let (client, internal_origin) = {
            let rt = lock(&self.runtime);
            if let Some(fc) = &rt.fail_closed {
                return Err(fail_closed_error(fc));
            }
            let Some(instance) = &rt.instance else {
                return Err(CommandError::not_configured());
            };
            let Some(client) = &rt.internal_client else {
                return Err(CommandError::not_configured());
            };
            (client.clone(), instance.internal_origin.clone())
        };
        let headers = vec![("Accept".to_string(), "application/json".to_string())];
        let raw = send_raw(
            &client,
            Method::GET,
            &format!("{internal_origin}/internal/v1/host-policy?nonce={nonce}"),
            &headers,
            None,
            MAX_HOST_POLICY_BYTES,
        )
        .await?;
        if raw.status != 200 {
            let problem = parse_problem(&raw).unwrap_or(Problem {
                code: format!("http_{}", raw.status),
                title: None,
                status: Some(raw.status),
                detail: None,
                retryable: raw.status == 429 || raw.status == 503,
                retry_after_s: None,
                recovery: None,
                request_id: None,
            });
            return Err(problem_to_error(&problem, "HOST_POLICY_FETCH_FAILED"));
        }
        let text = raw.body_text();
        self.verify_and_persist_host_policy(&text, nonce)
    }

    pub fn host_policy_status(&self) -> JsonValue {
        let rt = lock(&self.runtime);
        let pins = self.host_pins_summary();
        json!({
            "pins": pins,
            "last_verified": rt.host_policy.as_ref().map(|h| json!({
                "target_id": h.target_id,
                "policy_revision": h.policy_revision,
                "host_policy_kids": h.host_policy_kids,
                "password_ticket_kids": h.password_ticket_kids,
            })),
            "in_memory_last_applied_policy_revision": rt.host_last_revision,
        })
    }

    // -----------------------------------------------------------------------------------
    // Admin session + allowlisted API proxy
    // -----------------------------------------------------------------------------------

    fn admin_parts(&self) -> Result<(reqwest::Client, String, u64), CommandError> {
        let mut rt = lock(&self.runtime);
        if let Some(fc) = &rt.fail_closed {
            return Err(fail_closed_error(fc));
        }
        let client = rt.admin_transport()?;
        let Some(instance) = &rt.instance else {
            return Err(CommandError::not_configured());
        };
        Ok((client, instance.origin.clone(), rt.session_epoch))
    }

    async fn expire_session(&self, epoch: u64) -> Result<(), CommandError> {
        {
            let mut rt = lock(&self.runtime);
            rt.check_session(epoch)?;
            rt.clear_session();
        }
        self.remotes.disconnect_all("session_expired").await;
        Ok(())
    }

    /// Metadata fallback using the freshly minted Rust session. This is where the
    /// authoritative `totp_required` flag and nested `session.expires_at` come from
    /// when POST /session omits them. A `401` or `200 {authenticated:false}` proves
    /// the just-minted session is invalid; epoch checks prevent stale updates or
    /// touching a concurrent logout/relogin generation.
    async fn refresh_session_metadata(
        &self,
        client: &reqwest::Client,
        origin: &str,
        epoch: u64,
    ) -> Result<SessionMetadataRefresh, CommandError> {
        let cookie = {
            let rt = lock(&self.runtime);
            rt.check_session(epoch)?;
            match &rt.session {
                Some(session) => session.cookie.clone(),
                None => return Ok(SessionMetadataRefresh::Invalid),
            }
        };
        let headers = vec![
            ("Accept".to_string(), "application/json".to_string()),
            ("Cookie".to_string(), format!("mesh_admin_session={}", cookie.as_str())),
        ];
        let raw = match send_raw(
            client,
            Method::GET,
            &format!("{origin}/api/v1/session"),
            &headers,
            None,
            MAX_API_BODY_BYTES,
        )
        .await
        {
            Ok(raw) => raw,
            Err(_) => {
                let rt = lock(&self.runtime);
                rt.check_session(epoch)?;
                return Ok(SessionMetadataRefresh::Unavailable);
            }
        };
        if raw.status == 401 {
            let rt = lock(&self.runtime);
            rt.check_session(epoch)?;
            return Ok(SessionMetadataRefresh::Invalid);
        }
        if raw.status != 200 {
            let rt = lock(&self.runtime);
            rt.check_session(epoch)?;
            return Ok(SessionMetadataRefresh::Unavailable);
        }
        let Ok(value) = serde_json::from_slice::<JsonValue>(&raw.body) else {
            let rt = lock(&self.runtime);
            rt.check_session(epoch)?;
            return Ok(SessionMetadataRefresh::Unavailable);
        };
        if value.get("authenticated").and_then(JsonValue::as_bool) != Some(true) {
            let rt = lock(&self.runtime);
            rt.check_session(epoch)?;
            return Ok(SessionMetadataRefresh::Invalid);
        }
        let (totp_required, expires_at) = parse_session_metadata(&value);
        let fresh_until = value.get("fresh_until").and_then(parse_server_timestamp);
        let mut rt = lock(&self.runtime);
        rt.check_session(epoch)?;
        let Some(session) = rt.session.as_mut() else {
            return Ok(SessionMetadataRefresh::Invalid);
        };
        if let Some(totp_required) = totp_required {
            session.totp_required = Some(totp_required);
        }
        if let Some(expires_at) = expires_at {
            session.expires_at = Some(expires_at);
        }
        if let Some(fresh_until) = fresh_until {
            session.fresh_until = Some(fresh_until);
        }
        Ok(SessionMetadataRefresh::Applied)
    }

    /// `POST /api/v1/session` login with one-shot password (+ TOTP code). The cookie and CSRF
    /// token stay in Rust memory; only a safe display view is returned.
    pub async fn auth_login(
        &self,
        password: &str,
        code: Option<&str>,
    ) -> Result<ApiOutcome, CommandError> {
        if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
            return Err(if password.len() > MAX_PASSWORD_BYTES {
                CommandError::too_large("password", MAX_PASSWORD_BYTES)
            } else {
                CommandError::invalid_input("password", "must not be empty")
            });
        }
        if let Some(c) = code {
            if c.len() > MAX_TOTP_CODE_BYTES
                || !c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(CommandError::invalid_input("code", "must be a short verification code"));
            }
        }
        let (client, origin, epoch) = self.admin_parts()?;
        let password = Zeroizing::new(password.to_string());
        let mut body = serde_json::Map::new();
        body.insert("password".to_string(), json!(password.as_str()));
        if let Some(c) = code {
            if !c.is_empty() {
                body.insert("code".to_string(), json!(c));
            }
        }
        let bytes = serde_json::to_vec(&JsonValue::Object(body)).map_err(|_| CommandError::internal())?;
        if bytes.len() > AUTH_BODY_LIMIT_BYTES {
            return Err(CommandError::too_large("body", AUTH_BODY_LIMIT_BYTES));
        }
        let headers = vec![
            ("Accept".to_string(), "application/json".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Origin".to_string(), origin.clone()),
        ];
        let raw = send_raw(
            &client,
            Method::POST,
            &format!("{origin}/api/v1/session"),
            &headers,
            Some(bytes),
            MAX_API_BODY_BYTES,
        )
        .await?;
        if raw.status == 200 {
            let parsed: JsonValue = serde_json::from_slice(&raw.body)
                .map_err(|_| CommandError::coded("INVALID_RESPONSE", false))?;
            let csrf = parsed
                .get("csrf")
                .and_then(|v| v.as_str())
                .filter(|s| valid_opaque_token(s))
                .ok_or_else(|| CommandError::coded("INVALID_RESPONSE", false))?
                .to_string();
            let cookie = match extract_session_cookie(&raw.set_cookies) {
                Some(Some(c)) => c,
                _ => return Err(CommandError::coded("INVALID_RESPONSE", false)),
            };
            let fresh_until = parsed.get("fresh_until").and_then(parse_server_timestamp);
            let (totp_required, expires_at) = parse_session_metadata(&parsed);
            let needs_metadata_refresh = totp_required.is_none();
            let device = whitelisted_device(parsed.get("device"));
            let login_epoch = {
                let mut rt = lock(&self.runtime);
                rt.check_session(epoch)?;
                rt.clear_session();
                let login_epoch = rt.session_epoch;
                rt.session = Some(SessionState {
                    cookie: Zeroizing::new(cookie),
                    csrf: Some(Zeroizing::new(csrf)),
                    fresh_until,
                    auth_method: "password".to_string(),
                    device,
                    totp_required,
                    expires_at,
                });
                login_epoch
            };
            self.remotes.disconnect_all("session_replaced").await;
            // Only fall back to GET /session when POST omitted totp_required; a
            // newer POST payload keeps the login contract to one request.
            if needs_metadata_refresh {
                match self.refresh_session_metadata(&client, &origin, login_epoch).await? {
                    SessionMetadataRefresh::Invalid => {
                        self.expire_session(login_epoch).await?;
                        return Ok(ApiOutcome {
                            status: 401,
                            ok: false,
                            body: None,
                            problem: Some(session_invalid_problem()),
                            idempotent_replayed: false,
                            session_expired: true,
                        });
                    }
                    SessionMetadataRefresh::Applied | SessionMetadataRefresh::Unavailable => {}
                }
            }
            let view = {
                let rt = lock(&self.runtime);
                rt.check_session(login_epoch)?;
                self.session_view(&rt)
            };
            let body = session_view_payload(&view);
            Ok(ApiOutcome {
                status: 200,
                ok: true,
                body: Some(body),
                problem: None,
                idempotent_replayed: false,
                session_expired: false,
            })
        } else {
            let problem = parse_problem(&raw).or_else(|| Some(session_invalid_problem()));
            Ok(ApiOutcome {
                status: raw.status,
                ok: false,
                body: None,
                problem,
                idempotent_replayed: false,
                session_expired: false,
            })
        }
    }

    /// `POST /api/v1/session/step-up`: preserves cookie/CSRF/session on `403 step_up_failed`
    /// and `429 rate_limited`; only `401 session_invalid` clears the Rust session.
    pub async fn auth_step_up(
        &self,
        password: &str,
        code: Option<&str>,
    ) -> Result<ApiOutcome, CommandError> {
        if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
            return Err(if password.len() > MAX_PASSWORD_BYTES {
                CommandError::too_large("password", MAX_PASSWORD_BYTES)
            } else {
                CommandError::invalid_input("password", "must not be empty")
            });
        }
        if let Some(c) = code {
            if c.len() > MAX_TOTP_CODE_BYTES
                || !c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(CommandError::invalid_input("code", "must be a short verification code"));
            }
        }
        let (client, origin, epoch) = self.admin_parts()?;
        let (cookie, csrf) = {
            let rt = lock(&self.runtime);
            rt.check_session(epoch)?;
            match &rt.session {
                Some(s) => (s.cookie.clone(), s.csrf.clone()),
                None => return Err(CommandError::coded("SESSION_INVALID", false)),
            }
        };
        let Some(csrf) = csrf else {
            self.expire_session(epoch).await?;
            return Err(CommandError::coded("SESSION_INVALID", false));
        };
        let password = Zeroizing::new(password.to_string());
        let mut body = serde_json::Map::new();
        body.insert("password".to_string(), json!(password.as_str()));
        if let Some(c) = code {
            if !c.is_empty() {
                body.insert("code".to_string(), json!(c));
            }
        }
        let bytes = serde_json::to_vec(&JsonValue::Object(body)).map_err(|_| CommandError::internal())?;
        if bytes.len() > AUTH_BODY_LIMIT_BYTES {
            return Err(CommandError::too_large("body", AUTH_BODY_LIMIT_BYTES));
        }
        let headers = vec![
            ("Accept".to_string(), "application/json".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Origin".to_string(), origin.clone()),
            ("Cookie".to_string(), format!("mesh_admin_session={}", cookie.as_str())),
            ("X-CSRF-Token".to_string(), csrf.as_str().to_string()),
        ];
        let raw = send_raw(
            &client,
            Method::POST,
            &format!("{origin}/api/v1/session/step-up"),
            &headers,
            Some(bytes),
            MAX_API_BODY_BYTES,
        )
        .await?;
        let mut outcome = self.finalize_api_response(&raw, epoch, false).await?;
        if raw.status == 200 {
            if let Ok(v) = serde_json::from_slice::<JsonValue>(&raw.body) {
                let fresh = v.get("fresh").and_then(JsonValue::as_bool).unwrap_or(true);
                let fresh_until = v.get("fresh_until").and_then(parse_server_timestamp);
                if let Some(fresh_until) = fresh_until {
                    let mut rt = lock(&self.runtime);
                    rt.check_session(epoch)?;
                    if let Some(session) = rt.session.as_mut() {
                        session.fresh_until = Some(fresh_until);
                    }
                }
                outcome.body = Some(json!({
                    "fresh": fresh,
                    "fresh_until": fresh_until.map(format_timestamp),
                }));
            } else {
                outcome.body = None;
            }
        } else {
            outcome.body = None;
        }
        Ok(outcome)
    }

    /// `DELETE /api/v1/session`: best-effort server logout, unconditional local clear and
    /// closing of every active remote session/bridge.
    pub async fn auth_logout(&self) -> Result<LogoutOutcome, CommandError> {
        let (client, origin, cookie, csrf) = {
            let mut rt = lock(&self.runtime);
            let client = rt.admin_transport().ok();
            let parts = match (&rt.instance, client, &rt.session) {
                (Some(inst), Some(client), Some(session)) => (
                    Some(client),
                    inst.origin.clone(),
                    Some(session.cookie.clone()),
                    session.csrf.clone(),
                ),
                _ => (
                    None,
                    rt.instance.as_ref().map(|i| i.origin.clone()).unwrap_or_default(),
                    None,
                    None,
                ),
            };
            rt.clear_session();
            parts
        };
        // Local withdrawal must not depend on the control plane responding.
        let sessions_ended = self.remotes.disconnect_all("logout").await;
        let mut server_status = None;
        if let (Some(client), Some(cookie)) = (client, cookie) {
            let mut headers = vec![
                ("Accept".to_string(), "application/json".to_string()),
                // Unsafe methods require Content-Type: application/json alongside Origin,
                // cookie and CSRF (04 §5.2), even when the DELETE carries no body.
                ("Content-Type".to_string(), "application/json".to_string()),
                ("Origin".to_string(), origin.clone()),
                ("Cookie".to_string(), format!("mesh_admin_session={}", cookie.as_str())),
            ];
            if let Some(csrf) = csrf {
                headers.push(("X-CSRF-Token".to_string(), csrf.as_str().to_string()));
            }
            if let Ok(raw) = send_raw(
                &client,
                Method::DELETE,
                &format!("{origin}/api/v1/session"),
                &headers,
                None,
                MAX_API_BODY_BYTES,
            )
            .await
            {
                server_status = Some(raw.status);
            }
        }
        Ok(LogoutOutcome {
            local_cleared: true,
            server_status,
            sessions_ended,
        })
    }

    async fn finalize_api_response(
        &self,
        raw: &RawResponse,
        epoch: u64,
        require_json: bool,
    ) -> Result<ApiOutcome, CommandError> {
        let mut problem = parse_problem(raw);
        let ok_status = (200..300).contains(&raw.status);
        let cookie_update = extract_session_cookie(&raw.set_cookies);
        let session_expired = {
            let mut rt = lock(&self.runtime);
            rt.check_session(epoch)?;
            if rt.session.is_some() && (raw.status == 401 || (ok_status && cookie_update == Some(None))) {
                rt.clear_session();
                true
            } else {
                if let (Some(session), Some(Some(cookie))) = (&mut rt.session, cookie_update) {
                    session.cookie = Zeroizing::new(cookie);
                }
                false
            }
        };
        if session_expired {
            self.remotes.disconnect_all("session_expired").await;
        }
        if raw.status == 401 {
            let p = problem.get_or_insert_with(session_invalid_problem);
            if p.code != "session_invalid" {
                p.code = "session_invalid".to_string();
            }
        }
        let mut body: Option<JsonValue> = None;
        let mut ok = ok_status;
        if ok_status {
            if raw.status == 204 || raw.body.is_empty() {
                if require_json {
                    ok = false;
                    problem = Some(unconfirmed_response_problem(raw.status));
                } else {
                    body = None;
                }
            } else {
                match serde_json::from_slice::<JsonValue>(&raw.body) {
                    Ok(mut v) => {
                        if require_json && !v.as_object().is_some_and(|map| !map.is_empty()) {
                            ok = false;
                            problem = Some(unconfirmed_response_problem(raw.status));
                        } else {
                            strip_sensitive_fields(&mut v);
                            body = Some(v);
                        }
                    }
                    Err(_) => {
                        ok = false;
                        problem = Some(if require_json {
                            unconfirmed_response_problem(raw.status)
                        } else {
                            Problem {
                                code: "invalid_response".to_string(),
                                title: Some("Invalid response".to_string()),
                                status: Some(raw.status),
                                detail: None,
                                retryable: false,
                                retry_after_s: None,
                                recovery: None,
                                request_id: None,
                            }
                        });
                    }
                }
            }
        } else if raw.status < 400 {
            // 1xx/3xx: redirects are never followed.
            ok = false;
            problem.get_or_insert(Problem {
                code: "unexpected_redirect".to_string(),
                title: Some("Unexpected redirect".to_string()),
                status: Some(raw.status),
                detail: None,
                retryable: false,
                retry_after_s: None,
                recovery: None,
                request_id: None,
            });
            body = None;
        } else {
            // Non-2xx: keep the problem object for the WebView, body carries the sanitized
            // JSON (if any) without secrets.
            body = serde_json::from_slice::<JsonValue>(&raw.body).ok().map(|mut v| {
                strip_sensitive_fields(&mut v);
                v
            });
            if problem.is_none() {
                problem = Some(Problem {
                    code: format!("http_{}", raw.status),
                    title: None,
                    status: Some(raw.status),
                    detail: None,
                    retryable: raw.status == 429 || raw.status == 503,
                    retry_after_s: None,
                    recovery: None,
                    request_id: None,
                });
            }
        }
        Ok(ApiOutcome {
            status: raw.status,
            ok,
            body,
            problem,
            idempotent_replayed: raw.idempotent_replayed,
            session_expired,
        })
    }

    /// Allowlisted admin API proxy. The WebView supplies a method + allowlisted path id +
    /// optional JSON body + optional idempotency key; Rust adds Origin, Cookie, CSRF and
    /// Content-Type, never follows redirects and never returns `csrf`/cookies.
    pub async fn api_request(&self, req: ApiRequest) -> Result<ApiOutcome, CommandError> {
        let route = resolve_api_route(&req.method, &req.path)?;
        let has_body = req.body.is_some();
        let method_str = route.method.as_str();
        if method_str == "GET" || method_str == "DELETE" {
            if has_body {
                return Err(CommandError::invalid_input("body", "body is not allowed for this method"));
            }
        } else if !has_body {
            return Err(CommandError::invalid_input("body", "a JSON object body is required"));
        }
        // Device action allowlist.
        if method_str == "POST" && route.is_device_action {
            let action = req
                .body
                .as_ref()
                .and_then(|b| b.get("action"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !is_allowed_device_action(action) {
                return Err(CommandError::invalid_input("body.action", "action is not allowlisted"));
            }
        }
        // These are the three writes defined by ownmesh-actions-v1. Only they
        // accept an Idempotency-Key in the OpenAPI contract; forwarding a key
        // anywhere else would imply replay protection the server does not give.
        let requires_key = is_idempotent_device_write(&route);
        match (&req.idempotency_key, requires_key) {
            (None, true) => {
                return Err(CommandError::invalid_input(
                    "idempotency_key",
                    "required for this device write",
                ));
            }
            (Some(_), false) => {
                return Err(CommandError::invalid_input(
                    "idempotency_key",
                    "only allowed on device creation, deletion and actions",
                ));
            }
            (Some(key), true) => require_idempotency_key(key)?,
            (None, false) => {}
        }
        let body_bytes = match &req.body {
            Some(v) => {
                if !v.is_object() {
                    return Err(CommandError::invalid_input("body", "body must be a JSON object"));
                }
                let bytes = serde_json::to_vec(v).map_err(|_| CommandError::invalid_input("body", "body is not serializable"))?;
                if bytes.len() > route.max_body {
                    return Err(CommandError::too_large("body", route.max_body));
                }
                Some(bytes)
            }
            None => None,
        };
        let (client, origin, epoch) = self.admin_parts()?;
        let needs_csrf = method_str != "GET";
        let (cookie, csrf) = {
            let rt = lock(&self.runtime);
            rt.check_session(epoch)?;
            match &rt.session {
                Some(s) => (Some(s.cookie.clone()), s.csrf.clone()),
                None => (None, None),
            }
        };
        let mut outcome = if needs_csrf {
            let Some(cookie) = cookie else {
                return Ok(ApiOutcome {
                    status: 401,
                    ok: false,
                    body: None,
                    problem: Some(session_invalid_problem()),
                    idempotent_replayed: false,
                    session_expired: false,
                });
            };
            let Some(csrf) = csrf else {
                self.expire_session(epoch).await?;
                return Ok(ApiOutcome {
                    status: 401,
                    ok: false,
                    body: None,
                    problem: Some(session_invalid_problem()),
                    idempotent_replayed: false,
                    session_expired: true,
                });
            };
            let mut headers = vec![
                ("Accept".to_string(), "application/json".to_string()),
                ("Content-Type".to_string(), "application/json".to_string()),
                ("Origin".to_string(), origin.clone()),
                ("Cookie".to_string(), format!("mesh_admin_session={}", cookie.as_str())),
                ("X-CSRF-Token".to_string(), csrf.as_str().to_string()),
            ];
            if requires_key {
                if let Some(key) = &req.idempotency_key {
                    headers.push(("Idempotency-Key".to_string(), key.clone()));
                }
            }
            let raw = send_raw(
                &client,
                route.method.clone(),
                &format!("{origin}{}", route.path),
                &headers,
                body_bytes,
                MAX_API_RESPONSE_BYTES,
            )
            .await?;
            self.finalize_api_response(&raw, epoch, requires_key).await?
        } else {
            let mut headers = vec![("Accept".to_string(), "application/json".to_string())];
            if let Some(cookie) = &cookie {
                headers.push(("Cookie".to_string(), format!("mesh_admin_session={}", cookie.as_str())));
            }
            let raw = send_raw(
                &client,
                route.method.clone(),
                &format!("{origin}{}", route.path),
                &headers,
                None,
                MAX_API_RESPONSE_BYTES,
            )
            .await?;
            self.finalize_api_response(&raw, epoch, requires_key).await?
        };
        if !needs_csrf && route.path == "/api/v1/session" {
            if outcome.ok {
                let raw_value = outcome.body.take().unwrap_or(JsonValue::Null);
                if raw_value.get("authenticated").and_then(JsonValue::as_bool) == Some(true) {
                    let (totp_required, expires_at) = parse_session_metadata(&raw_value);
                    let fresh_until = raw_value.get("fresh_until").and_then(parse_server_timestamp);
                    let mut rt = lock(&self.runtime);
                    if rt.check_session(epoch).is_ok() {
                        if let Some(session) = rt.session.as_mut() {
                            if let Some(totp_required) = totp_required {
                                session.totp_required = Some(totp_required);
                            }
                            if let Some(expires_at) = expires_at {
                                session.expires_at = Some(expires_at);
                            }
                            if let Some(fresh_until) = fresh_until {
                                session.fresh_until = Some(fresh_until);
                            }
                        }
                    }
                }
                outcome.body = Some(public_session_payload_from_server(&raw_value));
            } else {
                outcome.body = None;
            }
        }
        Ok(outcome)
    }

    // -----------------------------------------------------------------------------------
    // Remote desktop
    // -----------------------------------------------------------------------------------

    /// The host and pin must come from the same current, signed target.
    fn verified_target<'a>(
        rt: &'a Runtime,
        now: i64,
        target_id: &str,
    ) -> Result<(&'a TargetSnapshot, &'a str, String, i64), CommandError> {
        require_device_id("target_id", target_id)?;
        if let Some(fc) = &rt.fail_closed {
            return Err(fail_closed_error(fc));
        }
        let Some(instance) = &rt.instance else {
            return Err(CommandError::not_configured());
        };
        let Some(snapshot) = &rt.verified_inventory else {
            return Err(CommandError::coded("INVENTORY_REQUIRED", false));
        };
        if now >= snapshot.expires
            || rt.inventory_deadline.as_ref().is_some_and(|timer| *timer.borrow() <= Instant::now())
        {
            return Err(CommandError::coded("INVENTORY_EXPIRED", false));
        }
        if snapshot.is_revoked(target_id) {
            return Err(CommandError::coded("GRANT_DENIED", false)
                .with_details(json!({ "reason": "target_revoked" })));
        }
        let Some(target) = snapshot.target(target_id) else {
            return Err(CommandError::coded("GRANT_DENIED", false)
                .with_details(json!({ "reason": "target_not_in_inventory" })));
        };
        let cert = &target.certificate;
        if now < cert.not_before {
            return Err(CommandError::coded("CERTIFICATE_INVALID", false)
                .with_details(json!({ "reason": "certificate_not_yet_valid" })));
        }
        if now >= cert.not_after {
            return Err(CommandError::coded("CERTIFICATE_INVALID", false)
                .with_details(json!({ "reason": "certificate_expired" })));
        }
        let Some(host) = cert
            .addresses
            .iter()
            .find(|a| target.addresses.iter().any(|ta| ta == *a))
            .cloned()
        else {
            return Err(CommandError::coded("CERTIFICATE_INVALID", false)
                .with_details(json!({ "reason": "certificate_address_not_in_inventory" })));
        };
        Ok((target, &instance.device.id, host, snapshot.expires))
    }

    fn plan_remote(&self, target_id: &str, mode: &str) -> Result<(ConnectPlan, i64, RemoteAuthorization), CommandError> {
        let requested_mode = RemoteMode::parse(mode)?;
        let mut rt = lock(&self.runtime);
        let now = self.now();
        let via = rt.ssh_bridge()?;
        let (target, source, host, expires) = Self::verified_target(&rt, now, target_id)?;
        let effective_remote = match (&requested_mode, &target.grant.remote) {
            (RemoteMode::View, RemoteAccess::View) => RemoteAccess::View,
            (RemoteMode::View, RemoteAccess::Control) => RemoteAccess::View,
            (RemoteMode::Control, RemoteAccess::Control) => RemoteAccess::Control,
            _ => {
                return Err(CommandError::coded("GRANT_DENIED", false)
                    .with_details(json!({ "reason": "remote_access_denied" })));
            }
        };
        let clipboard = effective_remote == RemoteAccess::Control && target.grant.clipboard;
        let plan = ConnectPlan {
            via,
            target_id: target.target_id.clone(),
            source_device_id: source.to_string(),
            host,
            certificate: target.certificate.clone(),
            requested_mode,
            effective_remote,
            clipboard,
            files: target.grant.files.clone(),
        };
        let authorization = RemoteAuthorization {
            session_epoch: rt.session_epoch,
            revision: rt.verified_inventory.as_ref().ok_or_else(CommandError::internal)?.revision,
            target: target.clone(),
            expiry: rt.session_expiry(target.certificate.not_after, now)
                .ok_or_else(|| CommandError::coded("INVENTORY_EXPIRED", false))?,
        };
        Ok((plan, expires, authorization))
    }

    pub fn remote_prepare(&self, target_id: &str, mode: &str) -> Result<PrepareOutcome, CommandError> {
        let (plan, expires, _) = self.plan_remote(target_id, mode)?;
        Ok(PrepareOutcome {
            target_id: plan.target_id.clone(),
            mode: plan.requested_mode.as_str().to_string(),
            effective_mode: plan.effective_remote.as_str().to_string(),
            control_allowed: plan.effective_remote == RemoteAccess::Control,
            clipboard_allowed: plan.clipboard,
            host: plan.host.clone(),
            certificate_revision: plan.certificate.revision,
            certificate_id: plan.certificate.certificate_id.clone(),
            inventory_expires: format_timestamp(expires),
            policy: PolicyView {
                remote: plan.effective_remote.as_str().to_string(),
                files: plan.files.as_str().to_string(),
                clipboard: plan.clipboard,
            },
        })
    }

    pub async fn remote_connect(self: &Arc<Self>, target_id: &str, mode: &str) -> Result<ConnectOutcome, CommandError> {
        let (plan, _, authorization) = self.plan_remote(target_id, mode)?;
        let signer = self.signers.signer_for(&plan.source_device_id)?;
        let now = self.clock.now_unix();
        let outcome = self.remotes.connect(&plan, signer, now).await?;
        // A poll (including a same-revision renewal) advances inventory_epoch.
        // The original deadline channel closes on an authorization gap or reset.
        let authorized = {
            let rt = lock(&self.runtime);
            rt.session_epoch == authorization.session_epoch
                && rt.verified_inventory.as_ref().is_some_and(|inv| inv.revision == authorization.revision)
                && authorization.expiry.inventory.has_changed().is_ok()
                && authorization.expiry.certificate > Instant::now()
                && Self::verified_target(&rt, self.now(), target_id).is_ok_and(|(target, source, host, _)| {
                    source == plan.source_device_id && host == plan.host && target.relevant_eq(&authorization.target)
                })
        };
        if !authorized {
            let _ = self.remotes.disconnect(&outcome.session_id).await;
            return Err(CommandError::coded("GRANT_DENIED", false));
        }
        let expiry = authorization.expiry;
        let weak = Arc::downgrade(self);
        let id = outcome.session_id.clone();
        tokio::spawn(async move {
            if expiry.elapsed(|| weak.upgrade().is_some_and(|c| c.remotes.session_policy(&id).is_some())).await {
                if let Some(core) = weak.upgrade() {
                    let _ = core.remotes.disconnect(&id).await;
                }
            }
        });
        Ok(outcome)
    }

    /// Start the loopback RFB bridge for a connected session. Resolves the VNC credential
    /// inside Rust from the injected credential provider (OS vault in production); no
    /// credential argument exists on this API.
    pub async fn remote_start_rfb(&self, session_id: &str) -> Result<StartRfbOutcome, CommandError> {
        self.start_rfb_with_attempt(session_id, None).await
    }

    pub(crate) async fn start_rfb_with_attempt(
        &self,
        session_id: &str,
        attempt_id: Option<&str>,
    ) -> Result<StartRfbOutcome, CommandError> {
        require_path_segment("session_id", session_id, 64)?;
        let binding = self.remotes.credential_binding(session_id)
            .ok_or_else(|| CommandError::coded("SESSION_NOT_FOUND", false))?;
        let key = vnc_credential_vault_key(
            &binding.target_id, &binding.ssh_host_fingerprint, &binding.signer_public_b64url,
        );
        let supplied = {
            let mut rt = lock(&self.runtime);
            Self::verified_target(&rt, self.now(), &binding.target_id)?;
            if let Some(id) = attempt_id {
                // An expired, stale or consumed attempt must never fall back to a saved password.
                Some(rt.password.as_mut().filter(|p| p.matches(id))
                    .and_then(|p| p.claim(&key, session_id))
                    .ok_or_else(|| CommandError::coded("CREDENTIAL_REQUIRED", false))?)
            } else {
                None
            }
        };
        let credential = match supplied {
            Some(value) => value,
            None => self.credentials.credential_for(&CredentialContext {
                target_id: &binding.target_id,
                host_key_fingerprint: &binding.ssh_host_fingerprint,
                signer_public_b64url: &binding.signer_public_b64url,
            })?,
        };
        let outcome = match self.remotes.start_rfb(session_id, &credential).await {
            Ok(outcome) => outcome,
            Err(error) => {
                if let Some(id) = attempt_id {
                    self.remote_cancel_password(id);
                } else {
                    let _guard = lock(&self.password_writes);
                    remote_ops::clear_rejected_password(
                        self.vault.as_ref(), &key, &binding.target_id, &credential, &error,
                    )?;
                }
                return Err(error);
            }
        };
        if let Some(id) = attempt_id {
            if let Err(err) = self.finish_password_attempt(id, session_id, &binding.target_id) {
                let _ = self.remotes.disconnect(session_id).await;
                return Err(err);
            }
        }
        Ok(outcome)
    }

    fn finish_password_attempt(
        &self, id: &str, session_id: &str, target_id: &str,
    ) -> Result<(), CommandError> {
        let _guard = lock(&self.password_writes);
        let attempt = {
            let mut rt = lock(&self.runtime);
            if !rt.password.as_ref().is_some_and(|p| p.matches(id) && p.uses(session_id)) {
                return Err(CommandError::coded("CREDENTIAL_REQUIRED", false));
            }
            let attempt = rt.password.take().ok_or_else(CommandError::internal)?;
            let (target, _, _, _) = Self::verified_target(&rt, self.now(), target_id)?;
            if !target.relevant_eq(&attempt.target) || self.remotes.session_policy(session_id).is_none() {
                return Err(CommandError::coded("GRANT_DENIED", false));
            }
            attempt
        };
        attempt.finish(session_id, self.vault.as_ref())
    }

    pub async fn remote_disconnect(&self, session_id: &str) -> Result<DisconnectOutcome, CommandError> {
        require_path_segment("session_id", session_id, 64)?;
        {
            let mut rt = lock(&self.runtime);
            if rt.password.as_ref().is_some_and(|p| p.uses(session_id)) {
                rt.password = None;
            }
        }
        self.remotes.disconnect(session_id).await
    }

    pub fn remote_quality(&self, session_id: &str, preset: &str) -> Result<QualityOutcome, CommandError> {
        require_path_segment("session_id", session_id, 64)?;
        self.remotes.set_quality(session_id, preset)
    }

    /// Delete the stored desktop credential for a target from the OS vault (if present).
    pub fn remote_forget_password(&self, target_id: &str) -> Result<ForgetPasswordOutcome, CommandError> {
        require_device_id("target_id", target_id)?;
        let (device_id, fp) = {
            let rt = lock(&self.runtime);
            let Some(instance) = &rt.instance else {
                return Err(CommandError::not_configured());
            };
            let Some(snapshot) = &rt.verified_inventory else {
                return Err(CommandError::coded("INVENTORY_REQUIRED", false));
            };
            let Some(target) = snapshot.target(target_id) else {
                return Err(CommandError::coded("NOT_FOUND", false));
            };
            (instance.device.id.clone(), target.ssh_host_fingerprint.clone())
        };
        let signer = self.signers.signer_for(&device_id)?;
        let key = vnc_credential_vault_key(target_id, &fp, &signer.public_key_b64url());
        let _guard = lock(&self.password_writes);
        {
            let mut rt = lock(&self.runtime);
            if rt.password.as_ref().is_some_and(|p| p.key == key) {
                rt.password = None;
            }
        }
        self.vault
            .delete(&key)
            .map_err(|_| CommandError::vault_unavailable())?;
        Ok(ForgetPasswordOutcome {
            target_id: target_id.to_string(),
            cleared: true,
        })
    }

    // -----------------------------------------------------------------------------------
    // Local root registry + encrypted journal store (core `ownmesh-journal`)
    // -----------------------------------------------------------------------------------

    fn load_roots(&self) -> Result<BTreeMap<String, PathBuf>, CommandError> {
        let path = self.roots_path();
        let mut roots_map = BTreeMap::new();
        if !path.exists() {
            return Ok(roots_map);
        }
        let bytes = std::fs::read(&path).map_err(|_| CommandError::coded("IO_ERROR", false))?;
        let doc: JsonValue = serde_json::from_slice(&bytes)
            .map_err(|_| CommandError::coded("IO_ERROR", false).with_details(json!({ "reason": "root_registry_corrupt" })))?;
        if doc.get("schema").and_then(|v| v.as_u64()) != Some(1) {
            return Err(CommandError::coded("IO_ERROR", false).with_details(json!({ "reason": "root_registry_schema" })));
        }
        let roots = doc
            .get("roots")
            .and_then(|v| v.as_object())
            .ok_or_else(|| CommandError::coded("IO_ERROR", false).with_details(json!({ "reason": "root_registry_corrupt" })))?;
        for (root_id, val) in roots {
            let Some(p) = val.as_str() else {
                return Err(CommandError::coded("IO_ERROR", false).with_details(json!({ "reason": "root_registry_corrupt" })));
            };
            if root_id.is_empty() || root_id.len() > 128 || transfer::is_upload_root(root_id) {
                return Err(CommandError::coded("IO_ERROR", false).with_details(json!({ "reason": "root_registry_corrupt" })));
            }
            roots_map.insert(root_id.clone(), PathBuf::from(p));
        }
        Ok(roots_map)
    }

    fn roots_as_registry(roots: &BTreeMap<String, PathBuf>) -> Result<RootRegistry, CommandError> {
        let mut registry = RootRegistry::new();
        for (root_id, path) in roots {
            registry
                .register(root_id, path.clone())
                .map_err(|e| CommandError::from_journal(&e))?;
        }
        Ok(registry)
    }

    fn save_roots(&self, roots: &BTreeMap<String, PathBuf>) -> Result<(), CommandError> {
        let mut map = serde_json::Map::new();
        for (root_id, path) in roots {
            map.insert(root_id.clone(), JsonValue::String(path.to_string_lossy().into_owned()));
        }
        let doc = json!({ "schema": 1, "roots": map });
        let bytes = serde_json::to_vec_pretty(&doc).map_err(|_| CommandError::internal())?;
        atomic_write(&self.roots_path(), &bytes).map_err(|e| map_io_trust(&e))
    }

    fn validate_root_folder(path: &str) -> Result<(PathBuf, String), CommandError> {
        if path.is_empty() || path.len() > MAX_ROOT_PATH_BYTES || path.contains('\0') {
            return Err(CommandError::invalid_input("path", "must be a valid absolute folder path"));
        }
        let raw = Path::new(path);
        if !raw.is_absolute() {
            return Err(CommandError::invalid_input("path", "must be an absolute folder path"));
        }
        let meta = std::fs::metadata(raw).map_err(|_| CommandError::coded("PATH_REJECTED", false))?;
        if !meta.is_dir() {
            return Err(CommandError::coded("PATH_REJECTED", false));
        }
        let canon = std::fs::canonicalize(raw).map_err(|_| CommandError::coded("PATH_REJECTED", false))?;
        let mut canon_str = canon.to_string_lossy().into_owned();
        if let Some(stripped) = canon_str.strip_prefix(r"\\?\") {
            canon_str = stripped.to_string();
        }
        if canon_str.len() > MAX_ROOT_PATH_BYTES {
            return Err(CommandError::invalid_input("path", "path is too long"));
        }
        let display = Path::new(&canon_str)
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .unwrap_or("root")
            .chars()
            .take(64)
            .collect::<String>();
        Ok((PathBuf::from(canon_str), display))
    }

    /// Register a user-selected local folder as an opaque `local_root_id` in the app-data
    /// root registry. Full paths never leave Rust through IPC or logs.
    pub fn files_register_root(&self, path: &str) -> Result<RootView, CommandError> {
        let (canon, display) = Self::validate_root_folder(path)?;
        let mut roots = self.load_roots()?;
        if let Some((existing_id, _)) = roots.iter().find(|(_, p)| **p == canon) {
            return Ok(RootView {
                root_id: existing_id.clone(),
                display_name: display,
            });
        }
        let mut bytes = [0u8; 16];
        getrandom::getrandom(&mut bytes).map_err(|_| CommandError::internal())?;
        let root_id = format!("root_{}", ownmesh_trust::encoding::hex_lower(&bytes));
        roots.insert(root_id.clone(), canon);
        self.save_roots(&roots)?;
        Ok(RootView {
            root_id,
            display_name: display,
        })
    }

    pub fn files_list_roots(&self) -> Result<Vec<RootView>, CommandError> {
        let roots = self.load_roots()?;
        Ok(roots
            .iter()
            .map(|(root_id, path)| RootView {
                root_id: root_id.clone(),
                display_name: path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|n| !n.is_empty())
                    .unwrap_or("root")
                    .chars()
                    .take(64)
                    .collect(),
            })
            .collect())
    }

    pub fn files_remove_root(&self, root_id: &str) -> Result<JsonValue, CommandError> {
        require_path_segment("root_id", root_id, 64)?;
        let mut roots = self.load_roots()?;
        let removed = roots.remove(root_id).is_some();
        if removed {
            self.save_roots(&roots)?;
        }
        Ok(json!({ "root_id": root_id, "removed": removed }))
    }

    /// Re-bind an existing opaque root id to a newly selected folder (missing/renamed root).
    pub fn files_reselect_root(&self, root_id: &str, new_path: &str) -> Result<RootView, CommandError> {
        require_path_segment("root_id", root_id, 64)?;
        if transfer::is_upload_root(root_id) {
            return Err(CommandError::coded("GRANT_DENIED", false));
        }
        let (canon, display) = Self::validate_root_folder(new_path)?;
        let mut roots = self.load_roots()?;
        if !roots.contains_key(root_id) && !self.journal_owns_root(root_id)? {
            return Err(CommandError::coded("NOT_FOUND", false));
        }
        roots.insert(root_id.to_string(), canon);
        self.save_roots(&roots)?;
        Ok(RootView {
            root_id: root_id.to_string(),
            display_name: display,
        })
    }

    fn journal_store(&self) -> Result<JournalStore, CommandError> {
        JournalStore::open(self.journal_dir()).map_err(|e| CommandError::from_journal(&e))
    }

    /// A removed registration can only be restored through native consent
    /// for an opaque ID authenticated by an existing encrypted locator.
    fn journal_owns_root(&self, root_id: &str) -> Result<bool, CommandError> {
        let (records, _) = self.journal_store()?.scan().map_err(|e| CommandError::from_journal(&e))?;
        if !records.iter().any(|r| r.local_root_id == root_id) {
            return Ok(false);
        }
        let key = self.journal_key()?;
        Ok(records.iter().any(|r| r.local_root_id == root_id && r.decrypt_binding(&key).is_ok()))
    }

    fn journal_key(&self) -> Result<JournalKey, CommandError> {
        match self.vault.get(VAULT_KEY_JOURNAL_AEAD) {
            Ok(Some(secret)) => {
                let bytes = Zeroizing::new(ownmesh_trust::encoding::b64url_decode(secret.as_str())
                    .map_err(|_| CommandError::coded("JOURNAL_KEY_INVALID", false))?);
                if bytes.len() != 32 {
                    return Err(CommandError::coded("JOURNAL_KEY_INVALID", false));
                }
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&bytes);
                Ok(JournalKey::from_bytes(*key))
            }
            Ok(None) => Err(CommandError::coded("JOURNAL_KEY_MISSING", false)),
            Err(_) => Err(CommandError::vault_unavailable()),
        }
    }

    /// Provision only for a fresh transfer on an empty installation. Losing a
    /// key must never silently orphan existing encrypted transfer records.
    fn ensure_journal_key(&self, store: &JournalStore, resume: bool) -> Result<(), CommandError> {
        static INIT: Mutex<()> = Mutex::new(());
        let _guard = lock(&INIT);
        match self.journal_key() {
            Ok(_) => return Ok(()),
            Err(e) if e.code == "JOURNAL_KEY_MISSING" && !resume => {}
            Err(e) => return Err(e),
        }
        let (valid, corrupt) = store.scan().map_err(|e| CommandError::from_journal(&e))?;
        if !valid.is_empty() || !corrupt.is_empty() {
            return Err(CommandError::coded("JOURNAL_KEY_MISSING", false));
        }
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut *bytes).map_err(|_| CommandError::internal())?;
        let encoded = Zeroizing::new(ownmesh_trust::encoding::b64url_encode(&*bytes));
        self.vault.set(VAULT_KEY_JOURNAL_AEAD, encoded.as_str())
            .map_err(|_| CommandError::vault_unavailable())?;
        self.journal_key().map(|_| ())
    }

    pub fn journal_scan(&self) -> Result<JournalScanView, CommandError> {
        let store = self.journal_store()?;
        let roots = self.load_roots()?;
        let (valid, corrupt) = store.scan().map_err(|e| CommandError::from_journal(&e))?;
        let journals = valid
            .iter()
            .map(|r| JournalSummaryView {
                journal_id: r.journal_id.clone(),
                local_root_id: r.local_root_id.clone(),
                direction: r.direction.as_str().to_string(),
                state: if roots.get(&r.local_root_id).is_some_and(|p| p.is_dir()) {
                    r.state.as_str().to_string()
                } else {
                    "needs_reselect".to_string()
                },
                total_size: r.total_size,
                bytes_committed: r.bytes_committed,
                updated_at: r.updated_at,
                peer_id: r.peer_id.clone(),
            })
            .collect();
        Ok(JournalScanView {
            journals,
            corrupt_count: corrupt.len(),
        })
    }

    pub fn journal_cleanup(&self) -> Result<JournalCleanupView, CommandError> {
        let store = self.journal_store()?;
        let removed = store
            .cleanup_expired(self.clock.now_unix(), JOURNAL_TTL_DAYS)
            .map_err(|e| CommandError::from_journal(&e))?;
        Ok(JournalCleanupView {
            removed_journal_ids: removed,
        })
    }

    /// Validate a journal for resume using the decrypted binding, root registry and source
    /// file prefix digest. Never returns plaintext paths.
    pub fn journal_validate_for_resume(&self, journal_id: &str) -> Result<JournalResumeView, CommandError> {
        if journal_id.len() != 64 || !journal_id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
            return Err(CommandError::invalid_input("journal_id", "must be 64 lowercase hex characters"));
        }
        let store = self.journal_store()?;
        let record = store.load(journal_id).map_err(|e| CommandError::from_journal(&e))?;
        let key = self.journal_key()?;
        let roots_map = self.load_roots()?;
        let registry = Self::roots_as_registry(&roots_map)?;
        let now = self.clock.now_unix();
        let view = match validate_for_resume(&record, &registry, &key, read_source_file, now) {
            ResumeOutcome::Ready { offset, .. } => JournalResumeView {
                outcome: "ready".to_string(),
                reason: None,
                offset: Some(offset),
            },
            ResumeOutcome::NeedsReselect { record, reason } => {
                let _ = store.save(&record);
                let code = match reason {
                    ReselectReason::MissingLocalRoot(_) => "missing_local_root",
                    ReselectReason::MissingRemoteRoot(_) => "missing_remote_root",
                    ReselectReason::UndecryptablePath => "undecryptable_path",
                    ReselectReason::BindingMismatch => "binding_mismatch",
                };
                JournalResumeView {
                    outcome: "needs_reselect".to_string(),
                    reason: Some(code.to_string()),
                    offset: None,
                }
            }
            ResumeOutcome::RestartRequired { reason, .. } => {
                let code = match reason {
                    RestartReason::SourceMissing => "source_missing",
                    RestartReason::SourceSizeChanged { .. } => "source_size_changed",
                    RestartReason::SourceMtimeChanged { .. } => "source_mtime_changed",
                    RestartReason::PrefixDigestMismatch { .. } => "prefix_digest_mismatch",
                };
                JournalResumeView {
                    outcome: "restart_required".to_string(),
                    reason: Some(code.to_string()),
                    offset: None,
                }
            }
        };
        Ok(view)
    }

    // -----------------------------------------------------------------------------------
    // File transfers (`ownmesh-transfer` v1) & remote file ops (`ownmesh-fileop-v1`)
    // -----------------------------------------------------------------------------------

    /// Resolve the encrypted locators in Rust. Reconnecting changes the SSH
    /// session handle, never the peer, account or authorized share binding.
    pub async fn files_resume_journal<F>(
        self: &Arc<Self>,
        session_id: &str,
        journal_id: &str,
        rate_limit: transfer::RateLimitPreset,
        on_progress: F,
    ) -> Result<transfer::TransferItemView, CommandError>
    where
        F: Fn(transfer::TransferItemView) + Send + Sync + 'static,
    {
        let session = self.active_file_session(session_id)?;
        let record = self.journal_store()?.load(journal_id)
            .map_err(|e| CommandError::from_journal(&e))?;
        let binding = record.decrypt_binding(&self.journal_key()?)
            .map_err(|e| CommandError::from_journal(&e))?;
        if binding.peer_id != session.binding.target_id
            || binding.account != session.source_device_id
            || binding.host_key_fingerprint != session.host_key_fingerprint
            || binding.remote_root_id != session.journal_root_id
        {
            return Err(CommandError::coded("GRANT_DENIED", false));
        }
        let direction = match binding.direction {
            ownmesh_journal::Direction::Upload => transfer::TransferDirection::Upload,
            ownmesh_journal::Direction::Download => transfer::TransferDirection::Download,
        };
        let request = transfer::EnqueueRequest {
            session_id: session_id.to_string(),
            direction,
            local_root_id: binding.local_root_id,
            local_rel_path: binding.local_rel_path,
            remote_rel_path: binding.remote_rel_path,
            rate_limit: Some(rate_limit),
            expected_sha256: None,
            journal_id: Some(journal_id.to_string()),
        };
        self.files_enqueue(request, on_progress).await
    }

    /// Validate and enqueue a file transfer, spawning the background Tokio worker loop.
    pub async fn files_enqueue<F>(
        self: &Arc<Self>,
        request: transfer::EnqueueRequest,
        on_progress: F,
    ) -> Result<transfer::TransferItemView, CommandError>
    where
        F: Fn(transfer::TransferItemView) + Send + Sync + 'static,
    {
        request.validate().map_err(|e| e.to_command_error())?;
        let session = self.active_file_session(&request.session_id)?;
        if request.direction == transfer::TransferDirection::Upload {
            transfer::require_write_access(&session.files_access)
                .map_err(|e| e.to_command_error())?;
        }
        // Fail fast with structured errors before occupying a queue slot.
        let store = self.journal_store()?;
        let roots_map = self.load_roots()?;
        let registry = Self::roots_as_registry(&roots_map)?;
        let picked_upload = self.take_upload_source(&request)?;
        let total_bytes = if request.direction == transfer::TransferDirection::Upload {
            let source = picked_upload.as_deref().unwrap_or(&registry);
            let file = source.open_upload(&request.local_root_id, &request.local_rel_path)
                .map_err(|e| e.to_command_error())?;
            transfer::upload_metadata(&file).map_err(|e| e.to_command_error())?.0
        } else {
            if registry.resolve(&request.local_root_id).is_none() {
                return Err(transfer::TransferError::NeedsReselect("missing_local_root").to_command_error());
            }
            0
        };

        self.ensure_journal_key(&store, request.journal_id.is_some())?;
        // Serialize the duplicate check with enqueue and publish the job
        // before a dispatcher can observe a queue item without its request.
        let item = {
            let mut jobs = lock(&self.transfer_jobs);
            if let Some(id) = &request.journal_id {
                if self.transfers.list().iter().any(|item| {
                    item.journal_id.as_ref() == Some(id)
                        && (item.state.is_running() || item.state == transfer::TransferState::Queued)
                }) {
                    return Err(CommandError::coded("FILES_BUSY", true));
                }
            }
            let (item, _) = self
                .transfers
                .enqueue(&request, &session.binding.target_id, total_bytes, self.now())
                .map_err(|e| e.to_command_error())?;
            // Eviction of a failed queue item also releases its retained file handle.
            jobs.jobs.retain(|id, _| self.transfers.get(id).is_some());
            jobs.jobs.insert(
                item.transfer_id.clone(),
                PendingTransfer {
                    req: request,
                    picked_upload,
                    on_progress: Arc::new(on_progress),
                    run_id: 0,
                },
            );
            item
        };
        self.spawn_transfer_dispatcher();
        Ok(item)
    }

    pub fn files_control(
        self: &Arc<Self>,
        transfer_id: &str,
        action: &str,
    ) -> Result<transfer::TransferItemView, CommandError> {
        require_path_segment("transfer_id", transfer_id, 64)?;
        let item = self
            .transfers
            .control(transfer_id, action, self.now())
            .map_err(|e| e.to_command_error())?;
        let journal_exists = item.journal_id.as_deref().is_some_and(|jid| {
            self.journal_store()
                .ok()
                .and_then(|s| s.path_for(jid).ok())
                .is_some_and(|p| p.exists())
        });
        let notify = {
            let mut jobs = lock(&self.transfer_jobs);
            match item.state {
                transfer::TransferState::Cancelled => {
                    jobs.jobs.remove(transfer_id).map(|j| j.on_progress)
                }
                transfer::TransferState::Queued => {
                    if let Some(job) = jobs.jobs.get_mut(transfer_id) {
                        if action == "retry" && !journal_exists {
                            job.req.journal_id = None;
                        } else if let Some(jid) = &item.journal_id {
                            job.req.journal_id = Some(jid.clone());
                        }
                        Some(job.on_progress.clone())
                    } else {
                        None
                    }
                }
                _ => jobs.jobs.get(transfer_id).map(|j| j.on_progress.clone()),
            }
        };
        if let Some(cb) = notify {
            cb(item.clone());
        }
        if item.state == transfer::TransferState::Queued {
            self.spawn_transfer_dispatcher();
            return Ok(self.transfers.get(transfer_id).unwrap_or(item));
        }
        Ok(item)
    }

    pub fn files_set_rate_limit(
        &self,
        transfer_id: &str,
        preset: &str,
    ) -> Result<transfer::TransferItemView, CommandError> {
        require_path_segment("transfer_id", transfer_id, 64)?;
        self.transfers
            .set_rate_limit(transfer_id, preset, self.now())
            .map_err(|e| e.to_command_error())
    }

    pub async fn files_manage(
        &self,
        session_id: &str,
        action: &str,
        payload: Option<JsonValue>,
    ) -> Result<transfer::FileOpResult, CommandError> {
        require_path_segment("session_id", session_id, 64)?;
        let session = self.active_file_session(session_id)?;
        transfer::require_write_access(&session.files_access)
            .map_err(|e| e.to_command_error())?;
        let req = transfer::FileOpRequest::from_action_payload(action, payload.as_ref())
            .map_err(|e| e.to_command_error())?;
        let channel = {
            let mut ssh = session.ssh.lock().await;
            ssh.exec_fixed(ownmesh_ssh::channels::FixedExec::FileOp)
                .await
                .map_err(|e| CommandError::from_ssh(&e))?
        };
        let current = self.active_file_session(session_id)?;
        transfer::require_write_access(&current.files_access)
            .map_err(|e| e.to_command_error())?;
        let result = tokio::time::timeout(
            Duration::from_secs(15),
            transfer::execute_fileop(channel.into_stream(), &req),
        )
        .await
        .map_err(|_| CommandError::coded("TRANSPORT_LOST", true))?
        .map_err(|e| e.to_command_error())?;
        self.active_file_session(session_id)?;
        Ok(result)
    }

    fn spawn_transfer_dispatcher(self: &Arc<Self>) {
        loop {
            let Some(item) = self.transfers.next_dispatchable(self.now()) else {
                break;
            };
            let (req, on_progress, run_id) = {
                let mut jobs = lock(&self.transfer_jobs);
                let run_id = jobs.next_run_id.wrapping_add(1);
                let Some(job) = jobs.jobs.get_mut(&item.transfer_id) else {
                    let err = transfer::TransferError::InvalidState;
                    let _ = self.transfers.mark_error(
                        &item.transfer_id,
                        transfer::TransferState::Failed,
                        &err,
                        self.now(),
                    );
                    continue;
                };
                job.run_id = run_id;
                let req = job.req.clone();
                let on_progress = job.on_progress.clone();
                jobs.next_run_id = run_id;
                (req, on_progress, run_id)
            };
            on_progress(item.clone());
            let core = self.clone();
            tokio::spawn(async move {
                core.run_transfer_task(item.transfer_id, req, on_progress, run_id)
                    .await;
            });
        }
    }

    async fn run_transfer_task(
        self: Arc<Self>,
        transfer_id: String,
        req: transfer::EnqueueRequest,
        on_progress: Arc<dyn Fn(transfer::TransferItemView) + Send + Sync>,
        run_id: u64,
    ) {
        let slot = match req.direction {
            transfer::TransferDirection::Upload => self.transfer_upload_slot.clone(),
            transfer::TransferDirection::Download => self.transfer_download_slot.clone(),
        };
        let slot_guard = slot.lock_owned().await;
        let is_current_run = || {
            lock(&self.transfer_jobs)
                .jobs
                .get(&transfer_id)
                .is_some_and(|j| j.run_id == run_id)
        };
        if !is_current_run() {
            drop(slot_guard);
            self.spawn_transfer_dispatcher();
            return;
        }
        match self.transfers.signal_for(&transfer_id) {
            transfer::LoopSignal::Continue => {}
            transfer::LoopSignal::Pause | transfer::LoopSignal::Cancel => {
                drop(slot_guard);
                self.spawn_transfer_dispatcher();
                return;
            }
        }

        let outcome: Result<i64, transfer::TransferError> = async {
            let session = self
                .active_file_session(&req.session_id)
                .map_err(|_| transfer::TransferError::GrantDenied)?;
            if req.direction == transfer::TransferDirection::Upload {
                transfer::require_write_access(&session.files_access)?;
            }
            let store = self
                .journal_store()
                .map_err(|_| transfer::TransferError::Io("journal_io_error"))?;
            let key = self
                .journal_key()
                .map_err(|_| transfer::TransferError::Io("journal_key_unavailable"))?;
            let roots_map = self
                .load_roots()
                .map_err(|_| transfer::TransferError::Io("root_registry_error"))?;
            let registry = Self::roots_as_registry(&roots_map)
                .map_err(|_| transfer::TransferError::Io("root_registry_error"))?;
            let limiter = self
                .transfers
                .limiter(&transfer_id)
                .ok_or(transfer::TransferError::InvalidState)?;
            let channel = {
                let mut ssh = session.ssh.lock().await;
                ssh.open_ownmesh_transfer().await.map_err(|e| match e {
                    ownmesh_ssh::SshError::HostKeyMismatch
                    | ownmesh_ssh::SshError::ChannelRejected(_)
                    | ownmesh_ssh::SshError::ForbiddenChannel(_)
                    | ownmesh_ssh::SshError::GrantDenied(_)
                    | ownmesh_ssh::SshError::GrantKeyMismatch => transfer::TransferError::GrantDenied,
                    _ => transfer::TransferError::TransportLost,
                })?
            };
            let mut client = transfer::TransferClient::new(channel.into_stream());
            let authorize = || {
                let current = self
                    .active_file_session(&req.session_id)
                    .map_err(|_| transfer::TransferError::GrantDenied)?;
                if current.binding.target_id != session.binding.target_id
                    || current.binding.remote_root_id != session.binding.remote_root_id
                {
                    return Err(transfer::TransferError::GrantDenied);
                }
                if req.direction == transfer::TransferDirection::Upload {
                    transfer::require_write_access(&current.files_access)?;
                }
                Ok(())
            };
            let check_signal = || {
                let signal = self.transfers.signal_for(&transfer_id);
                if !is_current_run() && signal != transfer::LoopSignal::Cancel {
                    return transfer::LoopSignal::Pause;
                }
                signal
            };
            match req.direction {
                transfer::TransferDirection::Download => {
                    let dl_req = transfer::DownloadRequest {
                        peer_id: &session.binding.target_id,
                        account: &session.source_device_id,
                        host_key_fingerprint: &session.host_key_fingerprint,
                        local_root_id: &req.local_root_id,
                        local_rel_path: &req.local_rel_path,
                        remote_root_id: &session.journal_root_id,
                        remote_rel_path: &req.remote_rel_path,
                        expected_root_hash: None,
                        expected_sha256: req.expected_sha256.as_deref(),
                        resume_journal_id: req.journal_id.as_deref(),
                    };
                    let res = transfer::download_file(
                        &mut client,
                        &store,
                        &key,
                        &registry,
                        &dl_req,
                        &limiter,
                        authorize,
                        check_signal,
                        |p| {
                            if !is_current_run() {
                                return;
                            }
                            let state = p.verifying.then_some(transfer::TransferState::Verifying);
                            if let Some(view) = self.transfers.update_progress(
                                &transfer_id,
                                p.bytes,
                                p.total_bytes,
                                state,
                                Some(&p.journal_id),
                                self.now(),
                            ) {
                                on_progress(view);
                            }
                        },
                        || self.now(),
                    )
                    .await?;
                    Ok(res.bytes)
                }
                transfer::TransferDirection::Upload => {
                    let up_req = transfer::UploadRequest {
                        peer_id: &session.binding.target_id,
                        account: &session.source_device_id,
                        host_key_fingerprint: &session.host_key_fingerprint,
                        local_root_id: &req.local_root_id,
                        local_rel_path: &req.local_rel_path,
                        remote_root_id: &session.journal_root_id,
                        remote_rel_path: &req.remote_rel_path,
                        resume_journal_id: req.journal_id.as_deref(),
                    };
                    let picked_upload = lock(&self.transfer_jobs).jobs.get(&transfer_id)
                        .and_then(|job| job.picked_upload.clone());
                    let res = transfer::upload_file(
                        &mut client,
                        &store,
                        &key,
                        picked_upload.as_deref().unwrap_or(&registry),
                        &up_req,
                        &limiter,
                        authorize,
                        check_signal,
                        |p| {
                            if !is_current_run() {
                                return;
                            }
                            let state = p.verifying.then_some(transfer::TransferState::Verifying);
                            if let Some(view) = self.transfers.update_progress(
                                &transfer_id,
                                p.bytes,
                                p.total_bytes,
                                state,
                                Some(&p.journal_id),
                                self.now(),
                            ) {
                                on_progress(view);
                            }
                        },
                        || self.now(),
                    )
                    .await?;
                    Ok(res.bytes)
                }
            }
        }
        .await;

        if is_current_run() {
            match outcome {
                Ok(bytes) => {
                    lock(&self.transfer_jobs).jobs.remove(&transfer_id);
                    if let Some(view) = self.transfers.mark_completed(&transfer_id, bytes, self.now()) {
                        on_progress(view);
                    }
                }
                Err(transfer::TransferError::Paused) => {
                    let cur = self.transfers.get(&transfer_id).map(|v| v.state);
                    if cur == Some(transfer::TransferState::Active) {
                        if let Some(view) = self.transfers.mark_error(
                            &transfer_id,
                            transfer::TransferState::Paused,
                            &transfer::TransferError::Paused,
                            self.now(),
                        ) {
                            on_progress(view);
                        }
                    }
                }
                Err(transfer::TransferError::Cancelled) => {
                    lock(&self.transfer_jobs).jobs.remove(&transfer_id);
                    if let Some(view) = self.transfers.get(&transfer_id) {
                        if view.state == transfer::TransferState::Cancelled {
                            on_progress(view);
                        } else if let Some(updated) = self.transfers.mark_error(
                            &transfer_id,
                            transfer::TransferState::Cancelled,
                            &transfer::TransferError::Cancelled,
                            self.now(),
                        ) {
                            on_progress(updated);
                        }
                    }
                }
                Err(err @ transfer::TransferError::NeedsReselect(_)) => {
                    if let Some(view) = self.transfers.mark_error(
                        &transfer_id,
                        transfer::TransferState::NeedsReselect,
                        &err,
                        self.now(),
                    ) {
                        on_progress(view);
                    }
                }
                Err(err) => {
                    if err == transfer::TransferError::UploadUnconfirmed {
                        lock(&self.transfer_jobs).jobs.remove(&transfer_id);
                    }
                    if let Some(view) = self.transfers.mark_error(
                        &transfer_id,
                        transfer::TransferState::Failed,
                        &err,
                        self.now(),
                    ) {
                        on_progress(view);
                    }
                }
            }
        }
        drop(slot_guard);
        self.spawn_transfer_dispatcher();
    }

    // -----------------------------------------------------------------------------------
    // Non-secret preferences + diagnostics
    // -----------------------------------------------------------------------------------

    pub fn app_version(&self) -> JsonValue {
        json!({
            "product": "OwnMesh",
            "version": env!("CARGO_PKG_VERSION"),
            "identifier": "app.ownmesh.desktop",
            "target": "web+tauri",
        })
    }

    pub fn prefs_get(&self) -> JsonValue {
        std::fs::read(self.prefs_path())
            .ok()
            .and_then(|b| serde_json::from_slice::<JsonValue>(&b).ok())
            .filter(|v| v.is_object())
            .unwrap_or_else(|| json!({}))
    }

    pub fn prefs_set(&self, prefs: JsonValue) -> Result<JsonValue, CommandError> {
        if !prefs.is_object() {
            return Err(CommandError::invalid_input("prefs", "must be a JSON object"));
        }
        reject_sensitive_keys(&prefs, 0)?;
        let bytes = serde_json::to_vec_pretty(&prefs).map_err(|_| CommandError::internal())?;
        if bytes.len() > MAX_PREFS_BYTES {
            return Err(CommandError::too_large("prefs", MAX_PREFS_BYTES));
        }
        atomic_write(&self.prefs_path(), &bytes).map_err(|e| map_io_trust(&e))?;
        Ok(prefs)
    }

    /// Redacted diagnostics summary (never contains tokens, cookies, URLs with query
    /// strings, clipboard content, file paths or credentials).
    pub fn diagnostics_summary(&self) -> JsonValue {
        let rt = lock(&self.runtime);
        json!({
            "product": "OwnMesh Desktop",
            "version": env!("CARGO_PKG_VERSION"),
            "vault_backend": self.vault.backend_name(),
            "signer_backend": self.signers.backend_name(),
            "credential_backend": self.credentials.backend_name(),
            "configured": rt.instance.is_some(),
            "instance_id": rt.instance.as_ref().map(|i| i.instance_id.clone()),
            "device_id": rt.instance.as_ref().map(|i| i.device.id.clone()),
            "origin": rt.instance.as_ref().map(|i| i.origin.clone()),
            "fail_closed": rt.fail_closed,
            "session": self.session_view(&rt),
            "remote_sessions": self.remotes.summaries(),
            "host_pins": self.host_pins_summary(),
            "verified_inventory": self.verified_inventory_summary(&rt),
            "log_redaction": "tokens, cookies, csrf, passwords/totp, clipboard and file paths are never logged; log lines pass through a redaction layer",
            "single_use_bridge_tokens_redacted": true,
        })
    }
}

// ---------------------------------------------------------------------------------------
// Free helper functions
// ---------------------------------------------------------------------------------------

fn load_persisted_instance(config: &CoreConfig, rt: &mut Runtime) -> Result<(), &'static str> {
    let path = config.app_data_dir.join("instance.json");
    if !path.exists() {
        return Ok(());
    }
    let bytes = std::fs::read(&path).map_err(|_| "instance_state_unreadable")?;
    let record: InstanceRecord =
        serde_json::from_slice(&bytes).map_err(|_| "instance_state_invalid_json")?;
    if record.schema != INSTANCE_SCHEMA {
        return Err("unsupported_instance_schema");
    }
    validate_origin(&record.origin, config.allow_insecure_loopback_http)
        .map_err(|_| "invalid_origin")?;
    validate_origin(&record.portal_origin, config.allow_insecure_loopback_http)
        .map_err(|_| "invalid_origin")?;
    validate_origin(&record.internal_origin, config.allow_insecure_loopback_http)
        .map_err(|_| "invalid_origin")?;
    if !is_valid_device_id(&record.device.id) {
        return Err("invalid_device_id");
    }
    let om = json_to_om(&record.trust_state).map_err(|_| "invalid_trust_state")?;
    let trust_state =
        TrustState::from_persisted_value(&om).map_err(|_| "invalid_trust_state")?;
    let (admin, internal) = record.clients(config).map_err(|_| "tls_client_build_failed")?;

    rt.instance = Some(record);
    rt.trust_state = trust_state;
    rt.admin_client = admin;
    rt.internal_client = internal;
    Ok(())
}

fn map_io_trust(e: &TrustError) -> CommandError {
    CommandError::coded("IO_ERROR", false).with_details(json!({ "reason": e.reason_code() }))
}

fn pin_summary(state: &PinState) -> HostPinsSummary {
    HostPinsSummary {
        initialized: true,
        host_policy_kids: state
            .host_policy_keys
            .current_kids()
            .into_iter()
            .map(str::to_string)
            .collect(),
        retired_host_policy_kids: state
            .host_policy_keys
            .retired_kids()
            .into_iter()
            .map(str::to_string)
            .collect(),
        password_ticket_kids: state
            .password_ticket_keys
            .current_kids()
            .into_iter()
            .map(str::to_string)
            .collect(),
        retired_password_ticket_kids: state
            .password_ticket_keys
            .retired_kids()
            .into_iter()
            .map(str::to_string)
            .collect(),
        last_verified_policy_revision: state.last_verified_policy_revision,
        error_code: None,
    }
}

fn trust_state_view(state: &TrustState) -> TrustStateView {
    TrustStateView {
        highest_sequence: state.highest_sequence,
        highest_revision: state.highest_revision,
        content_digest: state.content_digest.clone(),
        keys: state
            .keys
            .values()
            .map(|tk| TrustedKeyView {
                kid: tk.key.binding.kid.clone(),
                purpose: tk.key.binding.purpose.clone(),
                public_key: tk.key.binding.public_key.clone(),
                not_before: format_timestamp(tk.key.binding.not_before),
                not_after: format_timestamp(tk.key.binding.not_after),
                status: tk.key.status.as_str().to_string(),
                added_revision: tk.added_revision,
            })
            .collect(),
        certificates: state
            .certificates
            .iter()
            .map(|(target_id, c)| TrustedCertificateView {
                target_id: target_id.clone(),
                revision: c.revision,
                certificate_id: c.certificate_id.clone(),
                kid: c.kid.clone(),
            })
            .collect(),
    }
}

fn build_snapshot(verified: &VerifiedInventory) -> Result<InventorySnapshot, CommandError> {
    let mut targets = Vec::with_capacity(verified.payload.targets.len());
    for t in &verified.payload.targets {
        // Inventory targets carry the embedded `{document, signature, kid}` certificate
        // wrapper; the verified target certificate is its `document` object.
        let document = t.certificate_value.get("document").ok_or_else(|| {
            CommandError::from_trust(&TrustError::CertificateInvalid {
                target_id: t.target_id.clone(),
                detail: "embedded certificate has no document".to_string(),
            })
        })?;
        let cert = TargetCertificate::parse(document).map_err(|e| {
            let detail = match &e {
                TrustError::CertificateInvalid { detail, .. } => detail.clone(),
                _ => "certificate_parse_failed".to_string(),
            };
            CommandError::from_trust(&TrustError::CertificateInvalid {
                target_id: t.target_id.clone(),
                detail,
            })
        })?;
        let accepted = verified.new_state.certificates.get(&t.target_id).ok_or_else(|| {
            CommandError::from_trust(&TrustError::CertificateInvalid {
                target_id: t.target_id.clone(),
                detail: "missing accepted certificate".to_string(),
            })
        })?;
        if cert.target_id != t.target_id
            || cert.revision != accepted.revision
            || cert.certificate_id != accepted.certificate_id
            || cert.ssh_host_fingerprint != t.ssh_host_fingerprint
        {
            return Err(CommandError::from_trust(&TrustError::CertificateInvalid {
                target_id: t.target_id.clone(),
                detail: "certificate does not match accepted inventory state".to_string(),
            }));
        }
        targets.push(TargetSnapshot {
            target_id: t.target_id.clone(),
            name: t.name.clone(),
            addresses: t.addresses.clone(),
            transport: t.transport.clone(),
            ssh_host_fingerprint: t.ssh_host_fingerprint.clone(),
            grant: t.grant.clone(),
            certificate: cert,
        });
    }
    Ok(InventorySnapshot {
        revision: verified.payload.revision,
        sequence: verified.payload.sequence,
        issued_at: verified.payload.issued_at,
        expires: verified.payload.expires,
        subject_device_id: verified.payload.subject_device_id.clone(),
        targets,
        revoked_targets: verified.payload.revoked_targets.clone(),
    })
}

fn build_inventory_view(
    verified: &VerifiedInventory,
    snapshot: &InventorySnapshot,
    now: i64,
    sessions_ended: Vec<SessionEnded>,
) -> InventoryView {
    let targets = snapshot
        .targets
        .iter()
        .map(|t| TargetView {
            target_id: t.target_id.clone(),
            name: t.name.clone(),
            addresses: t.addresses.clone(),
            transport: t.transport.clone(),
            ssh_host_fingerprint: t.ssh_host_fingerprint.clone(),
            grant: grant_view(&t.grant),
            certificate: TargetCertificateView {
                revision: t.certificate.revision,
                certificate_id: t.certificate.certificate_id.clone(),
                addresses: t.certificate.addresses.clone(),
                transport: t.certificate.transport.clone(),
                ssh_host_fingerprint: t.certificate.ssh_host_fingerprint.clone(),
                not_before: format_timestamp(t.certificate.not_before),
                not_after: format_timestamp(t.certificate.not_after),
            },
            certificate_valid_now: t.certificate.valid_at(now),
            revoked: snapshot.revoked_targets.iter().any(|r| r == &t.target_id),
        })
        .collect();
    InventoryView {
        verified: true,
        revision: verified.payload.revision,
        sequence: verified.payload.sequence,
        issued_at: format_timestamp(verified.payload.issued_at),
        expires: format_timestamp(verified.payload.expires),
        subject_device_id: verified.payload.subject_device_id.clone(),
        authenticated_kids: verified.authenticated_kids.clone(),
        ignored_witness_kids: verified.ignored_witness_kids.clone(),
        key_transitions: verified
            .key_transitions
            .iter()
            .map(|k| KeyTransitionView {
                kid: k.kid.clone(),
                from: k.from.as_str().to_string(),
                to: k.to.as_str().to_string(),
            })
            .collect(),
        learned_keys: verified
            .learned_keys
            .iter()
            .map(|k| LearnedKeyView {
                kid: k.kid.clone(),
                status: k.status.as_str().to_string(),
            })
            .collect(),
        certificates_verified: verified
            .certificates_verified
            .iter()
            .map(|c| CertificateVerifiedView {
                target_id: c.target_id.clone(),
                kid: c.kid.clone(),
                revision: c.revision,
            })
            .collect(),
        targets,
        revoked_targets: snapshot.revoked_targets.clone(),
        authority_keys: verified
            .payload
            .authority_keys
            .iter()
            .map(authority_key_summary)
            .collect(),
        sessions_ended,
    }
}

// ---------------------------------------------------------------------------------------
// Admin API allowlist
// ---------------------------------------------------------------------------------------

struct ResolvedRoute {
    method: Method,
    path: String,
    is_device_action: bool,
    max_body: usize,
}

fn is_allowed_device_action(action: &str) -> bool {
    // enroll and rotate-token issue a one-time bundle. The desktop has
    // no trusted delivery dialog yet, so never perform these via the proxy.
    matches!(
        action,
        "disable"
            | "enable"
            | "revoke"
            | "reset-enrollment"
            | "rotate-credential"
            | "enroll-target"
            | "rotate-host-key"
            | "issue-certificate"
            | "recheck"
            | "set-egress"
            | "rename"
    )
}

/// Device creation, deletion and device actions are the only routes whose
/// OpenAPI operations declare a required Idempotency-Key parameter.
fn is_idempotent_device_write(route: &ResolvedRoute) -> bool {
    match route.method.as_str() {
        "POST" => route.is_device_action || route.path == "/api/v1/devices",
        "DELETE" => route.path.starts_with("/api/v1/devices/"),
        _ => false,
    }
}

fn traffic_query_allowed(path: &str) -> bool {
    let Some(query) = path.strip_prefix("/api/v1/traffic?") else {
        return false;
    };
    let mut parts = query.split('&');
    let Some(range) = parts.next() else { return false };
    if range == "range=live" {
        return parts.next().is_none();
    }
    if !matches!(range, "range=5m" | "range=24h" | "range=7d" | "range=30d") {
        return false;
    }
    let mut part = parts.next();
    if matches!(part, Some("source=hy2" | "source=socks")) {
        part = parts.next();
    }
    if let Some(raw) = part {
        let Some(id) = raw.strip_prefix("device=") else { return false };
        if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
            return false;
        }
    }
    parts.next().is_none()
}

#[test]
fn only_scoped_traffic_queries_and_display_data_cross_ipc() {
    for path in ["range=live", "range=5m", "range=24h&device=dev_a", "range=30d&source=hy2&device=phone-a"] {
        let path = format!("/api/v1/traffic?{path}");
        assert!(resolve_api_route("GET", &path).is_ok());
        assert!(resolve_api_route("POST", &path).is_err());
    }
    for path in ["range=live&device=x", "range=5m&source=hy2&source=socks", "range=7d&device=a/b", "range=5m&device=", "range=5m#x", "range=5m&device=%2F", "range=5m&url=x"] {
        assert!(resolve_api_route("GET", &format!("/api/v1/traffic?{path}")).is_err());
    }
    assert!(!is_allowed_device_action("enroll"));
    assert!(!is_allowed_device_action("rotate-token"));
    for (method, path) in [
        ("POST", "/api/v1/devices"),
        ("POST", "/api/v1/devices/dev_a/actions"),
        ("DELETE", "/api/v1/devices/dev_a"),
    ] {
        assert!(is_idempotent_device_write(&resolve_api_route(method, path).unwrap()));
    }
    for (method, path) in [
        ("GET", "/api/v1/devices"),
        ("PATCH", "/api/v1/devices/dev_a"),
        ("DELETE", "/api/v1/sessions/sess_a"),
        ("DELETE", "/api/v1/trusted-devices/key_a"),
        ("DELETE", "/api/v1/access/rules/dev_a/dev_b"),
    ] {
        assert!(!is_idempotent_device_write(&resolve_api_route(method, path).unwrap()));
    }
    let mut display = json!({"ok": true, "nested": [{"cookie": null, "membership_key": null, "token": null, "bundle": null, "locator": null}]});
    strip_sensitive_fields(&mut display);
    assert_eq!(display, json!({"ok": true, "nested": [{}]}));
}

fn host_config_query_allowed(path: &str) -> bool {
    // A 512-character folder may need up to 12 bytes per Unicode scalar on the wire.
    if path.len() > 6400 {
        return false;
    }
    let Some((device, query)) = path
        .strip_prefix("/api/v1/devices/")
        .and_then(|rest| rest.split_once("/host-agent-config?"))
    else {
        return false;
    };
    if require_path_segment("device", device, 64).is_err() {
        return false;
    }
    // The wizard asks the control plane to resolve internal endpoints. Allow
    // only the exact, optional suffix, leaving the strict folder check intact.
    let query = query.strip_suffix("&resolve_internal=1").unwrap_or(query);
    let mut pairs = form_urlencoded::parse(query.as_bytes());
    let (Some((p, platform)), Some((f, folder)), None) = (pairs.next(), pairs.next(), pairs.next()) else {
        return false;
    };
    if p != "platform" || !matches!(platform.as_ref(), "windows" | "linux")
        || f != "files_root" || folder.is_empty() || folder.chars().count() > 512
        || folder.chars().any(|c| c.is_ascii_control())
    {
        return false;
    }
    // Restrict escapes to form-encoded values, never the route or parameter names.
    query == form_urlencoded::Serializer::new(String::new())
        .append_pair("platform", &platform)
        .append_pair("files_root", &folder)
        .finish()
}

fn resolve_api_route(method: &str, path: &str) -> Result<ResolvedRoute, CommandError> {
    let method_upper = method.to_ascii_uppercase();
    if method_upper == "GET"
        && ((path.len() <= 160 && traffic_query_allowed(path)) || host_config_query_allowed(path))
    {
        return Ok(ResolvedRoute {
            method: Method::GET,
            path: path.to_string(),
            is_device_action: false,
            max_body: MAX_API_BODY_BYTES,
        });
    }
    let method_enum = match method_upper.as_str() {
        "GET" => Method::GET,
        "POST" => Method::POST,
        "PUT" => Method::PUT,
        "PATCH" => Method::PATCH,
        "DELETE" => Method::DELETE,
        _ => return Err(CommandError::invalid_input("method", "method is not allowed")),
    };
    if path.len() > 512
        || !path.starts_with("/api/v1/")
        || path.contains('?')
        || path.contains('#')
        || path.contains('%')
        || path.contains("//")
        || path.bytes().any(|b| b <= 0x20 || b == b'\\')
        || path.ends_with('/')
    {
        return Err(CommandError::invalid_input("path", "path is not an allowlisted API path"));
    }
    let rest = &path["/api/v1/".len()..];
    let segs: Vec<&str> = rest.split('/').collect();
    let mut is_device_action = false;
    let mut max_body = MAX_API_BODY_BYTES;
    let allowed = match (method_upper.as_str(), segs.as_slice()) {
        ("GET", ["session"])
        | ("DELETE", ["session"])
        | ("GET", ["overview"])
        | ("GET", ["devices"])
        | ("POST", ["devices"])
        | ("GET", ["access"])
        | ("GET", ["capabilities"])
        | ("GET", ["sessions"])
        | ("GET", ["trusted-devices"])
        | ("GET", ["restore", "status"]) => true,
        ("GET", ["devices", device])
        | ("PATCH", ["devices", device])
        | ("DELETE", ["devices", device]) => {
            require_path_segment("device", device, 64)?;
            if method_upper == "PATCH" {
                max_body = 16 * 1024;
            }
            true
        }
        ("POST", ["devices", device, "actions"]) => {
            require_path_segment("device", device, 64)?;
            is_device_action = true;
            true
        }
        ("DELETE", ["sessions", id]) | ("DELETE", ["trusted-devices", id]) => {
            require_path_segment("id", id, 128)?;
            true
        }
        ("PUT", ["access", "rules", source, target])
        | ("DELETE", ["access", "rules", source, target]) => {
            require_path_segment("source", source, 64)?;
            require_path_segment("target", target, 64)?;
            max_body = 4096;
            true
        }
        _ => false,
    };
    if !allowed {
        return Err(CommandError::invalid_input("path", "endpoint is not allowlisted"));
    }
    Ok(ResolvedRoute {
        method: method_enum,
        path: path.to_string(),
        is_device_action,
        max_body,
    })
}

fn reject_sensitive_keys(value: &JsonValue, depth: usize) -> Result<(), CommandError> {
    if depth > 8 {
        return Err(CommandError::invalid_input("prefs", "nesting is too deep"));
    }
    match value {
        JsonValue::Object(map) => {
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if [
                    "password",
                    "passphrase",
                    "token",
                    "secret",
                    "cookie",
                    "csrf",
                    "credential",
                    "private",
                    "clipboard",
                    "totp",
                ]
                .iter()
                .any(|needle| lower.contains(needle))
                {
                    return Err(CommandError::invalid_input(
                        "prefs",
                        "secret material must never be stored in preferences",
                    ));
                }
                reject_sensitive_keys(v, depth + 1)?;
            }
            Ok(())
        }
        JsonValue::Array(items) => {
            for item in items {
                reject_sensitive_keys(item, depth + 1)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------------------------
// Test harness helpers (explicitly constructed; never used by `AppCore::new`)
// ---------------------------------------------------------------------------------------

/// Test harness bundling an `AppCore` wired with in-memory providers and a manual clock.
pub struct TestHarness {
    pub core: Arc<AppCore>,
    pub vault: Arc<MemoryVault>,
    pub clock: Arc<ManualClock>,
    pub signer: SharedSigner,
    pub passphrase: String,
}

impl TestHarness {
    pub fn new(
        app_data_dir: impl Into<PathBuf>,
        now: i64,
        signer_seed: [u8; 32],
        passphrase: &str,
        allow_http: bool,
        ssh_port_override: Option<u16>,
    ) -> Self {
        let mut config = CoreConfig::new(app_data_dir);
        config.allow_insecure_loopback_http = allow_http;
        config.bridge_origins = default_tauri_origins();
        config.ssh_port_override = ssh_port_override;
        config.ssh_timeout = Some(Duration::from_secs(5));
        let vault = Arc::new(MemoryVault::new());
        let signer_impl = ownmesh_ssh::SoftwareP256Signer::from_seed(signer_seed)
            .expect("test signer seed is valid");
        let signer: SharedSigner = Arc::new(signer_impl);
        let clock = Arc::new(ManualClock::new(now));
        let credentials: Arc<dyn CredentialProvider> =
            Arc::new(TestPassphraseCredentialProvider::new(passphrase));
        let signers: Arc<dyn SignerProvider> =
            Arc::new(StaticSignerProvider::new(signer.clone()));
        let core = AppCore::with_providers(
            config,
            vault.clone(),
            signers,
            credentials,
            clock.clone(),
        );
        TestHarness {
            core,
            vault,
            clock,
            signer,
            passphrase: passphrase.to_string(),
        }
    }

    /// Seal the test signer's P-256 seed in the in-memory vault (for vault-backed lookups).
    pub fn seal_signer_seed(&self, device_id: &str, seed: &[u8; 32]) {
        seal_device_seed(self.vault.as_ref(), device_id, seed).expect("memory vault accepts seeds");
    }

    pub fn device_seed_key(&self, device_id: &str) -> String {
        device_seed_vault_key(device_id)
    }
}
