//! Error taxonomy for signed trust documents.
//!
//! Two views are exposed:
//! * `TrustError` — detailed local error with `reason_code()` matching the frozen
//!   golden vectors (for example `duplicate_kid`, `no_pre_existing_eligible_signer`).
//! * `ErrorCode` — stable desktop-facing error codes from `08` §9.4
//!   (`TRUST_ROLLBACK`, `TRUST_EQUIVOCATION`, `BUNDLE_INVALID`, ...) for IPC mapping.

use std::fmt;

/// Stable desktop error taxonomy (`08` §9.4). Serialized in SCREAMING_SNAKE_CASE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    BundleInvalid,
    TrustRollback,
    TrustEquivocation,
    TrustKeyUnknown,
    TrustAnchorMismatch,
    CertRevisionStale,
    CertificateInvalid,
    InvalidDocument,
    PinStateCorrupt,
    PinStateMissing,
    LeaseExpired,
    NonceMismatch,
    PolicyInvalid,
    TicketInvalid,
    AuthRejected,
    JournalReselectRequired,
    PathRejected,
    HostKeyMismatch,
}

impl ErrorCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ErrorCode::BundleInvalid => "BUNDLE_INVALID",
            ErrorCode::TrustRollback => "TRUST_ROLLBACK",
            ErrorCode::TrustEquivocation => "TRUST_EQUIVOCATION",
            ErrorCode::TrustKeyUnknown => "TRUST_KEY_UNKNOWN",
            ErrorCode::TrustAnchorMismatch => "TRUST_ANCHOR_MISMATCH",
            ErrorCode::CertRevisionStale => "CERT_REVISION_STALE",
            ErrorCode::CertificateInvalid => "CERTIFICATE_INVALID",
            ErrorCode::InvalidDocument => "INVALID_DOCUMENT",
            ErrorCode::PinStateCorrupt => "PIN_STATE_CORRUPT",
            ErrorCode::PinStateMissing => "PIN_STATE_MISSING",
            ErrorCode::LeaseExpired => "LEASE_EXPIRED",
            ErrorCode::NonceMismatch => "NONCE_MISMATCH",
            ErrorCode::PolicyInvalid => "POLICY_INVALID",
            ErrorCode::TicketInvalid => "TICKET_INVALID",
            ErrorCode::AuthRejected => "AUTH_REJECTED",
            ErrorCode::JournalReselectRequired => "JOURNAL_RESELECT_REQUIRED",
            ErrorCode::PathRejected => "PATH_REJECTED",
            ErrorCode::HostKeyMismatch => "HOST_KEY_MISMATCH",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Locator parse failures. The codes are frozen by `contracts/protocol/vectors/bootstrap.json`
/// (`locators.invalid[].expect.error`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LocatorError {
    #[error("locator contains non-ASCII characters")]
    NonAscii,
    #[error("locator exceeds 512 bytes")]
    TooLong,
    #[error("locator contains an unexpected character")]
    UnexpectedCharacter,
    #[error("locator does not start with ownmesh://join/v1?")]
    BadPrefix,
    #[error("locator query must be exactly s,b,f in order")]
    WrongParamOrder,
    #[error("bootstrap id must be 32 lowercase hex characters")]
    BadBootstrapId,
    #[error("fingerprint must be 64 lowercase hex characters")]
    BadFingerprint,
    #[error("s parameter is not canonical RFC 3986 percent-encoding")]
    BadPercentEncoding,
    #[error("portal origin must use https (http only for loopback development)")]
    NonHttpsOrigin,
    #[error("portal origin is not a canonical origin")]
    InvalidPortalOrigin,
}

impl LocatorError {
    pub fn code(&self) -> &'static str {
        match self {
            LocatorError::NonAscii => "non_ascii",
            LocatorError::TooLong => "too_long",
            LocatorError::UnexpectedCharacter => "unexpected_character",
            LocatorError::BadPrefix => "bad_prefix",
            LocatorError::WrongParamOrder => "wrong_param_order",
            LocatorError::BadBootstrapId => "bad_bootstrap_id",
            LocatorError::BadFingerprint => "bad_fingerprint",
            LocatorError::BadPercentEncoding => "bad_percent_encoding",
            LocatorError::NonHttpsOrigin => "non_https_origin",
            LocatorError::InvalidPortalOrigin => "invalid_portal_origin",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TrustError {
    // --- canonical JSON / schema ---
    #[error("invalid JSON: {0}")]
    InvalidJson(String),
    #[error("duplicate JSON object key: {0}")]
    DuplicateKey(String),
    #[error("floating-point numbers are not allowed")]
    FloatNotAllowed,
    #[error("integer out of canonical range: {0}")]
    IntegerOutOfRange(String),
    #[error("unknown field: {field}")]
    UnknownField { field: String },
    #[error("missing field: {field}")]
    MissingField { field: String },
    #[error("invalid field {field}: {detail}")]
    InvalidField { field: String, detail: String },
    #[error("invalid payload: {0}")]
    InvalidPayload(String),
    #[error("invalid timestamp in {field}: {detail}")]
    InvalidTimestamp { field: String, detail: String },

    // --- encodings / envelopes ---
    #[error("invalid kid: {kid}")]
    InvalidKid { kid: String },
    #[error("invalid encoding in {field}: {detail}")]
    InvalidEncoding { field: String, detail: String },
    #[error("malformed signature encoding: {detail}")]
    InvalidSignatureEncoding { detail: String },
    #[error("duplicate signature kid: {kid}")]
    DuplicateKid { kid: String },
    #[error("signature verification failed for kid {kid}")]
    SignatureVerificationFailed { kid: String },
    #[error("signature refers to unknown kid {kid}")]
    UnknownSignatureKid { kid: String },
    #[error("no valid signature from a pinned key")]
    NoPinnedSignature,
    #[error("no valid signature from a pre-existing eligible signer")]
    NoPreExistingEligibleSigner,
    #[error("envelope has no signatures")]
    NoSignatures,

    // --- authority keys / status state machine ---
    #[error("authority key {kid} attempted resurrection from verify_only/retired")]
    KeyStatusResurrection { kid: String },
    #[error("authority key {kid} binding conflicts with established key material")]
    KeyBindingConflict { kid: String },
    #[error("forbidden authority key transition for {kid}: {from} -> {to}")]
    KeyTransitionForbidden {
        kid: String,
        from: String,
        to: String,
    },
    #[error("authority key {kid} still active/retiring is missing from payload")]
    AuthorityKeyMissing { kid: String },
    #[error("announced active/retiring authority key {kid} did not sign the envelope")]
    RequiredSignerMissing { kid: String },
    #[error("authority key {kid} is not yet valid")]
    KeyNotYetValid { kid: String },
    #[error("authority key {kid} is expired")]
    KeyExpired { kid: String },
    #[error("authority_keys must not be empty")]
    AuthorityKeySetEmpty,

    // --- inventory high-water marks ---
    #[error("inventory sequence rollback: got {got}, highest accepted {highest}")]
    SequenceRollback { got: u64, highest: u64 },
    #[error("inventory revision rollback: got {got}, highest accepted {highest}")]
    RevisionRollback { got: u64, highest: u64 },
    #[error("equal sequence {sequence} with different canonical payload bytes")]
    EqualSequenceConflict { sequence: u64 },
    #[error("equal revision {revision} with a different content digest")]
    EqualRevisionDigestMismatch { revision: u64 },
    #[error("invalid inventory content digest")]
    ContentDigestMismatch,
    #[error("revision changed without a matching content change")]
    RevisionDigestUnchanged,
    #[error("inventory payload is not yet valid (issued_at too far in the future)")]
    InventoryNotYetValid,
    #[error("signed inventory is expired")]
    InventoryExpired,
    #[error("signed inventory subject {got} does not match trusted subject {expected}")]
    SubjectMismatch { expected: String, got: String },

    // --- target certificates ---
    #[error("invalid target certificate for {target_id}: {detail}")]
    CertificateInvalid { target_id: String, detail: String },
    #[error("target certificate for {target_id} failed verification under {kid}")]
    CertificateSignatureInvalid { target_id: String, kid: String },
    #[error("target certificate for {target_id} has stale revision {got}, highest {highest}")]
    CertificateStaleRevision {
        target_id: String,
        got: u64,
        highest: u64,
    },
    #[error("target certificate for {target_id} reuses revision {revision} with different content")]
    CertificateRevisionConflict { target_id: String, revision: u64 },
    #[error("target certificate for {target_id} signed by {kid} is expired")]
    CertificateExpired { target_id: String, kid: String },
    #[error("target certificate for {target_id} signed by {kid} is not yet valid")]
    CertificateNotYetValid { target_id: String, kid: String },
    #[error("target certificate does not match target entry {target_id}: {detail}")]
    TargetCertMismatch { target_id: String, detail: String },

    // --- bootstrap bundle / locator ---
    #[error("bootstrap bundle exceeds 8192 bytes ({bytes})")]
    BundleTooLarge { bytes: usize },
    #[error("bootstrap bundle is expired")]
    BundleExpired,
    #[error("bootstrap bundle is not yet valid")]
    BundleNotYetValid,
    #[error("bootstrap bundle signature does not verify under an included active/retiring authority key")]
    BundleSignerNotEligible,
    #[error("invalid bootstrap locator: {0}")]
    Locator(#[from] LocatorError),

    // --- host-policy durable pins ---
    #[error("host key pin state is corrupt: {0}")]
    PinStateCorrupt(String),
    #[error("host key pin state is missing after initialization: {0}")]
    PinStateMissing(String),
    #[error("host key pin state is not initialized and no initial pins were supplied")]
    PinStateUninitialized,
    #[error("unsupported host key pin state schema: {0}")]
    PinStateVersionUnsupported(i64),
    #[error("pinned key {kid} conflicts with announced binding")]
    PinStateBindingConflict { kid: String },
    #[error("pinned tombstones cannot be reactivated: {kid}")]
    PinStateResurrection { kid: String },
    #[error("retired key {kid} was re-announced")]
    RetiredKeyReannounced { kid: String },

    // --- host policy / lease / ticket ---
    #[error("signed host-policy duration is invalid: {seconds} s")]
    PolicyDurationInvalid { seconds: i64 },
    #[error("host policy revision rollback: got {got}, highest applied {highest}")]
    PolicyRevisionRollback { got: u64, highest: u64 },
    #[error("host policy nonce does not match")]
    NonceMismatch,
    #[error("host policy payload is not yet valid (issued_at too far in the future)")]
    PolicyNotYetValid,
    #[error("host policy payload is expired")]
    PolicyExpired,
    #[error("target mismatch: expected {expected}, got {got}")]
    TargetMismatch { expected: String, got: String },
    #[error("password ticket is expired")]
    TicketExpired,
    #[error("password ticket is not yet valid")]
    TicketNotYetValid,
    #[error("password ticket target mismatch: expected {expected}, got {got}")]
    TicketTargetMismatch { expected: String, got: String },
    #[error("password ticket source {source_id} is not in the verified policy peer set")]
    TicketSourceNotInPeers { source_id: String },
    #[error("password ticket lifetime is invalid: {seconds} s")]
    TicketLifetimeInvalid { seconds: i64 },
    #[error("password ticket response expires_at does not equal payload expires")]
    TicketExpiresAtMismatch,
    #[error("password ticket challenge has already been redeemed")]
    TicketReplayed,

    // --- lease clock ---
    #[error("authorization lease has expired")]
    LeaseExpired,
    #[error("no authorization lease has been established")]
    LeaseNotStarted,

    // --- persistence ---
    #[error("persistence error: {0}")]
    Persistence(String),
    #[error("io error: {0}")]
    Io(String),
}

impl From<std::io::Error> for TrustError {
    fn from(e: std::io::Error) -> Self {
        TrustError::Io(e.to_string())
    }
}

impl TrustError {
    /// Detailed reason code. Vector-facing values match the frozen `expect.reason` strings.
    pub fn reason_code(&self) -> &'static str {
        use TrustError::*;
        match self {
            InvalidJson(_) => "invalid_json",
            DuplicateKey(_) => "duplicate_key",
            FloatNotAllowed => "float_not_allowed",
            IntegerOutOfRange(_) => "integer_out_of_range",
            UnknownField { .. } => "unknown_field",
            MissingField { .. } => "missing_field",
            InvalidField { .. } => "invalid_field",
            InvalidPayload(_) => "invalid_payload",
            InvalidTimestamp { .. } => "invalid_timestamp",
            InvalidKid { .. } => "invalid_kid",
            InvalidEncoding { .. } => "invalid_encoding",
            InvalidSignatureEncoding { .. } => "invalid_signature_encoding",
            DuplicateKid { .. } => "duplicate_kid",
            SignatureVerificationFailed { .. } => "signature_verification_failed",
            UnknownSignatureKid { .. } => "unknown_signature_kid",
            NoPinnedSignature => "no_pinned_signature",
            NoPreExistingEligibleSigner => "no_pre_existing_eligible_signer",
            NoSignatures => "no_signatures",
            KeyStatusResurrection { .. } => "key_status_resurrection",
            KeyBindingConflict { .. } => "key_binding_conflict",
            KeyTransitionForbidden { .. } => "key_transition_forbidden",
            AuthorityKeyMissing { .. } => "authority_key_missing",
            RequiredSignerMissing { .. } => "required_signer_missing",
            KeyNotYetValid { .. } => "key_not_yet_valid",
            KeyExpired { .. } => "key_expired",
            AuthorityKeySetEmpty => "authority_key_set_empty",
            SequenceRollback { .. } => "sequence_rollback",
            RevisionRollback { .. } => "revision_rollback",
            EqualSequenceConflict { .. } => "equal_sequence_conflict",
            EqualRevisionDigestMismatch { .. } => "equal_revision_digest_mismatch",
            ContentDigestMismatch => "content_digest_mismatch",
            RevisionDigestUnchanged => "revision_digest_unchanged",
            InventoryNotYetValid => "inventory_not_yet_valid",
            InventoryExpired => "inventory_expired",
            SubjectMismatch { .. } => "subject_mismatch",
            CertificateInvalid { .. } => "certificate_invalid",
            CertificateSignatureInvalid { .. } => "certificate_signature_invalid",
            CertificateStaleRevision { .. } => "certificate_revision_stale",
            CertificateRevisionConflict { .. } => "certificate_revision_conflict",
            CertificateExpired { .. } => "certificate_expired",
            CertificateNotYetValid { .. } => "certificate_not_yet_valid",
            TargetCertMismatch { .. } => "target_certificate_mismatch",
            BundleTooLarge { .. } => "bundle_too_large",
            BundleExpired => "bundle_expired",
            BundleNotYetValid => "bundle_not_yet_valid",
            BundleSignerNotEligible => "bundle_signer_not_eligible",
            Locator(e) => e.code(),
            PinStateCorrupt(_) => "pin_state_corrupt",
            PinStateMissing(_) => "pin_state_missing",
            PinStateUninitialized => "pin_state_uninitialized",
            PinStateVersionUnsupported(_) => "pin_state_version_unsupported",
            PinStateBindingConflict { .. } => "pin_state_binding_conflict",
            PinStateResurrection { .. } => "pin_state_resurrection",
            RetiredKeyReannounced { .. } => "retired_key_reannounced",
            PolicyDurationInvalid { .. } => "policy_duration_invalid",
            PolicyRevisionRollback { .. } => "policy_revision_rollback",
            NonceMismatch => "nonce_mismatch",
            PolicyNotYetValid => "policy_not_yet_valid",
            PolicyExpired => "policy_expired",
            TargetMismatch { .. } => "target_mismatch",
            TicketExpired => "ticket_expired",
            TicketNotYetValid => "ticket_not_yet_valid",
            TicketTargetMismatch { .. } => "ticket_target_mismatch",
            TicketSourceNotInPeers { .. } => "ticket_source_not_in_peers",
            TicketLifetimeInvalid { .. } => "ticket_lifetime_invalid",
            TicketExpiresAtMismatch => "ticket_expires_at_mismatch",
            TicketReplayed => "ticket_replayed",
            LeaseExpired => "lease_expired",
            LeaseNotStarted => "lease_not_started",
            Persistence(_) => "persistence_error",
            Io(_) => "io_error",
        }
    }

    /// Offending kid, when the failure is attributable to one signature/key.
    pub fn offending_kid(&self) -> Option<&str> {
        use TrustError::*;
        match self {
            DuplicateKid { kid }
            | SignatureVerificationFailed { kid }
            | UnknownSignatureKid { kid }
            | KeyStatusResurrection { kid }
            | KeyBindingConflict { kid }
            | KeyTransitionForbidden { kid, .. }
            | AuthorityKeyMissing { kid }
            | RequiredSignerMissing { kid }
            | KeyNotYetValid { kid }
            | KeyExpired { kid }
            | PinStateBindingConflict { kid }
            | PinStateResurrection { kid }
            | RetiredKeyReannounced { kid } => Some(kid.as_str()),
            CertificateSignatureInvalid { kid, .. }
            | CertificateExpired { kid, .. }
            | CertificateNotYetValid { kid, .. } => Some(kid.as_str()),
            _ => None,
        }
    }

    /// Field name, when the failure is attributable to a JSON field.
    pub fn offending_field(&self) -> Option<&str> {
        match self {
            TrustError::UnknownField { field }
            | TrustError::MissingField { field }
            | TrustError::InvalidField { field, .. }
            | TrustError::InvalidTimestamp { field, .. }
            | TrustError::InvalidEncoding { field, .. } => Some(field.as_str()),
            _ => None,
        }
    }

    /// Desktop-facing stable error code.
    pub fn stable_code(&self) -> ErrorCode {
        use TrustError::*;
        match self {
            Locator(_) | BundleTooLarge { .. } | BundleExpired | BundleNotYetValid
            | BundleSignerNotEligible => ErrorCode::BundleInvalid,
            SequenceRollback { .. }
            | RevisionRollback { .. }
            | EqualSequenceConflict { .. }
            | EqualRevisionDigestMismatch { .. }
            | PolicyRevisionRollback { .. } => ErrorCode::TrustRollback,
            KeyStatusResurrection { .. }
            | KeyBindingConflict { .. }
            | KeyTransitionForbidden { .. }
            | AuthorityKeyMissing { .. }
            | DuplicateKid { .. }
            | PinStateBindingConflict { .. }
            | PinStateResurrection { .. }
            | RetiredKeyReannounced { .. } => ErrorCode::TrustEquivocation,
            SubjectMismatch { .. } => ErrorCode::TrustAnchorMismatch,
            NoPinnedSignature
            | NoPreExistingEligibleSigner
            | UnknownSignatureKid { .. }
            | SignatureVerificationFailed { .. }
            | RequiredSignerMissing { .. }
            | AuthorityKeySetEmpty
            | KeyExpired { .. }
            | KeyNotYetValid { .. } => ErrorCode::TrustKeyUnknown,
            CertificateStaleRevision { .. } | CertificateRevisionConflict { .. } => {
                ErrorCode::CertRevisionStale
            }
            CertificateInvalid { .. }
            | CertificateSignatureInvalid { .. }
            | CertificateExpired { .. }
            | CertificateNotYetValid { .. }
            | TargetCertMismatch { .. } => ErrorCode::CertificateInvalid,
            PinStateCorrupt(_) | PinStateVersionUnsupported(_) => ErrorCode::PinStateCorrupt,
            PinStateMissing(_) | PinStateUninitialized => ErrorCode::PinStateMissing,
            LeaseExpired | LeaseNotStarted => ErrorCode::LeaseExpired,
            NonceMismatch => ErrorCode::NonceMismatch,
            PolicyDurationInvalid { .. }
            | PolicyNotYetValid
            | PolicyExpired
            | TargetMismatch { .. }
            | ContentDigestMismatch
            | RevisionDigestUnchanged
            | InventoryNotYetValid
            | InventoryExpired => ErrorCode::PolicyInvalid,
            TicketExpired
            | TicketNotYetValid
            | TicketTargetMismatch { .. }
            | TicketSourceNotInPeers { .. }
            | TicketLifetimeInvalid { .. }
            | TicketExpiresAtMismatch
            | TicketReplayed => ErrorCode::TicketInvalid,
            Persistence(_) | Io(_) => ErrorCode::InvalidDocument,
            InvalidJson(_)
            | DuplicateKey(_)
            | FloatNotAllowed
            | IntegerOutOfRange(_)
            | UnknownField { .. }
            | MissingField { .. }
            | InvalidField { .. }
            | InvalidPayload(_)
            | InvalidTimestamp { .. }
            | InvalidKid { .. }
            | InvalidEncoding { .. }
            | InvalidSignatureEncoding { .. }
            | NoSignatures => ErrorCode::InvalidDocument,
        }
    }
}
