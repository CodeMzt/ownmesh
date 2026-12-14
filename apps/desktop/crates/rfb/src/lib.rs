//! OwnMesh desktop RFB/VncAuth trusted core (`ownmesh-rfb`).
//!
//! * VncAuth credential derivation (PBKDF2-HMAC-SHA256 600k, dkLen 6, base64url) and DES
//!   challenge response with zeroized, redacted credentials (`credential`).
//! * RFB 3.8 canonical pixel format (32bpp/depth24/LE/true-colour/max255/shifts 16/8/0),
//!   encoding allowlist, post-auth client message validator, ServerInit parser, and
//!   60/30/15 request-cadence pacing (`protocol`).
//! * Upstream VncAuth termination + downstream None-security RFB server handshake
//!   (`auth`).
//! * Ephemeral loopback-only WebSocket RFB bridge with single-use 256-bit token, strict
//!   Host/Origin checks, single client, and policy-aware relay (`bridge`).

pub mod auth;
pub mod bridge;
pub mod credential;
pub mod protocol;

pub use auth::{
    negotiate_upstream_rfb, AuthenticatedRfb, DownstreamHandshake,
};
pub use bridge::{
    default_tauri_origins, redact_bridge_tokens, start_bridge, BridgeConfig, BridgeSession,
    BridgeUrl, CloseReason, RfbStream, BRIDGE_PATH, DEFAULT_HANDSHAKE_TIMEOUT,
    DEFAULT_REDEMPTION_WINDOW,
};
pub use credential::{
    derive_credential, pbkdf2_hmac_sha256, validate_passphrase, vnc_auth_response,
    vnc_auth_response_for_passphrase, Credential, DERIVATION_LABEL_PREFIX, DERIVED_DKLEN,
    MAX_PASSPHRASE_BYTES, PBKDF2_ITERATIONS,
};
pub use protocol::{
    allowed_encoding_offer, build_set_encodings_message, canonical_set_pixel_format_message,
    encode_server_init, parse_server_init, validate_client_message, validate_encodings,
    validate_set_pixel_format, ClientMessage, PixelFormat, QualityPreset, RequestPacer,
    RfbClientValidator, RfbPolicy, ServerInit, ALLOWED_ENCODINGS, ALLOWED_TIGHT_FILTER_TYPES,
    CLIENT_CUT_TEXT, CLIENT_ENABLE_CONTINUOUS_UPDATES, CLIENT_FENCE,
    CLIENT_FRAMEBUFFER_UPDATE_REQUEST, CLIENT_KEY_EVENT, CLIENT_POINTER_EVENT,
    CLIENT_SET_ENCODINGS, CLIENT_SET_PIXEL_FORMAT, ENCODING_COPY_RECT, ENCODING_HEXTILE,
    ENCODING_RAW, ENCODING_TIGHT, FORBIDDEN_PSEUDO_ENCODING_CONTINUOUS_UPDATES,
    PSEUDO_ENCODING_DESKTOP_SIZE, PSEUDO_ENCODING_EXTENDED_CLIPBOARD,
    PSEUDO_ENCODING_EXTENDED_DESKTOP_SIZE, PSEUDO_ENCODING_FENCE, RFB_VERSION_38,
    SECURITY_TYPE_NONE, SECURITY_TYPE_VNC_AUTH,
};

use thiserror::Error;

/// RFB/VncAuth/bridge error taxonomy with stable string codes.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RfbError {
    #[error("protocol error: {0}")]
    ProtocolError(String),
    #[error("unsupported pixel format: {0}")]
    UnsupportedPixelFormat(String),
    #[error("unsupported encoding: {0}")]
    UnsupportedEncoding(i32),
    #[error("unsupported client message type: {0}")]
    UnsupportedMessage(u8),
    #[error("Continuous Updates (-313 / EnableContinuousUpdates) is forbidden in 1.x")]
    ForbiddenContinuousUpdates,
    #[error("policy violation: {0}")]
    PolicyViolation(String),
    #[error("VncAuth rejected")]
    AuthRejected,
    #[error("too many VncAuth failures")]
    TooManyAuthFailures,
    #[error("invalid passphrase: {0}")]
    InvalidPassphrase(&'static str),
    #[error("invalid peer/target id")]
    InvalidPeerId,
    #[error("bridge configuration error: {0}")]
    BridgeConfig(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("need more data")]
    NeedMoreData,
}

impl RfbError {
    pub fn code(&self) -> &'static str {
        match self {
            RfbError::ProtocolError(_) => "protocol_error",
            RfbError::UnsupportedPixelFormat(_) => "unsupported_pixel_format",
            RfbError::UnsupportedEncoding(_) => "unsupported_encoding",
            RfbError::UnsupportedMessage(_) => "unsupported_message",
            RfbError::ForbiddenContinuousUpdates => "forbidden_continuous_updates",
            RfbError::PolicyViolation(_) => "policy_violation",
            RfbError::AuthRejected => "auth_rejected",
            RfbError::TooManyAuthFailures => "too_many_auth_failures",
            RfbError::InvalidPassphrase(_) => "invalid_passphrase",
            RfbError::InvalidPeerId => "invalid_peer_id",
            RfbError::BridgeConfig(_) => "bridge_config_error",
            RfbError::Transport(_) => "transport_error",
            RfbError::NeedMoreData => "need_more_data",
        }
    }

    /// Guard-facing stable state (03 §6.1/§6.7): unsupported/forbidden messages close the
    /// relay as `unsupported_message` / `unsupported_encoding` / `unsupported_pixel_format`
    /// / `policy_violation` / `protocol_error`.
    pub fn stable_state(&self) -> &'static str {
        match self {
            RfbError::ForbiddenContinuousUpdates => "unsupported_message",
            other => other.code(),
        }
    }
}
