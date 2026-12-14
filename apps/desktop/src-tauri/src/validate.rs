//! Input validation helpers and hard limits for every command.
//!
//! All command arguments are validated in Rust before use (08 §9.3). The limits below are
//! intentionally generous for legitimate payloads and small enough to bound memory/CPU.

use ownmesh_trust::encoding::{is_lower_hex, is_valid_device_id, is_valid_kid, validate_origin};

use crate::error::CommandError;

pub const MAX_BUNDLE_BYTES: usize = 8192;
pub const MAX_LOCATOR_BYTES: usize = 512;
pub const MAX_ENVELOPE_BYTES: usize = 512 * 1024;
pub const MAX_HOST_POLICY_BYTES: usize = 256 * 1024;
pub const MAX_PASSWORD_BYTES: usize = 1024;
pub const MAX_TOTP_CODE_BYTES: usize = 16;
pub const MAX_API_BODY_BYTES: usize = 64 * 1024;
pub const AUTH_BODY_LIMIT_BYTES: usize = 4096;
pub const MAX_IDEMPOTENCY_KEY_BYTES: usize = 128;
pub const MAX_DEVICE_KEY_ID_BYTES: usize = 64;
pub const MAX_ROOT_PATH_BYTES: usize = 4096;
pub const MAX_CLIPBOARD_TEXT_BYTES: usize = 65_536;

pub fn check_text(field: &str, value: &str, max_bytes: usize) -> Result<(), CommandError> {
    if value.is_empty() {
        return Err(CommandError::invalid_input(field, "must not be empty"));
    }
    if value.len() > max_bytes {
        return Err(CommandError::too_large(field, max_bytes));
    }
    if value.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err(CommandError::invalid_input(field, "contains control characters"));
    }
    Ok(())
}

pub fn require_nonempty(field: &str, value: &str, max_bytes: usize) -> Result<(), CommandError> {
    check_text(field, value, max_bytes)
}

pub fn require_device_id(field: &str, value: &str) -> Result<(), CommandError> {
    if is_valid_device_id(value) {
        Ok(())
    } else {
        Err(CommandError::invalid_input(field, "must be a valid device id"))
    }
}

pub fn require_kid(field: &str, value: &str) -> Result<(), CommandError> {
    if is_valid_kid(value) {
        Ok(())
    } else {
        Err(CommandError::invalid_input(field, "must be a valid key id"))
    }
}

pub fn require_nonce(field: &str, value: &str) -> Result<(), CommandError> {
    if is_lower_hex(value, 32) {
        Ok(())
    } else {
        Err(CommandError::invalid_input(field, "must be 32 lowercase hex characters"))
    }
}

pub fn require_hex(value: &str, len: usize, field: &str) -> Result<(), CommandError> {
    if is_lower_hex(value, len) {
        Ok(())
    } else {
        Err(CommandError::invalid_input(field, &format!("must be {len} lowercase hex characters")))
    }
}

/// Safe URL path segment: no slashes, percent escapes, dots-only, whitespace or control
/// characters. Accepts the device-id / action / key-id grammars used by the v1 API.
pub fn require_path_segment(field: &str, value: &str, max_len: usize) -> Result<(), CommandError> {
    if value.is_empty() || value.len() > max_len {
        return Err(CommandError::invalid_input(field, "invalid path segment length"));
    }
    if value == "." || value == ".." {
        return Err(CommandError::invalid_input(field, "invalid path segment"));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(CommandError::invalid_input(field, "invalid path segment characters"));
    }
    Ok(())
}

pub fn require_idempotency_key(value: &str) -> Result<(), CommandError> {
    if !(8..=MAX_IDEMPOTENCY_KEY_BYTES).contains(&value.len()) {
        return Err(CommandError::invalid_input("idempotency_key", "must be 8..=128 characters"));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(CommandError::invalid_input("idempotency_key", "contains invalid characters"));
    }
    Ok(())
}

/// Validate a canonical deployment origin. `http://` is accepted only for loopback hosts
/// and only when the explicit development flag is enabled. Returns `development_only`.
pub fn require_origin(
    field: &str,
    origin: &str,
    allow_loopback_http: bool,
) -> Result<bool, CommandError> {
    match validate_origin(origin, allow_loopback_http) {
        Ok(dev_only) => Ok(dev_only),
        Err(_) => Err(CommandError::invalid_input(field, "must be a canonical https origin")),
    }
}

/// Parse an optional TLS certificate pin list: each pin is lowercase hex SHA-256 of the
/// server certificate DER (64 hex characters).
pub fn parse_pins(pins: &[String]) -> Result<Vec<[u8; 32]>, CommandError> {
    if pins.len() > 8 {
        return Err(CommandError::invalid_input("tls_pins_sha256", "at most 8 pins are supported"));
    }
    let mut out = Vec::with_capacity(pins.len());
    for pin in pins {
        if !is_lower_hex(pin, 64) {
            return Err(CommandError::invalid_input(
                "tls_pins_sha256",
                "each pin must be 64 lowercase hex characters (SHA-256 of certificate DER)",
            ));
        }
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            let hi = (pin.as_bytes()[i * 2] as char).to_digit(16).unwrap_or(0) as u8;
            let lo = (pin.as_bytes()[i * 2 + 1] as char).to_digit(16).unwrap_or(0) as u8;
            *b = (hi << 4) | lo;
        }
        out.push(bytes);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_segments_reject_traversal_and_escapes() {
        assert!(require_path_segment("p", "dev_work_pc", 64).is_ok());
        for bad in ["", ".", "..", "a/b", "a%2Fb", "a?b", "a b", "a\\b", "é"] {
            assert!(require_path_segment("p", bad, 64).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn origins_and_pins_are_strict() {
        assert_eq!(require_origin("o", "https://admin.example.test", false).unwrap(), false);
        assert!(require_origin("o", "http://admin.example.test", false).is_err());
        assert_eq!(require_origin("o", "http://127.0.0.1:8080", true).unwrap(), true);
        assert!(require_origin("o", "https://admin.example.test/", false).is_err());
        assert!(require_origin("o", "https://admin.example.test:443", false).is_err());
        let pin = "ab".repeat(32);
        assert_eq!(parse_pins(&[pin.clone()]).unwrap()[0][0], 0xab);
        assert!(parse_pins(&["AB".repeat(32)]).is_err());
        assert!(parse_pins(&["ab".repeat(31)]).is_err());
    }

    #[test]
    fn idempotency_keys_follow_contract() {
        assert!(require_idempotency_key("abcd1234").is_ok());
        assert!(require_idempotency_key("short").is_err());
        assert!(require_idempotency_key("has space 123").is_err());
        assert!(require_idempotency_key(&"a".repeat(129)).is_err());
    }
}
