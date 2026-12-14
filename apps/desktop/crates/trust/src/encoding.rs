//! Strict encodings shared by trust documents: unpadded base64url, lowercase hex,
//! `kid` grammar, canonical UTC timestamps.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

use crate::error::TrustError;

/// Encode bytes as unpadded base64url.
pub fn b64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decode unpadded base64url strictly. Padding, whitespace, non-canonical trailing bits
/// and characters outside the URL-safe alphabet are rejected.
pub fn b64url_decode(s: &str) -> Result<Vec<u8>, TrustError> {
    if s.contains('=') || s.contains('+') || s.contains('/') || s.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(TrustError::InvalidEncoding {
            field: "base64url".into(),
            detail: "must be unpadded base64url without whitespace".into(),
        });
    }
    URL_SAFE_NO_PAD
        .decode(s.as_bytes())
        .map_err(|e| TrustError::InvalidEncoding {
            field: "base64url".into(),
            detail: e.to_string(),
        })
}

/// Decode unpadded base64url that must be exactly 32 bytes (Ed25519 key / P-256 key).
pub fn b64url_decode_32(s: &str, field: &str) -> Result<[u8; 32], TrustError> {
    let bytes = b64url_decode(s).map_err(|_| TrustError::InvalidEncoding {
        field: field.to_string(),
        detail: "invalid base64url".into(),
    })?;
    if bytes.len() != 32 || b64url_encode(&bytes) != s {
        return Err(TrustError::InvalidEncoding {
            field: field.to_string(),
            detail: "must be canonical unpadded base64url of 32 bytes".into(),
        });
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Decode unpadded base64url that must be exactly 64 bytes (Ed25519 signature).
pub fn b64url_decode_64(s: &str, field: &str) -> Result<[u8; 64], TrustError> {
    let bytes = b64url_decode(s).map_err(|_| TrustError::InvalidSignatureEncoding {
        detail: format!("{field}: invalid base64url"),
    })?;
    if bytes.len() != 64 {
        return Err(TrustError::InvalidSignatureEncoding {
            detail: format!("{field}: expected 64 bytes, got {}", bytes.len()),
        });
    }
    if b64url_encode(&bytes) != s {
        return Err(TrustError::InvalidSignatureEncoding {
            detail: format!("{field}: non-canonical base64url"),
        });
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `kid` grammar: lowercase `[a-z0-9_-]{1,32}`.
pub fn is_valid_kid(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

pub fn validate_kid(s: &str) -> Result<(), TrustError> {
    if is_valid_kid(s) {
        Ok(())
    } else {
        Err(TrustError::InvalidKid { kid: s.to_string() })
    }
}

/// Device id grammar from `contracts/protocol/limits.json`: `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`.
pub fn is_valid_device_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Device name grammar: `^[a-z0-9][a-z0-9-]{1,31}$`.
pub fn is_valid_device_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    (2..=32).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase_or_digit()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase_or_digit() || *b == b'-')
}

trait AsciiLowerDigit {
    fn is_ascii_lowercase_or_digit(&self) -> bool;
}
impl AsciiLowerDigit for u8 {
    fn is_ascii_lowercase_or_digit(&self) -> bool {
        self.is_ascii_lowercase() || self.is_ascii_digit()
    }
}

/// Parse canonical UTC timestamp `YYYY-MM-DDTHH:MM:SSZ` into Unix seconds.
/// Offsets, fractional seconds, lowercase `t`/`z`, and trailing data are rejected.
pub fn parse_timestamp(s: &str) -> Result<i64, TrustError> {
    let err = |detail: &str| TrustError::InvalidField {
        field: "timestamp".into(),
        detail: format!("{detail}: {s:?}"),
    };
    let b = s.as_bytes();
    if b.len() != 20 {
        return Err(err("expected YYYY-MM-DDTHH:MM:SSZ"));
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z' {
        return Err(err("expected YYYY-MM-DDTHH:MM:SSZ"));
    }
    let num = |range: std::ops::Range<usize>| -> Result<i64, TrustError> {
        let mut v: i64 = 0;
        for &c in &b[range] {
            if !c.is_ascii_digit() {
                return Err(err("non-digit"));
            }
            v = v * 10 + (c - b'0') as i64;
        }
        Ok(v)
    };
    let year = num(0..4)?;
    let month = num(5..7)?;
    let day = num(8..10)?;
    let hour = num(11..13)?;
    let minute = num(14..16)?;
    let second = num(17..19)?;
    if !(1..=12).contains(&month) {
        return Err(err("month out of range"));
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let mdays = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ][(month - 1) as usize];
    if !(1..=mdays).contains(&day) {
        return Err(err("day out of range"));
    }
    if hour > 23 || minute > 59 || second > 59 {
        return Err(err("time out of range"));
    }
    // Howard Hinnant's days_from_civil.
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Ok(days * 86400 + hour * 3600 + minute * 60 + second)
}

/// Format Unix seconds as canonical `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_timestamp(secs: i64) -> String {
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Canonical plain origin parser/validator (`scheme://host[:port]`), used for bootstrap
/// bundle origins and locators. Returns `(origin, development_only_http)`.
pub fn validate_origin(origin: &str, allow_loopback_http: bool) -> Result<bool, OriginError> {
    if origin.is_empty() || origin.len() > 255 {
        return Err(OriginError::Invalid);
    }
    if origin != origin.trim() || origin.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(OriginError::Invalid);
    }
    let (scheme, rest) = if let Some(r) = origin.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = origin.strip_prefix("http://") {
        ("http", r)
    } else if origin.contains("://") {
        return Err(OriginError::Invalid);
    } else {
        return Err(OriginError::Invalid);
    };
    // No userinfo, path, query, fragment, or trailing slash.
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
        || rest.contains('\\')
    {
        return Err(OriginError::Invalid);
    }
    // Bracketed IPv6 is not a valid canonical deployment origin (except we do not need it).
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => {
            if h.contains(':') || p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(OriginError::Invalid);
            }
            if p.starts_with('0') {
                return Err(OriginError::Invalid);
            }
            let port: u32 = p.parse().map_err(|_| OriginError::Invalid)?;
            if port == 0 || port > 65535 {
                return Err(OriginError::Invalid);
            }
            (h, Some(port))
        }
        None => (rest, None),
    };
    let host_ok = is_valid_origin_host(host);
    if !host_ok {
        return Err(OriginError::Invalid);
    }
    let loopback = host == "127.0.0.1" || host == "localhost";
    if scheme == "http" {
        if !(allow_loopback_http && loopback) {
            return Err(OriginError::NonHttps);
        }
        if port == Some(80) {
            return Err(OriginError::Invalid);
        }
        return Ok(true);
    }
    if port == Some(443) {
        return Err(OriginError::Invalid);
    }
    Ok(false)
}

fn is_valid_origin_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    // IPv4 literal.
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        let parts: Vec<&str> = host.split('.').collect();
        return parts.len() == 4
            && parts.iter().all(|p| {
                !p.is_empty()
                    && p.len() <= 3
                    && (p.len() == 1 || !p.starts_with('0'))
                    && p.parse::<u16>().map(|n| n <= 255).unwrap_or(false)
            });
    }
    // Lowercase DNS name with at least two labels; no leading/trailing hyphen.
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginError {
    Invalid,
    NonHttps,
}

/// Percent-encode a string per RFC 3986 with every byte outside `A-Za-z0-9-._~`
/// encoded as `%XX` with uppercase hex.
pub fn percent_encode_strict(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() * 3);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_roundtrip_and_reject_non_canonical() {
        assert_eq!(parse_timestamp("1970-01-01T00:00:00Z").unwrap(), 0);
        assert_eq!(parse_timestamp("2026-01-01T00:00:00Z").unwrap(), 1767225600);
        assert_eq!(format_timestamp(1767225600), "2026-01-01T00:00:00Z");
        for secs in [0, 951782400, 1767225600, 1798761599, 4102444800] {
            assert_eq!(parse_timestamp(&format_timestamp(secs)).unwrap(), secs);
        }
        for bad in [
            "2026-01-01T00:00:00",
            "2026-01-01T00:00:00z",
            "2026-01-01t00:00:00Z",
            "2026-01-01T00:00:00.000Z",
            "2026-01-01T00:00:00+00:00",
            "2026-02-30T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-1-01T00:00:00Z",
        ] {
            assert!(parse_timestamp(bad).is_err(), "accepted {bad}");
        }
        assert!(parse_timestamp("2024-02-29T00:00:00Z").is_ok());
        assert!(parse_timestamp("2026-02-29T00:00:00Z").is_err());
    }

    #[test]
    fn base64url_strict() {
        assert_eq!(b64url_encode(b"hello"), "aGVsbG8");
        assert!(b64url_decode("aGVsbG8").is_ok());
        assert!(b64url_decode("aGVsbG8=").is_err());
        assert!(b64url_decode("aGVsbG9").is_err()); // non-canonical trailing bits
        assert!(b64url_decode("a+b/").is_err());
        assert!(b64url_decode("aGVs bG8").is_err());
    }

    #[test]
    fn kids_and_ids() {
        assert!(is_valid_kid("ta_k0"));
        assert!(is_valid_kid("a"));
        assert!(is_valid_kid(&"a".repeat(32)));
        assert!(!is_valid_kid(&"a".repeat(33)));
        assert!(!is_valid_kid("TA_K0"));
        assert!(!is_valid_kid("ta.k0"));
        assert!(!is_valid_kid(""));
        assert!(is_valid_device_id("dev_work_pc"));
        assert!(is_valid_device_name("work-pc"));
    }

    #[test]
    fn origins() {
        assert_eq!(validate_origin("https://mesh.example.test", false), Ok(false));
        assert_eq!(validate_origin("https://mesh.example.test:8443", false), Ok(false));
        assert_eq!(validate_origin("http://127.0.0.1:8080", true), Ok(true));
        assert_eq!(validate_origin("http://127.0.0.1:8080", false), Err(OriginError::NonHttps));
        assert_eq!(validate_origin("http://mesh.example.test", true), Err(OriginError::NonHttps));
        for bad in [
            "https://mesh.example.test/",
            "https://mesh.example.test/admin",
            "https://user@mesh.example.test",
            "https://mesh.example.test?x=1",
            "https://mesh.example.test#x",
            "https://mesh.example.test:443",
            "https://mesh.example.test:0",
            "https://mesh.example.test:08443",
            "https://MESH.example.test",
            "https://-bad.example.test",
        ] {
            assert_eq!(validate_origin(bad, false), Err(OriginError::Invalid), "accepted {bad}");
        }
        assert_eq!(
            percent_encode_strict("https://mesh.example.test"),
            "https%3A%2F%2Fmesh.example.test"
        );
    }
}
