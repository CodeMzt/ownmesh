//! Rust-side HTTP client for the control plane (04 §5.2/§7.4, 08 §9.2/§9.3).
//!
//! Properties enforced for every request:
//! * environment/system proxies are disabled (`no_proxy()` + default features off);
//! * redirects are never followed (`Policy::none()`), 3xx responses are surfaced as errors;
//! * TLS uses the system trust store via `rustls-tls-native-roots`;
//! * optional certificate pins (SHA-256 of the server certificate DER, lowercase hex) are
//!   verified **during the TLS handshake before any request bytes are sent** by a custom
//!   `rustls` `ServerCertVerifier` that first runs standard WebPKI validation and then
//!   checks the end-entity certificate against the pin list;
//! * each unpinned client can reuse one idle connection per origin. Pinned clients
//!   still perform a fresh handshake and pin check for every request;
//! * request and response sizes are capped by callers; timeouts are bounded.

use std::sync::Arc;
use std::time::Duration;

use reqwest::redirect::Policy;
use reqwest::Method;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::CommandError;
use crate::validate::parse_pins;

pub const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
pub const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
pub const USER_AGENT: &str = concat!("OwnMesh-Desktop/", env!("CARGO_PKG_VERSION"));

/// RFC 9457 problem rendered for the WebView. Only whitelisted, non-secret fields are kept.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Problem {
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_s: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

/// Result of an allowlisted admin API request returned to the WebView unchanged (minus
/// secrets such as `csrf`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApiOutcome {
    #[serde(default)]
    pub idempotent_replayed: bool,
    pub status: u16,
    pub ok: bool,
    pub body: Option<serde_json::Value>,
    pub problem: Option<Problem>,
    /// True only when Rust cleared the admin session because the server returned
    /// `401 session_invalid` (or any 401). `403 step_up_failed`/`429 rate_limited`/
    /// `403 fresh_login_required` never clear the session.
    pub session_expired: bool,
}

/// Raw HTTP response with body capped by the caller.
#[derive(Debug, Clone)]
pub struct RawResponse {
    pub idempotent_replayed: bool,
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
    pub set_cookies: Vec<String>,
    pub retry_after: Option<String>,
    pub location: Option<String>,
}

impl RawResponse {
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// `ServerCertVerifier` that performs standard WebPKI validation against the system roots
/// and additionally requires the end-entity certificate to match one of the configured
/// SHA-256 pins. The pin check runs inside the TLS handshake before any HTTP request is
/// transmitted.
struct PinCheckingVerifier {
    inner: Arc<WebPkiServerVerifier>,
    pins: Vec<[u8; 32]>,
}

impl std::fmt::Debug for PinCheckingVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinCheckingVerifier")
            .field("pins", &self.pins.len())
            .finish()
    }
}

fn cert_matches_pins(cert_der: &[u8], pins: &[[u8; 32]]) -> bool {
    let digest: [u8; 32] = Sha256::digest(cert_der).into();
    let mut matched = subtle::Choice::from(0u8);
    for pin in pins {
        matched |= digest.ct_eq(pin);
    }
    bool::from(matched)
}

impl ServerCertVerifier for PinCheckingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // Standard hostname/chain/expiry validation first (fail closed on any WebPKI error).
        let ok = self
            .inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
        if !cert_matches_pins(end_entity.as_ref(), &self.pins) {
            return Err(rustls::Error::General(
                "TLS certificate pin mismatch".to_string(),
            ));
        }
        Ok(ok)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Crypto provider used for the pinned TLS path. `ring` is selected explicitly: it builds
/// cleanly with the Windows GNU toolchain and is the provider already used by the workspace's
/// `russh`/`p256` dependencies (the `aws-lc-rs` provider is intentionally not built).
#[allow(deprecated)]
pub(crate) fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Build a rustls client config that validates WebPKI chains against `roots` and enforces
/// the supplied certificate pins during the handshake.
pub(crate) fn pinned_tls_config(
    pins: &[[u8; 32]],
    roots: RootCertStore,
) -> Result<rustls::ClientConfig, CommandError> {
    if pins.is_empty() {
        return Err(CommandError::invalid_input("tls_pins_sha256", "pin list is empty"));
    }
    let provider = ring_provider();
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|_| CommandError::coded("TLS_UNAVAILABLE", false))?;
    let verifier = Arc::new(PinCheckingVerifier {
        inner,
        pins: pins.to_vec(),
    });
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| CommandError::coded("TLS_UNAVAILABLE", false))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// Load the operating system trust store into a `RootCertStore`.
pub(crate) fn native_roots() -> Result<RootCertStore, CommandError> {
    let loaded = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    for cert in loaded.certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        return Err(CommandError::coded("TLS_UNAVAILABLE", false));
    }
    Ok(roots)
}

/// Build a hardened HTTP client. Pins are only accepted for `https://` origins.
pub fn build_http_client(origin: &str, pin_strings: &[String]) -> Result<reqwest::Client, CommandError> {
    build_http_client_resolved(origin, pin_strings, None, None)
}

/// Override just this origin's address. TLS still verifies the original DNS name.
pub(super) fn build_http_client_resolved(
    origin: &str, pin_strings: &[String], address: Option<std::net::Ipv4Addr>,
    proxy: Option<reqwest::Proxy>,
) -> Result<reqwest::Client, CommandError> {
    let pins = parse_pins(pin_strings)?;
    if !pins.is_empty() && !origin.starts_with("https://") {
        return Err(CommandError::invalid_input(
            "tls_pins_sha256",
            "certificate pins require an https origin",
        ));
    }
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .timeout(HTTP_REQUEST_TIMEOUT)
        // Keep the tunnel warm across the startup checks and the next device poll.
        // The pool belongs to this client and disappears with its overlay.
        .pool_max_idle_per_host(if pins.is_empty() { 1 } else { 0 })
        .pool_idle_timeout(Duration::from_secs(20))
        .user_agent(USER_AGENT);
    if let Some(local) = proxy {
        if !origin.starts_with("https://") {
            return Err(CommandError::coded("NETWORK_PROFILE_INVALID", false));
        }
        builder = builder.proxy(local);
    } else if let Some(ip) = address {
        let url = reqwest::Url::parse(origin).map_err(|_| CommandError::internal())?;
        let host = url.domain().ok_or_else(CommandError::internal)?;
        builder = builder.resolve(host, (ip, 443).into());
    }
    if !pins.is_empty() {
        let roots = native_roots()?;
        let tls = pinned_tls_config(&pins, roots)?;
        builder = builder.use_preconfigured_tls(tls);
    }
    builder.build().map_err(|_| CommandError::coded("TLS_UNAVAILABLE", false))
}

/// Build a client with an explicit root store and pins (used by the TLS pin test). The root
/// store must contain the trust anchors.
#[cfg(test)]
pub(crate) fn build_pinned_test_client(
    pins: &[[u8; 32]],
    roots: RootCertStore,
) -> Result<reqwest::Client, CommandError> {
    let tls = pinned_tls_config(pins, roots)?;
    reqwest::Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .timeout(HTTP_REQUEST_TIMEOUT)
        .pool_max_idle_per_host(0)
        .user_agent(USER_AGENT)
        .use_preconfigured_tls(tls)
        .build()
        .map_err(|_| CommandError::coded("TLS_UNAVAILABLE", false))
}

/// Extract the SHA-256 pin (lowercase hex) of a DER certificate.
pub fn cert_pin_hex(cert_der: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(cert_der).into();
    ownmesh_trust::encoding::hex_lower(&digest)
}

/// Map a transport-level reqwest error to a sanitized structured error without echoing
/// URLs, proxy details, headers or peer-controlled text. TLS failures are distinguished so
/// certificate pin mismatches surface as `TLS_PIN_MISMATCH`.
pub fn map_reqwest_error(err: &reqwest::Error) -> CommandError {
    let mut chain: Vec<String> = vec![err.to_string()];
    let mut source: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(err);
    while let Some(e) = source {
        if matches!(e.downcast_ref::<rustls::Error>(), Some(rustls::Error::InvalidCertificate(_))) {
            return CommandError::coded("TLS_UNAVAILABLE", false);
        }
        chain.push(e.to_string());
        source = e.source();
    }
    let joined = chain.join(" | ").to_ascii_lowercase();
    if joined.contains("pin mismatch") {
        return CommandError::coded("TLS_PIN_MISMATCH", false);
    }
    if err.is_timeout() {
        return CommandError::coded("TRANSPORT_TIMEOUT", true);
    }
    CommandError::coded("TRANSPORT_LOST", true)
}

/// Send one HTTP request with explicit headers, bounded body and bounded response. The
/// caller is responsible for constructing `url` from a validated origin and a fixed path.
pub async fn send_raw(
    client: &reqwest::Client,
    method: Method,
    url: &str,
    headers: &[(String, String)],
    body: Option<Vec<u8>>,
    max_response_bytes: usize,
) -> Result<RawResponse, CommandError> {
    let mut req = client.request(method, url);
    for (name, value) in headers {
        req = req.header(name.as_str(), value.as_str());
    }
    if let Some(body) = body {
        req = req.body(body);
    }
    let mut resp = req.send().await.map_err(|e| map_reqwest_error(&e))?;
    let status = resp.status().as_u16();
    let header = |name: &str| -> Option<String> {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
    };
    let content_type = header("content-type").unwrap_or_default();
    let retry_after = header("retry-after");
    let idempotent_replayed = idempotent_replayed(resp.headers());
    let location = header("location");
    let set_cookies: Vec<String> = resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .collect();
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let chunk = resp.chunk().await.map_err(|e| map_reqwest_error(&e))?;
        let Some(chunk) = chunk else { break };
        if buf.len() + chunk.len() > max_response_bytes {
            return Err(CommandError::new(
                "RESPONSE_TOO_LARGE",
                "The server response exceeds the allowed size.",
                false,
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(RawResponse {
        idempotent_replayed,
        status,
        content_type,
        body: buf,
        set_cookies,
        retry_after,
        location,
    })
}

fn idempotent_replayed(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get_all("idempotent-replayed")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| value.trim().eq_ignore_ascii_case("true"))
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect::<String>() + "…"
    }
}

/// Parse an RFC 9457 problem (or a non-JSON error) into a sanitized [`Problem`].
pub fn parse_problem(response: &RawResponse) -> Option<Problem> {
    let status = response.status;
    let text = response.body_text();
    let json: Option<serde_json::Value> = serde_json::from_str(&text).ok();
    let is_problem = response.content_type.to_ascii_lowercase().contains("problem+json")
        || status >= 400;
    if !is_problem {
        return None;
    }
    let retry_after_header = response
        .retry_after
        .as_deref()
        .and_then(|v| v.trim().parse::<u64>().ok());
    match json {
        Some(serde_json::Value::Object(map)) => {
            let code = map
                .get("code")
                .and_then(|v| v.as_str())
                .map(|s| truncate_chars(s, 64))
                .unwrap_or_else(|| format!("http_{status}"));
            let title = map
                .get("title")
                .and_then(|v| v.as_str())
                .map(|s| truncate_chars(s, 200));
            let detail = map
                .get("detail")
                .and_then(|v| v.as_str())
                .map(|s| truncate_chars(s, 512));
            let retryable = map
                .get("retryable")
                .and_then(|v| v.as_bool())
                .unwrap_or(status == 429 || status == 503);
            let retry_after_s = map
                .get("retry_after_s")
                .and_then(|v| v.as_u64())
                .or(retry_after_header);
            let recovery = map
                .get("recovery")
                .and_then(|v| v.as_str())
                .map(|s| truncate_chars(s, 64));
            let request_id = map
                .get("request_id")
                .and_then(|v| v.as_str())
                .map(|s| truncate_chars(s, 128));
            Some(Problem {
                code,
                title,
                status: Some(status),
                detail,
                retryable,
                retry_after_s,
                recovery,
                request_id,
            })
        }
        _ => Some(Problem {
            code: format!("http_{status}"),
            title: None,
            status: Some(status),
            detail: None,
            retryable: status == 429 || status == 503,
            retry_after_s: retry_after_header,
            recovery: None,
            request_id: None,
        }),
    }
}

/// Extract the `mesh_admin_session` cookie value from a `Set-Cookie` header list.
/// Returns `Some(None)` when the cookie was explicitly cleared (empty value or Max-Age=0).
pub fn extract_session_cookie(set_cookies: &[String]) -> Option<Option<String>> {
    for raw in set_cookies {
        let mut parts = raw.split(';');
        let Some(first) = parts.next() else { continue };
        let Some((name, value)) = first.trim().split_once('=') else { continue };
        if name.trim() != "mesh_admin_session" {
            continue;
        }
        let value = value.trim();
        let cleared_by_attrs = parts.any(|attr| {
            let attr = attr.trim().to_ascii_lowercase();
            attr == "max-age=0" || attr.starts_with("max-age=-")
        });
        if value.is_empty() || cleared_by_attrs {
            return Some(None);
        }
        if value.len() > 512
            || !value
                .bytes()
                .all(|b| (0x21..=0x7e).contains(&b) && b != b';' && b != b',')
        {
            return None;
        }
        return Some(Some(value.to_string()));
    }
    None
}

/// Parse a canonical UTC timestamp returned by the server (YYYY-MM-DDTHH:MM:SSZ).
pub fn parse_server_timestamp(value: &serde_json::Value) -> Option<i64> {
    value
        .as_str()
        .and_then(|s| ownmesh_trust::encoding::parse_timestamp(s).ok())
}

/// Convert an ownmesh canonical JSON value into `serde_json::Value`.
pub fn om_to_json(value: &ownmesh_trust::json::Value) -> serde_json::Value {
    use ownmesh_trust::json::Value as Om;
    match value {
        Om::Null => serde_json::Value::Null,
        Om::Bool(b) => serde_json::Value::Bool(*b),
        Om::Int(i) => serde_json::Value::from(*i),
        Om::Str(s) => serde_json::Value::String(s.clone()),
        Om::Array(items) => serde_json::Value::Array(items.iter().map(om_to_json).collect()),
        Om::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                out.insert(k.clone(), om_to_json(v));
            }
            serde_json::Value::Object(out)
        }
    }
}

/// Convert a `serde_json::Value` into an ownmesh canonical JSON value, rejecting floats and
/// integers outside the safe RFC 8785-style range.
pub fn json_to_om(value: &serde_json::Value) -> Result<ownmesh_trust::json::Value, CommandError> {
    use ownmesh_trust::json::Value as Om;
    match value {
        serde_json::Value::Null => Ok(Om::Null),
        serde_json::Value::Bool(b) => Ok(Om::Bool(*b)),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if i.unsigned_abs() > ownmesh_trust::json::MAX_SAFE_INTEGER as u64 {
                    return Err(CommandError::invalid_input("json", "integer out of range"));
                }
                Ok(Om::Int(i))
            } else {
                Err(CommandError::invalid_input("json", "floats and huge integers are not allowed"))
            }
        }
        serde_json::Value::String(s) => Ok(Om::Str(s.clone())),
        serde_json::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(json_to_om(item)?);
            }
            Ok(Om::Array(out))
        }
        serde_json::Value::Object(map) => {
            let mut out = std::collections::BTreeMap::new();
            for (k, v) in map {
                out.insert(k.clone(), json_to_om(v)?);
            }
            Ok(Om::Object(out))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn control_reads_reuse_one_connection_only_within_the_same_client() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for id in 1..=3 {
                let (tcp, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut socket = BufReader::new(tcp);
                    let mut line = String::new();
                    while socket.read_line(&mut line).await.unwrap_or(0) != 0 {
                        if line == "\r\n" {
                            let response = format!("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{id}");
                            socket.get_mut().write_all(response.as_bytes()).await.unwrap();
                        }
                        line.clear();
                    }
                });
            }
        });
        let admin = build_http_client(&url, &[]).unwrap();
        let other = build_http_client(&url, &[]).unwrap();
        let mut connections = Vec::new();
        for (client, path) in [(&admin, "session"), (&admin, "devices"), (&other, "session")] {
            let r = send_raw(client, Method::GET, &format!("{url}/{path}"), &[], None, 8).await.unwrap();
            connections.push(r.body_text());
        }
        server.abort();
        assert_eq!(connections, ["1", "1", "2"]);
    }

    #[test]
    fn cookie_extraction_handles_session_set_and_clear() {
        let set = vec!["mesh_admin_session=abcDEF123_-; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800".to_string()];
        assert_eq!(extract_session_cookie(&set), Some(Some("abcDEF123_-".into())));
        let cleared = vec!["mesh_admin_session=; Max-Age=0; Path=/".to_string()];
        assert_eq!(extract_session_cookie(&cleared), Some(None));
        let other = vec!["other=1; Path=/".to_string()];
        assert_eq!(extract_session_cookie(&other), None);
        let bad = vec!["mesh_admin_session=bad value; Path=/".to_string()];
        assert_eq!(extract_session_cookie(&bad), None);
    }

    #[test]
    fn problem_parsing_keeps_only_documented_fields() {
        let body = br#"{"type":"urn:ownmesh:problem:step_up_failed","title":"Forbidden","status":403,"detail":"step-up failed","code":"step_up_failed","request_id":"req_1","retryable":false,"extra":"ignored"}"#.to_vec();
        let raw = RawResponse {
            idempotent_replayed: false,
            status: 403,
            content_type: "application/problem+json".into(),
            body,
            set_cookies: vec![],
            retry_after: None,
            location: None,
        };
        let p = parse_problem(&raw).unwrap();
        assert_eq!(p.code, "step_up_failed");
        assert_eq!(p.status, Some(403));
        assert!(!p.retryable);
        assert_eq!(p.request_id.as_deref(), Some("req_1"));
        let raw429 = RawResponse {
            idempotent_replayed: false,
            status: 429,
            content_type: "application/problem+json".into(),
            body: br#"{"code":"rate_limited","retryable":true,"retry_after_s":30}"#.to_vec(),
            set_cookies: vec![],
            retry_after: Some("30".into()),
            location: None,
        };
        let p = parse_problem(&raw429).unwrap();
        assert_eq!(p.code, "rate_limited");
        assert_eq!(p.retry_after_s, Some(30));
    }

    #[test]
    fn idempotent_replayed_header_is_parsed_case_insensitively_and_strictly() {
        use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
        let name = HeaderName::from_static("idempotent-replayed");
        let empty = HeaderMap::new();
        assert!(!idempotent_replayed(&empty));
        for (value, expected) in [
            ("true", true),
            ("TRUE", true),
            (" true ", true),
            ("false", false),
            ("1", false),
            ("", false),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(name.clone(), HeaderValue::from_str(value).unwrap());
            assert_eq!(idempotent_replayed(&headers), expected, "{value:?}");
        }
        let mut repeated = HeaderMap::new();
        repeated.append(name.clone(), HeaderValue::from_static("false"));
        repeated.append(name, HeaderValue::from_static("true"));
        assert!(idempotent_replayed(&repeated));
    }

    #[test]
    fn older_outcomes_default_the_replay_marker_to_false() {
        let outcome: ApiOutcome = serde_json::from_str(
            r#"{"status":200,"ok":true,"body":null,"problem":null,"session_expired":false}"#,
        )
        .unwrap();
        assert!(!outcome.idempotent_replayed);
    }

    #[test]
    fn json_conversion_roundtrips_and_rejects_floats() {
        let json = serde_json::json!({"b": [1, true, null, "x"], "a": {"k": -5}});
        let om = json_to_om(&json).unwrap();
        assert_eq!(om_to_json(&om), json);
        assert!(json_to_om(&serde_json::json!(1.5)).is_err());
        assert!(json_to_om(&serde_json::json!(u64::MAX)).is_err());
    }

    #[test]
    fn pin_matching_is_exact_and_constant_time_helper() {
        let cert = b"test-certificate-der-bytes";
        let pin: [u8; 32] = Sha256::digest(cert).into();
        let pin_hex = cert_pin_hex(cert);
        assert_eq!(pin_hex.len(), 64);
        assert!(cert_matches_pins(cert, &[pin]));
        assert!(!cert_matches_pins(b"other", &[pin]));
        assert!(!cert_matches_pins(cert, &[]));
    }

    #[tokio::test]
    async fn pinned_tls_handshake_enforces_certificate_pin_before_request() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der()),
        );
        // Use an explicit crypto provider: multiple rustls providers are present in the
        // dependency graph, so process-default auto-detection is intentionally not used.
        let provider = ring_provider();
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else { break };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(tcp).await {
                        let mut buf = [0u8; 2048];
                        let _ = tls.read(&mut buf).await;
                        let _ = tls
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                            )
                            .await;
                        let _ = tls.shutdown().await;
                    }
                });
            }
        });

        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        let good_pin: [u8; 32] = Sha256::digest(cert_der.as_ref()).into();
        let url = format!("https://localhost:{port}/");

        // Matching pin: full WebPKI + pin verification succeeds and the request completes.
        let client = build_pinned_test_client(&[good_pin], roots.clone()).unwrap();
        let resp = send_raw(&client, Method::GET, &url, &[], None, 1024).await.unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"ok");

        // Wrong pin: the TLS handshake is aborted inside the verifier, before any HTTP
        // request bytes are sent.
        let wrong_pin = [0u8; 32];
        assert_ne!(good_pin, wrong_pin);
        let client = build_pinned_test_client(&[wrong_pin], roots).unwrap();
        let err = send_raw(&client, Method::GET, &url, &[], None, 1024).await.unwrap_err();
        assert_eq!(err.code, "TLS_PIN_MISMATCH", "got {err:?}");
        server.abort();
    }
}
