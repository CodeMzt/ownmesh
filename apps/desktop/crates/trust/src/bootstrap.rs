//! Bootstrap bundle, fingerprint, and `ownmesh://join/v1` locator (`04` §3.3/§4.1/§4.2,
//! ADR-0011, G3-01, `contracts/bootstrap/bootstrap-bundle.schema.json`).

use std::collections::BTreeSet;

use crate::crypto::{
    parse_ed25519_public_key, sha256, sha256_hex, verify_raw, BOOTSTRAP_FINGERPRINT_PREFIX,
    BOOTSTRAP_SIGNING_PREFIX,
};
use crate::encoding::{
    b64url_decode_32, b64url_decode_64, format_timestamp, is_lower_hex, is_valid_device_id,
    is_valid_device_name, parse_timestamp, percent_encode_strict, validate_origin, OriginError,
};
use crate::error::{LocatorError, TrustError};
use crate::json::{schema, to_canonical_string, Value};
use crate::keys::{
    parse_authority_key_list, parse_key_list, AuthorityKey, AuthorityStatus, KeyBinding,
    PURPOSE_HOST_POLICY, PURPOSE_PASSWORD_TICKET, PURPOSE_TARGET_AUTHORITY,
};

pub const BUNDLE_MAX_BYTES: usize = 8192;
pub const LOCATOR_MAX_BYTES: usize = 512;
pub const BUNDLE_LIFETIME_MAX_S: i64 = 900;
pub const BUNDLE_VALIDATION_WINDOW_S: i64 = 1200;
pub const BUNDLE_FUTURE_ISSUED_SKEW_S: i64 = 300;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsRule {
    pub name: String,
    pub address: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleMetadata {
    pub min_client_version: Option<String>,
    pub features: Vec<(String, bool)>,
    pub gates: Vec<(String, bool)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    pub id: String,
    pub name: String,
    pub kind: String,
}

/// Parsed bootstrap bundle fields (the complete signed object stays available in
/// `VerifiedBundle::raw` for fingerprint recomputation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    pub v: i64,
    pub purpose: String,
    pub instance_id: String,
    pub origin: String,
    pub portal_origin: String,
    pub internal_origin: String,
    pub headscale_url: Option<String>,
    pub subscription_url: String,
    pub token: String,
    pub membership_key: Option<String>,
    pub device: DeviceInfo,
    pub authority_keys: Vec<AuthorityKey>,
    pub host_policy_keys: Vec<KeyBinding>,
    pub password_ticket_keys: Vec<KeyBinding>,
    pub dns_rules: Option<Vec<DnsRule>>,
    pub control_ca: Option<String>,
    pub bootstrap_id: String,
    pub issued_at: i64,
    pub expires: i64,
    pub signature: String,
    pub metadata: Option<BundleMetadata>,
}

#[derive(Clone, Debug, Default)]
pub struct BundleOptions<'a> {
    /// Logical verification time. When provided, enforces issued_at/expires/lifetime and
    /// the 20-minute client validation window.
    pub now: Option<i64>,
    /// Development-only loopback `http://` origins (`development.insecure_http=true`).
    pub allow_insecure_http: bool,
    /// Running client version used to enforce `metadata.min_client_version`.
    pub client_version: Option<&'a str>,
}

fn is_base64url_43(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

impl Bundle {
    fn parse(value: &Value, opts: &BundleOptions<'_>) -> Result<Self, TrustError> {
        let obj = schema::object(value, "bundle")?;
        schema::only_fields(
            obj,
            &[
                "v",
                "purpose",
                "instance_id",
                "origin",
                "portal_origin",
                "internal_origin",
                "headscale_url",
                "subscription_url",
                "token",
                "membership_key",
                "device",
                "authority_keys",
                "host_policy_keys",
                "password_ticket_keys",
                "dns_rules",
                "control_ca",
                "bootstrap_id",
                "issued_at",
                "expires",
                "signature",
                "metadata",
            ],
        )?;
        let v = schema::int(obj, "v")?;
        if v != 1 {
            return Err(TrustError::InvalidField {
                field: "v".into(),
                detail: "bundle v must equal 1".into(),
            });
        }
        let purpose = schema::str(obj, "purpose")?.to_string();
        if !matches!(purpose.as_str(), "enroll" | "reauth") {
            return Err(TrustError::InvalidField {
                field: "purpose".into(),
                detail: "purpose must be enroll or reauth".into(),
            });
        }
        let instance_id = schema::str(obj, "instance_id")?.to_string();
        if !is_valid_device_id(&instance_id) {
            return Err(TrustError::InvalidField {
                field: "instance_id".into(),
                detail: "invalid instance id".into(),
            });
        }
        let device_value = schema::need(obj, "device")?;
        let device_obj = schema::object(device_value, "device")?;
        schema::only_fields(device_obj, &["id", "name", "kind"])?;
        let device_id = schema::str(device_obj, "id")?.to_string();
        if !is_valid_device_id(&device_id) {
            return Err(TrustError::InvalidField {
                field: "device.id".into(),
                detail: "invalid device id".into(),
            });
        }
        let device_name = schema::str(device_obj, "name")?.to_string();
        if !is_valid_device_name(&device_name) {
            return Err(TrustError::InvalidField {
                field: "device.name".into(),
                detail: "invalid device name".into(),
            });
        }
        let device_kind = schema::str(device_obj, "kind")?.to_string();
        if !matches!(
            device_kind.as_str(),
            "client" | "target" | "infrastructure" | "proxy_only"
        ) {
            return Err(TrustError::InvalidField {
                field: "device.kind".into(),
                detail: "invalid device kind".into(),
            });
        }
        let proxy_only = device_kind == "proxy_only";

        let parse_origin_field = |field: &str| -> Result<String, TrustError> {
            let s = schema::str(obj, field)?;
            validate_origin(s, opts.allow_insecure_http).map_err(|e| TrustError::InvalidField {
                field: field.into(),
                detail: match e {
                    OriginError::NonHttps => "must be https (http only for loopback development)".into(),
                    OriginError::Invalid => "not a canonical origin".into(),
                },
            })?;
            Ok(s.to_string())
        };
        let origin = parse_origin_field("origin")?;
        let portal_origin = parse_origin_field("portal_origin")?;
        let internal_origin = parse_origin_field("internal_origin")?;
        let headscale_url = match obj.get("headscale_url") {
            Some(_) => Some(parse_origin_field("headscale_url")?),
            None => None,
        };
        if proxy_only && headscale_url.is_some() {
            return Err(TrustError::InvalidField {
                field: "headscale_url".into(),
                detail: "must be absent for proxy_only devices".into(),
            });
        }
        if !proxy_only && headscale_url.is_none() {
            return Err(TrustError::MissingField {
                field: "headscale_url".into(),
            });
        }
        // All present origins must be distinct.
        let mut origins = BTreeSet::new();
        for o in [&origin, &portal_origin, &internal_origin] {
            origins.insert(o.clone());
        }
        if let Some(h) = &headscale_url {
            origins.insert(h.clone());
        }
        let expected_count = if headscale_url.is_some() { 4 } else { 3 };
        if origins.len() != expected_count {
            return Err(TrustError::InvalidField {
                field: "origin".into(),
                detail: "origins (origin, portal_origin, internal_origin, headscale_url) must be distinct".into(),
            });
        }

        let token = schema::str(obj, "token")?.to_string();
        if !is_base64url_43(&token) || b64url_decode_32(&token, "token").is_err() {
            return Err(TrustError::InvalidEncoding {
                field: "token".into(),
                detail: "token must be canonical unpadded base64url of 32 bytes (43 chars)".into(),
            });
        }
        let subscription_url = schema::str(obj, "subscription_url")?.to_string();
        if subscription_url.len() > 512 {
            return Err(TrustError::InvalidField {
                field: "subscription_url".into(),
                detail: "exceeds 512 bytes".into(),
            });
        }
        let expected_sub = format!("{portal_origin}/sub/{token}");
        if subscription_url != expected_sub {
            return Err(TrustError::InvalidField {
                field: "subscription_url".into(),
                detail: "must equal <portal_origin>/sub/<token>".into(),
            });
        }

        let membership_key = match obj.get("membership_key") {
            Some(Value::Str(s)) => {
                if s.len() < 8
                    || s.len() > 256
                    || !s.bytes().all(|b| (0x21..=0x7e).contains(&b))
                {
                    return Err(TrustError::InvalidField {
                        field: "membership_key".into(),
                        detail: "must be 8..=256 printable ASCII characters".into(),
                    });
                }
                Some(s.clone())
            }
            Some(_) => {
                return Err(TrustError::InvalidField {
                    field: "membership_key".into(),
                    detail: "must be a string".into(),
                })
            }
            None => None,
        };
        let enroll_overlay = purpose == "enroll" && !proxy_only;
        if enroll_overlay && membership_key.is_none() {
            return Err(TrustError::MissingField {
                field: "membership_key".into(),
            });
        }
        if !enroll_overlay && membership_key.is_some() {
            return Err(TrustError::InvalidField {
                field: "membership_key".into(),
                detail: "must be absent for reauth and proxy_only bundles".into(),
            });
        }

        let authority_keys = parse_authority_key_list(
            schema::array(obj, "authority_keys")?,
            PURPOSE_TARGET_AUTHORITY,
        )?;
        if authority_keys.is_empty() || authority_keys.len() > 16 {
            return Err(TrustError::InvalidField {
                field: "authority_keys".into(),
                detail: "must contain 1..=16 keys".into(),
            });
        }
        let hp_arr = schema::array(obj, "host_policy_keys")?;
        let pt_arr = schema::array(obj, "password_ticket_keys")?;
        if hp_arr.is_empty() || hp_arr.len() > 16 {
            return Err(TrustError::InvalidField {
                field: "host_policy_keys".into(),
                detail: "must contain 1..=16 keys".into(),
            });
        }
        if pt_arr.is_empty() || pt_arr.len() > 16 {
            return Err(TrustError::InvalidField {
                field: "password_ticket_keys".into(),
                detail: "must contain 1..=16 keys".into(),
            });
        }
        let host_policy_keys = parse_key_list(hp_arr, PURPOSE_HOST_POLICY)?;
        let password_ticket_keys = parse_key_list(pt_arr, PURPOSE_PASSWORD_TICKET)?;

        let dns_rules = match obj.get("dns_rules") {
            None => None,
            Some(Value::Array(items)) => {
                if items.is_empty() || items.len() > 32 {
                    return Err(TrustError::InvalidField {
                        field: "dns_rules".into(),
                        detail: "must contain 1..=32 rules".into(),
                    });
                }
                let mut rules = Vec::with_capacity(items.len());
                for item in items {
                    let ro = schema::object(item, "dns_rule")?;
                    schema::only_fields(ro, &["name", "address"])?;
                    let name = schema::str(ro, "name")?.to_string();
                    if name.is_empty()
                        || name.len() > 253
                        || !name
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
                        || name.starts_with('-')
                        || name.ends_with('-')
                        || name.contains("..")
                    {
                        return Err(TrustError::InvalidField {
                            field: "dns_rules[].name".into(),
                            detail: "invalid DNS name".into(),
                        });
                    }
                    let address = schema::str(ro, "address")?.to_string();
                    if !is_ipv4_or_ipv6(&address) {
                        return Err(TrustError::InvalidField {
                            field: "dns_rules[].address".into(),
                            detail: "invalid IP address".into(),
                        });
                    }
                    rules.push(DnsRule { name, address });
                }
                Some(rules)
            }
            Some(_) => {
                return Err(TrustError::InvalidField {
                    field: "dns_rules".into(),
                    detail: "must be an array".into(),
                })
            }
        };
        let control_ca = match obj.get("control_ca") {
            None => None,
            Some(Value::Str(s)) => {
                if s.len() < 16
                    || s.len() > 4096
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    return Err(TrustError::InvalidField {
                        field: "control_ca".into(),
                        detail: "must be unpadded base64url DER".into(),
                    });
                }
                Some(s.clone())
            }
            Some(_) => {
                return Err(TrustError::InvalidField {
                    field: "control_ca".into(),
                    detail: "must be a string".into(),
                })
            }
        };

        let bootstrap_id = schema::str(obj, "bootstrap_id")?.to_string();
        if !is_lower_hex(&bootstrap_id, 32) {
            return Err(TrustError::InvalidField {
                field: "bootstrap_id".into(),
                detail: "must be 32 lowercase hex characters".into(),
            });
        }
        let issued_at = parse_timestamp(schema::str(obj, "issued_at")?).map_err(|_| {
            TrustError::InvalidField {
                field: "issued_at".into(),
                detail: "invalid canonical UTC timestamp".into(),
            }
        })?;
        let expires = parse_timestamp(schema::str(obj, "expires")?).map_err(|_| {
            TrustError::InvalidField {
                field: "expires".into(),
                detail: "invalid canonical UTC timestamp".into(),
            }
        })?;
        if expires <= issued_at {
            return Err(TrustError::InvalidField {
                field: "expires".into(),
                detail: "expires must be after issued_at".into(),
            });
        }
        if expires - issued_at > BUNDLE_LIFETIME_MAX_S {
            return Err(TrustError::InvalidField {
                field: "expires".into(),
                detail: "bundle lifetime exceeds 900 s".into(),
            });
        }
        let signature = schema::str(obj, "signature")?.to_string();
        b64url_decode_64(&signature, "signature")?;

        let metadata = match obj.get("metadata") {
            None => None,
            Some(mv) => {
                let mo = schema::object(mv, "metadata")?;
                schema::only_fields(mo, &["min_client_version", "features", "gates"])?;
                let min_client_version = match mo.get("min_client_version") {
                    None => None,
                    Some(Value::Str(s)) => {
                        if !is_semver_triplet(s) {
                            return Err(TrustError::InvalidField {
                                field: "metadata.min_client_version".into(),
                                detail: "expected semver triplet".into(),
                            });
                        }
                        Some(s.clone())
                    }
                    Some(_) => {
                        return Err(TrustError::InvalidField {
                            field: "metadata.min_client_version".into(),
                            detail: "must be a string".into(),
                        })
                    }
                };
                let features = parse_bool_map(mo.get("features"), "metadata.features")?;
                let gates = parse_bool_map(mo.get("gates"), "metadata.gates")?;
                Some(BundleMetadata {
                    min_client_version,
                    features,
                    gates,
                })
            }
        };

        Ok(Bundle {
            v,
            purpose,
            instance_id,
            origin,
            portal_origin,
            internal_origin,
            headscale_url,
            subscription_url,
            token,
            membership_key,
            device: DeviceInfo {
                id: device_id,
                name: device_name,
                kind: device_kind,
            },
            authority_keys,
            host_policy_keys,
            password_ticket_keys,
            dns_rules,
            control_ca,
            bootstrap_id,
            issued_at,
            expires,
            signature,
            metadata,
        })
    }
}

fn parse_bool_map(v: Option<&Value>, field: &str) -> Result<Vec<(String, bool)>, TrustError> {
    let Some(v) = v else { return Ok(Vec::new()) };
    let obj = schema::object(v, field)?;
    if obj.len() > 64 {
        return Err(TrustError::InvalidField {
            field: field.into(),
            detail: "at most 64 entries".into(),
        });
    }
    let mut out = Vec::with_capacity(obj.len());
    for (k, val) in obj {
        match val {
            Value::Bool(b) => out.push((k.clone(), *b)),
            _ => {
                return Err(TrustError::InvalidField {
                    field: field.into(),
                    detail: "values must be booleans".into(),
                })
            }
        }
    }
    Ok(out)
}

fn is_semver_triplet(s: &str) -> bool {
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (s, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    if let Some(pre) = pre {
        if pre.is_empty()
            || !pre
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return false;
        }
    }
    true
}

fn is_ipv4_or_ipv6(s: &str) -> bool {
    if s.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    if s.is_empty() || s.len() > 39 || !s.contains(':') {
        return false;
    }
    s.parse::<std::net::Ipv6Addr>().is_ok()
}

/// Compare dotted numeric versions (`a.b.c` vs `client`, prerelease compared as lower than
/// its release for the simple triplet form). Returns true when `min` > `client`.
fn version_greater(min: &str, client: &str) -> bool {
    let parse = |s: &str| -> (Vec<u64>, Option<String>) {
        let (core, pre) = match s.split_once('-') {
            Some((c, p)) => (c, Some(p.to_string())),
            None => (s, None),
        };
        (
            core.split('.')
                .map(|p| p.parse::<u64>().unwrap_or(0))
                .collect(),
            pre,
        )
    };
    let (a, ap) = parse(min);
    let (b, bp) = parse(client);
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x > y;
        }
    }
    match (ap, bp) {
        (None, None) => false,
        (None, Some(_)) => true, // release > prerelease of same version
        (Some(_), None) => false,
        (Some(x), Some(y)) => x > y,
    }
}

/// A fully verified bootstrap bundle.
#[derive(Clone, Debug)]
pub struct VerifiedBundle {
    pub raw: Value,
    pub bundle: Bundle,
    /// Canonical JSON of the complete signed bundle (including `signature`).
    pub canonical_signed_bundle: String,
    /// Canonical JSON of the bundle without `signature` (Ed25519 signing input, no prefix).
    pub signing_input: String,
    /// Full `OwnMesh bootstrap v1` fingerprint: 64 lowercase hex.
    pub fingerprint: String,
    /// First 16 bytes as 8 groups of 4 uppercase hex (`XXXX-XXXX-...`).
    pub fingerprint_display: String,
    pub signer_kid: String,
    pub signer_status: AuthorityStatus,
}

impl VerifiedBundle {
    /// Canonical locator carrying only portal origin, bootstrap id, and fingerprint.
    pub fn locator(&self) -> Result<String, TrustError> {
        build_locator(&self.bundle.portal_origin, &self.bundle.bootstrap_id, &self.fingerprint)
            .map_err(TrustError::from)
    }

    /// Initial authority trust seeded from the bundle's included authority keys.
    pub fn seed_trust_state(&self) -> Result<crate::inventory::TrustState, TrustError> {
        crate::inventory::TrustState::seed_from_authority_keys(&self.bundle.authority_keys)
    }

    /// Initial host-agent pins (host-policy + password-ticket keys) for managed hosts.
    pub fn initial_host_pins(&self) -> crate::pin_state::InitialPins {
        crate::pin_state::InitialPins {
            host_policy_keys: self.bundle.host_policy_keys.clone(),
            password_ticket_keys: self.bundle.password_ticket_keys.clone(),
        }
    }
}

impl PartialEq for VerifiedBundle {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw && self.fingerprint == other.fingerprint
    }
}
impl Eq for VerifiedBundle {}

/// Fingerprint display summary: first 16 bytes as eight groups of four uppercase hex.
pub fn fingerprint_display(fingerprint_hex: &str) -> String {
    let bytes = fingerprint_hex.as_bytes();
    let take = bytes.len().min(32);
    let mut groups = Vec::new();
    for i in (0..take).step_by(4) {
        groups.push(
            std::str::from_utf8(&bytes[i..(i + 4).min(take)])
                .unwrap_or("")
                .to_ascii_uppercase(),
        );
    }
    groups.join("-")
}

/// Parse and verify a bootstrap bundle JSON document (`<= 8192` bytes).
pub fn verify_bundle(json: &str, opts: &BundleOptions<'_>) -> Result<VerifiedBundle, TrustError> {
    let bytes = json.as_bytes();
    if bytes.len() > BUNDLE_MAX_BYTES {
        return Err(TrustError::BundleTooLarge { bytes: bytes.len() });
    }
    let value = crate::json::parse_json(json)?;
    verify_bundle_value(&value, opts)
}

pub fn verify_bundle_value(
    value: &Value,
    opts: &BundleOptions<'_>,
) -> Result<VerifiedBundle, TrustError> {
    let bundle = Bundle::parse(value, opts)?;
    if let Some(min) = bundle
        .metadata
        .as_ref()
        .and_then(|m| m.min_client_version.as_ref())
    {
        if let Some(client) = opts.client_version {
            if version_greater(min, client) {
                return Err(TrustError::InvalidField {
                    field: "metadata.min_client_version".into(),
                    detail: format!("client {client} is older than required {min}"),
                });
            }
        }
    }
    if let Some(now) = opts.now {
        if bundle.issued_at > now + BUNDLE_FUTURE_ISSUED_SKEW_S {
            return Err(TrustError::BundleNotYetValid);
        }
        if now > bundle.expires || now > bundle.issued_at + BUNDLE_VALIDATION_WINDOW_S {
            return Err(TrustError::BundleExpired);
        }
    }

    // Canonical complete bundle (including signature) and signing input (without it).
    let canonical_signed_bundle = to_canonical_string(value);
    let mut unsigned = match value {
        Value::Object(m) => m.clone(),
        _ => unreachable!(),
    };
    unsigned.remove("signature");
    let signing_input = to_canonical_string(&Value::Object(unsigned));

    // Signature verification: Ed25519 over canonical bundle excluding signature, no prefix.
    let signature = b64url_decode_64(&bundle.signature, "signature")?;
    let mut message = Vec::with_capacity(BOOTSTRAP_SIGNING_PREFIX.len() + signing_input.len());
    message.extend_from_slice(BOOTSTRAP_SIGNING_PREFIX.as_bytes());
    message.extend_from_slice(signing_input.as_bytes());
    let mut signer: Option<(String, AuthorityStatus)> = None;
    for key in &bundle.authority_keys {
        if !matches!(
            key.status,
            AuthorityStatus::Active | AuthorityStatus::Retiring
        ) {
            continue;
        }
        let vk = parse_ed25519_public_key(&key.binding.public_key, "public_key")?;
        if verify_raw(&vk, &message, &signature) {
            signer = Some((key.binding.kid.clone(), key.status));
            break;
        }
    }
    let Some((signer_kid, signer_status)) = signer else {
        return Err(TrustError::BundleSignerNotEligible);
    };

    let mut fp_input =
        Vec::with_capacity(BOOTSTRAP_FINGERPRINT_PREFIX.len() + canonical_signed_bundle.len());
    fp_input.extend_from_slice(BOOTSTRAP_FINGERPRINT_PREFIX.as_bytes());
    fp_input.extend_from_slice(canonical_signed_bundle.as_bytes());
    let fingerprint = sha256_hex(&fp_input);
    let fingerprint_display = fingerprint_display(&fingerprint);

    Ok(VerifiedBundle {
        raw: value.clone(),
        bundle,
        canonical_signed_bundle,
        signing_input,
        fingerprint,
        fingerprint_display,
        signer_kid,
        signer_status,
    })
}

/// Parsed canonical locator (`ownmesh://join/v1?s=<pct>&b=<32hex>&f=<64hex>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedLocator {
    pub portal_origin: String,
    pub bootstrap_id: String,
    pub fingerprint: String,
    /// True when the portal origin uses the development-only loopback `http://` exception.
    pub development_only: bool,
    pub raw_len: usize,
}

impl ParsedLocator {
    pub fn to_locator_string(&self) -> String {
        format!(
            "ownmesh://join/v1?s={}&b={}&f={}",
            percent_encode_strict(&self.portal_origin),
            self.bootstrap_id,
            self.fingerprint
        )
    }

    /// URL fetched after explicit "Fetch bundle" confirmation.
    pub fn bundle_fetch_url(&self) -> String {
        format!(
            "{}/api/v1/bootstrap/{}",
            self.portal_origin, self.bootstrap_id
        )
    }
}

/// Build a canonical locator, validating the origin and limits.
pub fn build_locator(
    portal_origin: &str,
    bootstrap_id: &str,
    fingerprint: &str,
) -> Result<String, LocatorError> {
    validate_origin(portal_origin, true).map_err(|e| match e {
        OriginError::NonHttps => LocatorError::NonHttpsOrigin,
        OriginError::Invalid => LocatorError::InvalidPortalOrigin,
    })?;
    if !is_lower_hex(bootstrap_id, 32) {
        return Err(LocatorError::BadBootstrapId);
    }
    if !is_lower_hex(fingerprint, 64) {
        return Err(LocatorError::BadFingerprint);
    }
    let s = format!(
        "ownmesh://join/v1?s={}&b={}&f={}",
        percent_encode_strict(portal_origin),
        bootstrap_id,
        fingerprint
    );
    if s.len() > LOCATOR_MAX_BYTES {
        return Err(LocatorError::TooLong);
    }
    Ok(s)
}

/// Strictly parse a locator. Error codes match the frozen vectors
/// (`contracts/protocol/vectors/bootstrap.json` → `locators.invalid[].expect.error`).
pub fn parse_locator(input: &str) -> Result<ParsedLocator, LocatorError> {
    if !input.is_ascii() {
        return Err(LocatorError::NonAscii);
    }
    if input.len() > LOCATOR_MAX_BYTES {
        return Err(LocatorError::TooLong);
    }
    if input.is_empty() || input.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
        return Err(LocatorError::UnexpectedCharacter);
    }
    let rest = input
        .strip_prefix("ownmesh://join/v1?")
        .ok_or(LocatorError::BadPrefix)?;
    // Reject fragments anywhere (they are visible ASCII, so check explicitly).
    if rest.contains('#') {
        return Err(LocatorError::UnexpectedCharacter);
    }
    let parts: Vec<&str> = rest.split('&').collect();
    if parts.len() != 3
        || !parts[0].starts_with("s=")
        || !parts[1].starts_with("b=")
        || !parts[2].starts_with("f=")
    {
        return Err(LocatorError::WrongParamOrder);
    }
    let s_raw = &parts[0][2..];
    let b_raw = &parts[1][2..];
    let f_raw = &parts[2][2..];
    if !is_lower_hex(b_raw, 32) {
        return Err(LocatorError::BadBootstrapId);
    }
    if !is_lower_hex(f_raw, 64) {
        return Err(LocatorError::BadFingerprint);
    }
    if s_raw.is_empty() {
        return Err(LocatorError::InvalidPortalOrigin);
    }
    // Canonical percent-decoding: only percent-encoded non-unreserved bytes, uppercase hex.
    let mut decoded: Vec<u8> = Vec::with_capacity(s_raw.len());
    let sb = s_raw.as_bytes();
    let mut i = 0;
    while i < sb.len() {
        let c = sb[i];
        if c == b'%' {
            let h1 = sb.get(i + 1).copied().ok_or(LocatorError::BadPercentEncoding)?;
            let h2 = sb.get(i + 2).copied().ok_or(LocatorError::BadPercentEncoding)?;
            let hex = |h: u8| -> Option<u8> {
                match h {
                    b'0'..=b'9' => Some(h - b'0'),
                    b'A'..=b'F' => Some(h - b'A' + 10),
                    _ => None,
                }
            };
            let (Some(a), Some(b)) = (hex(h1), hex(h2)) else {
                return Err(LocatorError::BadPercentEncoding);
            };
            let byte = (a << 4) | b;
            // Encoded unreserved characters are non-canonical (never produced by our encoder).
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
                return Err(LocatorError::BadPercentEncoding);
            }
            decoded.push(byte);
            i += 3;
        } else if c == b'+' {
            return Err(LocatorError::BadPercentEncoding);
        } else if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~') {
            decoded.push(c);
            i += 1;
        } else {
            return Err(LocatorError::BadPercentEncoding);
        }
    }
    let portal_origin = String::from_utf8(decoded).map_err(|_| LocatorError::BadPercentEncoding)?;
    let development_only = match validate_origin(&portal_origin, true) {
        Ok(dev) => dev,
        Err(OriginError::NonHttps) => return Err(LocatorError::NonHttpsOrigin),
        Err(OriginError::Invalid) => return Err(LocatorError::InvalidPortalOrigin),
    };
    if percent_encode_strict(&portal_origin) != s_raw {
        return Err(LocatorError::BadPercentEncoding);
    }
    Ok(ParsedLocator {
        portal_origin,
        bootstrap_id: b_raw.to_string(),
        fingerprint: f_raw.to_string(),
        development_only,
        raw_len: input.len(),
    })
}

/// Verify a fetched/pasted bundle against a previously parsed locator: `portal_origin == s`,
/// `bootstrap_id == b`, recomputed full fingerprint `== f`, plus all bundle checks.
pub fn verify_bundle_for_locator(
    locator: &ParsedLocator,
    bundle_json: &str,
    opts: &BundleOptions<'_>,
) -> Result<VerifiedBundle, TrustError> {
    let verified = verify_bundle(bundle_json, opts)?;
    if verified.bundle.portal_origin != locator.portal_origin {
        return Err(TrustError::InvalidField {
            field: "portal_origin".into(),
            detail: "bundle portal_origin does not match locator s".into(),
        });
    }
    if verified.bundle.bootstrap_id != locator.bootstrap_id {
        return Err(TrustError::InvalidField {
            field: "bootstrap_id".into(),
            detail: "bundle bootstrap_id does not match locator b".into(),
        });
    }
    if verified.fingerprint != locator.fingerprint {
        return Err(TrustError::InvalidField {
            field: "fingerprint".into(),
            detail: "recomputed bundle fingerprint does not match locator f".into(),
        });
    }
    Ok(verified)
}

/// SHA-256 helper re-exported for tooling that checks bundle bytes.
pub fn bundle_bytes_sha256(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

/// Hex digest helper re-exported for tests.
pub fn sha256_hex_of(bytes: &[u8]) -> String {
    crate::encoding::hex_lower(&sha256(bytes))
}

/// Format a Unix timestamp in canonical form (tests/README).
pub fn timestamp_string(secs: i64) -> String {
    format_timestamp(secs)
}
