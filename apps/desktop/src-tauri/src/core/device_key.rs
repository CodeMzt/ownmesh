//! Native P-256 device login and post-login SSH key registration.
//!
//! Control-plane protocol (`services/control-plane/app/app.py`, `app/services/auth.py`):
//! * `GET  /api/v1/trusted-devices`   -> `{ keys: [{ id, device_id, kind, ... }], limit }`
//! * `POST /api/v1/pairing/challenge` -> `{ purpose: "register", sshPublic? }` (fresh session)
//! * `POST /api/v1/pairing`           -> `{ purpose: "register", nonce, public, signature, sshPublic?, label? }`
//!   Login-only repair omits sshPublic in both requests and in the signed challenge.

use std::sync::OnceLock;

use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use zeroize::Zeroizing;

use ownmesh_trust::encoding::{b64url_encode, hex_lower};

use super::{
    lock, parse_session_metadata, problem_to_error, valid_opaque_token, whitelisted_device, AppCore,
    DeviceRecord, InstanceRecord, SessionState, MAX_API_RESPONSE_BYTES,
};
use crate::error::CommandError;
use crate::http::{extract_session_cookie, parse_problem, parse_server_timestamp, send_raw, RawResponse};
use crate::validate::{require_device_id, MAX_API_BODY_BYTES, MAX_DEVICE_KEY_ID_BYTES};
use crate::vault::{device_seed_vault_key, seal_device_seed, SignerProvider, VaultSignerProvider};

static REGISTER_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct SshRegRecord {
    ssh_key_id: String,
    ssh_public: String,
    admin_key_id: String,
    // A lost POST response must not turn an unconfirmed login ID into another
    // registration. This index contains IDs only, never pending private keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_admin_ids: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Pairing {
    First,
    Login,
    Ssh,
    Both,
}

#[derive(Debug)]
struct ServerKeys {
    ssh_id: Option<String>,
    admin_ids: Vec<String>,
    limit: usize,
}

fn admin_seed_key(device_id: &str) -> String {
    format!("signer/admin_p256_seed/{device_id}")
}

fn reg_record_key(device_id: &str) -> String {
    format!("signer/ssh_registration/{device_id}")
}

fn expected_register_message(
    origin: &str,
    device_id: &str,
    nonce: &str,
    ssh_public: Option<&str>,
) -> String {
    let mut message = format!("OwnMesh v1\n{origin}\nregister\n{device_id}\n{nonce}");
    if let Some(public) = ssh_public {
        message.push_str("\nssh-p256:");
        message.push_str(public);
    }
    message
}

fn is_valid_nonce(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn valid_label(name: &str) -> Option<&str> {
    (!name.is_empty() && name.len() <= 64 && name.bytes().all(|b| (0x20..=0x7e).contains(&b)))
        .then_some(name)
}

fn generate_seed() -> Result<Zeroizing<[u8; 32]>, CommandError> {
    for _ in 0..8 {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut *seed).map_err(|_| CommandError::coded("SIGNER_ERROR", false))?;
        if SigningKey::from_slice(&*seed).is_ok() {
            return Ok(seed);
        }
    }
    Err(CommandError::coded("SIGNER_ERROR", false))
}

fn parse_seed_hex(secret: &str) -> Result<Zeroizing<[u8; 32]>, CommandError> {
    let s = secret.trim();
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CommandError::coded("SIGNER_ERROR", false)
            .with_details(json!({ "reason": "admin_key_corrupt" })));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for (i, byte) in out.iter_mut().enumerate() {
        let hi = (s.as_bytes()[i * 2] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (s.as_bytes()[i * 2 + 1] as char).to_digit(16).unwrap_or(0) as u8;
        *byte = (hi << 4) | lo;
    }
    Ok(out)
}

fn p256_public_b64url(key: &SigningKey) -> String {
    let point = key.verifying_key().to_encoded_point(false);
    b64url_encode(point.as_bytes())
}

fn sign_raw_b64url(key: &SigningKey, message: &str) -> Result<String, CommandError> {
    let sig: Signature = key.sign(message.as_bytes());
    let raw: [u8; 64] = sig.to_bytes().into();
    let encoded = b64url_encode(&raw);
    if encoded.len() != 86 {
        return Err(CommandError::coded("SIGNER_ERROR", false));
    }
    Ok(encoded)
}

fn state_invalid(reason: &'static str) -> CommandError {
    CommandError::coded("DEVICE_STATE_INVALID", false).with_details(json!({ "reason": reason }))
}

fn login_json(raw: &RawResponse) -> Result<JsonValue, CommandError> {
    if raw.status != 200 {
        let problem = parse_problem(raw);
        let code = match problem.as_ref().map(|p| p.code.as_str()) {
            Some("challenge_invalid") => "DEVICE_KEY_MISSING",
            Some("source_not_enrolled") => "SOURCE_NOT_ENROLLED",
            _ if raw.status == 429 => "RATE_LIMITED",
            _ => "INVALID_RESPONSE",
        };
        let mut error = CommandError::coded(code, raw.status == 429 || raw.status >= 500);
        if let Some(seconds) = problem.and_then(|p| p.retry_after_s) {
            error = error.with_details(json!({ "retry_after_s": seconds }));
        }
        return Err(error);
    }
    serde_json::from_slice(&raw.body).map_err(|_| CommandError::coded("INVALID_RESPONSE", false))
}

fn login_proof(
    challenge: &JsonValue, origin: &str, device_id: &str, key: &SigningKey, now: i64,
) -> Result<JsonValue, CommandError> {
    let nonce = challenge["nonce"].as_str().filter(|n| is_valid_nonce(n))
        .ok_or_else(|| CommandError::coded("INVALID_RESPONSE", false))?;
    let expected = format!("OwnMesh v1\n{origin}\nlogin\n{device_id}\n{nonce}");
    if challenge["message"].as_str() != Some(expected.as_str())
        || !parse_server_timestamp(&challenge["expires_at"]).is_some_and(|t| t > now)
    {
        return Err(CommandError::coded("INVALID_RESPONSE", false));
    }
    Ok(json!({
        "purpose": "login", "nonce": nonce, "public": p256_public_b64url(key),
        "signature": sign_raw_b64url(key, &expected)?,
    }))
}

// A managed target may also be the source of a separate, directional grant.
fn source_kind(kind: &str) -> bool {
    matches!(kind, "client" | "target")
}

fn same_source(expected: &DeviceRecord, actual: Option<&JsonValue>) -> bool {
    actual.is_some_and(|d| d["id"] == expected.id && d["kind"] == expected.kind)
}

fn check_pairing_source(instance: &InstanceRecord, session: &SessionState) -> Result<(), CommandError> {
    if !source_kind(&instance.device.kind)
        || !instance.overlay.as_ref().is_some_and(|o| !o.addresses.is_empty())
    {
        return Err(CommandError::coded("UNSUPPORTED", false));
    }
    if !same_source(&instance.device, session.device.as_ref()) {
        return Err(CommandError::coded("TRUST_ANCHOR_MISMATCH", false)
            .with_details(json!({ "reason": "session_device_mismatch" })));
    }
    Ok(())
}

fn check_login_session(body: &JsonValue, source: &DeviceRecord, now: i64) -> Result<(), CommandError> {
    if body["authenticated"] != true || body["fresh"] != false
        || body.get("fresh_until") != Some(&JsonValue::Null)
        || !source_kind(&source.kind)
        || !same_source(source, body.get("device"))
        || !body["csrf"].as_str().is_some_and(valid_opaque_token)
        || !parse_session_metadata(body).1.is_some_and(|expiry| expiry > now)
    {
        return Err(CommandError::coded("INVALID_RESPONSE", false));
    }
    Ok(())
}

fn valid_key_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_DEVICE_KEY_ID_BYTES
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn parse_server_keys(body: &JsonValue, device_id: &str) -> Result<ServerKeys, CommandError> {
    let invalid = || CommandError::coded("INVALID_RESPONSE", false);
    let keys = body["keys"].as_array().ok_or_else(invalid)?;
    let mut ssh_id = None;
    let mut admin_ids = Vec::new();
    for entry in keys {
        if entry["device_id"].as_str().ok_or_else(invalid)? != device_id {
            return Err(CommandError::coded("TRUST_ANCHOR_MISMATCH", false)
                .with_details(json!({ "reason": "server_key_device_mismatch" })));
        }
        let id = entry["id"].as_str().filter(|id| valid_key_id(id)).ok_or_else(invalid)?;
        if ssh_id.as_deref() == Some(id) || admin_ids.iter().any(|other| other == id) {
            return Err(invalid());
        }
        match entry["kind"].as_str() {
            Some("ssh_access") if ssh_id.is_none() => ssh_id = Some(id.to_owned()),
            Some("admin_login") => admin_ids.push(id.to_owned()),
            _ => return Err(invalid()),
        }
    }
    let limit = body["limit"].as_u64().filter(|n| *n > 0).ok_or_else(invalid)?;
    Ok(ServerKeys { ssh_id, admin_ids, limit: limit as usize })
}

impl ServerKeys {
    fn pairing(&self, reg: Option<&SshRegRecord>) -> Result<Option<Pairing>, CommandError> {
        let Some(reg) = reg else {
            return if self.ssh_id.is_some() {
                Err(state_invalid("server_ssh_key_unconfirmed"))
            } else {
                Ok(Some(Pairing::First))
            };
        };
        // Other browsers can have their own login keys on this device. They
        // neither prove this login is valid nor replace its particular ID.
        if self.ssh_id.as_ref().is_some_and(|id| id != &reg.ssh_key_id)
            || self.admin_ids.contains(&reg.ssh_key_id)
        {
            return Err(state_invalid("server_ssh_key_unconfirmed"));
        }
        let login = self.admin_ids.contains(&reg.admin_key_id);
        if !login && reg.pending_admin_ids.as_ref().is_some_and(|before| {
            self.admin_ids.iter().any(|id| !before.contains(id))
        }) {
            return Err(state_invalid("registration_unconfirmed"));
        }
        Ok(match (login, self.ssh_id.is_some()) {
            (true, true) => None,
            (true, false) => Some(Pairing::Ssh),
            (false, true) => Some(Pairing::Login),
            (false, false) => Some(Pairing::Both),
        })
    }

    fn confirm(&self, reg: Option<&SshRegRecord>, action: Pairing, fresh: bool) -> Result<(), CommandError> {
        // Never widen a click on "replace login" into a replacement of both.
        if self.pairing(reg)? != Some(action) {
            return Err(state_invalid("pairing_changed"));
        }
        if !fresh {
            return Err(CommandError::coded("FRESH_LOGIN_REQUIRED", false));
        }
        if action != Pairing::Ssh && self.admin_ids.len() >= self.limit {
            return Err(state_invalid("trusted_key_limit_reached"));
        }
        Ok(())
    }

    fn registration(
        &self,
        reg: Option<&SshRegRecord>,
        action: Pairing,
        paired: &JsonValue,
        ssh_public: String,
    ) -> Result<SshRegRecord, CommandError> {
        let invalid = || state_invalid("registration_unconfirmed");
        let admin_id = paired["id"].as_str().filter(|id| valid_key_id(id)).ok_or_else(invalid)?;
        let new_id = |id: &str| {
            !self.admin_ids.iter().any(|active| active == id)
                && !reg.is_some_and(|r| r.admin_key_id == id || r.ssh_key_id == id)
        };
        let expected_login = match action {
            Pairing::Ssh => reg.is_some_and(|r| r.admin_key_id == admin_id),
            _ => new_id(admin_id),
        };
        if paired["kind"] != "admin_login" || !expected_login {
            return Err(invalid());
        }
        let ssh_id = match (action, paired.get("ssh_key_id")) {
            (Pairing::Login, Some(JsonValue::Null)) => self.ssh_id.as_ref().ok_or_else(invalid)?,
            (Pairing::Login, _) => return Err(invalid()),
            (_, Some(JsonValue::String(id))) if valid_key_id(id) && id != admin_id && new_id(id) => id,
            _ => return Err(invalid()),
        };
        Ok(SshRegRecord {
            ssh_key_id: ssh_id.clone(),
            ssh_public,
            admin_key_id: admin_id.to_owned(),
            pending_admin_ids: None,
        })
    }
}

// Only freshly generated keys may be written. A surviving key is read-only.
struct PairingKeys {
    login: SigningKey,
    ssh_public: String,
    login_seed: Option<Zeroizing<[u8; 32]>>,
    ssh_seed: Option<Zeroizing<[u8; 32]>>,
}

impl PairingKeys {
    fn request(&self, action: Pairing) -> JsonValue {
        let mut request = json!({ "purpose": "register" });
        if action != Pairing::Login {
            request["sshPublic"] = json!(self.ssh_public);
        }
        request
    }

    fn proof(
        &self,
        action: Pairing,
        challenge: &JsonValue,
        origin: &str,
        device: &DeviceRecord,
        now: i64,
    ) -> Result<JsonValue, CommandError> {
        let mut payload = self.request(action);
        let nonce = challenge["nonce"].as_str().filter(|n| is_valid_nonce(n))
            .ok_or_else(|| CommandError::coded("INVALID_RESPONSE", false))?;
        let expected = expected_register_message(origin, &device.id, nonce, payload["sshPublic"].as_str());
        if challenge["message"] != expected
            || !parse_server_timestamp(&challenge["expires_at"]).is_some_and(|t| t > now)
        {
            return Err(CommandError::coded("INVALID_RESPONSE", false));
        }
        payload["nonce"] = json!(nonce);
        payload["public"] = json!(p256_public_b64url(&self.login));
        payload["signature"] = json!(sign_raw_b64url(&self.login, &expected)?);
        if let Some(label) = valid_label(&device.name) {
            payload["label"] = json!(label);
        }
        Ok(payload)
    }
}

impl AppCore {
    /// Sign only the configured origin's login challenge with an existing admin key.
    /// The renderer supplies no arguments and receives neither proof nor session credentials.
    pub(crate) async fn device_key_login(&self) -> Result<(), CommandError> {
        let (client, origin, epoch) = self.admin_parts()?;
        let source = {
            let rt = lock(&self.runtime);
            rt.check_session(epoch)?;
            let inst = rt.instance.as_ref().ok_or_else(CommandError::not_configured)?;
            if rt.session.is_some() || !source_kind(&inst.device.kind) {
                return Err(state_invalid("not_signed_out_source"));
            }
            require_device_id("device_id", &inst.device.id)?;
            inst.device.clone()
        };
        let missing = || CommandError::coded("DEVICE_KEY_MISSING", false);
        let registration = self.load_reg_record(&source.id)?.ok_or_else(missing)?;
        let key = self.existing_login_key(&source.id)?.ok_or_else(missing)?;
        if p256_public_b64url(&key) == registration.ssh_public {
            return Err(state_invalid("admin_and_ssh_key_conflict"));
        }

        let headers = [
            ("Accept".to_string(), "application/json".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Origin".to_string(), origin.clone()),
        ];
        let challenge = send_raw(
            &client, Method::POST, &format!("{origin}/api/v1/pairing/challenge"), &headers,
            Some(br#"{"purpose":"login"}"#.to_vec()), MAX_API_BODY_BYTES,
        ).await?;
        lock(&self.runtime).check_session(epoch)?;
        let proof = login_proof(&login_json(&challenge)?, &origin, &source.id, &key, self.now())?;
        drop(key);
        let paired = send_raw(
            &client, Method::POST, &format!("{origin}/api/v1/pairing"), &headers,
            Some(serde_json::to_vec(&proof).map_err(|_| CommandError::internal())?), MAX_API_BODY_BYTES,
        ).await?;
        lock(&self.runtime).check_session(epoch)?;
        let result = login_json(&paired)?;
        check_login_session(&result, &source, self.now())?;
        let Some(Some(cookie)) = extract_session_cookie(&paired.set_cookies) else {
            return Err(CommandError::coded("INVALID_RESPONSE", false));
        };
        let cookie = Zeroizing::new(cookie);
        // Confirm the source-bound session and TOTP metadata before publishing any state.
        let raw = send_raw(
            &client, Method::GET, &format!("{origin}/api/v1/session"),
            &[("Cookie".to_string(), format!("mesh_admin_session={}", cookie.as_str()))],
            None, MAX_API_BODY_BYTES,
        ).await?;
        let session = login_json(&raw)?;
        check_login_session(&session, &source, self.now())?;
        let (totp_required, expires_at) = parse_session_metadata(&session);
        if session["csrf"] != result["csrf"] || totp_required.is_none()
            || expires_at != parse_session_metadata(&result).1
        {
            return Err(CommandError::coded("INVALID_RESPONSE", false));
        }
        let csrf = session["csrf"].as_str().ok_or_else(|| CommandError::coded("INVALID_RESPONSE", false))?;
        let mut rt = lock(&self.runtime);
        rt.check_session(epoch)?;
        if rt.fail_closed.is_some() || rt.session.is_some()
            || !rt.instance.as_ref().is_some_and(|i| i.origin == origin && i.device == source)
        {
            return Err(CommandError::coded("SESSION_CHANGED", false));
        }
        rt.clear_session();
        rt.session = Some(SessionState {
            cookie, csrf: Some(Zeroizing::new(csrf.to_owned())), fresh_until: None,
            auth_method: "trusted_key".to_string(), device: whitelisted_device(session.get("device")),
            totp_required, expires_at,
        });
        Ok(())
    }

    /// Read-only. A list missing one of our IDs is an invitation to review,
    /// never consent to generate, replace or register anything.
    pub(crate) async fn device_key_needed(&self) -> Result<Option<Pairing>, CommandError> {
        let (device_id, epoch) = {
            let rt = lock(&self.runtime);
            let Some(instance) = &rt.instance else {
                return Ok(None);
            };
            if !rt.session.as_ref().is_some_and(|s| check_pairing_source(instance, s).is_ok()) {
                return Ok(None);
            }
            require_device_id("device_id", &instance.device.id)?;
            (instance.device.id.clone(), rt.session_epoch)
        };
        let Some(reg) = self.load_reg_record(&device_id)? else {
            return Ok(Some(Pairing::First));
        };
        let (client, origin, _) = self.admin_parts()?;
        self.server_keys(&client, &origin, epoch, &device_id).await?.pairing(Some(&reg))
    }

    async fn server_keys(
        &self, client: &reqwest::Client, origin: &str, epoch: u64, device_id: &str,
    ) -> Result<ServerKeys, CommandError> {
        let body = self.session_json(client, origin, epoch, Method::GET,
            "/api/v1/trusted-devices", None).await?;
        parse_server_keys(&body, device_id)
    }

    pub(crate) async fn ensure_device_key(&self, action: Pairing) -> Result<(), CommandError> {
        let _serial = REGISTER_LOCK.get_or_init(|| tokio::sync::Mutex::new(())).lock().await;
        let (client, origin, epoch) = self.admin_parts()?;
        let device = {
            let rt = lock(&self.runtime);
            rt.check_session(epoch)?;
            let inst = rt.instance.as_ref().ok_or_else(CommandError::not_configured)?;
            let sess = rt.session.as_ref().ok_or_else(|| CommandError::coded("SESSION_INVALID", false))?;
            check_pairing_source(inst, sess)?;
            require_device_id("device_id", &inst.device.id)?;
            inst.device.clone()
        };
        let id = &device.id;
        let reg = self.load_reg_record(id)?;
        let server = self.server_keys(&client, &origin, epoch, id).await?;
        {
            let rt = lock(&self.runtime);
            rt.check_session(epoch)?;
            let fresh = rt.session.as_ref().and_then(|s| s.fresh_until).is_some_and(|t| t > self.now());
            server.confirm(reg.as_ref(), action, fresh)?;
        }
        let keys = self.pairing_keys(id, action, reg.as_ref())?;
        if action == Pairing::First {
            // As before, verify that the initial keys can be sealed before registration.
            self.seal_new_keys(id, &keys)?;
        }
        let challenge = self.session_json(
            &client, &origin, epoch, Method::POST, "/api/v1/pairing/challenge",
            Some(&keys.request(action)),
        ).await?;
        let proof = keys.proof(action, &challenge, &origin, &device, self.now())?;

        // Unlike SSH (one active ID), a new login ID after a timeout could
        // belong to a different browser. Remember the baseline before sending.
        let baseline = reg.as_ref().filter(|_| matches!(action, Pairing::Login | Pairing::Both));
        if let Some(old) = baseline {
            let mut pending = old.clone();
            pending.pending_admin_ids = Some(server.admin_ids.clone());
            self.save_registration(id, &pending)?;
        }
        let paired = self.session_json(
            &client, &origin, epoch, Method::POST, "/api/v1/pairing", Some(&proof),
        ).await;
        if let (Err(error), Some(old)) = (&paired, baseline) {
            // Explicit rejection (including older servers) changed no keys.
            if !error.details.as_ref().is_some_and(|d| d["reason"] == "registration_unconfirmed") {
                self.save_registration(id, old)?;
            }
        }
        let paired = paired?;
        let confirmed = server.registration(reg.as_ref(), action, &paired, keys.ssh_public.clone())?;
        lock(&self.runtime).check_session(epoch)?;
        let unconfirmed = |_| state_invalid("registration_unconfirmed");
        if action != Pairing::First {
            self.seal_new_keys(id, &keys).map_err(unconfirmed)?;
        }
        self.save_registration(id, &confirmed).map_err(unconfirmed)
    }

    fn save_registration(&self, device_id: &str, record: &SshRegRecord) -> Result<(), CommandError> {
        let encoded = serde_json::to_string(record).map_err(|_| CommandError::internal())?;
        self.vault.set(&reg_record_key(device_id), &encoded).map_err(|_| CommandError::vault_unavailable())
    }

    fn load_reg_record(&self, device_id: &str) -> Result<Option<SshRegRecord>, CommandError> {
        let Some(raw) = self
            .vault
            .get(&reg_record_key(device_id))
            .map_err(|_| CommandError::vault_unavailable())?
        else {
            return Ok(None);
        };
        let rec: SshRegRecord =
            serde_json::from_str(&raw).map_err(|_| state_invalid("registration_state_corrupt"))?;
        if !valid_key_id(&rec.ssh_key_id) || !valid_key_id(&rec.admin_key_id)
            || rec.admin_key_id == rec.ssh_key_id || rec.ssh_public.len() != 87
        {
            return Err(state_invalid("registration_state_corrupt"));
        }
        Ok(Some(rec))
    }

    fn existing_login_key(&self, id: &str) -> Result<Option<SigningKey>, CommandError> {
        let Some(raw) = self.vault.get(&admin_seed_key(id)).map_err(|_| CommandError::vault_unavailable())? else {
            return Ok(None);
        };
        let seed = parse_seed_hex(&raw)?;
        SigningKey::from_slice(&*seed).map(Some).map_err(|_| CommandError::coded("SIGNER_ERROR", false))
    }

    fn pairing_keys(
        &self, id: &str, action: Pairing, reg: Option<&SshRegRecord>,
    ) -> Result<PairingKeys, CommandError> {
        let signing_key = |seed: &[u8; 32]| SigningKey::from_slice(seed)
            .map_err(|_| CommandError::coded("SIGNER_ERROR", false));
        let existing_login = match action {
            Pairing::Login | Pairing::Both => None,
            _ => self.existing_login_key(id)?,
        };
        let (login, login_seed) = match existing_login {
            Some(key) => (key, None),
            None if action == Pairing::Ssh => return Err(CommandError::coded("DEVICE_KEY_MISSING", false)),
            None => {
                let seed = generate_seed()?;
                (signing_key(&seed)?, Some(seed))
            }
        };
        let use_existing_ssh = action == Pairing::Login || (action == Pairing::First
            && self.vault.get(&device_seed_vault_key(id)).map_err(|_| CommandError::vault_unavailable())?.is_some());
        let (ssh_public, ssh_seed) = if use_existing_ssh {
            let existing = VaultSignerProvider::new(self.vault.clone()).signer_for(id)?.public_key_b64url();
            if reg.is_some_and(|r| r.ssh_public != existing) {
                return Err(state_invalid("server_ssh_key_unconfirmed"));
            }
            (existing, None)
        } else {
            let seed = generate_seed()?;
            (p256_public_b64url(&signing_key(&seed)?), Some(seed))
        };
        if p256_public_b64url(&login) == ssh_public {
            return Err(state_invalid("admin_and_ssh_key_conflict"));
        }
        Ok(PairingKeys { login, ssh_public, login_seed, ssh_seed })
    }

    fn seal_new_keys(&self, id: &str, keys: &PairingKeys) -> Result<(), CommandError> {
        if let Some(seed) = &keys.ssh_seed {
            seal_device_seed(self.vault.as_ref(), id, seed)?;
        }
        if let Some(seed) = &keys.login_seed {
            let encoded = Zeroizing::new(hex_lower(&**seed));
            self.vault.set(&admin_seed_key(id), &encoded).map_err(|_| CommandError::vault_unavailable())?;
        }
        Ok(())
    }

    async fn session_json(
        &self,
        client: &reqwest::Client,
        origin: &str,
        epoch: u64,
        method: Method,
        path: &str,
        body: Option<&JsonValue>,
    ) -> Result<JsonValue, CommandError> {
        let (cookie, csrf) = {
            let rt = lock(&self.runtime);
            rt.check_session(epoch)?;
            let sess = rt
                .session
                .as_ref()
                .ok_or_else(|| CommandError::coded("SESSION_INVALID", false))?;
            let csrf = if body.is_some() {
                Some(
                    sess.csrf
                        .clone()
                        .ok_or_else(|| CommandError::coded("SESSION_INVALID", false))?,
                )
            } else {
                None
            };
            (sess.cookie.clone(), csrf)
        };
        let mut headers = vec![
            ("Accept".to_string(), "application/json".to_string()),
            (
                "Cookie".to_string(),
                format!("mesh_admin_session={}", cookie.as_str()),
            ),
        ];
        let payload = if let Some(v) = body {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
            headers.push(("Origin".to_string(), origin.to_string()));
            if let Some(c) = csrf {
                headers.push(("X-CSRF-Token".to_string(), c.as_str().to_string()));
            }
            Some(serde_json::to_vec(v).map_err(|_| CommandError::internal())?)
        } else {
            None
        };
        let registration = path == "/api/v1/pairing";
        let check_result = |error| if registration { state_invalid("registration_unconfirmed") } else { error };
        let raw = send_raw(
            client,
            method,
            &format!("{origin}{path}"),
            &headers,
            payload,
            MAX_API_RESPONSE_BYTES,
        )
        .await.map_err(check_result)?;
        let outcome = self.finalize_api_response(&raw, epoch, true).await.map_err(check_result)?;
        if !outcome.ok {
            if registration && !(400..500).contains(&raw.status) {
                return Err(state_invalid("registration_unconfirmed"));
            }
            if registration && raw.status == 409 {
                let reason = match outcome.problem.as_ref().map(|p| p.code.as_str()) {
                    Some("key_limit_reached") => "trusted_key_limit_reached",
                    _ => "duplicate_key",
                };
                return Err(state_invalid(reason));
            }
            return Err(outcome
                .problem
                .as_ref()
                .map(|p| problem_to_error(p, "INVALID_RESPONSE"))
                .unwrap_or_else(|| CommandError::coded("INVALID_RESPONSE", false)));
        }
        outcome
            .body
            .ok_or_else(|| CommandError::coded("INVALID_RESPONSE", false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ownmesh_trust::encoding::b64url_decode_64;
    use p256::ecdsa::signature::Verifier as _;

    #[test]
    fn device_login_proof_checks_purpose_origin_source_and_expiry() {
        let key = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let origin = "https://admin.example.test";
        let nonce = "n".repeat(43);
        let message = format!("OwnMesh v1\n{origin}\nlogin\ndev_a\n{nonce}");
        let mut challenge = json!({
            "nonce": nonce, "message": message, "expires_at": "2030-01-01T00:00:00Z"
        });
        let expiry = parse_server_timestamp(&challenge["expires_at"]).unwrap();
        let proof = login_proof(&challenge, origin, "dev_a", &key, expiry - 1).unwrap();
        assert_eq!(proof["purpose"], "login");
        assert_eq!(proof["public"], p256_public_b64url(&key));
        let raw = b64url_decode_64(proof["signature"].as_str().unwrap(), "signature").unwrap();
        key.verifying_key().verify(message.as_bytes(), &Signature::from_slice(&raw).unwrap()).unwrap();
        assert!(login_proof(&challenge, origin, "dev_a", &key, expiry).is_err());
        assert!(login_proof(&challenge, origin, "dev_b", &key, expiry - 1).is_err());
        assert!(login_proof(&challenge, "https://elsewhere.test", "dev_a", &key, expiry - 1).is_err());
        challenge["message"] = json!(message.replace("login", "register"));
        assert!(login_proof(&challenge, origin, "dev_a", &key, expiry - 1).is_err());
    }

    #[test]
    fn device_login_rejects_wrong_source_and_fresh_sessions() {
        let mut source = DeviceRecord {
            id: "dev_a".into(), name: "desk".into(), kind: "client".into(),
        };
        let mut value = json!({
            "authenticated": true, "device": { "id": "dev_a", "kind": "client" },
            "csrf": "fixture", "fresh": false, "fresh_until": null,
            "session": { "expires_at": "2030-01-01T00:00:00Z" }
        });
        assert!(check_login_session(&value, &source, 1).is_ok());
        value["device"]["kind"] = json!("target");
        assert!(check_login_session(&value, &source, 1).is_err());
        source.kind = "target".into();
        assert!(check_login_session(&value, &source, 1).is_ok());
        assert!(check_login_session(&value, &source, 1_893_456_000).is_err());
        value["device"]["id"] = json!("dev_b");
        assert!(check_login_session(&value, &source, 1).is_err());
        value["device"]["id"] = json!("dev_a");
        value["fresh"] = json!(true);
        assert!(check_login_session(&value, &source, 1).is_err());
        value["fresh"] = json!(false);
        value["fresh_until"] = json!("2030-01-01T00:00:00Z");
        assert!(check_login_session(&value, &source, 1).is_err());
        value["fresh_until"] = JsonValue::Null;
        for kind in ["proxy_only", "infrastructure", "unknown"] {
            source.kind = kind.into();
            value["device"]["kind"] = json!(kind);
            assert!(check_login_session(&value, &source, 1).is_err());
        }
    }

    #[test]
    fn raw_p256_proof_matches_control_plane_format() {
        let key = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let pub_b64 = p256_public_b64url(&key);
        let nonce = "n".repeat(43);
        let msg =
            expected_register_message("https://admin.example.test", "dev_a", &nonce, Some(&pub_b64));
        assert_eq!(pub_b64.len(), 87);
        assert_eq!(msg, format!("OwnMesh v1\nhttps://admin.example.test\nregister\ndev_a\n{nonce}\nssh-p256:{pub_b64}"));
        let sig_b64 = sign_raw_b64url(&key, &msg).unwrap();
        assert_eq!(sig_b64.len(), 86);
        let raw_sig = b64url_decode_64(&sig_b64, "signature").unwrap();
        let sig = Signature::from_slice(&raw_sig).unwrap();
        key.verifying_key().verify(msg.as_bytes(), &sig).unwrap();
        assert!(parse_seed_hex(&"07".repeat(32)).is_ok() && parse_seed_hex("bad").is_err());
    }

    #[test]
    fn repair_requires_exact_typed_ids_and_same_confirmed_action() {
        let reg = SshRegRecord {
            admin_key_id: "key_app".into(), ssh_key_id: "key_ssh".into(),
            ssh_public: "x".repeat(87), pending_admin_ids: None,
        };
        let login = json!({"device_id":"dev_a","kind":"admin_login","id":"key_app"});
        let ssh = json!({"device_id":"dev_a","kind":"ssh_access","id":"key_ssh"});
        let browser = json!({"device_id":"dev_a","kind":"admin_login","id":"key_browser"});
        let parse = |keys| parse_server_keys(&json!({"keys":keys,"limit":2}), "dev_a");
        for invalid in [
            json!([{"kind":"admin_login","id":"key_app"}]),
            json!([{"device_id":"dev_a","kind":"admin_login"}]),
            json!([{"device_id":"dev_a","id":"key_app","kind":"other"}]),
            json!([login,login]),
            json!([ssh,{"device_id":"dev_a","kind":"ssh_access","id":"key_2"}]),
        ] {
            assert!(parse(invalid).is_err());
        }
        let wrong_kind = parse(json!([{"device_id":"dev_a","kind":"admin_login","id":"key_ssh"}])).unwrap();
        assert!(wrong_kind.pairing(Some(&reg)).is_err());
        let complete = parse(json!([login, browser, ssh])).unwrap();
        assert_eq!(complete.pairing(Some(&reg)).unwrap(), None);
        assert!(complete.pairing(None).is_err());
        let missing_ssh = parse(json!([login, browser])).unwrap();
        assert_eq!(missing_ssh.confirm(Some(&reg), Pairing::Ssh, false).unwrap_err().code, "FRESH_LOGIN_REQUIRED");
        // Existing login can sign even at the login key limit.
        missing_ssh.confirm(Some(&reg), Pairing::Ssh, true).unwrap();
        let empty = parse(json!([])).unwrap();
        assert_eq!(empty.pairing(None).unwrap(), Some(Pairing::First));
        assert_eq!(empty.pairing(Some(&reg)).unwrap(), Some(Pairing::Both));
        assert!(empty.confirm(Some(&reg), Pairing::Ssh, true).is_err());
        assert!(empty.confirm(Some(&reg), Pairing::First, true).is_err());

        // After an unconfirmed login POST, only the original browser ID is
        // known. A newly listed ID cannot be adopted or silently duplicated.
        let pending = SshRegRecord { pending_admin_ids: Some(vec!["key_browser".into()]), ..reg };
        let unknown = json!({"device_id":"dev_a","kind":"admin_login","id":"key_new"});
        assert!(parse(json!([browser,ssh,unknown])).unwrap().pairing(Some(&pending)).is_err());
        let reviewed = parse(json!([browser,ssh])).unwrap();
        assert_eq!(reviewed.pairing(Some(&pending)).unwrap(), Some(Pairing::Login));
    }

    #[test]
    fn partial_pairing_preserves_the_other_vault_key_and_signs_only_the_requested_fields() {
        let dir = tempfile::tempdir().unwrap();
        let h = crate::core::TestHarness::new(dir.path(), 1, [7; 32], "unused", false, None);
        let core = &h.core;
        let device = DeviceRecord { id: "dev_a".into(), name: "desk".into(), kind: "target".into() };
        let id = &device.id;
        let first = core.pairing_keys(id, Pairing::First, None).unwrap();
        core.seal_new_keys(id, &first).unwrap();
        let reg: SshRegRecord = serde_json::from_value(json!({
            "admin_key_id": "key_admin", "ssh_key_id": "key_ssh", "ssh_public": first.ssh_public
        })).unwrap(); // legacy record without the pending field
        let origin = "https://admin.example.test";
        let nonce = "n".repeat(43);
        let mut challenge = json!({
            "nonce": nonce, "message": format!("OwnMesh v1\n{origin}\nregister\n{id}\n{nonce}"),
            "expires_at": "2030-01-01T00:00:00Z"
        });

        let ssh = core.pairing_keys(id, Pairing::Ssh, Some(&reg)).unwrap();
        assert!(ssh.login_seed.is_none() && ssh.ssh_public != first.ssh_public);
        assert!(p256_public_b64url(&ssh.login) == p256_public_b64url(&first.login));
        assert!(ssh.proof(Pairing::Ssh, &challenge, origin, &device, 1).is_err());
        let login = core.pairing_keys(id, Pairing::Login, Some(&reg)).unwrap();
        assert!(login.ssh_seed.is_none() && login.ssh_public == first.ssh_public);
        assert!(p256_public_b64url(&login.login) != p256_public_b64url(&first.login));
        assert!(login.request(Pairing::Login).get("sshPublic").is_none());
        let proof = login.proof(Pairing::Login, &challenge, origin, &device, 1).unwrap();
        assert!(proof.get("sshPublic").is_none());
        let raw = b64url_decode_64(proof["signature"].as_str().unwrap(), "signature").unwrap();
        login.login.verifying_key().verify(challenge["message"].as_str().unwrap().as_bytes(),
            &Signature::from_slice(&raw).unwrap()).unwrap();
        challenge["message"] = json!(expected_register_message(origin, id, &nonce, Some(&ssh.ssh_public)));
        let proof = ssh.proof(Pairing::Ssh, &challenge, origin, &device, 1).unwrap();
        assert!(proof["sshPublic"] == ssh.ssh_public);
        assert!(login.proof(Pairing::Login, &challenge, origin, &device, 1).is_err());

        let server = ServerKeys { ssh_id: Some(reg.ssh_key_id.clone()), admin_ids: vec![], limit: 8 };
        let mut paired = json!({"kind":"admin_login","id":"key_new"});
        let accept = |response: &JsonValue| {
            server.registration(Some(&reg), Pairing::Login, response, login.ssh_public.clone())
        };
        assert!(accept(&paired).is_err());
        paired["ssh_key_id"] = json!("key_unknown");
        assert!(accept(&paired).is_err());
        paired["ssh_key_id"] = JsonValue::Null;
        assert_eq!(accept(&paired).unwrap().ssh_key_id, reg.ssh_key_id);
        // A conflict or lost response has not mutated either original vault slot.
        let existing = core.pairing_keys(id, Pairing::First, None).unwrap();
        assert!(p256_public_b64url(&existing.login) == p256_public_b64url(&first.login));
        assert!(existing.ssh_public == first.ssh_public);

        let server = ServerKeys { ssh_id: None, admin_ids: vec![reg.admin_key_id.clone()], limit: 1 };
        let accept = |response: &JsonValue| {
            server.registration(Some(&reg), Pairing::Ssh, response, ssh.ssh_public.clone())
        };
        paired["ssh_key_id"] = json!("key_replacement");
        assert!(accept(&paired).is_err());
        paired["id"] = json!(reg.admin_key_id);
        assert_eq!(accept(&paired).unwrap().admin_key_id, reg.admin_key_id);
        core.seal_new_keys(id, &ssh).unwrap();
        let updated = core.pairing_keys(id, Pairing::First, None).unwrap();
        assert!(updated.ssh_public == ssh.ssh_public);
        assert!(p256_public_b64url(&updated.login) == p256_public_b64url(&first.login));
        core.seal_new_keys(id, &login).unwrap();
        let updated = core.pairing_keys(id, Pairing::First, None).unwrap();
        assert!(updated.ssh_public == ssh.ssh_public);
        assert!(p256_public_b64url(&updated.login) == p256_public_b64url(&login.login));
        let both = core.pairing_keys(id, Pairing::Both, Some(&reg)).unwrap();
        assert!(both.ssh_public != first.ssh_public && p256_public_b64url(&both.login) != p256_public_b64url(&first.login));
    }

    #[test]
    fn parse_server_keys_checks_device_and_counts_kinds() {
        let ok = json!({
            "keys": [
                { "id": "key_1", "device_id": "dev_a", "kind": "admin_login" },
                { "id": "key_2", "device_id": "dev_a", "kind": "ssh_access" }
            ],
            "limit": 8
        });
        let summary = parse_server_keys(&ok, "dev_a").unwrap();
        assert_eq!(summary.ssh_id.as_deref(), Some("key_2"));
        assert_eq!(summary.admin_ids, ["key_1"]);
        assert_eq!(summary.limit, 8);
        let wrong =
            json!({ "keys": [{ "id": "key_3", "device_id": "dev_b", "kind": "ssh_access" }] });
        assert_eq!(
            parse_server_keys(&wrong, "dev_a").unwrap_err().code,
            "TRUST_ANCHOR_MISMATCH"
        );
    }
}
