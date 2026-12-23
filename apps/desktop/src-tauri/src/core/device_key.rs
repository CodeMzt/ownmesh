//! Post-login device P-256 SSH signing key provisioning and pairing registration.
//!
//! Control-plane protocol (`services/control-plane/app/app.py`, `app/services/auth.py`):
//! * `GET  /api/v1/trusted-devices`   -> `{ keys: [{ id, device_id, kind, ... }], limit }`
//! * `POST /api/v1/pairing/challenge` -> `{ purpose: "register", sshPublic }` (fresh session)
//! * `POST /api/v1/pairing`           -> `{ purpose: "register", nonce, public, signature, sshPublic, label? }`
//!   requiring distinct `admin_login` (`public`) and `ssh_access` (`sshPublic`) P-256 keys.

use std::sync::OnceLock;

use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use zeroize::Zeroizing;

use ownmesh_trust::encoding::{b64url_encode, hex_lower};

use super::{lock, problem_to_error, AppCore, MAX_API_RESPONSE_BYTES};
use crate::error::CommandError;
use crate::http::send_raw;
use crate::validate::require_device_id;
use crate::vault::{device_seed_vault_key, seal_device_seed, SignerProvider, VaultSignerProvider};

static REGISTER_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct SshRegRecord {
    ssh_key_id: String,
    ssh_public: String,
    admin_key_id: String,
}

#[derive(Debug)]
struct ServerKeys {
    ssh_ids: Vec<String>,
    admin_count: usize,
    limit: Option<usize>,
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
    ssh_public: &str,
) -> String {
    format!("OwnMesh v1\n{origin}\nregister\n{device_id}\n{nonce}\nssh-p256:{ssh_public}")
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

fn parse_server_keys(body: &JsonValue, device_id: &str) -> Result<ServerKeys, CommandError> {
    let keys = body
        .get("keys")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| CommandError::coded("INVALID_RESPONSE", false))?;
    let mut ssh_ids = Vec::new();
    let mut admin_count = 0usize;
    for entry in keys {
        let map = entry
            .as_object()
            .ok_or_else(|| CommandError::coded("INVALID_RESPONSE", false))?;
        if let Some(d) = map.get("device_id").and_then(JsonValue::as_str) {
            if d != device_id {
                return Err(CommandError::coded("TRUST_ANCHOR_MISMATCH", false)
                    .with_details(json!({ "reason": "server_key_device_mismatch" })));
            }
        }
        match map.get("kind").and_then(JsonValue::as_str) {
            Some("ssh_access") => {
                let id = map
                    .get("id")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| CommandError::coded("INVALID_RESPONSE", false))?;
                ssh_ids.push(id.to_string());
            }
            Some("admin_login") => admin_count += 1,
            _ => {}
        }
    }
    let limit = body
        .get("limit")
        .and_then(JsonValue::as_u64)
        .map(|v| v as usize);
    Ok(ServerKeys {
        ssh_ids,
        admin_count,
        limit,
    })
}

impl AppCore {
    pub(crate) fn device_key_needed(&self) -> Result<bool, CommandError> {
        let device_id = {
            let rt = lock(&self.runtime);
            let Some(instance) = &rt.instance else {
                return Ok(false);
            };
            if rt.session.is_none()
                || instance.device.kind != "client"
                || !instance
                    .overlay
                    .as_ref()
                    .is_some_and(|o| !o.addresses.is_empty())
            {
                return Ok(false);
            }
            instance.device.id.clone()
        };
        Ok(self.load_reg_record(&device_id)?.is_none())
    }

    /// Ensure this local client has a vault-sealed P-256 SSH key registered with the control plane.
    pub(crate) async fn ensure_device_key(&self) -> Result<(), CommandError> {
        let _serial = REGISTER_LOCK
            .get_or_init(|| tokio::sync::Mutex::new(()))
            .lock()
            .await;
        let (client, origin, epoch) = self.admin_parts()?;
        let (device_id, device_name, fresh) = {
            let rt = lock(&self.runtime);
            rt.check_session(epoch)?;
            let inst = rt
                .instance
                .as_ref()
                .ok_or_else(CommandError::not_configured)?;
            let sess = rt
                .session
                .as_ref()
                .ok_or_else(|| CommandError::coded("SESSION_INVALID", false))?;
            if inst.device.kind != "client"
                || !inst
                    .overlay
                    .as_ref()
                    .is_some_and(|o| !o.addresses.is_empty())
            {
                return Err(CommandError::coded("UNSUPPORTED", false));
            }
            require_device_id("device_id", &inst.device.id)?;
            if sess
                .device
                .as_ref()
                .and_then(|d| d.get("id"))
                .and_then(JsonValue::as_str)
                != Some(inst.device.id.as_str())
            {
                return Err(CommandError::coded("TRUST_ANCHOR_MISMATCH", false)
                    .with_details(json!({ "reason": "session_device_mismatch" })));
            }
            (
                inst.device.id.clone(),
                inst.device.name.clone(),
                sess.fresh_until.is_some_and(|t| t > self.now()),
            )
        };

        let reg = self.load_reg_record(&device_id)?;
        let keys_body = self
            .session_json(
                &client,
                &origin,
                epoch,
                Method::GET,
                "/api/v1/trusted-devices",
                None,
            )
            .await?;
        let server = parse_server_keys(&keys_body, &device_id)?;
        let local_ssh = self
            .vault
            .get(&device_seed_vault_key(&device_id))
            .map_err(|_| CommandError::vault_unavailable())?
            .is_some();

        if server.ssh_ids.len() > 1 {
            return Err(state_invalid("multiple_server_ssh_keys"));
        }
        if let Some(server_id) = server.ssh_ids.first() {
            if !local_ssh {
                return Err(CommandError::coded("DEVICE_KEY_MISSING", false)
                    .with_details(json!({ "reason": "server_ssh_key_exists_without_local_key" })));
            }
            let signer = VaultSignerProvider::new(self.vault.clone()).signer_for(&device_id)?;
            return match reg {
                Some(r)
                    if r.ssh_key_id == *server_id && r.ssh_public == signer.public_key_b64url() =>
                {
                    Ok(())
                }
                _ => Err(state_invalid("server_ssh_key_unconfirmed")),
            };
        }
        if reg.is_some() {
            return Err(state_invalid("registered_ssh_key_revoked_on_server"));
        }
        if !fresh {
            return Err(CommandError::coded("FRESH_LOGIN_REQUIRED", false));
        }
        if server.limit.is_some_and(|lim| server.admin_count >= lim) {
            return Err(state_invalid("trusted_key_limit_reached"));
        }

        let ssh_signer = if local_ssh {
            VaultSignerProvider::new(self.vault.clone()).signer_for(&device_id)?
        } else {
            let seed = generate_seed()?;
            seal_device_seed(self.vault.as_ref(), &device_id, &seed)?;
            VaultSignerProvider::new(self.vault.clone()).signer_for(&device_id)?
        };
        let ssh_public = ssh_signer.public_key_b64url();
        let admin_key = self.load_or_create_admin_key(&device_id, &ssh_public)?;
        let admin_public = p256_public_b64url(&admin_key);
        if ssh_public.len() != 87 || admin_public.len() != 87 || admin_public == ssh_public {
            return Err(CommandError::coded("SIGNER_ERROR", false));
        }

        let ch = self
            .session_json(
                &client,
                &origin,
                epoch,
                Method::POST,
                "/api/v1/pairing/challenge",
                Some(&json!({ "purpose": "register", "sshPublic": ssh_public })),
            )
            .await?;
        let nonce = ch
            .get("nonce")
            .and_then(JsonValue::as_str)
            .filter(|n| is_valid_nonce(n))
            .ok_or_else(|| CommandError::coded("INVALID_RESPONSE", false))?;
        let expected_msg = expected_register_message(&origin, &device_id, nonce, &ssh_public);
        if ch.get("message").and_then(JsonValue::as_str) != Some(expected_msg.as_str()) {
            return Err(CommandError::coded("INVALID_RESPONSE", false)
                .with_details(json!({ "reason": "challenge_message_mismatch" })));
        }

        let mut payload = serde_json::Map::from_iter([
            ("purpose".to_string(), json!("register")),
            ("nonce".to_string(), json!(nonce)),
            ("public".to_string(), json!(admin_public)),
            (
                "signature".to_string(),
                json!(sign_raw_b64url(&admin_key, &expected_msg)?),
            ),
            ("sshPublic".to_string(), json!(ssh_public)),
        ]);
        if let Some(label) = valid_label(&device_name) {
            payload.insert("label".to_string(), json!(label));
        }
        let paired = self
            .session_json(
                &client,
                &origin,
                epoch,
                Method::POST,
                "/api/v1/pairing",
                Some(&JsonValue::Object(payload)),
            )
            .await?;
        let (Some("admin_login"), Some(admin_id), Some(ssh_id)) = (
            paired.get("kind").and_then(JsonValue::as_str),
            paired
                .get("id")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty()),
            paired
                .get("ssh_key_id")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty()),
        ) else {
            return Err(CommandError::coded("INVALID_RESPONSE", false));
        };
        let encoded = serde_json::to_string(&SshRegRecord {
            ssh_key_id: ssh_id.to_string(),
            ssh_public,
            admin_key_id: admin_id.to_string(),
        })
        .map_err(|_| CommandError::internal())?;
        self.vault
            .set(&reg_record_key(&device_id), &encoded)
            .map_err(|_| CommandError::vault_unavailable())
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
        if rec.ssh_key_id.is_empty() || rec.ssh_public.is_empty() || rec.admin_key_id.is_empty() {
            return Err(state_invalid("registration_state_corrupt"));
        }
        Ok(Some(rec))
    }

    fn load_or_create_admin_key(
        &self,
        device_id: &str,
        ssh_public: &str,
    ) -> Result<SigningKey, CommandError> {
        let vault_key = admin_seed_key(device_id);
        let seed = match self
            .vault
            .get(&vault_key)
            .map_err(|_| CommandError::vault_unavailable())?
        {
            Some(existing) => parse_seed_hex(&existing)?,
            None => {
                let mut candidate = generate_seed()?;
                for _ in 0..4 {
                    let key = SigningKey::from_slice(&*candidate)
                        .map_err(|_| CommandError::coded("SIGNER_ERROR", false))?;
                    if p256_public_b64url(&key) != ssh_public {
                        let encoded = Zeroizing::new(hex_lower(&*candidate));
                        self.vault
                            .set(&vault_key, &encoded)
                            .map_err(|_| CommandError::vault_unavailable())?;
                        return Ok(key);
                    }
                    candidate = generate_seed()?;
                }
                return Err(CommandError::coded("SIGNER_ERROR", false));
            }
        };
        let key = SigningKey::from_slice(&*seed)
            .map_err(|_| CommandError::coded("SIGNER_ERROR", false))?;
        if p256_public_b64url(&key) == ssh_public {
            return Err(state_invalid("admin_and_ssh_key_conflict"));
        }
        Ok(key)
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
        let raw = send_raw(
            client,
            method,
            &format!("{origin}{path}"),
            &headers,
            payload,
            MAX_API_RESPONSE_BYTES,
        )
        .await?;
        let outcome = self.finalize_api_response(&raw, epoch, true).await?;
        if !outcome.ok {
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
    fn raw_p256_proof_matches_control_plane_format() {
        let key = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let pub_b64 = p256_public_b64url(&key);
        let nonce = "n".repeat(43);
        let msg =
            expected_register_message("https://admin.example.test", "dev_a", &nonce, &pub_b64);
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
    fn parse_server_keys_checks_device_and_counts_kinds() {
        let ok = json!({
            "keys": [
                { "id": "key_1", "device_id": "dev_a", "kind": "admin_login" },
                { "id": "key_2", "device_id": "dev_a", "kind": "ssh_access" }
            ],
            "limit": 8
        });
        let summary = parse_server_keys(&ok, "dev_a").unwrap();
        assert_eq!(summary.ssh_ids, vec!["key_2"]);
        assert_eq!((summary.admin_count, summary.limit), (1, Some(8)));
        let wrong =
            json!({ "keys": [{ "id": "key_3", "device_id": "dev_b", "kind": "ssh_access" }] });
        assert_eq!(
            parse_server_keys(&wrong, "dev_a").unwrap_err().code,
            "TRUST_ANCHOR_MISMATCH"
        );
    }
}
