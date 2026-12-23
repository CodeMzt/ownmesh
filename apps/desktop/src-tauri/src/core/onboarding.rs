//! First enrollment. Only the native picker and the OS vault handle bootstrap material.
use super::*;
use crate::http::build_http_client_resolved;
use std::net::{IpAddr, Ipv4Addr};
use tokio::io::AsyncReadExt;

mod service;

const MEMBERSHIP: &str = "instance/membership_key";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Overlay {
    control: Ipv4Addr,
    expires: i64,
    consumed: bool,
    pub(super) addresses: Vec<IpAddr>,
}

fn invalid() -> CommandError {
    CommandError::coded("NETWORK_PROFILE_INVALID", false)
}

fn overlay_ip(ip: Ipv4Addr) -> bool {
    matches!(ip.octets(), [100, 64..=127, _, _])
}

fn host(origin: &str) -> Result<String, CommandError> {
    let url = reqwest::Url::parse(origin).map_err(|_| invalid())?;
    if url.scheme() != "https" {
        return Err(invalid());
    }
    url.domain().map(str::to_owned).ok_or_else(invalid)
}

fn dns_names(admin: &str, internal: &str) -> Result<[String; 2], CommandError> {
    let mut names = [host(admin)?, host(internal)?];
    names.sort();
    Ok(names)
}

impl Overlay {
    fn from_bundle(verified: &VerifiedBundle) -> Result<Self, CommandError> {
        let b = &verified.bundle;
        if b.purpose != "enroll"
            || !matches!(b.device.kind.as_str(), "client" | "target")
            || b.membership_key.is_none()
            || b.control_ca.is_some()
        {
            return Err(invalid());
        }
        host(b.headscale_url.as_deref().ok_or_else(invalid)?)?;
        host(&b.portal_origin)?;
        let names = dns_names(&b.origin, &b.internal_origin)?;
        let rules = b.dns_rules.as_deref().ok_or_else(invalid)?;
        let control = rules
            .first()
            .and_then(|r| r.address.parse().ok())
            .ok_or_else(invalid)?;
        if !overlay_ip(control)
            || rules.len() != names.len()
            || !names.iter().all(|n| {
                rules
                    .iter()
                    .any(|r| &r.name == n && r.address == control.to_string())
            })
        {
            return Err(invalid());
        }
        Ok(Self {
            control,
            expires: b.expires,
            consumed: false,
            addresses: vec![],
        })
    }
}

impl InstanceRecord {
    pub(super) fn clients(
        &self,
        cfg: &CoreConfig,
    ) -> Result<(reqwest::Client, reqwest::Client), CommandError> {
        let ip = self.overlay.as_ref().map(|o| o.control);
        if ip.is_some_and(|a| !overlay_ip(a)) {
            return Err(invalid());
        }
        let client = |origin| build_http_client_resolved(origin, &cfg.tls_pins_sha256, ip);
        Ok((client(&self.origin)?, client(&self.internal_origin)?))
    }

    fn onboarding_view(&self) -> Option<JsonValue> {
        let ready = !self.overlay.as_ref()?.addresses.is_empty();
        Some(json!({"origin":self.origin,"phase": if ready {"ready"} else {"waiting_for_network"}}))
    }
}

impl AppCore {
    fn setup_lock(
        &self,
    ) -> Result<tokio::sync::MutexGuard<'_, Option<Zeroizing<String>>>, CommandError> {
        self.onboarding
            .try_lock()
            .map_err(|_| CommandError::coded("BUSY", true))
    }

    fn check_unconfigured(&self) -> Result<(), CommandError> {
        let rt = lock(&self.runtime);
        if let Some(reason) = &rt.fail_closed {
            return Err(fail_closed_error(reason));
        }
        if rt.instance.is_some() {
            return Err(CommandError::coded("INSTANCE_ALREADY_CONFIGURED", false));
        }
        Ok(())
    }

    pub(crate) async fn first_device_pick(
        &self,
        window: tauri::WebviewWindow,
    ) -> Result<Option<JsonValue>, CommandError> {
        let mut pending = self.setup_lock()?;
        self.check_unconfigured()?;
        *pending = None;
        let owner = window.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        window
            .run_on_main_thread(move || {
                let _ = tx.send(files::picker::choose_native(&owner, "OwnMesh", false));
            })
            .map_err(|_| CommandError::internal())?;
        let Some(path) = rx.await.map_err(|_| CommandError::internal())?? else {
            return Ok(None);
        };
        let bad = |_| CommandError::coded("BUNDLE_INVALID", false);
        let meta = tokio::fs::symlink_metadata(&path).await.map_err(bad)?;
        if !meta.is_file() || meta.len() > BUNDLE_MAX_BYTES as u64 {
            return Err(CommandError::coded("BUNDLE_INVALID", false));
        }
        let mut raw = Zeroizing::new(String::new());
        tokio::fs::File::open(path)
            .await
            .map_err(bad)?
            .take(BUNDLE_MAX_BYTES as u64 + 1)
            .read_to_string(&mut raw)
            .await
            .map_err(bad)?;
        let verified = self.verify_bundle_input(&raw, None)?;
        Overlay::from_bundle(&verified)?;
        let b = &verified.bundle;
        let view = json!({
            "fingerprint":verified.fingerprint, "instance_id":b.instance_id,
            "origin":b.origin, "portal_origin":b.portal_origin, "expires":format_timestamp(b.expires),
            "device":{"id":b.device.id,"name":b.device.name,"kind":b.device.kind}
        });
        *pending = Some(raw);
        Ok(Some(view))
    }

    pub(crate) fn first_device_cancel(&self) -> Result<(), CommandError> {
        *self.setup_lock()? = None;
        Ok(())
    }

    pub(crate) fn first_device_status(&self) -> Option<JsonValue> {
        lock(&self.runtime).instance.as_ref()?.onboarding_view()
    }

    pub(crate) async fn first_device_confirm(
        &self,
        fingerprint: &str,
    ) -> Result<JsonValue, CommandError> {
        let mut pending = self.setup_lock()?;
        self.check_unconfigured()?;
        let raw = pending.as_ref().ok_or_else(invalid)?;
        let verified = self.verify_bundle_input(raw, None)?;
        if fingerprint != verified.fingerprint {
            return Err(CommandError::coded("BUNDLE_INVALID", false));
        }
        let overlay = Overlay::from_bundle(&verified)?;
        // Do not spend a single-use enrollment on a machine that is already connected.
        if service::status().await?.is_some() {
            return Err(CommandError::coded("NETWORK_IN_USE", false));
        }
        let key = verified
            .bundle
            .membership_key
            .as_deref()
            .ok_or_else(invalid)?;
        self.vault
            .set(MEMBERSHIP, key)
            .map_err(|_| CommandError::vault_unavailable())?;
        if let Err(e) = self
            .seed_instance(raw, true, None, false, Some(overlay))
            .await
        {
            let _ = self.vault.delete(MEMBERSHIP);
            return Err(e);
        }
        *pending = None;
        self.continue_join().await
    }

    pub(crate) async fn first_device_resume(&self) -> Result<JsonValue, CommandError> {
        let _guard = self.setup_lock()?;
        self.continue_join().await
    }
}

// This adapter joins Headscale only. Never hand subscription routes, DNS, proxies,
// or executable paths to the OS. Check the actual enrolled node against the final profile.
impl InstanceRecord {
    fn check_profile(
        &self,
        doc: &JsonValue,
        expected_key: Option<&str>,
    ) -> Result<Option<Vec<IpAddr>>, CommandError> {
        let overlay = self.overlay.as_ref().ok_or_else(invalid)?;
        let server = self.headscale_url.as_deref().ok_or_else(invalid)?;
        if doc["type"] != "ownmesh-profile"
            || doc["profile_version"] != 1
            || doc["control_url"] != server
            || doc["device"] != json!(self.device)
            || doc["state_directory"] != format!("/var/lib/ownmesh/client/{}", self.device.id)
        {
            return Err(invalid());
        }
        match doc["phase"].as_str() {
            Some("join") => {
                use sha2::{Digest, Sha256};
                let hash = Sha256::digest(format!("OwnMesh link-only v1\n{}", self.device.id));
                let link = format!("169.254.{}.{}", hash[0] % 254 + 1, hash[1] % 254 + 1);
                let expected = json!({
                    "type":"ownmesh-profile", "profile_version":1,"phase":"join",
                    "device":self.device,"control_url":server,"state_directory":doc["state_directory"],
                    "link_address":link,
                    "inbounds":[{"type":"tun","tag":"bootstrap-tun","address":[format!("{link}/32")],
                                 "auto_route":false,"strict_route":false}],
                    "outbounds":[{"type":"direct","tag":"direct"}],
                    "route":{"rules":[],"final":"direct","auto_detect_interface":false},
                    "routes":[],"egress_available":false,"egress":null,"dns_rules":[],"pins":[]
                });
                let mut fields = doc.as_object().ok_or_else(invalid)?.clone();
                let key = fields.remove("auth_key");
                if key.as_ref().and_then(JsonValue::as_str) != expected_key
                    || key.is_some() != expected_key.is_some()
                    || JsonValue::Object(fields) != expected
                {
                    return Err(invalid());
                }
                Ok(None)
            }
            Some("final") if expected_key.is_none() && doc.get("auth_key").is_none() => {
                let names = dns_names(&self.origin, &self.internal_origin)?;
                let rules = names.map(|name| json!({"name":name,"address":overlay.control}));
                let ips: Vec<IpAddr> =
                    serde_json::from_value(doc["addresses"].clone()).map_err(|_| invalid())?;
                let valid_v4 = matches!(ips.first(),Some(IpAddr::V4(a)) if overlay_ip(*a) && *a != overlay.control);
                let valid_v6 = ips.len() == 1
                    || matches!(ips.as_slice(),
                    [_,IpAddr::V6(a)] if a.segments()[..3] == [0xfd7a,0x115c,0xa1e0]);
                if !valid_v4 || !valid_v6 || doc["dns_rules"] != json!(rules) {
                    return Err(invalid());
                }
                let routes = doc["routes"].as_array().ok_or_else(invalid)?;
                let exit = doc["egress_available"].as_bool().ok_or_else(invalid)?;
                let mut v4 = false;
                let mut v6 = false;
                for route in routes {
                    let cidr: ipnet::IpNet = route
                        .as_str()
                        .ok_or_else(invalid)?
                        .parse()
                        .map_err(|_| invalid())?;
                    if cidr.addr() != cidr.network() {
                        return Err(invalid());
                    }
                    match cidr {
                        ipnet::IpNet::V4(net)
                            if !v4
                                && (16..=24).contains(&net.prefix_len())
                                && net.contains(&overlay.control)
                                && cidr.contains(&ips[0]) =>
                        {
                            v4 = true
                        }
                        ipnet::IpNet::V6(net)
                            if !v6
                                && (48..=64).contains(&net.prefix_len())
                                && net.addr().segments()[..3] == [0xfd7a, 0x115c, 0xa1e0]
                                && ips.get(1).map_or(true, |a| cidr.contains(a)) =>
                        {
                            v6 = true
                        }
                        _ if exit && cidr.prefix_len() == 0 => {}
                        _ => return Err(invalid()),
                    }
                }
                if !v4 || (!v6 && ips.len() == 2) {
                    return Err(invalid());
                }
                Ok(Some(ips))
            }
            _ => Err(invalid()),
        }
    }
}

impl AppCore {
    fn secret(&self, key: &str) -> Result<Zeroizing<String>, CommandError> {
        self.vault
            .get(key)
            .map_err(|_| CommandError::vault_unavailable())?
            .ok_or_else(CommandError::vault_unavailable)
    }

    async fn profile(
        &self,
        record: &InstanceRecord,
        first: bool,
    ) -> Result<Option<Vec<IpAddr>>, CommandError> {
        let client = build_http_client(&record.portal_origin, &self.config.tls_pins_sha256)?;
        let token = self.secret(VAULT_KEY_SUBSCRIPTION_TOKEN)?;
        let url = Zeroizing::new(format!("{}/sub/{}", record.portal_origin, token.as_str()));
        let mut headers = vec![("Cache-Control".to_owned(), "no-store".to_owned())];
        if first {
            headers.push((
                "X-OwnMesh-Bootstrap".to_owned(),
                record.bootstrap_id.clone(),
            ));
        }
        let mut response = send_raw(&client, Method::GET, &url, &headers, None, 65536).await?;
        // The server may have committed the consume just before the connection was lost.
        let replay = first
            && response.status == 409
            && parse_problem(&response).is_some_and(|p| p.code == "bootstrap_consumed");
        if replay {
            headers.pop();
            response = send_raw(&client, Method::GET, &url, &headers, None, 65536).await?;
        }
        if response.status != 200 {
            return Err(CommandError::coded("NETWORK_JOIN_FAILED", true));
        }
        let raw = Zeroizing::new(response.body);
        let doc = serde_json::from_slice(&raw).map_err(|_| invalid())?;
        let key = (first && !replay)
            .then(|| self.secret(MEMBERSHIP))
            .transpose()?;
        record.check_profile(&doc, key.as_ref().map(|v| v.as_str()))
    }

    fn store_overlay(
        &self,
        record: &mut InstanceRecord,
        addresses: Vec<IpAddr>,
    ) -> Result<(), CommandError> {
        let overlay = record.overlay.as_mut().ok_or_else(invalid)?;
        overlay.consumed = true;
        overlay.addresses = addresses;
        let mut rt = lock(&self.runtime);
        let current = rt.instance.as_mut().ok_or_else(invalid)?;
        if current.fingerprint != record.fingerprint {
            return Err(invalid());
        }
        let mut updated = current.clone();
        updated.overlay = record.overlay.clone();
        updated.updated_at = self.clock.now_unix();
        self.persist_instance(&updated)?;
        *current = updated;
        Ok(())
    }

    async fn continue_join(&self) -> Result<JsonValue, CommandError> {
        let (mut record, admin) = {
            let rt = lock(&self.runtime);
            (
                rt.instance.clone().ok_or_else(invalid)?,
                rt.admin_client.clone().ok_or_else(invalid)?,
            )
        };
        let overlay = record.overlay.as_ref().ok_or_else(invalid)?;
        let waiting = record.onboarding_view().ok_or_else(invalid)?;
        if !overlay.addresses.is_empty() {
            return Ok(waiting);
        }
        let mut local = service::status().await?;
        if !overlay.consumed && local.is_some() {
            return Err(CommandError::coded("NETWORK_IN_USE", false));
        }
        let expires = overlay.expires;
        let mut assigned = self.profile(&record, !overlay.consumed).await?;
        if !overlay.consumed {
            self.store_overlay(&mut record, vec![])?;
        }
        if local.is_none() && assigned.is_none() {
            if self.clock.now_unix() >= expires {
                return Err(invalid());
            }
            let key = self.secret(MEMBERSHIP)?;
            let hostname = record.device.id.replace('_', "-");
            service::join(
                record.headscale_url.as_deref().ok_or_else(invalid)?,
                &hostname,
                &key,
            )
            .await?;
            self.vault
                .delete(MEMBERSHIP)
                .map_err(|_| CommandError::vault_unavailable())?;
            local = service::status().await?;
            assigned = self.profile(&record, false).await?;
        }
        let Some(ips) = assigned else {
            return Ok(waiting);
        };
        let Some(local) = local else {
            return Ok(waiting);
        };
        if local.len() != ips.len() || !ips.iter().all(|a| local.contains(a)) {
            return Err(CommandError::coded("NETWORK_IN_USE", false));
        }
        let url = format!("{}/api/v1/session", record.origin);
        let response = send_raw(&admin, Method::GET, &url, &[], None, 16384).await?;
        if response.status != 200
            || !serde_json::from_slice::<JsonValue>(&response.body)
                .is_ok_and(|s| s["authenticated"].is_boolean())
        {
            return Err(invalid());
        }
        let _ = self.vault.delete(MEMBERSHIP);
        self.store_overlay(&mut record, ips)?;
        record.onboarding_view().ok_or_else(invalid)
    }
}

// From the control-plane Headscale test harness, with a synthetic preauth key.
// Exercise the real issuer's signed bytes without touching a Tailscale account.
#[tokio::test]
async fn control_plane_enrollment_and_resume() {
    let f: JsonValue =
        serde_json::from_str(include_str!("../../tests/fixtures/desktop-join.json")).unwrap();
    let now = parse_server_timestamp(&f["bundle"]["issued_at"]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let h = TestHarness::new(dir.path(), now, [7; 32], "unused", false, None);
    let core = &h.core;
    let raw = f["bundle"].to_string();
    let verified = core.verify_bundle_input(&raw, None).unwrap();
    let overlay = Overlay::from_bundle(&verified).unwrap();
    core.seed_instance(&raw, true, None, false, Some(overlay))
        .await
        .unwrap();
    let mut record = lock(&core.runtime).instance.clone().unwrap();
    assert_eq!(
        core.first_device_status().unwrap()["phase"],
        "waiting_for_network"
    );
    let key = verified.bundle.membership_key.as_deref();
    let mut join = f["join"].clone();
    assert!(record.check_profile(&join, key).unwrap().is_none());
    assert!(record.check_profile(&join, Some("wrong")).is_err());
    join.as_object_mut().unwrap().remove("auth_key");
    assert!(record.check_profile(&join, None).unwrap().is_none());
    assert!(record.check_profile(&join, key).is_err());
    let ips = record.check_profile(&f["final"], None).unwrap().unwrap();
    assert_eq!(ips[0].to_string(), "100.64.0.42");
    for (path, value) in [
        ("/dns_rules/0/address", "100.64.0.3"),
        ("/device/id", "dev_other"),
        ("/routes/0", "0.0.0.0/0"),
    ] {
        let mut invalid_doc = f["final"].clone();
        *invalid_doc.pointer_mut(path).unwrap() = json!(value);
        assert!(record.check_profile(&invalid_doc, None).is_err());
    }
    core.store_overlay(&mut record, ips).unwrap();
    let saved = std::fs::read_to_string(core.instance_path()).unwrap();
    assert!(!saved.contains(key.unwrap()) && !saved.contains(&verified.bundle.token));
    let restarted = TestHarness::new(dir.path(), now, [7; 32], "unused", false, None);
    assert_eq!(
        restarted.core.first_device_status().unwrap()["phase"],
        "ready"
    );
}
