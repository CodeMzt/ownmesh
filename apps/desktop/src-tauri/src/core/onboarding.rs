//! First enrollment. Only the native picker and the OS vault handle bootstrap material.
use super::*;
use crate::http::build_http_client_resolved;
use std::net::{IpAddr, Ipv4Addr};
use tokio::io::AsyncReadExt;

mod isolated;
mod service;
pub(super) use isolated::Node;

pub(super) struct Pending {
    raw: Zeroizing<String>,
    isolated: bool,
    replacing: bool,
}

const MEMBERSHIP: &str = "instance/membership_key";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Overlay {
    control: Ipv4Addr,
    expires: i64,
    consumed: bool,
    // A rejected first request can be retried after restart. This flag is not trust data.
    #[serde(skip)]
    rejected: bool,
    #[serde(default)]
    isolated: bool,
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
        {
            return Err(CommandError::coded("BUNDLE_INVALID", false)
                .with_details(json!({ "reason": "desktop_enrollment_required" })));
        }
        if b.membership_key.is_none() || b.control_ca.is_some() {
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
            rejected: false,
            isolated: false,
            addresses: vec![],
        })
    }
}

type Clients = (Option<reqwest::Client>, Option<reqwest::Client>);

impl Runtime {
    fn isolated_running(&mut self) -> bool {
        if !self.instance.as_ref().is_some_and(InstanceRecord::isolated) {
            return false;
        }
        if self.overlay_node.as_mut().is_some_and(Node::running) {
            return true;
        }
        // Never keep credentials or HTTP pools pointing to a dead local listener.
        self.admin_client = None;
        self.internal_client = None;
        self.overlay_node = None;
        false
    }

    // A running helper may still be awaiting address and HTTPS verification.
    fn isolated_ready(&mut self) -> bool {
        self.isolated_running() && self.admin_client.is_some()
    }

    pub(super) fn admin_transport(&mut self) -> Result<reqwest::Client, CommandError> {
        if self.instance.as_ref().is_some_and(InstanceRecord::isolated) && !self.isolated_ready() {
            return Err(isolated::unavailable());
        }
        self.admin_client.clone().ok_or_else(CommandError::not_configured)
    }

    pub(super) fn ssh_bridge(
        &mut self,
    ) -> Result<Option<ownmesh_ssh::client::LocalBridge>, CommandError> {
        if self.instance.as_ref().is_some_and(InstanceRecord::isolated) {
            if !self.isolated_ready() {
                return Err(isolated::unavailable());
            }
            let node = self
                .overlay_node
                .as_ref()
                .ok_or_else(isolated::unavailable)?;
            return Ok(Some(node.ssh.clone()));
        }
        Ok(None)
    }
}

impl InstanceRecord {
    pub(super) fn isolated(&self) -> bool {
        self.overlay.as_ref().is_some_and(|o| o.isolated)
    }

    pub(super) fn clients(&self, cfg: &CoreConfig) -> Result<Clients, CommandError> {
        if self.isolated() {
            // Never try the system network while restoring a private session.
            return Ok((None, None));
        }
        let (a, i) = self.build_clients(cfg, None)?;
        Ok((Some(a), Some(i)))
    }

    fn build_clients(
        &self,
        cfg: &CoreConfig,
        proxy: Option<reqwest::Proxy>,
    ) -> Result<(reqwest::Client, reqwest::Client), CommandError> {
        let ip = self.overlay.as_ref().map(|o| o.control);
        if ip.is_some_and(|a| !overlay_ip(a)) || proxy.is_some() != self.isolated() {
            return Err(invalid());
        }
        let client =
            |origin| build_http_client_resolved(origin, &cfg.tls_pins_sha256, ip, proxy.clone());
        Ok((client(&self.origin)?, client(&self.internal_origin)?))
    }

    fn onboarding_view(&self, connected: bool) -> Option<JsonValue> {
        let overlay = self.overlay.as_ref()?;
        let enrolled = !overlay.addresses.is_empty();
        let ready = enrolled && (!overlay.isolated || connected);
        Some(json!({"origin":self.origin,"isolated":overlay.isolated,
            "reconnect":overlay.isolated && enrolled && !connected,
            "phase": if ready {"ready"} else {"waiting_for_network"}}))
    }
}

impl AppCore {
    fn setup_lock(&self) -> Result<tokio::sync::MutexGuard<'_, Option<Pending>>, CommandError> {
        self.onboarding
            .try_lock()
            .map_err(|_| CommandError::coded("BUSY", true))
    }

    fn can_replace_setup(&self, rt: &Runtime) -> bool {
        let Some(overlay) = rt.instance.as_ref().and_then(|r| r.overlay.as_ref()) else {
            return false;
        };
        // Only before the first successful profile fetch. Once consumed, a working
        // system or private node can exist even before its addresses are adopted.
        !overlay.consumed && overlay.addresses.is_empty() && rt.session.is_none()
            && rt.overlay_node.is_none() && rt.fail_closed.is_none()
            && (overlay.rejected || self.clock.now_unix() >= overlay.expires)
    }

    fn check_setup(&self) -> Result<bool, CommandError> {
        let rt = lock(&self.runtime);
        if let Some(reason) = &rt.fail_closed {
            return Err(fail_closed_error(reason));
        }
        if rt.instance.is_some() && !self.can_replace_setup(&rt) {
            return Err(CommandError::coded("INSTANCE_ALREADY_CONFIGURED", false));
        }
        Ok(rt.instance.is_some())
    }

    pub(crate) async fn first_device_pick(
        &self,
        window: tauri::WebviewWindow,
    ) -> Result<Option<JsonValue>, CommandError> {
        let mut pending = self.setup_lock()?;
        let replacing = self.check_setup()?;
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
        let isolated = b.device.kind == "client" && isolated::executable().is_ok();
        let view = json!({
            "isolated":isolated, "fingerprint":verified.fingerprint, "instance_id":b.instance_id,
            "origin":b.origin, "portal_origin":b.portal_origin, "expires":format_timestamp(b.expires),
            "device":{"id":b.device.id,"name":b.device.name,"kind":b.device.kind}
        });
        *pending = Some(Pending { raw, isolated, replacing });
        Ok(Some(view))
    }

    pub(crate) fn first_device_cancel(&self) -> Result<(), CommandError> {
        // A resume owns setup_lock until its child has been dropped. A fresh
        // subscriber never sees a cancellation from a previous attempt.
        if self.cancel_resume.send(()).is_ok() {
            return Ok(());
        }
        // A synchronous cancel can arrive before the async resume starts.
        // Don't acknowledge a cancellation unless there was work to cancel.
        self.setup_lock()?.take().map(|_| ()).ok_or_else(|| CommandError::coded("BUSY", true))
    }

    pub(crate) fn first_device_status(&self) -> Option<JsonValue> {
        let mut rt = lock(&self.runtime);
        let connected = rt.isolated_ready();
        let mut view = rt.instance.as_ref()?.onboarding_view(connected)?;
        // isolated_ready discarded any exited helper. A live, paired node can
        // have its route before the service has answered the session check.
        if view["reconnect"] == true && rt.overlay_node.is_some() {
            view["network_joined"] = true.into();
        }
        view["can_replace"] = self.can_replace_setup(&rt).into();
        Some(view)
    }

    pub(crate) async fn first_device_confirm(
        &self,
        fingerprint: &str,
    ) -> Result<JsonValue, CommandError> {
        let mut pending = self.setup_lock()?;
        let input = pending.as_ref().ok_or_else(invalid)?;
        if self.check_setup()? != input.replacing {
            return Err(CommandError::coded("STATE_CONFLICT", false));
        }
        let raw = &input.raw;
        let verified = self.verify_bundle_input(raw, None)?;
        if fingerprint != verified.fingerprint {
            return Err(CommandError::coded("BUNDLE_INVALID", false));
        }
        let mut overlay = Overlay::from_bundle(&verified)?;
        overlay.isolated = input.isolated;
        if overlay.isolated {
            isolated::executable()?;
        } else {
            // Do not spend a single-use enrollment on an occupied system profile.
            if service::status().await?.is_some() {
                return Err(CommandError::coded("NETWORK_IN_USE", false));
            }
            #[cfg(target_os = "linux")]
            service::linux_operator().await?;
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
            .seed_instance(raw, true, None, input.replacing, Some(overlay))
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
        let paired = lock(&self.runtime).instance.as_ref()
            .and_then(|r| r.overlay.as_ref())
            .is_some_and(|o| o.isolated && !o.addresses.is_empty());
        if !paired {
            return self.continue_join().await;
        }
        // A relay can take more than two minutes to become usable. Bound the
        // whole attempt, not each phase or each GET independently.
        self.await_paired(self.continue_join(), Duration::from_secs(180)).await
    }

    async fn await_paired(
        &self,
        attempt: impl std::future::Future<Output = Result<JsonValue, CommandError>>,
        budget: Duration,
    ) -> Result<JsonValue, CommandError> {
        let mut cancel = self.cancel_resume.subscribe();
        tokio::select! {
            biased;
            _ = cancel.changed() => {
                // The child can already be ready while the HTTPS check is pending.
                let mut rt = lock(&self.runtime);
                if rt.admin_client.is_none() {
                    rt.overlay_node = None;
                }
                Err(CommandError::coded("CANCELLED", false))
            }
            result = tokio::time::timeout(budget, attempt) => result.unwrap_or_else(|_| {
                // A verified node can outlive a stalled service. The next manual
                // attempt reuses its local route without repeating enrollment.
                let joined = lock(&self.runtime).isolated_running();
                Err(CommandError::coded(if joined { "TRANSPORT_TIMEOUT" } else { "NETWORK_JOIN_FAILED" }, true))
            }),
        }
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

// Only the two setup reads can be retried here. A lost first bootstrap response
// is reconciled by profile() using the server's bootstrap_consumed response.
async fn setup_get(
    client: &reqwest::Client,
    url: &str,
    headers: &[(String, String)],
    limit: usize,
    resuming: bool,
) -> Result<RawResponse, CommandError> {
    // A route can precede a working relay. Only a cancellable, paired
    // session can wait through timeouts. Waiting doesn't spend the single
    // retry for a connection that drops just as the route comes up.
    let mut quick_retry = true;
    loop {
        let result = tokio::time::timeout(
            crate::http::HTTP_CONNECT_TIMEOUT,
            send_raw(client, Method::GET, url, headers, None, limit),
        )
        .await
        .unwrap_or_else(|_| Err(CommandError::coded("TRANSPORT_TIMEOUT", true)));
        match result {
            Err(e) if resuming && e.retryable && e.code == "TRANSPORT_TIMEOUT" => {}
            Err(e) if quick_retry && e.retryable
                && matches!(e.code.as_str(), "TRANSPORT_TIMEOUT" | "TRANSPORT_LOST") => {
                quick_retry = false;
            }
            Ok(r) if quick_retry && matches!(r.status, 502..=504) && r.retry_after.is_none() => {
                quick_retry = false;
            }
            Ok(r) if matches!(r.status, 429 | 500..=599) => {
                return Err(CommandError::coded("UNAVAILABLE", true));
            }
            other => return other,
        }
        tokio::time::sleep(Duration::from_millis(350)).await;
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
        let mut response = setup_get(&client, &url, &headers, 65536, false).await?;
        // The server may have committed the consume just before the connection was lost.
        let replay = first
            && response.status == 409
            && parse_problem(&response).is_some_and(|p| p.code == "bootstrap_consumed");
        if replay {
            headers.pop();
            response = setup_get(&client, &url, &headers, 65536, false).await?;
        }
        if response.status != 200 {
            return Err(self.profile_error(first, &response));
        }
        let raw = Zeroizing::new(response.body);
        let doc = serde_json::from_slice(&raw).map_err(|_| invalid())?;
        let key = (first && !replay)
            .then(|| self.secret(MEMBERSHIP))
            .transpose()?;
        record.check_profile(&doc, key.as_ref().map(|v| v.as_str()))
    }

    fn profile_error(&self, first: bool, response: &RawResponse) -> CommandError {
        if first && (response.status == 404 || (response.status == 403
            && parse_problem(response).is_some_and(|p| p.code == "bootstrap_invalid")))
        {
            if let Some(overlay) = lock(&self.runtime).instance.as_mut()
                .and_then(|r| r.overlay.as_mut())
            {
                overlay.rejected = true;
            }
            return CommandError::coded("SETUP_BUNDLE_REJECTED", false);
        }
        CommandError::coded("NETWORK_JOIN_FAILED", true)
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
        let mut record = lock(&self.runtime).instance.clone().ok_or_else(invalid)?;
        let overlay = record.overlay.as_ref().ok_or_else(invalid)?;
        let private = overlay.isolated;
        let enrolled = !overlay.addresses.is_empty();
        let waiting = record.onboarding_view(false).ok_or_else(invalid)?;
        let mut local = if private {
            let mut rt = lock(&self.runtime);
            if rt.isolated_ready() && enrolled {
                return record.onboarding_view(true).ok_or_else(invalid);
            }
            rt.overlay_node.as_ref().map(|n| n.addresses.clone())
        } else {
            if enrolled {
                return Ok(waiting);
            }
            service::status().await?
        };
        if !overlay.consumed && local.is_some() {
            return Err(CommandError::coded("NETWORK_IN_USE", false));
        }
        let expires = overlay.expires;
        let consumed = overlay.consumed;
        let mut assigned = if enrolled {
            Some(overlay.addresses.clone())
        } else {
            self.profile(&record, !overlay.consumed).await?
        };
        if !overlay.consumed {
            self.store_overlay(&mut record, vec![])?;
        }
        if local.is_none() && (private || assigned.is_none()) {
            // The helper writes its node identity before reporting success. A restart
            // may happen after we erased the one-use key but before the portal
            // assigned the final addresses. An empty key resumes local state only.
            let key = if assigned.is_some() {
                Zeroizing::new(String::new())
            } else if private && consumed {
                let saved = self.vault.get(MEMBERSHIP)
                    .map_err(|_| CommandError::vault_unavailable())?;
                match saved {
                    Some(k) if self.clock.now_unix() < expires => k,
                    _ => Zeroizing::new(String::new()),
                }
            } else {
                if self.clock.now_unix() >= expires {
                    return Err(invalid());
                }
                self.secret(MEMBERSHIP)?
            };
            if private {
                let node = Node::start(&self.config.app_data_dir, &record, &key).await?;
                local = Some(node.addresses.clone());
                lock(&self.runtime).overlay_node = Some(node);
            } else {
                let hostname = record.device.id.replace('_', "-");
                service::join(
                    record.headscale_url.as_deref().ok_or_else(invalid)?,
                    &hostname,
                    &key,
                )
                .await?;
                local = service::status().await?;
            }
            if !key.is_empty() {
                self.vault
                    .delete(MEMBERSHIP)
                    .map_err(|_| CommandError::vault_unavailable())?;
            }
            // The control plane adopts a new Headscale node asynchronously.
            for attempt in 0..4 {
                if assigned.is_some() {
                    break;
                }
                if attempt != 0 {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                assigned = self.profile(&record, false).await?;
            }
        }
        let Some(ips) = assigned else {
            return Ok(waiting);
        };
        let Some(local) = local else {
            return Ok(waiting);
        };
        if local.len() != ips.len() || !ips.iter().all(|a| local.contains(a)) {
            if private {
                lock(&self.runtime).overlay_node = None;
            }
            return Err(CommandError::coded("NETWORK_IN_USE", false));
        }
        let proxy = lock(&self.runtime)
            .overlay_node
            .as_ref()
            .map(|n| n.proxy.clone());
        let (admin, internal) = record.build_clients(&self.config, proxy)?;
        let url = format!("{}/api/v1/session", record.origin);
        let response = setup_get(&admin, &url, &[], 16384, private && enrolled).await?;
        if response.status != 200
            || !serde_json::from_slice::<JsonValue>(&response.body)
                .is_ok_and(|s| s["authenticated"].is_boolean())
        {
            return Err(CommandError::coded("NETWORK_SERVICE_RESPONSE_INVALID", false));
        }
        let _ = self.vault.delete(MEMBERSHIP);
        if !enrolled {
            self.store_overlay(&mut record, ips)?;
        }
        let mut rt = lock(&self.runtime);
        if private && !rt.isolated_running() {
            return Err(isolated::unavailable());
        }
        rt.admin_client = Some(admin);
        rt.internal_client = Some(internal);
        record.onboarding_view(true).ok_or_else(invalid)
    }
}

#[tokio::test]
async fn paired_wait_bounds_stalled_reads_and_allows_another_attempt() {
    let dir = tempfile::tempdir().unwrap();
    let harness = TestHarness::new(dir.path(), 1_700_000_000, [7; 32], "unused", false, None);
    let core = &harness.core;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/session", listener.local_addr().unwrap());
    let client = build_http_client(&url, &[]).unwrap();
    // The TCP listener never replies. The outer budget expires before a GET timeout.
    let err = core.await_paired(async {
        setup_get(&client, &url, &[], 128, true).await?;
        Ok(json!(true))
    }, Duration::from_millis(100)).await.unwrap_err();
    assert!(err.retryable);
    let pending = core.await_paired(std::future::pending(), Duration::from_secs(1));
    let cancel = async { tokio::task::yield_now().await; core.first_device_cancel().unwrap(); };
    assert_eq!(tokio::join!(pending, cancel).0.unwrap_err().code, "CANCELLED");
    assert!(core.await_paired(async { Ok(json!(true)) }, Duration::from_secs(1)).await.is_ok());
}

#[tokio::test]
async fn paired_session_waits_for_relay_after_consecutive_timeouts_and_a_drop() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/session", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let mut stalled = Vec::new();
        for _ in 0..2 {
            stalled.push(listener.accept().await.unwrap().0);
        }
        // A newly reachable relay can still close the first connection.
        drop(listener.accept().await.unwrap().0);
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut lines = BufReader::new(&mut stream).lines();
        while !lines.next_line().await.unwrap().unwrap().is_empty() {}
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await.unwrap();
    });
    let client = reqwest::Client::builder().no_proxy()
        .timeout(Duration::from_millis(200)).build().unwrap();
    let read = setup_get(&client, &url, &[], 128, true);
    assert_eq!(tokio::time::timeout(Duration::from_secs(5), read).await.unwrap().unwrap().status, 200);
    server.await.unwrap();
}

#[tokio::test]
async fn setup_read_reconnects_after_a_drop_but_respects_rejection_and_backoff() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/session", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        for reply in [None, Some("200 OK"), Some("403 Forbidden"), Some("503 Busy\r\nRetry-After: 60")] {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut lines = BufReader::new(&mut socket).lines();
            assert_eq!(lines.next_line().await.unwrap().unwrap(), "GET /session HTTP/1.1");
            while !lines.next_line().await.unwrap().unwrap().is_empty() {}
            if let Some(status) = reply {
                let raw = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                socket.write_all(raw.as_bytes()).await.unwrap();
            }
        }
    });
    let client = build_http_client(&url, &[]).unwrap();
    assert_eq!(setup_get(&client, &url, &[], 128, false).await.unwrap().status, 200);
    assert_eq!(setup_get(&client, &url, &[], 128, true).await.unwrap().status, 403);
    assert_eq!(setup_get(&client, &url, &[], 128, true).await.unwrap_err().code, "UNAVAILABLE");
    server.await.unwrap();
}

// From the control-plane Headscale test harness, with a synthetic preauth key.
// Exercise the real issuer's signed bytes without touching a Tailscale account.
#[tokio::test]
async fn replace_rejected_first_setup_only_before_network_join() {
    let f: JsonValue =
        serde_json::from_str(include_str!("../../tests/fixtures/desktop-join.json")).unwrap();
    let now = parse_server_timestamp(&f["bundle"]["issued_at"]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let h = TestHarness::new(dir.path(), now, [7; 32], "unused", false, None);
    let core = &h.core;
    let raw = f["bundle"].to_string();
    let verified = core.verify_bundle_input(&raw, None).unwrap();
    let overlay = Overlay::from_bundle(&verified).unwrap();
    let expires = overlay.expires;
    core.seed_instance(&raw, true, None, false, Some(overlay)).await.unwrap();

    let mut response = RawResponse {
        status: 503, body: vec![], content_type: String::new(), set_cookies: vec![],
        idempotent_replayed: false, retry_after: None, location: None,
    };
    assert!(core.profile_error(true, &response).retryable);
    assert!(core.check_setup().is_err());
    response.status = 403;
    response.body = br#"{"code":"bootstrap_invalid"}"#.to_vec();
    assert!(!core.profile_error(true, &response).retryable);
    assert!(core.check_setup().unwrap());
    assert_eq!(core.first_device_status().unwrap()["can_replace"], true);

    // Expired unconsumed imports can be recovered after a restart as well.
    let restart = TestHarness::new(dir.path(), expires, [7; 32], "unused", false, None);
    assert!(restart.core.check_setup().unwrap());
    let mut record = lock(&core.runtime).instance.clone().unwrap();
    core.store_overlay(&mut record, vec![]).unwrap();
    h.clock.advance(expires - now + 1);
    assert!(core.check_setup().is_err());
    assert_eq!(core.first_device_status().unwrap()["can_replace"], false);
}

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

#[tokio::test]
async fn enrolled_target_offers_pairing_only_for_its_own_session() {
    let vectors: JsonValue = serde_json::from_str(include_str!(
        "../../../../../contracts/protocol/vectors/bootstrap.json"
    )).unwrap();
    let fixture = vectors["vectors"].as_array().unwrap().iter()
        .find(|v| v["bundle"]["device"]["kind"] == "target").unwrap();
    let raw = fixture["canonical_signed_bundle"].as_str().unwrap();
    let now = parse_server_timestamp(&fixture["bundle"]["issued_at"]).unwrap() + 1;
    let dir = tempfile::tempdir().unwrap();
    let h = TestHarness::new(dir.path(), now, [7; 32], "unused", false, None);
    let core = &h.core;
    let verified = core.verify_bundle_input(raw, None).unwrap();
    let overlay = Overlay::from_bundle(&verified).unwrap();
    core.seed_instance(raw, true, None, false, Some(overlay)).await.unwrap();
    let mut record = lock(&core.runtime).instance.clone().unwrap();
    let signed_in = |device: JsonValue| {
        lock(&core.runtime).session = Some(SessionState {
            device: Some(device), auth_method: "password".into(),
            fresh_until: Some(now + 60), expires_at: Some(now + 600),
            cookie: Default::default(), csrf: None, totp_required: None,
        });
    };
    signed_in(json!(record.device));
    assert_eq!(core.device_key_needed().await.unwrap(), None);
    lock(&core.runtime).clear_session();
    core.store_overlay(&mut record, vec!["100.64.0.42".parse().unwrap()]).unwrap();
    assert_eq!(core.device_key_login().await.unwrap_err().code, "DEVICE_KEY_MISSING");
    signed_in(json!(record.device));
    assert_eq!(core.device_key_needed().await.unwrap(), Some(Pairing::First));
    signed_in(json!({"id": record.device.id, "kind": "client"}));
    assert_eq!(core.device_key_needed().await.unwrap(), None);
    signed_in(json!({"id": "dev_other", "kind": "target"}));
    assert_eq!(core.device_key_needed().await.unwrap(), None);
}
