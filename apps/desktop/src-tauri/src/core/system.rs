//! Honest system status, verified refresh, and updater-disabled responses.
//! Zero fake success: network-service integration and an in-app updater are not
//! shipped in this build (`createUpdaterArtifacts: false`).

use serde::Serialize;
use serde_json::json;

use super::{fail_closed_error, lock, AppCore};
use crate::error::CommandError;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NetworkStatusView {
    pub configured: bool,
    pub instance_id: Option<String>,
    pub profile_phase: &'static str,
    pub egress_available: bool,
    pub overlay_addresses: Vec<String>,
    pub headscale_url: Option<String>,
    pub network_service_installed: bool,
    pub source: &'static str,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NetworkRefreshView {
    pub refreshed: bool,
    pub inventory_revision: Option<u64>,
    pub inventory_sequence: Option<u64>,
    pub network_service_installed: bool,
    pub status: NetworkStatusView,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UpdaterCheckView {
    pub supported: bool,
    pub current_version: String,
    pub channel: &'static str,
    pub update_available: bool,
    pub reason: &'static str,
}

impl AppCore {
    /// Return real instance metadata and honest network-service availability.
    pub fn network_status(&self) -> NetworkStatusView {
        let rt = lock(&self.runtime);
        let profile_phase = if rt.fail_closed.is_some() {
            "fail_closed"
        } else if rt.instance.is_none() {
            "unconfigured"
        } else {
            "trust_seeded_only"
        };
        NetworkStatusView {
            configured: rt.instance.is_some(),
            instance_id: rt.instance.as_ref().map(|i| i.instance_id.clone()),
            profile_phase,
            egress_available: false,
            overlay_addresses: Vec::new(),
            headscale_url: rt.instance.as_ref().and_then(|i| i.headscale_url.clone()),
            network_service_installed: false,
            source: "instance_metadata",
        }
    }

    /// Trigger a real verified inventory refresh against the configured origin,
    /// or fail closed with `NOT_CONFIGURED` / `TRUST_FAIL_CLOSED` / `SESSION_INVALID`.
    pub async fn network_refresh(&self) -> Result<NetworkRefreshView, CommandError> {
        {
            let rt = lock(&self.runtime);
            if let Some(fc) = &rt.fail_closed {
                return Err(fail_closed_error(fc));
            }
            if rt.instance.is_none() {
                return Err(CommandError::not_configured());
            }
            if rt.session.is_none() {
                return Err(CommandError::coded("SESSION_INVALID", false).with_details(json!({
                    "reason": "session_required_for_verified_refresh",
                })));
            }
        }
        let inv = self.inventory_fetch_verified().await?;
        Ok(NetworkRefreshView {
            refreshed: true,
            inventory_revision: Some(inv.revision),
            inventory_sequence: Some(inv.sequence),
            network_service_installed: false,
            status: self.network_status(),
        })
    }

    /// Honest disabled-in-build updater response matching `createUpdaterArtifacts: false`.
    pub fn updater_check(&self) -> UpdaterCheckView {
        UpdaterCheckView {
            supported: false,
            current_version: env!("CARGO_PKG_VERSION").to_string(),
            channel: "manual",
            update_available: false,
            reason: "updater_disabled_in_build",
        }
    }
}
