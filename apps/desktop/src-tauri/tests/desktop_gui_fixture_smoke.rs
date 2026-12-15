//! Offline verification of the real AppCore + fake HTTP fixture shared with the Linux
//! Tauri GUI E2E. Runs on Windows CLI without a display, WebView, Go peer or network.

mod common;
#[path = "common/desktop_gui_fixture.rs"]
mod gui_fixture;

use crate::common::*;
use gui_fixture::*;
use ownmesh_trust::encoding::parse_timestamp;

#[tokio::test]
async fn gui_fixture_login_and_inventory_fetch_verified_are_ui_usable() {
    let dir = tempfile::tempdir().unwrap();
    let boot = boot_gui_fixture(
        dir.path().to_path_buf(),
        OFFLINE_HOST_FINGERPRINT,
        None,
    )
    .await
    .expect("GUI fixture setup must authenticate");
    let _keep_servers_alive = (&boot.portal, &boot.internal);
    let core = &boot.harness.core;
    let now = boot.sim.now;

    // Production session view must be authenticated with the real GET /session metadata,
    // while never exposing Rust-owned cookie/CSRF/session id to the WebView.
    let state = core.session_state();
    assert!(state.configured && state.fail_closed.is_none());
    assert!(state.session.authenticated);
    assert!(state.session.fresh);
    assert_eq!(state.session.totp_required, Some(true));
    assert_eq!(
        state.session.fresh_until.as_deref(),
        Some(ownmesh_trust::encoding::format_timestamp(now + 300).as_str())
    );
    assert_eq!(
        state.session.session.as_ref().map(|s| s.expires_at.as_str()),
        Some(ownmesh_trust::encoding::format_timestamp(now + 28800).as_str())
    );
    let session_json = serde_json::to_string(&state).unwrap();
    assert!(!session_json.contains(CSRF_TOKEN));
    assert!(!session_json.contains(SESSION_COOKIE));
    assert!(!session_json.contains(FAKE_SESSION_ID));

    // Fetch through the production AppCore and verify every client-side usability gate
    // used by Devices.tsx: verified/expiry/revocation/certificate/grant.
    let view = core
        .inventory_fetch_verified()
        .await
        .expect("production inventory_fetch_verified must succeed on the GUI fixture");
    assert!(view.verified);
    assert_eq!(view.subject_device_id, DEVICE_ID);
    assert!(view.revoked_targets.is_empty());
    let expires = parse_timestamp(&view.expires).unwrap();
    assert!(expires > now, "inventory must not be expired at the fixture clock");
    let target = view
        .targets
        .iter()
        .find(|t| t.target_id == TARGET_ID)
        .expect("fixture target must be present in verified inventory");
    assert_eq!(target.name, TARGET_NAME);
    assert_eq!(
        target.grant.remote, "view",
        "remote page requires a view/control grant"
    );
    assert!(!target.revoked);
    assert!(
        target.certificate_valid_now,
        "Rust must consider the target certificate valid at the fixture clock"
    );
    let not_after = parse_timestamp(&target.certificate.not_after).unwrap();
    assert!(
        not_after > now,
        "target certificate must not be expired at the fixture clock"
    );
    assert_eq!(target.certificate.ssh_host_fingerprint, OFFLINE_HOST_FINGERPRINT);
    assert_eq!(target.ssh_host_fingerprint, OFFLINE_HOST_FINGERPRINT);
    assert_eq!(target.certificate.certificate_id.len(), 32);
    assert!(!target.addresses.is_empty());
    // 403 fresh-login flows rely on the session still being fresh for this read-only flow.
    assert!(
        ownmesh_trust::encoding::parse_timestamp(
            state.session.fresh_until.as_deref().unwrap()
        )
        .unwrap()
            > now
    );

    // A second fetch (what the WebView does on its own interval/replay) must be stable.
    let replay = core
        .inventory_fetch_verified()
        .await
        .expect("inventory fetch replay must remain valid");
    assert_eq!(replay.sequence, view.sequence);
    assert!(replay
        .targets
        .iter()
        .any(|t| t.target_id == TARGET_ID && t.certificate_valid_now && !t.revoked));

    let requests = boot.admin.requests.lock().unwrap();
    let login = requests
        .iter()
        .find(|r| r.method == "POST" && r.path == "/api/v1/session")
        .expect("login request recorded");
    assert_eq!(login.header("origin"), Some(boot.admin.origin.as_str()));
    assert!(login.header("cookie").is_none());
    let session_get = requests
        .iter()
        .find(|r| r.method == "GET" && r.path == "/api/v1/session")
        .expect("session metadata refresh recorded");
    assert_eq!(
        session_get.header("cookie"),
        Some(format!("mesh_admin_session={SESSION_COOKIE}").as_str())
    );
    let inventory_get = requests
        .iter()
        .find(|r| r.method == "GET" && r.path == "/api/v1/inventory")
        .expect("inventory fetch recorded");
    assert_eq!(
        inventory_get.header("cookie"),
        Some(format!("mesh_admin_session={SESSION_COOKIE}").as_str())
    );
}
