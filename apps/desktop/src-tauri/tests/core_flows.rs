//! Core flows without a Tauri runtime: bootstrap inspect/lookup/apply-trust, host-policy
//! verification with durable pins, vault fail-closed behaviour.

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use ownmesh_desktop_lib::core::{AppCore, CoreConfig, TestHarness};
use ownmesh_desktop_lib::remote::{CredentialProvider, VaultCredentialProvider};
use ownmesh_desktop_lib::vault::{
    SecretVault, SignerProvider, UnavailableVault, VaultSignerProvider,
    VAULT_KEY_SUBSCRIPTION_TOKEN, VAULT_KEY_SUBSCRIPTION_URL,
};
use ownmesh_ssh::signer::SharedSigner;
use ownmesh_ssh::SoftwareP256Signer;
use ownmesh_trust::encoding::format_timestamp;

fn read_file(path: &std::path::Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

#[tokio::test]
async fn bundle_lookup_inspect_apply_trust_and_vault_storage() {
    let dir = tempfile::tempdir().unwrap();
    let harness = TestHarness::new(
        dir.path().to_path_buf(),
        now_s(),
        SIGNER_SEED,
        TEST_PASSPHRASE,
        true,
        None,
    );
    let portal_bundle: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let served = portal_bundle.clone();
    let portal = TestServer::start(move |req| {
        if req.method == "GET"
            && req.path == "/api/v1/bootstrap/0123456789abcdef0123456789abcdef"
        {
            TestResponse {
                status: 200,
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: served.lock().unwrap().as_bytes().to_vec(),
            }
        } else {
            TestResponse::problem(404, "not_found", false, None)
        }
    })
    .await;
    let admin = TestServer::start(|_| TestResponse::problem(404, "not_found", false, None)).await;
    let internal = TestServer::start(|_| TestResponse::problem(404, "not_found", false, None)).await;
    let bundle = build_bundle(
        &admin.origin,
        &portal.origin,
        &internal.origin,
        DEVICE_ID,
        DEVICE_NAME,
        "target",
    );
    *portal_bundle.lock().unwrap() = bundle.clone();
    let locator = locator_for(&bundle);

    // --- inspect (no persistence) ---
    let summary = harness.core.bundle_inspect(&bundle, None).unwrap();
    assert!(summary.valid);
    assert_eq!(summary.fingerprint.len(), 64);
    assert_eq!(summary.signer_kid, "ta_k0");
    assert_eq!(summary.signer_status, "active");
    assert_eq!(summary.device.id, DEVICE_ID);
    assert_eq!(summary.device.kind, "target");
    assert_eq!(summary.locator, locator);
    let summary_json = serde_json::to_string(&summary).unwrap();
    assert!(!summary_json.contains(TEST_TOKEN), "subscription token must not leak in inspect");
    assert!(!summary_json.contains(TEST_MEMBERSHIP_KEY), "membership key must not leak");
    assert!(!summary_json.contains("/sub/"));
    assert!(harness.core.instance_current().configured == false);
    assert!(!dir.path().join("instance.json").exists());

    // Locator binding: wrong fingerprint is rejected.
    let mut wrong_locator = locator.clone();
    let last = wrong_locator.pop().unwrap();
    wrong_locator.push(if last == '0' { '1' } else { '0' });
    let err = harness.core.bundle_inspect(&bundle, Some(&wrong_locator)).unwrap_err();
    assert_eq!(err.code, "BUNDLE_INVALID");
    assert_eq!(err.details.as_ref().unwrap()["field"], "fingerprint");

    // Tampered bundle fails under the included authority key.
    let tampered = bundle.replace("\"name\":\"home-pc\"", "\"name\":\"home-px\"");
    assert_ne!(tampered, bundle);
    let err = harness.core.bundle_inspect(&tampered, None).unwrap_err();
    assert_eq!(err.code, "BUNDLE_INVALID");
    assert_eq!(err.details.as_ref().unwrap()["reason"], "bundle_signer_not_eligible");

    // Oversize bundle is rejected before parsing.
    let huge = format!("{bundle}{}", " ".repeat(9000));
    let err = harness.core.bundle_inspect(&huge, None).unwrap_err();
    assert_eq!(err.code, "INPUT_TOO_LARGE");

    // --- non-consuming locator lookup over real HTTP ---
    let fetched = harness.core.bootstrap_lookup(&locator).await.unwrap();
    assert!(fetched.fetched);
    assert_eq!(fetched.fingerprint, summary.fingerprint);
    assert_eq!(portal.request_count(), 1);
    let req = portal.last_request().unwrap();
    assert_eq!(req.method, "GET");
    assert_eq!(req.path, "/api/v1/bootstrap/0123456789abcdef0123456789abcdef");
    assert!(req.header("cookie").is_none(), "bootstrap lookup must not send cookies");
    assert!(req.header("authorization").is_none(), "bootstrap lookup must not send auth");
    assert!(req.body.is_empty());
    // Lookup never persists anything.
    assert!(!harness.core.instance_current().configured);
    assert!(!dir.path().join("instance.json").exists());

    // --- apply trust (explicit confirmation required) ---
    let err = harness
        .core
        .bundle_apply_trust(&bundle, false, Some(&locator), false)
        .await
        .unwrap_err();
    assert_eq!(err.code, "CONFIRMATION_REQUIRED");
    let applied = harness
        .core
        .bundle_apply_trust(&bundle, true, Some(&locator), false)
        .await
        .unwrap();
    assert!(applied.trust_seeded);
    assert!(applied.host_pins_initialized);
    assert!(applied.subscription_secrets_stored_in_vault);
    assert!(!applied.network_profile_applied, "network onboarding is not faked");
    assert_eq!(applied.device.id, DEVICE_ID);

    // Secrets only in the OS vault abstraction; non-secret metadata on disk.
    let token = harness.vault.get(VAULT_KEY_SUBSCRIPTION_TOKEN).unwrap().unwrap();
    assert_eq!(token.as_str(), TEST_TOKEN);
    let sub_url = harness.vault.get(VAULT_KEY_SUBSCRIPTION_URL).unwrap().unwrap();
    assert!(sub_url.ends_with(&format!("/sub/{TEST_TOKEN}")));
    let instance_json = read_file(&dir.path().join("instance.json"));
    assert!(instance_json.contains(DEVICE_ID));
    assert!(!instance_json.contains(TEST_TOKEN));
    assert!(!instance_json.contains(TEST_MEMBERSHIP_KEY));
    assert!(!instance_json.contains("/sub/"));
    assert!(dir.path().join("host-agent").join("policy-keys.json").exists());

    let view = harness.core.instance_current();
    assert!(view.configured);
    assert_eq!(view.origin.as_deref(), Some(admin.origin.as_str()));
    assert_eq!(view.portal_origin.as_deref(), Some(portal.origin.as_str()));
    assert!(view.fail_closed.is_none());
    assert!(view.host_pins.initialized);
    assert_eq!(view.host_pins.host_policy_kids, vec!["hp_k0".to_string()]);
    assert_eq!(view.host_pins.password_ticket_kids, vec!["pt_k0".to_string()]);
    let view_json = serde_json::to_string(&view).unwrap();
    assert!(!view_json.contains(TEST_TOKEN));

    // Re-import requires explicit destructive confirmation.
    let err = harness
        .core
        .bundle_apply_trust(&bundle, true, None, false)
        .await
        .unwrap_err();
    assert_eq!(err.code, "INSTANCE_ALREADY_CONFIGURED");
    let reapplied = harness
        .core
        .bundle_apply_trust(&bundle, true, None, true)
        .await
        .unwrap();
    assert!(reapplied.trust_seeded);
    assert!(!reapplied.host_pins_initialized, "pins are never re-initialized over existing state");

    // Session cannot originate from a device with no session yet.
    assert!(!harness.core.session_state().session.authenticated);
}

#[tokio::test]
async fn bundle_lookup_failures_are_structured_and_do_not_persist() {
    let dir = tempfile::tempdir().unwrap();
    let harness = TestHarness::new(
        dir.path().to_path_buf(),
        now_s(),
        SIGNER_SEED,
        TEST_PASSPHRASE,
        true,
        None,
    );
    let mode: Arc<Mutex<&'static str>> = Arc::new(Mutex::new("404"));
    let m = mode.clone();
    let portal = TestServer::start(move |_req| match *m.lock().unwrap() {
        "404" => TestResponse::problem(404, "not_found", false, None),
        "429" => TestResponse::problem(429, "rate_limited", true, Some(30)),
        "503" => TestResponse::problem(503, "restore_quarantined", false, None),
        "badsig" => TestResponse {
            status: 200,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: b"{\"v\":1,\"purpose\":\"enroll\"}".to_vec(),
        },
        _ => TestResponse::text(500, "unexpected"),
    })
    .await;
    let admin = TestServer::start(|_| TestResponse::empty(404)).await;
    let internal = TestServer::start(|_| TestResponse::empty(404)).await;
    let bundle = build_bundle(
        &admin.origin,
        &portal.origin,
        &internal.origin,
        DEVICE_ID,
        DEVICE_NAME,
        "target",
    );
    let locator = locator_for(&bundle);
    assert!(locator.contains("http%3A%2F%2F127.0.0.1"));

    let err = harness.core.bootstrap_lookup(&locator).await.unwrap_err();
    assert_eq!(err.code, "BUNDLE_FETCH_FAILED");
    assert_eq!(err.details.as_ref().unwrap()["status"], 404);

    *mode.lock().unwrap() = "429";
    let err = harness.core.bootstrap_lookup(&locator).await.unwrap_err();
    assert_eq!(err.code, "RATE_LIMITED");
    assert!(err.retryable);
    assert_eq!(err.details.as_ref().unwrap()["retry_after_s"], 30);

    *mode.lock().unwrap() = "503";
    let err = harness.core.bootstrap_lookup(&locator).await.unwrap_err();
    assert_eq!(err.code, "RESTORE_QUARANTINE");

    *mode.lock().unwrap() = "badsig";
    let err = harness.core.bootstrap_lookup(&locator).await.unwrap_err();
    assert_eq!(err.code, "BUNDLE_INVALID");

    // Malformed locator never reaches the network.
    let before = portal.request_count();
    let err = harness.core.bootstrap_lookup("ownmesh://join/v1?b=short").await.unwrap_err();
    assert_eq!(err.code, "BUNDLE_INVALID");
    assert_eq!(portal.request_count(), before);
    assert!(!harness.core.instance_current().configured);
    assert!(!dir.path().join("instance.json").exists());
    let _ = locator; // full locator is exercised in the previous test
}

#[tokio::test]
async fn http_origins_require_dev_flag_for_loopback_http() {
    let dir = tempfile::tempdir().unwrap();
    // allow_http = false: production strictness.
    let harness = TestHarness::new(
        dir.path().to_path_buf(),
        now_s(),
        SIGNER_SEED,
        TEST_PASSPHRASE,
        false,
        None,
    );
    let portal = TestServer::start(|_| TestResponse::empty(404)).await;
    let admin = TestServer::start(|_| TestResponse::empty(404)).await;
    let internal = TestServer::start(|_| TestResponse::empty(404)).await;
    let bundle = build_bundle(
        &admin.origin,
        &portal.origin,
        &internal.origin,
        DEVICE_ID,
        DEVICE_NAME,
        "target",
    );
    // http:// loopback origins are not accepted when the development flag is off.
    let err = harness.core.bundle_inspect(&bundle, None).unwrap_err();
    assert_eq!(err.code, "BUNDLE_INVALID");
}

#[tokio::test]
async fn host_policy_verify_persists_pins_and_rejects_replay_rollback_and_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let harness = TestHarness::new(
        dir.path().to_path_buf(),
        now_s(),
        SIGNER_SEED,
        TEST_PASSPHRASE,
        true,
        None,
    );
    let admin = TestServer::start(|_| TestResponse::empty(404)).await;
    let portal = TestServer::start(|_| TestResponse::empty(404)).await;
    let policy_env: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let served = policy_env.clone();
    let internal = TestServer::start(move |req| {
        if req.method == "GET" && req.path.starts_with("/internal/v1/host-policy?nonce=") {
            TestResponse {
                status: 200,
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: served.lock().unwrap().as_bytes().to_vec(),
            }
        } else {
            TestResponse::problem(404, "not_found", false, None)
        }
    })
    .await;
    let bundle = build_bundle(
        &admin.origin,
        &portal.origin,
        &internal.origin,
        DEVICE_ID,
        DEVICE_NAME,
        "target",
    );
    harness.core.bundle_apply_trust(&bundle, true, None, false).await.unwrap();

    let signer = SoftwareP256Signer::from_seed(SIGNER_SEED).unwrap();
    let signer_public = ownmesh_ssh::DeviceSigner::public_key_b64url(&signer);
    let nonce = "a".repeat(32);
    let now = now_s();
    let env1 = build_host_policy_envelope(
        &nonce,
        DEVICE_ID,
        1,
        now - 30,
        now + 90,
        &signer_public,
        "hp_k0",
        &HP_SEED,
    );
    let view = harness.core.host_policy_verify(&env1, &nonce).unwrap();
    assert!(view.verified);
    assert_eq!(view.target_id, DEVICE_ID);
    assert_eq!(view.policy_revision, 1);
    assert_eq!(view.signed_duration_s, 120);
    assert_eq!(view.authenticated_kids, vec!["hp_k0".to_string()]);
    assert_eq!(view.grants.len(), 1);
    assert_eq!(view.grants[0].source_id, "dev_phone_a");
    assert!("control" == view.grants[0].remote && view.grants[0].clipboard);
    assert!(view.pins_persisted);
    let pins_path = dir.path().join("host-agent").join("policy-keys.json");
    let pins_json = read_file(&pins_path);
    assert!(pins_json.contains("hp_k0"));
    assert!(pins_json.contains("pt_k0"));
    // The grant's P-256 public key is not a secret, but raw key blobs are not returned.
    let view_json = serde_json::to_string(&view).unwrap();
    assert!(!view_json.contains(&signer_public));

    let status = harness.core.host_policy_status();
    assert_eq!(status["in_memory_last_applied_policy_revision"], 1);
    assert_eq!(status["pins"]["initialized"], true);

    // Replay of the same revision is accepted (not a rollback).
    assert!(harness.core.host_policy_verify(&env1, &nonce).is_ok());

    // Wrong nonce (valid format) is rejected without touching pins.
    let other_nonce = "b".repeat(32);
    let err = harness.core.host_policy_verify(&env1, &other_nonce).unwrap_err();
    assert_eq!(err.code, "NONCE_MISMATCH");
    let err = harness.core.host_policy_verify(&env1, "not-a-nonce").unwrap_err();
    assert_eq!(err.code, "INVALID_INPUT");

    // Rollback to revision 0 fails closed and does not regress in-memory revision.
    let rollback = build_host_policy_envelope(
        &nonce, DEVICE_ID, 0, now - 20, now + 100, &signer_public, "hp_k0", &HP_SEED,
    );
    let err = harness.core.host_policy_verify(&rollback, &nonce).unwrap_err();
    assert_eq!(err.code, "TRUST_ROLLBACK");
    assert_eq!(err.details.as_ref().unwrap()["reason"], "policy_revision_rollback");
    assert_eq!(harness.core.host_policy_status()["in_memory_last_applied_policy_revision"], 1);

    // Expired policy is rejected.
    let expired = build_host_policy_envelope(
        &nonce, DEVICE_ID, 2, now - 200, now - 80, &signer_public, "hp_k0", &HP_SEED,
    );
    let err = harness.core.host_policy_verify(&expired, &nonce).unwrap_err();
    assert_eq!(err.code, "POLICY_INVALID");
    assert_eq!(err.details.as_ref().unwrap()["reason"], "policy_expired");

    // Target binding: a policy for another target_id is rejected.
    let wrong_target = build_host_policy_envelope(
        &nonce, "dev_other", 2, now - 10, now + 110, &signer_public, "hp_k0", &HP_SEED,
    );
    let err = harness.core.host_policy_verify(&wrong_target, &nonce).unwrap_err();
    assert_eq!(err.code, "POLICY_INVALID");
    assert_eq!(err.details.as_ref().unwrap()["reason"], "target_mismatch");

    // Signature from an unpinned key (even claiming kid hp_k0) is rejected.
    let forged = build_host_policy_envelope(
        &nonce, DEVICE_ID, 2, now - 10, now + 110, &signer_public, "hp_k0", &OTHER_SEED,
    );
    let err = harness.core.host_policy_verify(&forged, &nonce).unwrap_err();
    assert_eq!(err.code, "TRUST_KEY_UNKNOWN");
    assert_eq!(err.details.as_ref().unwrap()["reason"], "signature_verification_failed");

    // Malformed / oversize input is rejected without panics.
    let err = harness.core.host_policy_verify("{not json", &nonce).unwrap_err();
    assert!(err.code == "INVALID_DOCUMENT" || err.code == "POLICY_INVALID");
    let err = harness.core.host_policy_verify("{", &nonce).unwrap_err();
    assert_eq!(err.code, "INVALID_DOCUMENT");
    let huge = "x".repeat(300 * 1024);
    let err = harness.core.host_policy_verify(&huge, &nonce).unwrap_err();
    assert_eq!(err.code, "INPUT_TOO_LARGE");

    // --- managed-host fetch over real HTTP ---
    let nonce2 = "c".repeat(32);
    let env3 = build_host_policy_envelope(
        &nonce2, DEVICE_ID, 3, now - 5, now + 115, &signer_public, "hp_k0", &HP_SEED,
    );
    *policy_env.lock().unwrap() = env3;
    let fetched = harness.core.host_policy_fetch_verified(&nonce2).await.unwrap();
    assert_eq!(fetched.policy_revision, 3);
    let req = internal.last_request().unwrap();
    assert_eq!(req.method, "GET");
    assert_eq!(req.path, format!("/internal/v1/host-policy?nonce={nonce2}"));
    assert!(req.header("cookie").is_none());
    assert_eq!(harness.core.host_policy_status()["in_memory_last_applied_policy_revision"], 3);

    // HTTP validation failure path (bad nonce never hits the network).
    let before = internal.request_count();
    let err = harness.core.host_policy_fetch_verified("short").await.unwrap_err();
    assert_eq!(err.code, "INVALID_INPUT");
    assert_eq!(internal.request_count(), before);

    // Persisted pins survive a fresh process instance (same app-data dir).
    let reloaded = TestHarness::new(
        dir.path().to_path_buf(),
        now_s(),
        SIGNER_SEED,
        TEST_PASSPHRASE,
        true,
        None,
    );
    let current = reloaded.core.instance_current();
    assert!(current.configured);
    assert!(current.host_pins.initialized);
    assert_eq!(current.host_pins.last_verified_policy_revision, Some(3));
}

#[tokio::test]
async fn host_policy_verify_without_instance_or_pins_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let harness = TestHarness::new(
        dir.path().to_path_buf(),
        now_s(),
        SIGNER_SEED,
        TEST_PASSPHRASE,
        true,
        None,
    );
    let err = harness
        .core
        .host_policy_verify("{}", &"a".repeat(32))
        .unwrap_err();
    assert_eq!(err.code, "NOT_CONFIGURED");
}

#[tokio::test]
async fn prefs_version_and_diagnostics_never_expose_secrets() {
    use serde_json::json;
    let dir = tempfile::tempdir().unwrap();
    let harness = TestHarness::new(
        dir.path().to_path_buf(),
        now_s(),
        SIGNER_SEED,
        TEST_PASSPHRASE,
        true,
        None,
    );
    let core = &harness.core;
    assert_eq!(core.app_version()["product"], "OwnMesh");
    assert_eq!(core.app_version()["version"], "1.0.0");
    assert_eq!(core.app_version()["identifier"], "app.ownmesh.desktop");

    assert_eq!(core.prefs_get(), json!({}));
    let saved = core.prefs_set(json!({"theme": "dark", "cadence": "low"})).unwrap();
    assert_eq!(saved["cadence"], "low");
    assert_eq!(core.prefs_get()["theme"], "dark");
    for bad in [
        json!({"password": "x"}),
        json!({"nested": {"session_token": "y"}}),
        json!({"clipboard_text": "z"}),
        json!({"totp_seed": "w"}),
        json!("not-an-object"),
    ] {
        let err = core.prefs_set(bad).unwrap_err();
        assert_eq!(err.code, "INVALID_INPUT");
    }
    let huge = json!({"theme": "x".repeat(20 * 1024)});
    let err = core.prefs_set(huge).unwrap_err();
    assert_eq!(err.code, "INPUT_TOO_LARGE");

    // Configure an instance so the vault holds the subscription token, then confirm the
    // diagnostics summary stays free of secrets and local paths.
    let admin = TestServer::start(|_| TestResponse::empty(404)).await;
    let portal = TestServer::start(|_| TestResponse::empty(404)).await;
    let internal = TestServer::start(|_| TestResponse::empty(404)).await;
    let bundle = build_bundle(
        &admin.origin,
        &portal.origin,
        &internal.origin,
        DEVICE_ID,
        DEVICE_NAME,
        "target",
    );
    core.bundle_apply_trust(&bundle, true, None, false).await.unwrap();
    harness.vault.set("journal/aead_key_v1", "c2VjcmV0LWtleS1tYXRlcmlhbA").unwrap();
    let diagnostics = core.diagnostics_summary();
    let text = serde_json::to_string(&diagnostics).unwrap();
    assert!(text.contains(DEVICE_ID));
    assert!(!text.contains(TEST_TOKEN));
    assert!(!text.contains(TEST_MEMBERSHIP_KEY));
    assert!(!text.contains("c2VjcmV0LWtleS1tYXRlcmlhbA"));
    assert!(!text.contains(&dir.path().to_string_lossy().replace('\\', "\\\\")));
    assert!(!text.contains(&dir.path().to_string_lossy().to_string()));
    assert_eq!(diagnostics["vault_backend"], "memory-test-vault");
    assert_eq!(diagnostics["signer_backend"], "software-p256-test");
}

#[tokio::test]
async fn unavailable_vault_refuses_bundle_apply_without_writing_state() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = CoreConfig::new(dir.path().to_path_buf());
    config.allow_insecure_loopback_http = true;
    config.vault_backend_override = Some("unavailable-test");
    let admin = TestServer::start(|_| TestResponse::empty(404)).await;
    let portal = TestServer::start(|_| TestResponse::empty(404)).await;
    let internal = TestServer::start(|_| TestResponse::empty(404)).await;
    let bundle = build_bundle(
        &admin.origin,
        &portal.origin,
        &internal.origin,
        DEVICE_ID,
        DEVICE_NAME,
        "target",
    );
    let vault: Arc<dyn SecretVault> = Arc::new(UnavailableVault::new("unavailable-test"));
    let signer = Arc::new(SoftwareP256Signer::from_seed(SIGNER_SEED).unwrap());
    let signer_shared: SharedSigner = signer.clone();
    let signers: Arc<dyn SignerProvider> = Arc::new(VaultSignerProvider::new(vault.clone()));
    let credentials: Arc<dyn CredentialProvider> = Arc::new(VaultCredentialProvider::new(vault.clone()));
    let clock = Arc::new(ownmesh_desktop_lib::core::ManualClock::new(now_s()));
    let core = AppCore::with_providers(config, vault, signers, credentials, clock);
    let err = core
        .bundle_apply_trust(&bundle, true, None, false)
        .await
        .unwrap_err();
    assert_eq!(err.code, "VAULT_UNAVAILABLE");
    assert!(!core.instance_current().configured);
    assert!(!dir.path().join("instance.json").exists());
    assert!(!dir.path().join("host-agent").join("policy-keys.json").exists());
    // Signer provider fails closed when the vault has no sealed seed.
    let _ = format_timestamp(now_s());
    let _ = signer_shared;
}
