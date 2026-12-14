//! HTTP hardening: environment proxies are ignored, redirects are never followed.
//! Kept in its own integration-test binary because it mutates process environment variables.

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use ownmesh_desktop_lib::core::TestHarness;

#[tokio::test]
async fn environment_proxies_are_ignored_and_redirects_are_not_followed() {
    for key in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
        std::env::set_var(key, "http://127.0.0.1:1");
    }
    for key in ["NO_PROXY", "no_proxy"] {
        std::env::set_var(key, "");
    }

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
    let mode: Arc<Mutex<&'static str>> = Arc::new(Mutex::new("ok"));
    let redirect_target: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let served = portal_bundle.clone();
    let m = mode.clone();
    let target = redirect_target.clone();
    let portal = TestServer::start(move |_req| match *m.lock().unwrap() {
        "ok" => TestResponse {
            status: 200,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: served.lock().unwrap().as_bytes().to_vec(),
        },
        "redirect" => TestResponse {
            status: 302,
            headers: vec![("Location".into(), target.lock().unwrap().clone())],
            body: Vec::new(),
        },
        _ => TestResponse::empty(500),
    })
    .await;
    let portal_origin = portal.origin.clone();
    let admin = TestServer::start(|_| TestResponse::empty(404)).await;
    let internal = TestServer::start(|_| TestResponse::empty(404)).await;
    let bundle = build_bundle(
        &admin.origin,
        &portal_origin,
        &internal.origin,
        DEVICE_ID,
        DEVICE_NAME,
        "target",
    );
    *portal_bundle.lock().unwrap() = bundle.clone();
    let locator = locator_for(&bundle);

    let fetched = harness.core.bootstrap_lookup(&locator).await.unwrap();
    assert!(fetched.fetched);
    assert_eq!(portal.request_count(), 1, "proxy env vars must be ignored");
    assert_eq!(portal.last_request().unwrap().header("host"), Some(portal_origin.split("://").nth(1).unwrap()));

    // Redirect responses are not followed and never reach the Location target.
    let catch = TestServer::start(|_| TestResponse::json(200, serde_json::json!({"leaked": true}))).await;
    *redirect_target.lock().unwrap() = format!("{}/api/v1/bootstrap/0123456789abcdef0123456789abcdef", catch.origin);
    *mode.lock().unwrap() = "redirect";
    let err = harness.core.bootstrap_lookup(&locator).await.unwrap_err();
    assert_eq!(err.code, "BUNDLE_FETCH_FAILED");
    assert_eq!(catch.request_count(), 0, "redirects must never be followed");
}
