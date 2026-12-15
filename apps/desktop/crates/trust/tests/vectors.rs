//! Golden-vector conformance tests against `contracts/protocol/vectors/*.json`.
//! The vectors are owned by the M0 contracts agent and must never be modified here.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use ownmesh_trust::bootstrap::{
    fingerprint_display, parse_locator, verify_bundle, verify_bundle_for_locator, BundleOptions,
};
use ownmesh_trust::crypto::{
    ed25519_public_key_b64, sha256_hex, sign_prefixed_b64, DESKTOP_PASSWORD_PREFIX,
    HOST_POLICY_PREFIX, INVENTORY_PREFIX, TARGET_CERTIFICATE_PREFIX,
};
use ownmesh_trust::desktop_password::{
    verify_password_ticket_value, TicketContext, TicketReplayGuard,
};
use ownmesh_trust::encoding::{parse_timestamp, validate_kid};
use ownmesh_trust::envelope::Envelope;
use ownmesh_trust::error::{ErrorCode, TrustError};
use ownmesh_trust::host_policy::{
    verify_host_policy_value, HostPolicyContext, HOST_POLICY_TTL_MAX_S,
};
use ownmesh_trust::inventory::{
    content_digest_input, verify_inventory, verify_inventory_for_subject, AcceptedCertificate,
    TrustState, TrustedKey,
};
use ownmesh_trust::json::{parse_json, to_canonical_string, Value};
use ownmesh_trust::keys::{
    parse_authority_key_list, parse_key_list, AuthorityStatus, KeyBinding, PURPOSE_HOST_POLICY,
    PURPOSE_PASSWORD_TICKET, PURPOSE_TARGET_AUTHORITY,
};
use ownmesh_trust::lease::{LeaseCallbacks, LeasePhase, LeaseTracker, ManualClock};
use ownmesh_trust::pin_state::{PinSet, PinState};
use ownmesh_trust::target_cert::{verify_standalone, TargetCertificate};

fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../contracts/protocol/vectors")
}

fn load_vector_file(name: &str) -> Value {
    let path = vectors_dir().join(name);
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read vector file {}: {e}", path.display()));
    parse_json(&text).unwrap_or_else(|e| panic!("vector file {name} is not strict JSON: {e}"))
}

fn vs<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or_else(|| panic!("missing string field {key}"))
}
fn vi(v: &Value, key: &str) -> i64 {
    match v.get(key) {
        Some(Value::Int(i)) => *i,
        _ => panic!("missing int field {key}"),
    }
}
fn varr<'a>(v: &'a Value, key: &str) -> &'a Vec<Value> {
    match v.get(key) {
        Some(Value::Array(a)) => a,
        _ => panic!("missing array field {key}"),
    }
}
fn vobj<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get(key).unwrap_or_else(|| panic!("missing object field {key}"))
}
fn str_list(v: &Value, key: &str) -> Vec<String> {
    varr(v, key)
        .iter()
        .map(|x| x.as_str().expect("string").to_string())
        .collect()
}
fn value_str_list(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a
            .iter()
            .map(|x| x.as_str().expect("array of strings").to_string())
            .collect(),
        _ => panic!("expected array of strings"),
    }
}
fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

fn test_key_seeds() -> BTreeMap<String, [u8; 32]> {
    let file = load_vector_file("test-keys.json");
    let mut out = BTreeMap::new();
    for k in varr(&file, "keys") {
        let kid = vs(k, "kid").to_string();
        let hex = vs(k, "seed_hex");
        let bytes = hex_decode(hex);
        assert_eq!(bytes.len(), 32, "seed length for {kid}");
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        // Sanity: vector public key matches the seed.
        assert_eq!(ed25519_public_key_b64(&seed), vs(k, "public_key"));
        out.insert(kid, seed);
    }
    out
}

fn hex_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    assert!(b.len() % 2 == 0);
    (0..b.len() / 2)
        .map(|i| {
            let hi = (b[2 * i] as char).to_digit(16).unwrap() as u8;
            let lo = (b[2 * i + 1] as char).to_digit(16).unwrap() as u8;
            (hi << 4) | lo
        })
        .collect()
}

fn signed_envelope(
    payload: &Value,
    signers: &[&str],
    seeds: &BTreeMap<String, [u8; 32]>,
    prefix: &str,
) -> Value {
    let canonical = to_canonical_string(payload);
    let mut sigs: Vec<Value> = signers
        .iter()
        .map(|kid| {
            let seed = seeds.get(*kid).unwrap_or_else(|| panic!("no test seed {kid}"));
            Value::object([
                ("kid", Value::str(*kid)),
                ("signature", Value::str(sign_prefixed_b64(seed, prefix, &canonical))),
            ])
        })
        .collect();
    sigs.sort_by(|a, b| vs(a, "kid").cmp(vs(b, "kid")));
    Value::object([("payload", payload.clone()), ("signatures", Value::Array(sigs))])
}

fn clone_payload(env: &Value) -> Value {
    vobj(env, "payload").clone()
}

fn set_field(payload: &Value, key: &str, value: Value) -> Value {
    let mut m = payload.as_object().unwrap().clone();
    m.insert(key.to_string(), value);
    Value::Object(m)
}

// ---------------------------------------------------------------------------------------
// Inventory vectors
// ---------------------------------------------------------------------------------------

#[test]
fn inventory_vectors_verify_with_expected_verdicts() {
    let file = load_vector_file("inventory.json");
    assert_eq!(vs(&file, "protocol"), "ownmesh-inventory-v1");
    assert_eq!(vs(&file, "signing_prefix"), INVENTORY_PREFIX);
    let vectors = varr(&file, "vectors");
    assert!(vectors.len() >= 8, "expected at least 8 inventory vectors");

    for v in vectors {
        let id = vs(v, "id");
        let state = TrustState::from_fixture(vobj(v, "trust_state"))
            .unwrap_or_else(|e| panic!("{id}: trust_state fixture invalid: {e}"));
        let env_value = vobj(v, "envelope");
        let env = Envelope::from_value(env_value)
            .unwrap_or_else(|e| panic!("{id}: envelope parse failed: {e}"));
        let payload = vobj(env_value, "payload");
        let canonical = to_canonical_string(payload);

        // Vector self-consistency: canonical bytes, signing input, content digest.
        assert_eq!(canonical, vs(v, "canonical_payload"), "{id}: canonical payload");
        assert_eq!(canonical, env.payload_canonical, "{id}: envelope canonical payload");
        assert_eq!(vs(v, "signing_prefix"), INVENTORY_PREFIX, "{id}");
        let signing_input = format!("{INVENTORY_PREFIX}{canonical}");
        assert_eq!(vs(v, "signing_input_utf8"), signing_input, "{id}: signing_input_utf8");
        assert_eq!(
            sha256_hex(signing_input.as_bytes()),
            vs(v, "signing_input_sha256_hex"),
            "{id}: signing input sha"
        );
        let digest_input = content_digest_input(payload).unwrap();
        assert_eq!(digest_input, vs(v, "content_digest_canonical_utf8"), "{id}");
        assert_eq!(sha256_hex(digest_input.as_bytes()), vs(v, "content_digest"), "{id}");
        assert_eq!(
            sha256_hex(digest_input.as_bytes()),
            vs(v, "content_digest_sha256_input_hex"),
            "{id}"
        );

        let logical_now = parse_timestamp(vs(payload, "issued_at")).unwrap();
        let expect = vobj(v, "expect");
        let accepted = match expect.get("accepted") {
            Some(Value::Bool(b)) => *b,
            _ => panic!("{id}: expect.accepted"),
        };
        let result = verify_inventory(&env, &state, Some(logical_now));
        match (accepted, result) {
            (true, Ok(verified)) => {
                assert_eq!(verified.canonical_payload, vs(v, "canonical_payload"), "{id}");
                assert_eq!(verified.payload.content_digest, vs(v, "content_digest"), "{id}");
                if expect.get("authenticated_kids").is_some() {
                    assert_eq!(
                        sorted(verified.authenticated_kids.clone()),
                        sorted(str_list(expect, "authenticated_kids")),
                        "{id}: authenticated_kids"
                    );
                }
                if expect.get("ignored_witness_kids").is_some() {
                    assert_eq!(
                        sorted(verified.ignored_witness_kids.clone()),
                        sorted(str_list(expect, "ignored_witness_kids")),
                        "{id}: ignored_witness_kids"
                    );
                }
                if let Some(Value::Array(transitions)) = expect.get("key_transitions") {
                    let got: Vec<(String, String, String)> = verified
                        .key_transitions
                        .iter()
                        .map(|t| {
                            (
                                t.kid.clone(),
                                t.from.as_str().to_string(),
                                t.to.as_str().to_string(),
                            )
                        })
                        .collect();
                    let want: Vec<(String, String, String)> = transitions
                        .iter()
                        .map(|t| {
                            (
                                vs(t, "kid").to_string(),
                                vs(t, "from").to_string(),
                                vs(t, "to").to_string(),
                            )
                        })
                        .collect();
                    assert_eq!(got, want, "{id}: key_transitions");
                }
                if let Some(Value::Array(learned)) = expect.get("learned_keys") {
                    for l in learned {
                        let kid = vs(l, "kid");
                        let status = vs(l, "status");
                        let found = verified
                            .learned_keys
                            .iter()
                            .any(|k| k.kid == kid && k.status.as_str() == status);
                        assert!(found, "{id}: learned_keys missing {kid}:{status}");
                        assert!(verified.new_state.keys.contains_key(kid));
                    }
                }
                if let Some(Value::Array(required)) = expect.get("required_server_signers") {
                    let required: Vec<String> = required
                        .iter()
                        .map(|x| x.as_str().unwrap().to_string())
                        .collect();
                    for kid in &required {
                        let announced = verified
                            .payload
                            .authority_keys
                            .iter()
                            .find(|k| &k.binding.kid == kid)
                            .unwrap_or_else(|| panic!("{id}: required signer {kid} not announced"));
                        assert!(announced.status.can_sign_inventory());
                        // A required signer that was already eligible before this payload
                        // must appear in authenticated_kids; a newly earned signer (for
                        // example next->active during overlap) was a witness for
                        // authentication but its mandatory signature was still verified.
                        if state.eligible_signer(kid).is_some() {
                            assert!(
                                verified.authenticated_kids.iter().any(|a| a == kid),
                                "{id}: required signer {kid} missing from authenticated_kids"
                            );
                        }
                        assert!(
                            verified.authenticated_kids.iter().any(|a| a == kid)
                                || verified.ignored_witness_kids.iter().any(|w| w == kid),
                            "{id}: required signer {kid} has no verified signature entry"
                        );
                    }
                }
                if let Some(cert_expect) = expect.get("certificate_verified") {
                    let cert = verified
                        .certificates_verified
                        .iter()
                        .find(|c| c.target_id == vs(cert_expect, "target_id"))
                        .unwrap_or_else(|| panic!("{id}: expected certificate_verified entry"));
                    assert_eq!(cert.kid, vs(cert_expect, "kid"), "{id}: cert kid");
                    assert_eq!(cert.revision as i64, vi(cert_expect, "revision"), "{id}: cert rev");
                }
                // High-water marks advance to the payload values.
                assert_eq!(
                    verified.new_state.highest_sequence,
                    Some(vi(payload, "sequence") as u64),
                    "{id}: highest_sequence"
                );
                assert_eq!(
                    verified.new_state.highest_revision,
                    Some(vi(payload, "revision") as u64),
                    "{id}: highest_revision"
                );
                // Exact same envelope replay is accepted idempotently against the new state.
                let replay = verify_inventory(&env, &verified.new_state, Some(logical_now));
                assert!(replay.is_ok(), "{id}: identical replay should be accepted: {:?}", replay.err());
                assert_eq!(replay.unwrap().new_state, verified.new_state, "{id}: replay state");
                // Persisted trust state round-trips strictly.
                let persisted = verified.new_state.to_persisted_value();
                let restored = TrustState::from_persisted_value(&persisted).unwrap();
                assert_eq!(restored, verified.new_state, "{id}: trust state roundtrip");
            }
            (false, Err(err)) => {
                assert_eq!(
                    err.reason_code(),
                    vs(expect, "reason"),
                    "{id}: rejection reason ({err})"
                );
                if let Some(kid) = expect.get("offending_kid").and_then(|x| x.as_str()) {
                    assert_eq!(
                        err.offending_kid(),
                        Some(kid),
                        "{id}: offending_kid for {err}"
                    );
                }
            }
            (true, Err(err)) => panic!("{id}: expected accepted, got error {err} ({})", err.reason_code()),
            (false, Ok(_)) => panic!("{id}: expected rejection {}, but verification accepted", vs(expect, "reason")),
        }
    }
}

#[test]
fn inventory_sequential_chain_and_replays() {
    let file = load_vector_file("inventory.json");
    let vectors = varr(&file, "vectors");
    let by_id = |id: &str| -> &Value {
        vectors
            .iter()
            .find(|v| vs(v, "id") == id)
            .unwrap_or_else(|| panic!("vector {id} missing"))
    };
    // Chain initial_issuance -> expiry_only_refresh -> overlap_dual_signed.
    let v0 = by_id("initial_issuance");
    let env0 = Envelope::from_value(vobj(v0, "envelope")).unwrap();
    let s0 = TrustState::from_fixture(vobj(v0, "trust_state")).unwrap();
    let now0 = parse_timestamp(vs(vobj(vobj(v0, "envelope"), "payload"), "issued_at")).unwrap();
    let r0 = verify_inventory(&env0, &s0, Some(now0)).unwrap();

    let v1 = by_id("expiry_only_refresh");
    let env1 = Envelope::from_value(vobj(v1, "envelope")).unwrap();
    let now1 = parse_timestamp(vs(vobj(vobj(v1, "envelope"), "payload"), "issued_at")).unwrap();
    let r1 = verify_inventory(&env1, &r0.new_state, Some(now1)).unwrap();
    // Expiry refresh preserved digest and all authority keys; only sequence/timestamps changed.
    assert_eq!(r1.payload.content_digest, r0.payload.content_digest);
    assert!(r1.key_transitions.is_empty());
    assert!(r1.learned_keys.is_empty());
    assert!(r1.certificates_verified.iter().all(|c| c.kid == "ta_k0" && c.revision == 7));

    let v2 = by_id("overlap_dual_signed");
    let env2 = Envelope::from_value(vobj(v2, "envelope")).unwrap();
    let now2 = parse_timestamp(vs(vobj(vobj(v2, "envelope"), "payload"), "issued_at")).unwrap();
    let r2 = verify_inventory(&env2, &r1.new_state, Some(now2)).unwrap();
    assert_ne!(r2.payload.content_digest, r1.payload.content_digest);
    assert_eq!(r2.new_state.keys["ta_k0"].key.status, AuthorityStatus::Retiring);
    assert_eq!(r2.new_state.keys["ta_k1"].key.status, AuthorityStatus::Active);
    assert_eq!(r2.certificates_verified[0].kid, "ta_k1");
    assert_eq!(r2.certificates_verified[0].revision, 8);
    // Subject high-water marks.
    assert_eq!(r2.new_state.highest_sequence, Some(44));
    assert_eq!(r2.new_state.highest_revision, Some(129));

    // At now2 == env1.expires, the replay is already expired before high-water checks.
    let err = verify_inventory(&env1, &r2.new_state, Some(now2)).unwrap_err();
    assert_eq!(err.reason_code(), "inventory_expired");
    // Before expiry, replaying expiry_only_refresh after overlap is a sequence rollback (43 < 44).
    let err = verify_inventory(&env1, &r2.new_state, Some(now1)).unwrap_err();
    assert_eq!(err.reason_code(), "sequence_rollback");
    // Replaying initial_issuance after overlap is also a rollback.
    let err = verify_inventory(&env0, &r2.new_state, Some(now0)).unwrap_err();
    assert_eq!(err.reason_code(), "sequence_rollback");
}

#[test]
fn inventory_history_sequential_consumption() {
    let history = load_vector_file("inventory-history.json");
    assert_eq!(vi(&history, "schema"), 1);
    assert_eq!(vs(&history, "protocol"), "ownmesh-inventory-history-v1");
    let history_steps = varr(&history, "steps");
    assert!(!history_steps.is_empty(), "inventory history has no steps");
    let trusted_subject = vs(&history, "subject_device_id");
    let target_id = vs(&history, "target_id");
    let seed_id = vs(&history, "seed_vector_id");
    let vbool = |v: &Value, key: &str| match v.get(key) {
        Some(Value::Bool(value)) => *value,
        _ => panic!("missing bool field {key}"),
    };
    let vopt_str = |v: &Value, key: &str| match v.get(key) {
        Some(Value::Null) => None,
        Some(Value::Str(value)) => Some(value.clone()),
        _ => panic!("missing nullable string field {key}"),
    };

    // Independently verify the inventory.json seed before consuming history steps.
    let inventory = load_vector_file("inventory.json");
    let seed_vec = varr(&inventory, "vectors")
        .iter()
        .find(|v| vs(v, "id") == seed_id)
        .unwrap_or_else(|| panic!("seed vector {seed_id} missing"));
    let seed_env = Envelope::from_value(vobj(seed_vec, "envelope")).unwrap();
    let seed_fixture = TrustState::from_fixture(vobj(seed_vec, "trust_state")).unwrap();
    let seed_payload = vobj(vobj(seed_vec, "envelope"), "payload");
    let seed_now = parse_timestamp(vs(seed_payload, "issued_at")).unwrap();
    let seed_result = verify_inventory_for_subject(&seed_env, &seed_fixture, trusted_subject, Some(seed_now))
        .unwrap_or_else(|err| panic!("seed vector {seed_id} rejected: {err} ({})", err.reason_code()));
    assert_eq!(seed_result.payload.subject_device_id, trusted_subject, "seed subject");
    assert_eq!(seed_result.new_state.highest_sequence, Some(vi(seed_payload, "sequence") as u64));
    assert_eq!(seed_result.new_state.highest_revision, Some(vi(seed_payload, "revision") as u64));
    let seed_expect = vobj(seed_vec, "expect");
    assert!(vbool(seed_expect, "accepted"), "seed expectation must be accepted");
    let seed_cert_expect = vobj(seed_expect, "certificate_verified");
    assert!(
        seed_result.certificates_verified.iter().any(|cert| {
            cert.target_id == vs(seed_cert_expect, "target_id")
                && cert.kid == vs(seed_cert_expect, "kid")
                && cert.revision == vi(seed_cert_expect, "revision") as u64
        }),
        "seed certificate result mismatch"
    );

    let mut state = seed_result.new_state.clone();
    let mut last_success = seed_result;
    for step in history_steps {
        let id = vs(step, "id");
        let expect = vobj(step, "expect");
        let expected_accepted = vbool(expect, "accepted");
        let expected_reason = vopt_str(expect, "reason");
        if expected_accepted {
            assert!(expected_reason.is_none(), "{id}: accepted step must have null reason");
        } else {
            assert!(expected_reason.is_some(), "{id}: rejected step must have a reason");
        }
        let envelope_value = vobj(step, "envelope");
        let payload_value = vobj(envelope_value, "payload");
        let envelope = Envelope::from_value(envelope_value)
            .unwrap_or_else(|err| panic!("{id}: invalid envelope: {err}"));
        let now = parse_timestamp(vs(payload_value, "issued_at")).unwrap();
        let before = state.clone();
        let outcome = verify_inventory_for_subject(&envelope, &state, trusted_subject, Some(now));
        match outcome {
            Ok(result) => {
                assert!(
                    expected_accepted,
                    "{id}: verifier accepted candidate (subject {}, trusted subject {trusted_subject}) \
                     but shared vector expects rejection reason {:?}",
                    vs(payload_value, "subject_device_id"),
                    expected_reason
                );
                state = result.new_state.clone();
                last_success = result;
            }
            Err(err) => {
                assert!(
                    !expected_accepted,
                    "{id}: verifier rejected with {} ({err}) but shared vector expects acceptance",
                    err.reason_code()
                );
                let shared_reason = expected_reason.as_deref().expect("checked above");
                let mapped = match shared_reason {
                    "certificate_revision_replay" => {
                        matches!(
                            err.reason_code(),
                            "certificate_revision_stale" | "certificate_revision_conflict"
                        ) && err.stable_code() == ErrorCode::CertRevisionStale
                    }
                    "subject_mismatch" => {
                        err.reason_code() == "subject_mismatch"
                            && err.stable_code() == ErrorCode::TrustAnchorMismatch
                    }
                    other => panic!("{id}: unknown shared rejection reason {other}; refusing to map it"),
                };
                assert!(
                    mapped,
                    "{id}: shared reason {shared_reason} not matched by local {} ({err})",
                    err.reason_code()
                );
                assert_eq!(state, before, "{id}: rejected candidate must not advance trusted state");
            }
        }

        assert_eq!(state.highest_sequence, Some(vi(expect, "highest_sequence") as u64), "{id}: highest_sequence");
        assert_eq!(state.highest_revision, Some(vi(expect, "highest_revision") as u64), "{id}: highest_revision");
        let cert = state
            .certificates
            .get(target_id)
            .unwrap_or_else(|| panic!("{id}: cached certificate for {target_id} missing"));
        assert_eq!(cert.revision, vi(expect, "certificate_revision") as u64, "{id}: certificate_revision");
        assert_eq!(cert.document_sha256, vs(expect, "document_sha256"), "{id}: document_sha256");
        let target_present = last_success
            .payload
            .targets
            .iter()
            .any(|target| target.target_id == target_id);
        assert_eq!(
            target_present,
            vbool(expect, "target_present"),
            "{id}: target visibility must come from the last trusted result"
        );
    }
}

#[test]
fn inventory_rejects_tampering_unknown_witnesses_and_revoked_eligibility() {
    let file = load_vector_file("inventory.json");
    let vectors = varr(&file, "vectors");
    let by_id = |id: &str| -> &Value {
        vectors.iter().find(|v| vs(v, "id") == id).unwrap()
    };

    // Tampered payload field with unchanged signature -> signature failure, no state change.
    let v0 = by_id("initial_issuance");
    let mut env = vobj(v0, "envelope").clone();
    let payload = clone_payload(&env);
    let tampered = set_field(&payload, "issued_at", Value::str("2026-01-01T00:00:01Z"));
    env = Value::object([("payload", tampered), ("signatures", vobj(&env, "signatures").clone())]);
    let state = TrustState::from_fixture(vobj(v0, "trust_state")).unwrap();
    let env_obj = Envelope::from_value(&env).unwrap();
    let err = verify_inventory(&env_obj, &state, None).unwrap_err();
    assert_eq!(err.reason_code(), "signature_verification_failed");
    assert_eq!(err.offending_kid(), Some("ta_k0"));

    // Stripped legitimate signature: overlap envelope keeping only the `next`-key witness
    // signature (not yet an eligible signer for client K0-only) fails closed.
    let v2 = by_id("overlap_dual_signed");
    let env2 = vobj(v2, "envelope");
    let sigs: Vec<Value> = varr(env2, "signatures")
        .iter()
        .filter(|s| vs(s, "kid") == "ta_k1")
        .cloned()
        .collect();
    let stripped = Value::object([
        ("payload", clone_payload(env2)),
        ("signatures", Value::Array(sigs)),
    ]);
    let stripped_env = Envelope::from_value(&stripped).unwrap();
    let k0_only_state = TrustState::from_fixture(
        by_id("missed_successor_catch_up").get("trust_state").unwrap(),
    )
    .unwrap();
    let now2 = parse_timestamp(vs(vobj(vobj(v2, "envelope"), "payload"), "issued_at")).unwrap();
    let err = verify_inventory(&stripped_env, &k0_only_state, Some(now2)).unwrap_err();
    assert_eq!(err.reason_code(), "no_pre_existing_eligible_signer");

    // Signature kid absent from both the pre-existing trust state and the payload.
    let sigs_with_unknown = {
        let mut s = varr(vobj(v0, "envelope"), "signatures").clone();
        let mut seed = [1u8; 32];
        seed[0] = 9;
        let unknown_sig = sign_prefixed_b64(&seed, INVENTORY_PREFIX, &to_canonical_string(&payload));
        s.push(Value::object([
            ("kid", Value::str("zz_unknown")),
            ("signature", Value::str(unknown_sig)),
        ]));
        s
    };
    let with_unknown = Value::object([
        ("payload", clone_payload(vobj(v0, "envelope"))),
        ("signatures", Value::Array(sigs_with_unknown)),
    ]);
    let err = verify_inventory(
        &Envelope::from_value(&with_unknown).unwrap(),
        &TrustState::from_fixture(vobj(v0, "trust_state")).unwrap(),
        None,
    )
    .unwrap_err();
    assert_eq!(err.reason_code(), "unknown_signature_kid");

    // Appended valid witness signatures must not be added to authenticated_kids.
    let v5 = by_id("appended_retired_witness_signatures_ignored");
    let r5 = verify_inventory(
        &Envelope::from_value(vobj(v5, "envelope")).unwrap(),
        &TrustState::from_fixture(vobj(v5, "trust_state")).unwrap(),
        None,
    )
    .unwrap();
    assert_eq!(sorted(r5.authenticated_kids.clone()), vec!["ta_k0", "ta_k1"]);
    assert_eq!(sorted(r5.ignored_witness_kids.clone()), vec!["ta_k2", "ta_k3"]);
    // The invalid verify_only witness signature (ta_k3) was ignored, not treated as malformed.
    assert_eq!(r5.new_state.keys["ta_k2"].key.status, AuthorityStatus::Retired);
    assert_eq!(r5.new_state.keys["ta_k3"].key.status, AuthorityStatus::VerifyOnly);

    // A payload introducing an unseen key with a witness-only signature is rejected even
    // when the signature verifies under the payload's own key (vector 6, re-checked).
    let v6 = by_id("witness_only_new_active_rejected");
    let err = verify_inventory(
        &Envelope::from_value(vobj(v6, "envelope")).unwrap(),
        &TrustState::from_fixture(vobj(v6, "trust_state")).unwrap(),
        None,
    )
    .unwrap_err();
    assert_eq!(err.reason_code(), "no_pre_existing_eligible_signer");
}

#[test]
fn inventory_high_water_and_digest_rules() {
    let inv = load_vector_file("inventory.json");
    let seeds = test_key_seeds();
    let vectors = varr(&inv, "vectors");
    let v0 = vectors.iter().find(|v| vs(v, "id") == "initial_issuance").unwrap();
    let v2 = vectors.iter().find(|v| vs(v, "id") == "overlap_dual_signed").unwrap();
    let payload0 = clone_payload(vobj(v0, "envelope"));
    let state0 = TrustState::from_fixture(vobj(v0, "trust_state")).unwrap();
    let r0 = verify_inventory(
        &Envelope::from_value(vobj(v0, "envelope")).unwrap(),
        &state0,
        None,
    )
    .unwrap();

    // Equal sequence with different canonical payload bytes is rejected even when validly
    // signed by an eligible signer.
    let changed = set_field(&payload0, "issued_at", Value::str("2026-01-01T00:00:02Z"));
    let env_changed = signed_envelope(&changed, &["ta_k0"], &seeds, INVENTORY_PREFIX);
    let err = verify_inventory(
        &Envelope::from_value(&env_changed).unwrap(),
        &r0.new_state,
        None,
    )
    .unwrap_err();
    assert_eq!(err.reason_code(), "equal_sequence_conflict");

    // Lower sequence with valid signature -> sequence_rollback.
    let low_seq = set_field(&payload0, "sequence", Value::Int(41));
    let env_low = signed_envelope(&low_seq, &["ta_k0"], &seeds, INVENTORY_PREFIX);
    let err = verify_inventory(&Envelope::from_value(&env_low).unwrap(), &r0.new_state, None)
        .unwrap_err();
    assert_eq!(err.reason_code(), "sequence_rollback");

    // Higher revision requires a higher sequence.
    let state_rev = TrustState {
        highest_sequence: Some(10),
        highest_revision: Some(500),
        content_digest: Some("0".repeat(64)),
        last_payload_sha256: Some("1".repeat(64)),
        keys: r0.new_state.keys.clone(),
        certificates: BTreeMap::new(),
    };
    let err = verify_inventory(
        &Envelope::from_value(vobj(v0, "envelope")).unwrap(),
        &state_rev,
        None,
    )
    .unwrap_err();
    assert_eq!(err.reason_code(), "revision_rollback");

    // Equal revision with a different content digest -> rejected.
    let state_eq_rev = TrustState {
        highest_sequence: Some(10),
        highest_revision: Some(128),
        content_digest: Some("f".repeat(64)),
        last_payload_sha256: Some("1".repeat(64)),
        keys: r0.new_state.keys.clone(),
        certificates: BTreeMap::new(),
    };
    let err = verify_inventory(
        &Envelope::from_value(vobj(v0, "envelope")).unwrap(),
        &state_eq_rev,
        None,
    )
    .unwrap_err();
    assert_eq!(err.reason_code(), "equal_revision_digest_mismatch");

    // Revision increased without any content change (digest identical) -> rejected.
    let state_same_digest = TrustState {
        highest_sequence: Some(10),
        highest_revision: Some(127),
        content_digest: Some(vs(v0, "content_digest").to_string()),
        last_payload_sha256: Some("1".repeat(64)),
        keys: r0.new_state.keys.clone(),
        certificates: BTreeMap::new(),
    };
    let err = verify_inventory(
        &Envelope::from_value(vobj(v0, "envelope")).unwrap(),
        &state_same_digest,
        None,
    )
    .unwrap_err();
    assert_eq!(err.reason_code(), "revision_digest_unchanged");

    // Future/expired checks when logical `now` is supplied.
    let issued = parse_timestamp(vs(&payload0, "issued_at")).unwrap();
    let expires = parse_timestamp(vs(&payload0, "expires")).unwrap();
    let err = verify_inventory(
        &Envelope::from_value(vobj(v0, "envelope")).unwrap(),
        &state0,
        Some(issued - 301),
    )
    .unwrap_err();
    assert_eq!(err.reason_code(), "inventory_not_yet_valid");
    let err = verify_inventory(
        &Envelope::from_value(vobj(v0, "envelope")).unwrap(),
        &state0,
        Some(expires + 1),
    )
    .unwrap_err();
    assert_eq!(err.reason_code(), "inventory_expired");
    for result in [
        verify_inventory(
            &Envelope::from_value(vobj(v0, "envelope")).unwrap(),
            &state0,
            Some(expires),
        ),
        verify_inventory_for_subject(
            &Envelope::from_value(vobj(v0, "envelope")).unwrap(),
            &state0,
            vs(&payload0, "subject_device_id"),
            Some(expires),
        ),
    ] {
        let err = result.unwrap_err();
        assert_eq!(err.reason_code(), "inventory_expired");
        assert_eq!(err.stable_code(), ErrorCode::PolicyInvalid);
    }

    // Certificate revision monotonicity (stale and conflicting revisions).
    let env2 = Envelope::from_value(vobj(v2, "envelope")).unwrap();
    let mut pre_state = TrustState::from_fixture(vobj(v2, "trust_state")).unwrap();
    pre_state.certificates.insert(
        "dev_work_pc".into(),
        AcceptedCertificate {
            revision: 9,
            certificate_id: "0".repeat(32),
            document_sha256: "0".repeat(64),
            kid: "ta_k1".into(),
        },
    );
    let err = verify_inventory(&env2, &pre_state, None).unwrap_err();
    assert_eq!(err.reason_code(), "certificate_revision_stale");
    assert_eq!(err.stable_code().as_str(), "CERT_REVISION_STALE");

    let mut pre_state2 = TrustState::from_fixture(vobj(v2, "trust_state")).unwrap();
    pre_state2.certificates.insert(
        "dev_work_pc".into(),
        AcceptedCertificate {
            revision: 8,
            certificate_id: "f".repeat(32),
            document_sha256: "e".repeat(64),
            kid: "ta_k1".into(),
        },
    );
    let err = verify_inventory(&env2, &pre_state2, None).unwrap_err();
    assert_eq!(err.reason_code(), "certificate_revision_conflict");

    // Missing active/retiring signer in payload must not disappear silently.
    let mut payload_missing = clone_payload(vobj(v2, "envelope"));
    // Keep only ta_k1 (active) announced while ta_k0 (retiring, pinned in pre-state) is dropped.
    let keys: Vec<Value> = varr(&payload_missing, "authority_keys")
        .iter()
        .filter(|k| vs(k, "kid") == "ta_k1")
        .cloned()
        .collect();
    payload_missing = set_field(&payload_missing, "authority_keys", Value::Array(keys));
    let env_missing =
        signed_envelope(&payload_missing, &["ta_k0", "ta_k1"], &seeds, INVENTORY_PREFIX);
    let err = verify_inventory(
        &Envelope::from_value(&env_missing).unwrap(),
        &TrustState::from_fixture(vobj(v2, "trust_state")).unwrap(),
        None,
    )
    .unwrap_err();
    assert_eq!(err.reason_code(), "authority_key_missing");

    // Mandatory multi-signing: dropping a required active signer (even though a pre-existing
    // eligible signature remains) fails closed.
    // Pre-state: ta_k0 active + ta_k1 next; payload announces ta_k0 retiring, ta_k1 active
    // but is signed only by ta_k0.
    let mut pre = TrustState::from_fixture(vobj(v2, "trust_state")).unwrap();
    pre.highest_sequence = Some(43);
    pre.highest_revision = Some(128);
    pre.content_digest = Some("560f0079c4b74d7623f5455ac775ed86c3ffe66ed946b36433bf79265a576a9d".into());
    let payload2 = clone_payload(vobj(v2, "envelope"));
    let env_only_k0 = signed_envelope(&payload2, &["ta_k0"], &seeds, INVENTORY_PREFIX);
    let err = verify_inventory(
        &Envelope::from_value(&env_only_k0).unwrap(),
        &pre,
        None,
    )
    .unwrap_err();
    assert_eq!(err.reason_code(), "required_signer_missing");
    assert_eq!(err.offending_kid(), Some("ta_k1"));

    // Unknown fields are rejected even with valid signatures.
    let mut with_unknown_field = payload2.clone();
    with_unknown_field = set_field(&with_unknown_field, "unexpected", Value::Int(1));
    let env_unknown = signed_envelope(
        &with_unknown_field,
        &["ta_k0", "ta_k1"],
        &seeds,
        INVENTORY_PREFIX,
    );
    let err = verify_inventory(
        &Envelope::from_value(&env_unknown).unwrap(),
        &TrustState::from_fixture(vobj(v2, "trust_state")).unwrap(),
        None,
    )
    .unwrap_err();
    assert_eq!(err.reason_code(), "unknown_field");
    assert_eq!(err.offending_field(), Some("unexpected"));
}

// ---------------------------------------------------------------------------------------
// Host-policy vectors
// ---------------------------------------------------------------------------------------

fn pins_from_host_policy_fixture(fixture: &Value) -> PinState {
    let hp = match fixture.get("host_policy_keys") {
        Some(Value::Array(a)) => parse_key_list(a, PURPOSE_HOST_POLICY).unwrap(),
        _ => Vec::new(),
    };
    let pt = match fixture.get("password_ticket_keys") {
        Some(Value::Array(a)) => parse_key_list(a, PURPOSE_PASSWORD_TICKET).unwrap(),
        _ => Vec::new(),
    };
    PinState {
        schema: 1,
        host_policy_keys: PinSet::from_bindings(hp).unwrap(),
        password_ticket_keys: PinSet::from_bindings(pt).unwrap(),
        last_verified_policy_revision: None,
    }
}

#[test]
fn host_policy_vectors_verify_with_expected_verdicts() {
    let file = load_vector_file("host-policy.json");
    assert_eq!(vs(&file, "protocol"), "ownmesh-host-policy-v1");
    assert_eq!(vs(&file, "signing_prefix"), HOST_POLICY_PREFIX);
    let vectors = varr(&file, "vectors");
    assert!(vectors.len() >= 8);

    for v in vectors {
        let id = vs(v, "id");
        let pins = pins_from_host_policy_fixture(vobj(v, "pins"));
        let env_value = vobj(v, "envelope");
        let env = match Envelope::from_value(env_value) {
            Ok(env) => env,
            Err(err) => {
                // Structurally malformed envelopes (duplicate kid, bad signature
                // encoding, unknown fields) fail closed before any signature check.
                let expect = vobj(v, "expect");
                assert_eq!(
                    expect.get("accepted"),
                    Some(&Value::Bool(false)),
                    "{id}: malformed envelope unexpectedly expected accepted"
                );
                assert_eq!(err.reason_code(), vs(expect, "reason"), "{id}: envelope parse reason");
                if let Some(kid) = expect.get("offending_kid").and_then(|x| x.as_str()) {
                    assert_eq!(err.offending_kid(), Some(kid), "{id}: offending_kid");
                }
                continue;
            }
        };
        let payload = vobj(env_value, "payload");
        let canonical = to_canonical_string(payload);
        assert_eq!(canonical, vs(v, "canonical_payload"), "{id}: canonical payload");
        assert_eq!(env.payload_canonical, canonical, "{id}");
        assert_eq!(
            sha256_hex(format!("{HOST_POLICY_PREFIX}{canonical}").as_bytes()),
            vs(v, "signing_input_sha256_hex"),
            "{id}: signing input sha"
        );
        let uuid_free_issued = parse_timestamp(vs(payload, "issued_at")).unwrap();
        let expires = parse_timestamp(vs(payload, "expires_at")).unwrap();
        let duration = expires - uuid_free_issued;
        let ctx = HostPolicyContext {
            expected_nonce: Some(vs(payload, "nonce")),
            expected_target_id: Some(vs(payload, "target_id")),
            now: Some(uuid_free_issued),
            last_applied_policy_revision: None,
            ttl_max_s: HOST_POLICY_TTL_MAX_S,
        };
        let expect = vobj(v, "expect");
        let accepted = match expect.get("accepted") {
            Some(Value::Bool(b)) => *b,
            _ => panic!("{id}: expect.accepted"),
        };
        let result = verify_host_policy_value(env_value, &pins, &ctx);
        match (accepted, result) {
            (true, Ok(verified)) => {
                // Accepted payloads never carry a kid field (kid lives only in signatures).
                assert!(payload.get("kid").is_none(), "{id}: accepted payload contains kid");
                assert_eq!(verified.signed_duration_s, duration, "{id}: signed duration");
                if expect.get("signed_duration_s").is_some() {
                    assert_eq!(verified.signed_duration_s, vi(expect, "signed_duration_s"), "{id}");
                }
                if expect.get("authenticated_kids").is_some() {
                    assert_eq!(
                        sorted(verified.authenticated_kids.clone()),
                        sorted(str_list(expect, "authenticated_kids")),
                        "{id}: authenticated_kids"
                    );
                }
                if expect.get("ignored_witness_kids").is_some() {
                    assert_eq!(
                        sorted(verified.ignored_witness_kids.clone()),
                        sorted(str_list(expect, "ignored_witness_kids")),
                        "{id}: ignored_witness_kids"
                    );
                }
                if expect.get("ignored_unpinned_witness_kids").is_some() {
                    assert_eq!(
                        sorted(verified.ignored_witness_kids.clone()),
                        sorted(str_list(expect, "ignored_unpinned_witness_kids")),
                        "{id}: ignored_unpinned_witness_kids"
                    );
                }
                if expect.get("policy_revision").is_some() {
                    assert_eq!(
                        verified.payload.policy_revision as i64,
                        vi(expect, "policy_revision"),
                        "{id}: policy_revision"
                    );
                }
                let announced_hp: Vec<String> = verified
                    .payload
                    .host_policy_keys
                    .iter()
                    .map(|k| k.kid.clone())
                    .collect();
                if let Some(want) = expect.get("announced_host_policy_keys") {
                    assert_eq!(sorted(announced_hp.clone()), sorted(value_str_list(want)));
                }
                let announced_pt: Vec<String> = verified
                    .payload
                    .password_ticket_keys
                    .iter()
                    .map(|k| k.kid.clone())
                    .collect();
                if let Some(want) = expect.get("announced_password_ticket_keys") {
                    assert_eq!(sorted(announced_pt), sorted(value_str_list(want)));
                }
                // Learned keys: newly current pins that were not current before.
                if let Some(want) = expect.get("learned_announced_host_policy_keys") {
                    let before: Vec<String> = pins.host_policy_keys.current_kids().iter().map(|s| s.to_string()).collect();
                    let learned: Vec<String> = verified
                        .updated_pins
                        .host_policy_keys
                        .current_kids()
                        .iter()
                        .filter(|k| !before.iter().any(|b| b == *k))
                        .map(|s| s.to_string())
                        .collect();
                    assert_eq!(sorted(learned), sorted(value_str_list(want)));
                }
                if let Some(want) = expect.get("learned_announced_password_ticket_keys") {
                    let before: Vec<String> = pins.password_ticket_keys.current_kids().iter().map(|s| s.to_string()).collect();
                    let learned: Vec<String> = verified
                        .updated_pins
                        .password_ticket_keys
                        .current_kids()
                        .iter()
                        .filter(|k| !before.iter().any(|b| b == *k))
                        .map(|s| s.to_string())
                        .collect();
                    assert_eq!(sorted(learned), sorted(value_str_list(want)));
                }
                // All announced active/current keys are pinned current; all removed old keys
                // remain as retired tombstones.
                for kid in &announced_hp {
                    assert!(verified.updated_pins.host_policy_keys.current(kid).is_some());
                    assert!(verified.updated_pins.host_policy_keys.get(kid).is_some());
                }
                assert_eq!(
                    verified.updated_pins.last_verified_policy_revision,
                    Some(verified.payload.policy_revision)
                );
                // Input pins were not mutated.
                assert!(pins.last_verified_policy_revision.is_none());
            }
            (false, Err(err)) => {
                assert_eq!(err.reason_code(), vs(expect, "reason"), "{id}: reason ({err})");
                if let Some(kid) = expect.get("offending_kid").and_then(|x| x.as_str()) {
                    assert_eq!(err.offending_kid(), Some(kid), "{id}: offending_kid");
                }
                if let Some(field) = expect.get("field").and_then(|x| x.as_str()) {
                    assert_eq!(err.offending_field(), Some(field), "{id}: field");
                }
            }
            (true, Err(err)) => panic!("{id}: expected accepted, got {err} ({})", err.reason_code()),
            (false, Ok(_)) => panic!("{id}: expected rejection {}", vs(expect, "reason")),
        }
    }
}

#[test]
fn host_policy_key_retirement_is_permanent_and_old_key_stops_authenticating() {
    let file = load_vector_file("host-policy.json");
    let seeds = test_key_seeds();
    let vectors = varr(&file, "vectors");
    let by_id = |id: &str| -> &Value { vectors.iter().find(|v| vs(v, "id") == id).unwrap() };
    let overlap = by_id("overlap_dual_signed");
    let old_pins = pins_from_host_policy_fixture(vobj(
        vectors.iter().find(|v| vs(v, "id") == "old_host_learns_new_keys").unwrap(),
        "pins",
    ));
    // Old host pinned only to hp_k0 verifies the dual-signed overlap and learns hp_k1/pt_k1.
    let overlap_env_value = vobj(overlap, "envelope");
    let payload = vobj(overlap_env_value, "payload");
    let issued = parse_timestamp(vs(payload, "issued_at")).unwrap();
    let ctx = HostPolicyContext {
        expected_nonce: Some(vs(payload, "nonce")),
        expected_target_id: Some(vs(payload, "target_id")),
        now: Some(issued),
        last_applied_policy_revision: None,
        ttl_max_s: 300,
    };
    let verified = verify_host_policy_value(vobj(overlap, "envelope"), &old_pins, &ctx).unwrap();
    assert_eq!(sorted(verified.authenticated_kids.clone()), vec!["hp_k0"]);
    assert_eq!(sorted(verified.ignored_witness_kids.clone()), vec!["hp_k1"]);
    assert!(verified.updated_pins.host_policy_keys.current("hp_k1").is_some());
    assert!(verified.updated_pins.password_ticket_keys.current("pt_k1").is_some());
    let learned = verified.updated_pins.clone();

    // Next policy announces only hp_k1/pt_k1 (hp_k0/pt_k0 retire). Signed by both while
    // they are still current under the old pins? We want to simulate hp_k0 being retired
    // first, then receiving a payload signed only by hp_k0 -> must fail closed.
    let mut next_payload = payload.clone();
    next_payload = set_field(
        &next_payload,
        "issued_at",
        Value::str("2026-01-01T00:07:00Z"),
    );
    next_payload = set_field(
        &next_payload,
        "expires_at",
        Value::str("2026-01-01T00:09:00Z"),
    );
    next_payload = set_field(
        &next_payload,
        "nonce",
        Value::str("3123456789abcdef0123456789abcdef"),
    );
    next_payload = set_field(&next_payload, "policy_revision", Value::Int(7));
    let hp_only_new: Vec<Value> = varr(&next_payload, "host_policy_keys")
        .iter()
        .filter(|k| vs(k, "kid") == "hp_k1")
        .cloned()
        .collect();
    let pt_only_new: Vec<Value> = varr(&next_payload, "password_ticket_keys")
        .iter()
        .filter(|k| vs(k, "kid") == "pt_k1")
        .cloned()
        .collect();
    next_payload = set_field(&next_payload, "host_policy_keys", Value::Array(hp_only_new.clone()));
    next_payload = set_field(&next_payload, "password_ticket_keys", Value::Array(pt_only_new));
    // Signed by hp_k1 only (hp_k1 is current in `learned`), announcing retirement of hp_k0.
    let retire_env = signed_envelope(&next_payload, &["hp_k1"], &seeds, HOST_POLICY_PREFIX);
    let ctx2 = HostPolicyContext {
        expected_nonce: Some(vs(&next_payload, "nonce")),
        expected_target_id: Some("dev_work_pc"),
        now: Some(parse_timestamp("2026-01-01T00:07:00Z").unwrap()),
        last_applied_policy_revision: Some(verified.payload.policy_revision),
        ttl_max_s: 300,
    };
    let retired = verify_host_policy_value(&retire_env, &learned, &ctx2).unwrap();
    assert_eq!(sorted(retired.authenticated_kids.clone()), vec!["hp_k1"]);
    assert!(retired.updated_pins.host_policy_keys.get("hp_k0").unwrap().status
        == ownmesh_trust::pin_state::PinStatus::Retired);
    assert!(retired.updated_pins.host_policy_keys.get("hp_k1").unwrap().status
        == ownmesh_trust::pin_state::PinStatus::Current);
    let after_retire = retired.updated_pins.clone();

    // A payload signed only by the retired hp_k0 is rejected (no current pinned signature).
    let mut stale_payload = next_payload.clone();
    stale_payload = set_field(
        &stale_payload,
        "issued_at",
        Value::str("2026-01-01T00:08:00Z"),
    );
    stale_payload = set_field(
        &stale_payload,
        "expires_at",
        Value::str("2026-01-01T00:10:00Z"),
    );
    let stale_env = signed_envelope(&stale_payload, &["hp_k0"], &seeds, HOST_POLICY_PREFIX);
    let ctx3 = HostPolicyContext {
        expected_nonce: Some(vs(&stale_payload, "nonce")),
        expected_target_id: Some("dev_work_pc"),
        now: Some(parse_timestamp("2026-01-01T00:08:00Z").unwrap()),
        last_applied_policy_revision: Some(7),
        ttl_max_s: 300,
    };
    let err = verify_host_policy_value(&stale_env, &after_retire, &ctx3).unwrap_err();
    assert_eq!(err.reason_code(), "no_pinned_signature");

    // Re-announcing hp_k0 after retirement is rejected as a tombstone resurrection.
    let mut revive_payload = next_payload.clone();
    let both_hp: Vec<Value> = varr(payload, "host_policy_keys").to_vec();
    revive_payload = set_field(&revive_payload, "host_policy_keys", Value::Array(both_hp));
    let revive_env = signed_envelope(&revive_payload, &["hp_k1"], &seeds, HOST_POLICY_PREFIX);
    let err = verify_host_policy_value(&revive_env, &after_retire, &ctx3).unwrap_err();
    assert_eq!(err.reason_code(), "retired_key_reannounced");

    // Unpinned witness with a valid-format but invalid signature is ignored, not malformed.
    let overlap_env = vobj(overlap, "envelope");
    let mut sigs = varr(overlap_env, "signatures").clone();
    sigs.push(Value::object([
        ("kid", Value::str("hp_k2")),
        ("signature", Value::str("A".repeat(86))),
    ]));
    let with_bogus_witness = Value::object([
        ("payload", clone_payload(overlap_env)),
        ("signatures", Value::Array(sigs)),
    ]);
    let pins_both = pins_from_host_policy_fixture(vobj(by_id("unknown_witness_ignored"), "pins"));
    assert!(verify_host_policy_value(vobj(overlap, "envelope"), &pins_both, &ctx).is_ok());
    let verified_bogus = verify_host_policy_value(&with_bogus_witness, &pins_both, &ctx)
        .expect("unpinned witness ignored");
    assert!(verified_bogus.ignored_witness_kids.contains(&"hp_k2".to_string()));

    // Context bindings fail closed.
    let wrong_nonce_ctx = HostPolicyContext {
        expected_nonce: Some("ffffffffffffffffffffffffffffffff"),
        ..ctx.clone()
    };
    assert_eq!(
        verify_host_policy_value(vobj(overlap, "envelope"), &old_pins, &wrong_nonce_ctx)
            .unwrap_err()
            .reason_code(),
        "nonce_mismatch"
    );
    let wrong_target_ctx = HostPolicyContext {
        expected_target_id: Some("dev_other"),
        ..ctx.clone()
    };
    assert_eq!(
        verify_host_policy_value(vobj(overlap, "envelope"), &old_pins, &wrong_target_ctx)
            .unwrap_err()
            .reason_code(),
        "target_mismatch"
    );
    // Expired / not-yet-valid wall clock checks only guard issued_at skew and expiry; the
    // signed duration is unchanged by 卤300 s skew.
    let skew_back = HostPolicyContext {
        now: Some(issued - 300),
        ..ctx.clone()
    };
    let skew_fwd = HostPolicyContext {
        now: Some(issued + 119),
        ..ctx.clone()
    };
    let a = verify_host_policy_value(vobj(overlap, "envelope"), &old_pins, &skew_back).unwrap();
    let b = verify_host_policy_value(vobj(overlap, "envelope"), &old_pins, &skew_fwd).unwrap();
    assert_eq!(a.signed_duration_s, 120);
    assert_eq!(b.signed_duration_s, 120);
    // A host wall clock +300 s ahead sees this 120 s policy as expired: fail closed, never
    // extend authorization from a skewed local clock.
    let clock_ahead = HostPolicyContext {
        now: Some(issued + 300),
        ..ctx.clone()
    };
    assert_eq!(
        verify_host_policy_value(vobj(overlap, "envelope"), &old_pins, &clock_ahead)
            .unwrap_err()
            .reason_code(),
        "policy_expired"
    );
    // issued_at > now + 300 and expires < now fail closed.
    let too_early = HostPolicyContext {
        now: Some(issued - 301),
        ..ctx.clone()
    };
    assert_eq!(
        verify_host_policy_value(vobj(overlap, "envelope"), &old_pins, &too_early)
            .unwrap_err()
            .reason_code(),
        "policy_not_yet_valid"
    );
    let too_late = HostPolicyContext {
        now: Some(parse_timestamp(vs(payload, "expires_at")).unwrap() + 1),
        ..ctx.clone()
    };
    assert_eq!(
        verify_host_policy_value(vobj(overlap, "envelope"), &old_pins, &too_late)
            .unwrap_err()
            .reason_code(),
        "policy_expired"
    );
    // Revision rollback fails closed.
    let rev_rollback = HostPolicyContext {
        last_applied_policy_revision: Some(7),
        ..ctx.clone()
    };
    assert_eq!(
        verify_host_policy_value(vobj(overlap, "envelope"), &old_pins, &rev_rollback)
            .unwrap_err()
            .reason_code(),
        "policy_revision_rollback"
    );
    // TTL relation: 0 < expires-issued <= ttl_max <= 300.
    let too_small_ttl = HostPolicyContext {
        ttl_max_s: 60,
        ..ctx.clone()
    };
    assert_eq!(
        verify_host_policy_value(vobj(overlap, "envelope"), &old_pins, &too_small_ttl)
            .unwrap_err()
            .reason_code(),
        "policy_duration_invalid"
    );
    let bad_cfg_ttl = HostPolicyContext {
        ttl_max_s: 301,
        ..ctx.clone()
    };
    assert_eq!(
        verify_host_policy_value(vobj(overlap, "envelope"), &old_pins, &bad_cfg_ttl)
            .unwrap_err()
            .reason_code(),
        "policy_duration_invalid"
    );
}

// ---------------------------------------------------------------------------------------
// Desktop password ticket vectors
// ---------------------------------------------------------------------------------------

#[test]
fn password_ticket_vectors_and_bindings() {
    let file = load_vector_file("desktop-password.json");
    assert_eq!(vs(&file, "protocol"), "ownmesh-desktop-password-v1");
    assert_eq!(vs(&file, "signing_prefix"), DESKTOP_PASSWORD_PREFIX);
    let vectors = varr(&file, "vectors");
    assert!(vectors.len() >= 5);
    for v in vectors {
        let id = vs(v, "id");
        let pins_fixture = vobj(v, "pins");
        let pt_arr = match pins_fixture.get("password_ticket_keys") {
            Some(Value::Array(a)) => a,
            _ => panic!("{id}: pins.password_ticket_keys"),
        };
        let ticket_pins = PinSet::from_bindings(parse_key_list(pt_arr, PURPOSE_PASSWORD_TICKET).unwrap()).unwrap();
        let resp = vobj(v, "response");
        let payload = vobj(resp, "ticket").get("payload").unwrap();
        let canonical = to_canonical_string(payload);
        assert_eq!(canonical, vs(v, "canonical_payload"), "{id}: canonical payload");
        assert_eq!(
            sha256_hex(format!("{DESKTOP_PASSWORD_PREFIX}{canonical}").as_bytes()),
            vs(v, "signing_input_sha256_hex"),
            "{id}"
        );
        assert!(payload.get("kid").is_none(), "{id}: payload must not contain kid");
        let issued = parse_timestamp(vs(payload, "issued_at")).unwrap();
        let ctx = TicketContext {
            expected_target_id: Some(vs(payload, "target_id")),
            peer_ids: Some(&["dev_phone_a"]),
            expected_challenge: Some(vs(payload, "challenge")),
            now: Some(issued),
        };
        let expect = vobj(v, "expect");
        let accepted = matches!(expect.get("accepted"), Some(Value::Bool(true)));
        let pins_before = ticket_pins.clone();
        let result = verify_password_ticket_value(resp, &ticket_pins, &ctx);
        assert_eq!(ticket_pins, pins_before, "{id}: ticket verification must not touch pins");
        match (accepted, result) {
            (true, Ok(verified)) => {
                assert_eq!(verified.expires_at, parse_timestamp(vs(payload, "expires")).unwrap());
                if expect.get("authenticated_kids").is_some() {
                    assert_eq!(sorted(verified.authenticated_kids.clone()), sorted(str_list(expect, "authenticated_kids")), "{id}");
                }
                if expect.get("ignored_witness_kids").is_some() {
                    assert_eq!(sorted(verified.ignored_witness_kids.clone()), sorted(str_list(expect, "ignored_witness_kids")), "{id}");
                }
                assert_eq!(verified.payload.challenge.len(), 64, "{id}");
                assert!(expect.get("pins_unchanged").is_none() || ticket_pins.records == pins_before.records);
            }
            (false, Err(err)) => {
                assert_eq!(err.reason_code(), vs(expect, "reason"), "{id}: reason ({err})");
                if let Some(kid) = expect.get("offending_kid").and_then(|x| x.as_str()) {
                    assert_eq!(err.offending_kid(), Some(kid), "{id}: offending_kid");
                }
            }
            (true, Err(err)) => panic!("{id}: expected accepted, got {err} ({})", err.reason_code()),
            (false, Ok(_)) => panic!("{id}: expected rejection {}", vs(expect, "reason")),
        }
    }

    // Context, expiry, and single-use checks on the valid dual-signed ticket.
    let v0 = &vectors[0];
    let resp = vobj(v0, "response");
    let ticket_val = vobj(resp, "ticket");
    let payload = vobj(ticket_val, "payload");
    let pins_fixture = vobj(v0, "pins");
    let ticket_pins = PinSet::from_bindings(
        parse_key_list(
            match pins_fixture.get("password_ticket_keys") {
                Some(Value::Array(a)) => a,
                _ => panic!(),
            },
            PURPOSE_PASSWORD_TICKET,
        )
        .unwrap(),
    )
    .unwrap();
    let issued = parse_timestamp(vs(payload, "issued_at")).unwrap();
    let expires = parse_timestamp(vs(payload, "expires")).unwrap();
    let issued_ctx = TicketContext {
        expected_target_id: Some("dev_work_pc"),
        peer_ids: Some(&["dev_phone_a"]),
        expected_challenge: Some(vs(payload, "challenge")),
        now: Some(issued),
    };
    let verified = verify_password_ticket_value(resp, &ticket_pins, &issued_ctx).unwrap();

    let mut replay = TicketReplayGuard::new();
    replay.redeem(&verified).unwrap();
    assert_eq!(replay.redeem(&verified).unwrap_err().reason_code(), "ticket_replayed");

    let expired_ctx = TicketContext { now: Some(expires + 1), ..issued_ctx.clone() };
    assert_eq!(
        verify_password_ticket_value(resp, &ticket_pins, &expired_ctx).unwrap_err().reason_code(),
        "ticket_expired"
    );
    let future_ctx = TicketContext { now: Some(issued - 301), ..issued_ctx.clone() };
    assert_eq!(
        verify_password_ticket_value(resp, &ticket_pins, &future_ctx).unwrap_err().reason_code(),
        "ticket_not_yet_valid"
    );
    let wrong_target_ctx = TicketContext { expected_target_id: Some("dev_other_pc"), ..issued_ctx.clone() };
    assert_eq!(
        verify_password_ticket_value(resp, &ticket_pins, &wrong_target_ctx).unwrap_err().reason_code(),
        "ticket_target_mismatch"
    );
    let wrong_peers_ctx = TicketContext { peer_ids: Some(&["dev_someone_else"]), ..issued_ctx.clone() };
    assert_eq!(
        verify_password_ticket_value(resp, &ticket_pins, &wrong_peers_ctx).unwrap_err().reason_code(),
        "ticket_source_not_in_peers"
    );
    let zero_challenge = "0".repeat(64);
    let wrong_challenge_ctx = TicketContext { expected_challenge: Some(zero_challenge.as_str()), ..issued_ctx.clone() };
    let err = verify_password_ticket_value(resp, &ticket_pins, &wrong_challenge_ctx).unwrap_err();
    assert_eq!(err.offending_field(), Some("challenge"));
    // Host-policy keys alone never verify a password ticket (distinct key purposes).
    let host_only_pins = {
        let hp_file = load_vector_file("host-policy.json");
        let hp0 = varr(&hp_file, "vectors").first().unwrap();
        let hp = pins_from_host_policy_fixture(vobj(hp0, "pins"));
        hp.host_policy_keys
    };
    assert_eq!(
        verify_password_ticket_value(resp, &host_only_pins, &issued_ctx).unwrap_err().reason_code(),
        "no_pinned_signature"
    );
    // Tampered top-level expires_at fails closed even with valid signatures.
    let mut tampered = resp.clone();
    tampered = set_field(&tampered, "expires_at", Value::str("2026-01-01T00:00:46Z"));
    assert_eq!(
        verify_password_ticket_value(&tampered, &ticket_pins, &issued_ctx).unwrap_err().reason_code(),
        "ticket_expires_at_mismatch"
    );
}

// ---------------------------------------------------------------------------------------
// Target certificate vectors
// ---------------------------------------------------------------------------------------

#[test]
fn target_certificate_vectors() {
    let file = load_vector_file("target-certificate.json");
    assert_eq!(vs(&file, "signing_prefix"), TARGET_CERTIFICATE_PREFIX);
    let vectors = varr(&file, "vectors");
    assert!(vectors.len() >= 2);
    for v in vectors {
        let id = vs(v, "id");
        let doc = vobj(v, "document");
        let verified = verify_standalone(doc, vs(v, "kid"), vs(v, "public_key"), vs(v, "signature"))
            .unwrap_or_else(|e| panic!("{id}: {e}"));
        let canonical = to_canonical_string(doc);
        assert_eq!(canonical, vs(v, "canonical_document"), "{id}");
        assert_eq!(verified.canonical_document, canonical, "{id}");
        assert_eq!(
            format!("{TARGET_CERTIFICATE_PREFIX}{canonical}"),
            vs(v, "signing_input_utf8"),
            "{id}"
        );
        assert_eq!(
            sha256_hex(format!("{TARGET_CERTIFICATE_PREFIX}{canonical}").as_bytes()),
            vs(v, "signing_input_sha256_hex"),
            "{id}"
        );
        let expect = vobj(v, "expect");
        assert_eq!(verified.certificate.revision as i64, vi(expect, "revision"), "{id}");
        assert_eq!(verified.certificate.certificate_id, vs(expect, "certificate_id"), "{id}");
        assert_eq!(verified.certificate.target_id, vs(expect, "target_id"), "{id}");
        assert!(verified.certificate.not_before < verified.certificate.not_after);
        // Canonical round-trip.
        assert_eq!(to_canonical_string(&verified.certificate.to_value()), canonical, "{id}");
        // Tampered revision fails signature verification.
        let mut tampered = doc.clone();
        tampered = set_field(&tampered, "revision", Value::Int(vi(doc, "revision") + 1));
        let err = verify_standalone(&tampered, vs(v, "kid"), vs(v, "public_key"), vs(v, "signature"))
            .unwrap_err();
        assert_eq!(err.reason_code(), "certificate_signature_invalid");
        // Certificate IDs are lowercase hex, never JSON numbers.
        assert!(TargetCertificate::parse(doc).is_ok());
        let mut numeric_id = doc.clone();
        numeric_id = set_field(&numeric_id, "certificate_id", Value::Int(12345));
        assert!(TargetCertificate::parse(&numeric_id).is_err());
    }
}

// ---------------------------------------------------------------------------------------
// Bootstrap bundle / fingerprint / locator vectors
// ---------------------------------------------------------------------------------------

#[test]
fn bootstrap_vectors_bundle_fingerprint_and_locators() {
    let file = load_vector_file("bootstrap.json");
    assert_eq!(vs(&file, "protocol"), "ownmesh-bootstrap-v1");
    let logical_now = parse_timestamp("2026-01-01T00:05:00Z").unwrap();
    let opts = BundleOptions {
        now: Some(logical_now),
        allow_insecure_http: false,
        client_version: Some("1.0.0"),
    };
    let vectors = varr(&file, "vectors");
    assert!(vectors.len() >= 2);
    for v in vectors {
        let id = vs(v, "id");
        let canonical = vs(v, "canonical_signed_bundle");
        assert!(canonical.len() <= 8192, "{id}: bundle > 8 KiB");
        assert_eq!(canonical.len() as i64, vi(v, "canonical_signed_bundle_bytes"), "{id}");
        assert_eq!(
            sha256_hex(canonical.as_bytes()),
            vs(v, "canonical_signed_bundle_sha256"),
            "{id}: canonical signed bundle sha"
        );
        let bundle_value = vobj(v, "bundle");
        assert_eq!(to_canonical_string(bundle_value), canonical, "{id}: bundle canonical bytes");
        let verified = verify_bundle(canonical, &opts).unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(verified.canonical_signed_bundle, canonical, "{id}");
        assert_eq!(verified.signing_input, vs(v, "signing_input_without_signature"), "{id}");
        assert_eq!(
            sha256_hex(verified.signing_input.as_bytes()),
            vs(v, "signing_input_sha256_hex"),
            "{id}: signing input sha"
        );
        assert_eq!(verified.fingerprint, vs(v, "fingerprint"), "{id}: fingerprint");
        assert_eq!(verified.fingerprint_display, vs(v, "fingerprint_display"), "{id}: display");
        assert_eq!(verified.fingerprint_display, fingerprint_display(&verified.fingerprint));
        assert_eq!(verified.signer_kid, vs(v, "signer_kid"), "{id}: signer");
        assert_eq!(verified.signer_status.as_str(), vs(v, "signer_status"), "{id}");
        let expect = vobj(v, "expect");
        assert_eq!(expect.get("schema_valid"), Some(&Value::Bool(true)));
        assert_eq!(expect.get("signature_valid"), Some(&Value::Bool(true)));
        assert_eq!(verified.fingerprint.len(), 64);
        assert!(verified.fingerprint.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

        // Locator from the verified bundle matches the vector and round-trips.
        let locator_str = verified.locator().unwrap();
        assert_eq!(locator_str, vs(v, "locator"), "{id}: built locator");
        assert_eq!(locator_str.len() as i64, vi(v, "locator_bytes"), "{id}");
        assert!(locator_str.len() <= 512);
        let parsed = parse_locator(&locator_str).unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(parsed.to_locator_string(), locator_str);
        assert_eq!(parsed.portal_origin, verified.bundle.portal_origin);
        assert_eq!(parsed.bootstrap_id, verified.bundle.bootstrap_id);
        assert_eq!(parsed.fingerprint, verified.fingerprint);
        assert_eq!(parsed.raw_len, locator_str.len());
        assert_eq!(parsed.bundle_fetch_url(), format!("{}/api/v1/bootstrap/{}", verified.bundle.portal_origin, verified.bundle.bootstrap_id));
        // Fetch-confirmation validation binds s/b/f.
        let fetched = verify_bundle_for_locator(&parsed, canonical, &opts).unwrap();
        assert_eq!(fetched.fingerprint, verified.fingerprint);
        // Bootstrap-derived initial authority trust seeds active/next keys.
        let trust = verified.seed_trust_state().unwrap();
        assert_eq!(trust.keys.len(), verified.bundle.authority_keys.len());
        assert_eq!(trust.trusted_key("ta_k0").unwrap().key.status, AuthorityStatus::Active);
        assert_eq!(trust.trusted_key("ta_k1").unwrap().key.status, AuthorityStatus::Next);
        let pins = verified.initial_host_pins();
        assert_eq!(pins.host_policy_keys.len(), 1);
        assert_eq!(pins.password_ticket_keys.len(), 1);
    }

    // Valid locator vectors.
    let locators = vobj(&file, "locators");
    for case in varr(locators, "valid") {
        let locator = vs(case, "locator");
        let expect = vobj(case, "expect");
        let parsed = parse_locator(locator).unwrap_or_else(|e| panic!("{}: {e}", vs(case, "id")));
        assert_eq!(parsed.portal_origin, vs(expect, "s"));
        assert_eq!(parsed.bootstrap_id, vs(expect, "b"));
        assert_eq!(parsed.fingerprint, vs(expect, "f"));
        assert_eq!(parsed.raw_len as i64, vi(expect, "bytes"));
        assert_eq!(
            parsed.development_only,
            matches!(expect.get("development_only"), Some(Value::Bool(true))),
            "{}: development_only",
            vs(case, "id")
        );
        assert_eq!(parsed.to_locator_string(), locator, "{}: canonical roundtrip", vs(case, "id"));
    }
    // Invalid locator vectors: exact frozen error codes.
    let mut count = 0;
    for case in varr(locators, "invalid") {
        let locator = vs(case, "locator");
        let expect = vobj(case, "expect");
        let err = parse_locator(locator).expect_err(&format!("{} should be rejected", vs(case, "id")));
        assert_eq!(
            err.code(),
            vs(expect, "error"),
            "{}: locator error",
            vs(case, "id")
        );
        count += 1;
    }
    assert!(count >= 20, "expected the full invalid locator vector set, got {count}");
}

#[test]
fn bootstrap_bundle_rejections_and_binding() {
    let file = load_vector_file("bootstrap.json");
    let vectors = varr(&file, "vectors");
    let v0 = &vectors[0];
    let canonical = vs(v0, "canonical_signed_bundle");
    let logical_now = parse_timestamp("2026-01-01T00:05:00Z").unwrap();
    let opts = BundleOptions {
        now: Some(logical_now),
        allow_insecure_http: false,
        client_version: Some("1.0.0"),
    };
    let verified = verify_bundle(canonical, &opts).unwrap();

    // Oversize input is rejected by byte length.
    let oversized = format!("{canonical}{}", " ".repeat(8192));
    let err = verify_bundle(&oversized, &opts).unwrap_err();
    assert_eq!(err.reason_code(), "bundle_too_large");

    // Expiry and future-issued checks.
    let expired_opts = BundleOptions { now: Some(parse_timestamp("2026-01-01T00:15:01Z").unwrap()), ..opts.clone() };
    assert_eq!(verify_bundle(canonical, &expired_opts).unwrap_err().reason_code(), "bundle_expired");
    let early_opts = BundleOptions { now: Some(parse_timestamp("2025-12-31T23:54:59Z").unwrap()), ..opts.clone() };
    assert_eq!(verify_bundle(canonical, &early_opts).unwrap_err().reason_code(), "bundle_not_yet_valid");

    // Tampered signed bytes invalidate the signature (or canonical JSON parse).
    let tampered = canonical.replace("\"name\":\"workstation-1\"", "\"name\":\"workstation-2\"");
    assert_ne!(tampered, canonical);
    let err = verify_bundle(&tampered, &opts).unwrap_err();
    assert_eq!(err.reason_code(), "bundle_signer_not_eligible");

    // Non-canonical JSON with the same fields is accepted (signature covers canonical form)
    // as long as it is <= 8 KiB; fingerprint is recomputed over canonical form.
    let pretty = serde_like_reformat(&verified.raw);
    let verified_pretty = verify_bundle(&pretty, &opts).unwrap();
    assert_eq!(verified_pretty.fingerprint, verified.fingerprint);

    // Locator binding checks.
    let loc0 = parse_locator(vs(v0, "locator")).unwrap();
    let v1 = &vectors[1];
    let err = verify_bundle_for_locator(&loc0, vs(v1, "canonical_signed_bundle"), &opts).unwrap_err();
    assert_eq!(err.offending_field(), Some("bootstrap_id"));
    let mut loc_wrong_b = loc0.clone();
    loc_wrong_b.bootstrap_id = "0".repeat(32);
    let err = verify_bundle_for_locator(&loc_wrong_b, canonical, &opts).unwrap_err();
    assert_eq!(err.offending_field(), Some("bootstrap_id"));
    let mut loc_wrong_f = loc0.clone();
    loc_wrong_f.fingerprint = "0".repeat(64);
    let err = verify_bundle_for_locator(&loc_wrong_f, canonical, &opts).unwrap_err();
    assert_eq!(err.offending_field(), Some("fingerprint"));

    // Bundle signature must verify under an included active/retiring key; flipping the
    // signer status in a copy must not let a `next` key authenticate.
    let mut with_next_only = verified.raw.clone();
    let keys: Vec<Value> = varr(&with_next_only, "authority_keys")
        .iter()
        .map(|k| {
            let mut m = k.as_object().unwrap().clone();
            if vs(k, "kid") == "ta_k0" {
                m.insert("status".into(), Value::str("next"));
            }
            Value::Object(m)
        })
        .collect();
    with_next_only = set_field(&with_next_only, "authority_keys", Value::Array(keys));
    let err = verify_bundle(&to_canonical_string(&with_next_only), &opts).unwrap_err();
    assert_eq!(err.reason_code(), "bundle_signer_not_eligible");

    // minimum client version blocks older clients.
    let newer_opts = BundleOptions { client_version: Some("0.9.0"), ..opts.clone() };
    // (Current bundles have no metadata; this exercises the default acceptance path.)
    assert!(verify_bundle(canonical, &newer_opts).is_ok());
}

/// Re-serialize with whitespace and unsorted keys (still valid JSON) to prove the
/// fingerprint is computed over canonical bytes, not input bytes.
fn serde_like_reformat(value: &Value) -> String {
    fn go(v: &Value, indent: usize, out: &mut String) {
        match v {
            Value::Object(m) => {
                out.push_str("{\n");
                let mut first = true;
                for (k, val) in m {
                    if !first {
                        out.push_str(",\n");
                    }
                    first = false;
                    out.push_str(&" ".repeat(indent + 2));
                    out.push_str(&to_canonical_string(&Value::Str(k.clone())));
                    out.push_str(": ");
                    go(val, indent + 2, out);
                }
                out.push('\n');
                out.push_str(&" ".repeat(indent));
                out.push('}');
            }
            Value::Array(a) => {
                out.push('[');
                for (i, item) in a.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    go(item, indent, out);
                }
                out.push(']');
            }
            other => out.push_str(&to_canonical_string(other)),
        }
    }
    let mut s = String::new();
    go(value, 0, &mut s);
    s
}

// ---------------------------------------------------------------------------------------
// Lease + verified host policy integration (monotonic deadline; clock skew 卤300 s)
// ---------------------------------------------------------------------------------------

#[test]
fn lease_deadline_from_verified_host_policy_with_clock_skew() {
    let hp = load_vector_file("host-policy.json");
    let vectors = varr(&hp, "vectors");
    let v0 = &vectors[0];
    let payload = vobj(vobj(v0, "envelope"), "payload");
    let pins = pins_from_host_policy_fixture(vobj(v0, "pins"));
    let issued = parse_timestamp(vs(payload, "issued_at")).unwrap();
    let expires = parse_timestamp(vs(payload, "expires_at")).unwrap();

    let clock = std::sync::Arc::new(ManualClock::new(1_000_000));
    let expired_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let ec = expired_calls.clone();
    let callbacks = LeaseCallbacks {
        on_expire: Some(std::sync::Arc::new(move || {
            ec.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        })),
        on_policy_change: None,
    };
    let mut lease = LeaseTracker::new(clock.clone(), callbacks);

    // Host wall clock at -300 s / 0 s: verification succeeds, the signed duration stays
    // 120 s and the lease deadline is fetch_start + 120 s in both cases.
    for skew in [-300i64, 0] {
        let ctx = HostPolicyContext {
            expected_nonce: Some(vs(payload, "nonce")),
            expected_target_id: Some(vs(payload, "target_id")),
            now: Some(issued + skew),
            last_applied_policy_revision: None,
            ttl_max_s: 300,
        };
        let verified = verify_host_policy_value(vobj(v0, "envelope"), &pins, &ctx).unwrap();
        assert_eq!(verified.signed_duration_s, expires - issued);
        let fetch_start = lease.begin_fetch();
        let status = lease
            .install_lease(fetch_start, verified.signed_duration_s, verified.payload.policy_revision)
            .unwrap();
        assert_eq!(status.deadline_ms, Some(clock.get() + 120_000));
        assert!(status.deadline_ms.unwrap() <= clock.get() + 300_000);
        clock.advance(1_000);
    }
    // Host wall clock +300 s ahead: a 120 s policy is already expired by wall clock; the
    // host fails closed and no lease is installed from it. Local clock skew never extends
    // the authorization window.
    let ahead_ctx = HostPolicyContext {
        expected_nonce: Some(vs(payload, "nonce")),
        expected_target_id: Some(vs(payload, "target_id")),
        now: Some(issued + 300),
        last_applied_policy_revision: None,
        ttl_max_s: 300,
    };
    assert_eq!(
        verify_host_policy_value(vobj(v0, "envelope"), &pins, &ahead_ctx)
            .unwrap_err()
            .reason_code(),
        "policy_expired"
    );
    // Delayed response: fetch at T, 100 s of network delay, 120 s signed duration -> only
    // 20 s remain; receipt time never adds a full TTL.
    let fetch_start = lease.begin_fetch();
    clock.advance(100_000);
    let ctx = HostPolicyContext {
        expected_nonce: Some(vs(payload, "nonce")),
        expected_target_id: Some(vs(payload, "target_id")),
        now: Some(issued),
        last_applied_policy_revision: None,
        ttl_max_s: 300,
    };
    let verified = verify_host_policy_value(vobj(v0, "envelope"), &pins, &ctx).unwrap();
    let st = lease
        .install_lease(fetch_start, verified.signed_duration_s, verified.payload.policy_revision)
        .unwrap();
    assert_eq!(st.remaining_ms, 20_000);
    // Suspend past expiry closes everything via the callback.
    clock.advance(3_600_000);
    assert_eq!(lease.on_resume(), Err(TrustError::LeaseExpired));
    assert_eq!(expired_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(lease.phase(), LeasePhase::Expired);
    assert!(lease.clock().suspend_inclusive());
}

// Suppress unused-import warnings for helpers used only in some cfg/test paths.
#[test]
fn key_helpers_are_consistent() {
    let file = load_vector_file("inventory.json");
    let first = varr(&file, "vectors").first().unwrap();
    let state = TrustState::from_fixture(vobj(first, "trust_state")).unwrap();
    let tk: &TrustedKey = state.trusted_key("ta_k0").unwrap();
    assert_eq!(tk.key.binding.purpose, PURPOSE_TARGET_AUTHORITY);
    let keys = parse_authority_key_list(
        varr(vobj(vobj(first, "envelope"), "payload"), "authority_keys"),
        PURPOSE_TARGET_AUTHORITY,
    )
    .unwrap();
    assert_eq!(keys.len(), 2);
    validate_kid(&keys[0].binding.kid).unwrap();
    let hint: Option<KeyBinding> = None;
    assert!(hint.is_none());
}
