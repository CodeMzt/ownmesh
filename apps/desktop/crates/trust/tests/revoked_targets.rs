//! Signed inventory revocation list tests (`docs/design/02` §4.6).
//!
//! Wire entries are objects `{target_id, revoked_at}`; the legacy string array
//! is rejected. Digest and signature checks stay on the unconverted payload.

use std::fs;
use std::path::{Path, PathBuf};

use ownmesh_trust::crypto::{
    sha256_hex, sign_prefixed_b64, INVENTORY_PREFIX, TARGET_CERTIFICATE_PREFIX,
};
use ownmesh_trust::encoding::parse_timestamp;
use ownmesh_trust::envelope::Envelope;
use ownmesh_trust::error::TrustError;
use ownmesh_trust::inventory::{content_digest_input, verify_inventory, TrustState};
use ownmesh_trust::json::{parse_json, to_canonical_string, Value};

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
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("missing string field {key}"))
}

fn vobj<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get(key).unwrap_or_else(|| panic!("missing object field {key}"))
}

fn varr<'a>(v: &'a Value, key: &str) -> &'a Vec<Value> {
    match v.get(key) {
        Some(Value::Array(a)) => a,
        _ => panic!("missing array field {key}"),
    }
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

fn seed_for(kid: &str) -> [u8; 32] {
    let file = load_vector_file("test-keys.json");
    let key = varr(&file, "keys")
        .iter()
        .find(|k| vs(k, "kid") == kid)
        .unwrap_or_else(|| panic!("missing test key {kid}"));
    let bytes = hex_decode(vs(key, "seed_hex"));
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    seed
}

fn initial_parts() -> (Value, Value) {
    let file = load_vector_file("inventory.json");
    let vector = varr(&file, "vectors")
        .iter()
        .find(|v| vs(v, "id") == "initial_issuance")
        .expect("initial_issuance vector");
    (
        vobj(vobj(vector, "envelope"), "payload").clone(),
        vobj(vector, "trust_state").clone(),
    )
}

fn with_field(payload: &Value, key: &str, value: Value) -> Value {
    let mut map = payload
        .as_object()
        .expect("payload object")
        .clone();
    map.insert(key.to_string(), value);
    Value::Object(map)
}

fn revoked_entry(target_id: &str, revoked_at: &str) -> Value {
    Value::object([
        ("target_id", Value::str(target_id)),
        ("revoked_at", Value::str(revoked_at)),
    ])
}

fn target_with_id(
    original: &Value,
    seed: &[u8; 32],
    target_id: &str,
    name: &str,
    address: &str,
    certificate_id: &str,
) -> Value {
    let fingerprint = vs(original, "ssh_host_fingerprint");
    let document = Value::object([
        ("v", Value::Int(1)),
        ("target_id", Value::str(target_id)),
        ("addresses", Value::Array(vec![Value::str(address)])),
        ("transport", Value::str("exchange")),
        ("ssh_host_fingerprint", Value::str(fingerprint)),
        ("not_before", Value::str("2026-01-01T00:00:00Z")),
        ("not_after", Value::str("2026-06-30T00:00:00Z")),
        ("revision", Value::Int(1)),
        ("certificate_id", Value::str(certificate_id)),
    ]);
    let signature = sign_prefixed_b64(
        seed,
        TARGET_CERTIFICATE_PREFIX,
        &to_canonical_string(&document),
    );
    Value::object([
        ("target_id", Value::str(target_id)),
        ("name", Value::str(name)),
        ("addresses", Value::Array(vec![Value::str(address)])),
        ("transport", Value::str("exchange")),
        ("ssh_host_fingerprint", Value::str(fingerprint)),
        (
            "certificate",
            Value::object([
                ("document", document),
                ("signature", Value::str(signature)),
                ("kid", Value::str("ta_k0")),
            ]),
        ),
        ("grant", vobj(original, "grant").clone()),
    ])
}

fn valid_payload() -> (Value, Value) {
    let (original_payload, state_fixture) = initial_parts();
    let seed = seed_for("ta_k0");
    let original_target = varr(&original_payload, "targets")[0].clone();
    let second_target = target_with_id(
        &original_target,
        &seed,
        "dev_tablet",
        "tablet",
        "100.64.0.11",
        "22222222222222222222222222222222",
    );
    let payload = with_field(
        &with_field(
            &with_field(
                &with_field(
                    &original_payload,
                    "revision",
                    Value::Int(129),
                ),
                "sequence",
                Value::Int(43),
            ),
            "targets",
            Value::Array(vec![original_target, second_target]),
        ),
        "revoked_targets",
        Value::Array(vec![
            revoked_entry("dev_old_target", "2026-01-01T00:01:00Z"),
            revoked_entry("dev_other_revoked", "2026-01-01T00:01:30Z"),
        ]),
    );
    (payload, state_fixture)
}

fn signed_envelope(payload: &Value, kid: &str, seed: &[u8; 32]) -> Envelope {
    let canonical = to_canonical_string(payload);
    let signature = sign_prefixed_b64(seed, INVENTORY_PREFIX, &canonical);
    let envelope = Value::object([
        ("payload", payload.clone()),
        (
            "signatures",
            Value::Array(vec![Value::object([
                ("kid", Value::str(kid)),
                ("signature", Value::str(signature)),
            ])]),
        ),
    ]);
    Envelope::from_value(&envelope).expect("valid test envelope")
}

fn verify_with_state(payload: &Value, state_fixture: &Value) -> Result<ownmesh_trust::inventory::VerifiedInventory, TrustError> {
    let seed = seed_for("ta_k0");
    let envelope = signed_envelope(payload, "ta_k0", &seed);
    let state = TrustState::from_fixture(state_fixture).expect("fixture trust state");
    let now = parse_timestamp("2026-01-01T00:00:00Z").unwrap();
    verify_inventory(&envelope, &state, Some(now))
}

fn assert_payload_rejected(
    payload: &Value,
    state_fixture: &Value,
    expected_reason: &str,
    expected_field: Option<&str>,
) {
    let err = verify_with_state(payload, state_fixture).unwrap_err();
    assert_eq!(err.reason_code(), expected_reason);
    assert_eq!(err.offending_field(), expected_field);
}

#[test]
fn revoked_target_objects_verify_without_rejecting_active_targets() {
    let (payload, state_fixture) = valid_payload();
    let digest_input = content_digest_input(&payload).unwrap();
    assert!(digest_input.contains(
        r#""revoked_targets":[{"revoked_at":"2026-01-01T00:01:00Z","target_id":"dev_old_target"},{"revoked_at":"2026-01-01T00:01:30Z","target_id":"dev_other_revoked"}]"#
    ));
    let expected_digest = sha256_hex(digest_input.as_bytes());

    let seed = seed_for("ta_k0");
    let envelope = signed_envelope(&payload, "ta_k0", &seed);
    let state = TrustState::from_fixture(&state_fixture).unwrap();
    let now = parse_timestamp("2026-01-01T00:00:00Z").unwrap();
    let verified = verify_inventory(&envelope, &state, Some(now)).expect("valid revocation list");

    assert_eq!(verified.payload.revoked_targets, vec![
        "dev_old_target".to_string(),
        "dev_other_revoked".to_string(),
    ]);
    assert_eq!(verified.payload.targets.len(), 2);
    assert!(verified.payload.targets.iter().any(|t| t.target_id == "dev_work_pc"));
    assert!(verified.payload.targets.iter().any(|t| t.target_id == "dev_tablet"));
    assert_eq!(verified.certificates_verified.len(), 2);
    assert_eq!(verified.canonical_payload, to_canonical_string(&payload));
    assert_eq!(verified.payload.content_digest, expected_digest);
    assert_eq!(verified.new_state.highest_revision, Some(129));
    assert_eq!(verified.new_state.highest_sequence, Some(43));

    // Exact same signed envelope replays idempotently with the accepted state.
    let replay = verify_inventory(&envelope, &verified.new_state, Some(now)).unwrap();
    assert_eq!(replay.payload.revoked_targets, verified.payload.revoked_targets);
}

#[test]
fn revoked_target_entries_reject_legacy_strings_and_invalid_schema() {
    let (payload, state_fixture) = valid_payload();

    let legacy = with_field(
        &payload,
        "revoked_targets",
        Value::Array(vec![Value::str("dev_old_target")]),
    );
    assert_payload_rejected(&legacy, &state_fixture, "invalid_payload", None);

    let duplicate = with_field(
        &payload,
        "revoked_targets",
        Value::Array(vec![
            revoked_entry("dev_old_target", "2026-01-01T00:01:00Z"),
            revoked_entry("dev_old_target", "2026-01-01T00:02:00Z"),
        ]),
    );
    assert_payload_rejected(&duplicate, &state_fixture, "invalid_payload", None);

    let bad_id = with_field(
        &payload,
        "revoked_targets",
        Value::Array(vec![revoked_entry("bad target", "2026-01-01T00:01:00Z")]),
    );
    assert_payload_rejected(&bad_id, &state_fixture, "invalid_payload", None);

    let overlap = with_field(
        &payload,
        "revoked_targets",
        Value::Array(vec![revoked_entry("dev_tablet", "2026-01-01T00:01:00Z")]),
    );
    assert_payload_rejected(&overlap, &state_fixture, "invalid_payload", None);

    let missing_id = with_field(
        &payload,
        "revoked_targets",
        Value::Array(vec![Value::object([(
            "revoked_at",
            Value::str("2026-01-01T00:01:00Z"),
        )])]),
    );
    assert_payload_rejected(&missing_id, &state_fixture, "missing_field", Some("target_id"));

    let missing_time = with_field(
        &payload,
        "revoked_targets",
        Value::Array(vec![Value::object([(
            "target_id",
            Value::str("dev_old_target"),
        )])]),
    );
    assert_payload_rejected(&missing_time, &state_fixture, "missing_field", Some("revoked_at"));

    let unknown_field = with_field(
        &payload,
        "revoked_targets",
        Value::Array(vec![Value::object([
            ("target_id", Value::str("dev_old_target")),
            ("revoked_at", Value::str("2026-01-01T00:01:00Z")),
            ("reason", Value::str("retired")),
        ])]),
    );
    assert_payload_rejected(&unknown_field, &state_fixture, "unknown_field", Some("reason"));

    for bad_time in [
        "2026-01-01 00:01:00Z",
        "2026-01-01T00:01:00+00:00",
        "2026-02-30T00:01:00Z",
        "2026-1-01T00:01:00Z",
    ] {
        let payload = with_field(
            &payload,
            "revoked_targets",
            Value::Array(vec![revoked_entry("dev_old_target", bad_time)]),
        );
        assert_payload_rejected(&payload, &state_fixture, "invalid_timestamp", Some("revoked_at"));
    }
    let numeric_time = with_field(
        &payload,
        "revoked_targets",
        Value::Array(vec![Value::object([
            ("target_id", Value::str("dev_old_target")),
            ("revoked_at", Value::Int(1_767_225_600)),
        ])]),
    );
    assert_payload_rejected(&numeric_time, &state_fixture, "invalid_timestamp", Some("revoked_at"));
}

#[test]
fn revoked_target_objects_keep_digest_and_signature_protection() {
    let (payload, state_fixture) = valid_payload();
    let seed = seed_for("ta_k0");
    let envelope_value = Value::object([
        (
            "payload",
            payload.clone(),
        ),
        (
            "signatures",
            Value::Array(vec![Value::object([
                ("kid", Value::str("ta_k0")),
                (
                    "signature",
                    Value::str(sign_prefixed_b64(
                        &seed,
                        INVENTORY_PREFIX,
                        &to_canonical_string(&payload),
                    )),
                ),
            ])]),
        ),
    ]);
    let state = TrustState::from_fixture(&state_fixture).unwrap();
    let now = parse_timestamp("2026-01-01T00:00:00Z").unwrap();
    let baseline = verify_inventory(
        &Envelope::from_value(&envelope_value).unwrap(),
        &state,
        Some(now),
    )
    .unwrap();

    // Changing a revocation timestamp without re-signing must fail the signature.
    let mut tampered_payload_map = payload.as_object().unwrap().clone();
    tampered_payload_map.insert(
        "revoked_targets".to_string(),
        Value::Array(vec![
            revoked_entry("dev_old_target", "2026-01-01T00:09:00Z"),
            revoked_entry("dev_other_revoked", "2026-01-01T00:01:30Z"),
        ]),
    );
    let tampered_payload = Value::Object(tampered_payload_map);
    let mut tampered_envelope_map = envelope_value.as_object().unwrap().clone();
    tampered_envelope_map.insert("payload".to_string(), tampered_payload.clone());
    let err = verify_inventory(
        &Envelope::from_value(&Value::Object(tampered_envelope_map)).unwrap(),
        &state,
        Some(now),
    )
    .unwrap_err();
    assert_eq!(err.reason_code(), "signature_verification_failed");

    // Re-signing the changed revocation list is accepted, and the digest covers
    // the raw object values rather than an ID-only projection.
    let resigned = verify_with_state(&tampered_payload, &state_fixture).unwrap();
    assert_ne!(resigned.payload.content_digest, baseline.payload.content_digest);
    assert_ne!(
        content_digest_input(&tampered_payload).unwrap(),
        content_digest_input(&payload).unwrap()
    );
    assert_eq!(
        resigned.payload.revoked_targets,
        vec!["dev_old_target".to_string(), "dev_other_revoked".to_string()]
    );
}
