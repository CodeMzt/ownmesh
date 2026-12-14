//! Durable host key pins (`policy-keys.json`): path contracts, atomic first-boot-only
//! initialization, corruption/missing fail-closed behaviour, forward-only tombstones.

use std::fs;
use std::path::{Path, PathBuf};

use ownmesh_trust::json::{parse_json, Value};
use ownmesh_trust::keys::{KeyBinding, PURPOSE_HOST_POLICY, PURPOSE_PASSWORD_TICKET};
use ownmesh_trust::pin_state::{
    default_pin_path, linux_pin_path, load_pin_state, marker_path, open_or_initialize_pin_state,
    persist_pin_state, windows_pin_path, InitialPins, PinSet, PinState, PinStatus,
};

fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../contracts/protocol/vectors")
}

fn hp_pins() -> (Vec<KeyBinding>, Vec<KeyBinding>) {
    let text = fs::read_to_string(vectors_dir().join("host-policy.json")).unwrap();
    let file = parse_json(&text).unwrap();
    let pins = file
        .get("vectors")
        .and_then(|v| match v {
            Value::Array(a) => a.first(),
            _ => None,
        })
        .and_then(|v| v.get("pins"))
        .unwrap();
    let parse = |key: &str, purpose: &str| -> Vec<KeyBinding> {
        match pins.get(key) {
            Some(Value::Array(a)) => a
                .iter()
                .map(|k| KeyBinding::parse(k, purpose).unwrap())
                .collect(),
            _ => Vec::new(),
        }
    };
    (
        parse("host_policy_keys", PURPOSE_HOST_POLICY),
        parse("password_ticket_keys", PURPOSE_PASSWORD_TICKET),
    )
}

fn temp_dir(tag: &str) -> PathBuf {
    let mut nonce = [0u8; 8];
    getrandom::getrandom(&mut nonce).unwrap();
    let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let dir = std::env::temp_dir().join(format!("ownmesh-pin-test-{tag}-{hex}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn contract_paths_linux_and_windows() {
    assert_eq!(
        linux_pin_path(),
        PathBuf::from("/var/lib/ownmesh/host-agent/policy-keys.json")
    );
    #[cfg(windows)]
    assert_eq!(
        linux_pin_path().to_string_lossy().replace('\\', "/"),
        "/var/lib/ownmesh/host-agent/policy-keys.json"
    );
    assert_eq!(
        windows_pin_path(Some(std::ffi::OsStr::new(r"D:\ProgramData"))),
        PathBuf::from(r"D:\ProgramData\OwnMesh\host-agent\policy-keys.json")
    );
    assert_eq!(
        windows_pin_path(None),
        PathBuf::from(r"C:\ProgramData\OwnMesh\host-agent\policy-keys.json")
    );
    assert_eq!(
        windows_pin_path(Some(std::ffi::OsStr::new(""))),
        PathBuf::from(r"C:\ProgramData\OwnMesh\host-agent\policy-keys.json")
    );
    let default = default_pin_path();
    #[cfg(windows)]
    {
        let expected_suffix = Path::new("OwnMesh").join("host-agent").join("policy-keys.json");
        assert!(default.ends_with(&expected_suffix), "default path was {}", default.display());
    }
    #[cfg(not(windows))]
    {
        assert_eq!(default, linux_pin_path());
    }
    assert_eq!(
        marker_path(Path::new("/var/lib/ownmesh/host-agent/policy-keys.json")),
        PathBuf::from("/var/lib/ownmesh/host-agent/policy-keys.json.initialized")
    );
}

#[test]
fn first_boot_uses_initial_pins_once_then_never_falls_back() {
    let tmp = TempDir(temp_dir("boot"));
    let dir = tmp.0.join("host-agent");
    let path = dir.join("policy-keys.json");
    let (hp, pt) = hp_pins();
    let initial = InitialPins {
        host_policy_keys: hp.clone(),
        password_ticket_keys: pt.clone(),
    };

    // No state, no pins -> fail closed.
    assert_eq!(
        open_or_initialize_pin_state(&path, None).unwrap_err().reason_code(),
        "pin_state_uninitialized"
    );
    assert!(!path.exists());

    // Genuine first boot: initial pins are written atomically + marker.
    let loaded = open_or_initialize_pin_state(&path, Some(&initial)).unwrap();
    assert!(loaded.initialized_now);
    assert_eq!(loaded.state.host_policy_keys.current_kids(), vec!["hp_k0"]);
    assert_eq!(loaded.state.password_ticket_keys.current_kids(), vec!["pt_k0"]);
    assert!(path.exists());
    assert!(marker_path(&path).exists());
    assert!(dir.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "state file must be 0600");
        let dmode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dmode, 0o700, "state dir must be 0700");
    }
    // No leftover temp files.
    let leftovers: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".tmp-"))
        .collect();
    assert!(leftovers.is_empty(), "temp files left behind: {leftovers:?}");
    // Persisted JSON contains only pins (no grants/peers/leases) and is canonical + newline.
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.ends_with('\n'));
    let value = parse_json(&text).unwrap();
    let obj = value.as_object().unwrap();
    let keys: Vec<&String> = obj.keys().collect();
    assert_eq!(
        keys,
        vec!["host_policy_keys", "last_verified_policy_revision", "password_ticket_keys", "schema"]
    );
    assert!(text.to_lowercase().contains("\"status\":\"current\""));

    // Restart with different stale installation pins: persisted state wins, not replaced.
    let mut stale = initial.clone();
    stale.host_policy_keys = vec![hp[0].clone()];
    let reloaded = open_or_initialize_pin_state(&path, Some(&stale)).unwrap();
    assert!(!reloaded.initialized_now);
    assert_eq!(reloaded.state, loaded.state);

    // Simulate updates: add a new host key, retire hp_k0, persist, reload.
    let (hp_all, pt_all) = {
        let text = fs::read_to_string(vectors_dir().join("host-policy.json")).unwrap();
        let file = parse_json(&text).unwrap();
        let v = match file.get("vectors") {
            Some(Value::Array(a)) => a.iter().find(|v| {
                v.get("id").and_then(|x| x.as_str()) == Some("overlap_dual_signed")
            }).unwrap(),
            _ => panic!(),
        };
        let pins = v.get("pins").unwrap();
        let parse = |key: &str, purpose: &str| -> Vec<KeyBinding> {
            match pins.get(key) {
                Some(Value::Array(a)) => a.iter().map(|k| KeyBinding::parse(k, purpose).unwrap()).collect(),
                _ => Vec::new(),
            }
        };
        (
            parse("host_policy_keys", PURPOSE_HOST_POLICY),
            parse("password_ticket_keys", PURPOSE_PASSWORD_TICKET),
        )
    };
    let mut updated = loaded.state.clone();
    updated.host_policy_keys = PinSet::from_bindings(vec![hp_all[0].clone(), hp_all[1].clone()]).unwrap();
    updated.password_ticket_keys = PinSet::from_bindings(pt_all.clone()).unwrap();
    updated.last_verified_policy_revision = Some(6);
    persist_pin_state(&path, &updated).unwrap();
    let reloaded2 = load_pin_state(&path).unwrap();
    assert_eq!(reloaded2, updated);
    assert_eq!(reloaded2.host_policy_keys.current_kids(), vec!["hp_k0", "hp_k1"]);

    // Now retire hp_k0 by announcing only hp_k1.
    let mut retired = reloaded2.clone();
    retired.host_policy_keys = reloaded2
        .host_policy_keys
        .merge_announced(&[hp_all[1].clone()])
        .unwrap();
    persist_pin_state(&path, &retired).unwrap();
    let reloaded3 = load_pin_state(&path).unwrap();
    assert_eq!(reloaded3.host_policy_keys.get("hp_k0").unwrap().status, PinStatus::Retired);
    assert_eq!(reloaded3.host_policy_keys.current_kids(), vec!["hp_k1"]);
    assert_eq!(reloaded3.host_policy_keys.retired_kids(), vec!["hp_k0"]);
    // The tombstone persists with its immutable binding.
    assert_eq!(
        reloaded3.host_policy_keys.get("hp_k0").unwrap().key,
        hp_all[0]
    );
}

#[test]
fn missing_or_corrupt_state_fails_closed_and_never_uses_stale_pins() {
    let tmp = TempDir(temp_dir("corrupt"));
    let path = tmp.0.join("policy-keys.json");
    let (hp, pt) = hp_pins();
    let initial = InitialPins {
        host_policy_keys: hp.clone(),
        password_ticket_keys: pt.clone(),
    };
    // Marker exists but state missing -> fail closed even with initial pins supplied.
    fs::write(marker_path(&path), b"initialized\n").unwrap();
    let err = open_or_initialize_pin_state(&path, Some(&initial)).unwrap_err();
    assert_eq!(err.reason_code(), "pin_state_missing");
    assert_eq!(err.stable_code().as_str(), "PIN_STATE_MISSING");
    assert!(!path.exists(), "must not recreate state from stale installation pins");
    fs::remove_file(marker_path(&path)).unwrap();

    // Initialize properly, then corrupt the file in several ways.
    let good = open_or_initialize_pin_state(&path, Some(&initial)).unwrap();
    let good_text = fs::read_to_string(&path).unwrap();

    let cases: Vec<(&str, String, &str)> = vec![
        ("garbage", "{not json".into(), "pin_state_corrupt"),
        ("truncated", good_text[..good_text.len() / 2].to_string(), "pin_state_corrupt"),
        (
            "unknown-field",
            good_text.replace("\"schema\":1", "\"schema\":1,\"grants\":[]"),
            "pin_state_corrupt",
        ),
        (
            "duplicate-key",
            good_text.replace(
                "\"schema\":1",
                "\"schema\":1,\"schema\":1",
            ),
            "pin_state_corrupt",
        ),
        (
            "wrong-pin-status",
            good_text.replace("\"status\":\"current\"", "\"status\":\"active\""),
            "pin_state_corrupt",
        ),
        (
            "wrong-purpose",
            good_text.replace("\"purpose\":\"host-policy\"", "\"purpose\":\"password-ticket\""),
            "pin_state_corrupt",
        ),
        (
            "schema-version",
            good_text.replace("\"schema\":1", "\"schema\":2"),
            "pin_state_version_unsupported",
        ),
        (
            "empty-host-pins",
            good_text.replace(
                &good_text[good_text.find("\"host_policy_keys\":[").unwrap()..good_text.find(",\"last_verified_policy_revision\"").unwrap()],
                "\"host_policy_keys\":[]",
            ),
            "pin_state_corrupt",
        ),
    ];
    for (name, content, want) in cases {
        fs::write(&path, &content).unwrap();
        let err = open_or_initialize_pin_state(&path, Some(&initial))
            .unwrap_err();
        assert_eq!(err.reason_code(), want, "case {name}: {err}");
        assert_eq!(err.stable_code().as_str(), "PIN_STATE_CORRUPT", "case {name}");
    }
    // Restoring the valid file recovers state; persisted state is not replaced by stale pins.
    fs::write(&path, &good_text).unwrap();
    let restored = open_or_initialize_pin_state(&path, None).unwrap();
    assert_eq!(restored.state, good.state);
    assert!(!restored.initialized_now);
    // load_pin_state on missing file fails closed.
    let missing = tmp.0.join("nope").join("policy-keys.json");
    assert_eq!(load_pin_state(&missing).unwrap_err().reason_code(), "pin_state_missing");
}

#[test]
fn pin_merge_is_forward_only_with_immutable_bindings() {
    let text = fs::read_to_string(vectors_dir().join("host-policy.json")).unwrap();
    let file = parse_json(&text).unwrap();
    let vectors = match file.get("vectors") {
        Some(Value::Array(a)) => a.clone(),
        _ => panic!(),
    };
    let overlap = vectors
        .iter()
        .find(|v| v.get("id").and_then(|x| x.as_str()) == Some("overlap_dual_signed"))
        .unwrap();
    let pins = overlap.get("pins").unwrap();
    let hp: Vec<KeyBinding> = match pins.get("host_policy_keys") {
        Some(Value::Array(a)) => a.iter().map(|k| KeyBinding::parse(k, PURPOSE_HOST_POLICY).unwrap()).collect(),
        _ => panic!(),
    };
    let old_only = PinSet::from_bindings(vec![hp[0].clone()]).unwrap();
    let merged = old_only.merge_announced(&hp).unwrap();
    assert_eq!(merged.current_kids(), vec!["hp_k0", "hp_k1"]);

    // Binding material for an existing kid cannot change.
    let mut changed = hp[1].clone();
    changed.public_key = hp[0].public_key.clone();
    assert_eq!(
        merged.merge_announced(&[hp[0].clone(), changed]).unwrap_err().reason_code(),
        "pin_state_binding_conflict"
    );
    // Announcing only hp_k1 retires hp_k0 (tombstone retained).
    let retired = merged.merge_announced(&[hp[1].clone()]).unwrap();
    assert_eq!(retired.current_kids(), vec!["hp_k1"]);
    assert_eq!(retired.retired_kids(), vec!["hp_k0"]);
    assert_eq!(retired.get("hp_k0").unwrap().key, hp[0]);
    // A retired kid cannot be re-announced (no reactivation).
    assert_eq!(
        retired.merge_announced(&[hp[0].clone(), hp[1].clone()]).unwrap_err().reason_code(),
        "retired_key_reannounced"
    );
    // Merging the same announcement again is stable.
    assert_eq!(retired.merge_announced(&[hp[1].clone()]).unwrap(), retired);

    // Strict JSON roundtrip of PinState.
    let (hp0, pt0) = hp_pins();
    let mut state = PinState::from_initial_pins(&InitialPins {
        host_policy_keys: hp0.clone(),
        password_ticket_keys: pt0.clone(),
    })
    .unwrap();
    state.last_verified_policy_revision = Some(5);
    let json = state.to_canonical_json();
    assert_eq!(PinState::from_json(&json).unwrap(), state);
    assert!(!json.contains("grant"));
    assert!(!json.contains("peer"));
    assert!(!json.contains("deadline"));
}
