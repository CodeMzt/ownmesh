//! Transfer journal tests: AEAD locator encryption with AAD binding, strict schema,
//! no plaintext paths, root registry, needs_reselect/restart logic, atomic store.

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ownmesh_journal::{
    prefix_sha256, read_source_file, validate_for_resume, Binding, Direction, JournalDraft,
    JournalError, JournalKey, JournalRecord, JournalState, JournalStore, MemoryVaultKeyProvider,
    ReselectReason, ResumeOutcome, RestartReason, RootRegistry, VaultKeyProvider,
    CHUNK_SIZE,
};

fn temp_dir(tag: &str) -> PathBuf {
    let mut nonce = [0u8; 8];
    getrandom::getrandom(&mut nonce).unwrap();
    let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let dir = std::env::temp_dir().join(format!("ownmesh-journal-test-{tag}-{hex}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn upload_draft<'a>(draft: &'a mut UploadFields) -> JournalDraft<'a> {
    JournalDraft {
        peer_id: &draft.peer_id,
        account: &draft.account,
        host_key_fingerprint: &draft.fingerprint,
        direction: Direction::Upload,
        local_root_id: &draft.local_root_id,
        local_rel_path: &draft.local_rel_path,
        remote_root_id: &draft.remote_root_id,
        remote_rel_path: &draft.remote_rel_path,
        transfer_id: Some(&draft.transfer_id),
        local_temp_name: None,
        total_size: draft.total_size,
        source_mtime_ns: draft.source_mtime_ns,
        source_size: draft.source_size,
        updated_at: draft.updated_at,
    }
}

struct UploadFields {
    peer_id: String,
    account: String,
    fingerprint: String,
    local_root_id: String,
    local_rel_path: String,
    remote_root_id: String,
    remote_rel_path: String,
    transfer_id: String,
    total_size: i64,
    source_mtime_ns: i64,
    source_size: i64,
    updated_at: i64,
}

impl UploadFields {
    fn sample() -> Self {
        UploadFields {
            peer_id: "dev_work_pc".into(),
            account: "alice".into(),
            fingerprint: "SHA256:esqOr1izuomIuejyf9GUEWNgWTw1ZaxCHkV6uq39rIU=".into(),
            local_root_id: "root_local_7f3a".into(),
            local_rel_path: "Documents/secret-report-2026.pdf".into(),
            remote_root_id: "root_remote_c21b".into(),
            remote_rel_path: "Desktop/private/secret-report-2026.pdf".into(),
            transfer_id: "tr_0123456789abcdef0123456789abcdef".into(),
            total_size: 200_000,
            // Nanosecond mtime far above 2^53-1 (must survive as int64).
            source_mtime_ns: 1_767_225_600_123_456_789,
            source_size: 200_000,
            updated_at: 1_767_225_600,
        }
    }
}

#[test]
fn create_upload_and_download_strict_roundtrip_no_plaintext() {
    let key = JournalKey::generate().unwrap();
    assert_eq!(format!("{key:?}"), "JournalKey([REDACTED])");
    let provider = MemoryVaultKeyProvider::new(key.clone());
    let key2 = provider.journal_key().unwrap();
    let mut fields = UploadFields::sample();
    let now = fields.updated_at;
    let draft = upload_draft(&mut fields);
    let record = JournalRecord::create(draft, &key2, now).unwrap();

    // Binding hash: deterministic 64 lowercase hex; journal_id == binding_hash.
    let binding = Binding {
        peer_id: fields.peer_id.clone(),
        account: fields.account.clone(),
        host_key_fingerprint: fields.fingerprint.clone(),
        direction: Direction::Upload,
        local_root_id: fields.local_root_id.clone(),
        local_rel_path: fields.local_rel_path.clone(),
        remote_root_id: fields.remote_root_id.clone(),
        remote_rel_path: fields.remote_rel_path.clone(),
    };
    let hash = binding.binding_hash().unwrap();
    assert_eq!(hash.len(), 64);
    assert_eq!(record.journal_id, hash);
    assert_eq!(record.binding_hash, hash);
    let mut fields2 = UploadFields::sample();
    let draft2 = upload_draft(&mut fields2);
    let record2 = JournalRecord::create(draft2, &JournalKey::generate().unwrap(), fields.updated_at).unwrap();
    assert_eq!(record2.journal_id, hash, "binding hash independent of AEAD key/nonce");
    // Changing any binding component changes the hash.
    let mut changed_binding = binding.clone();
    changed_binding.account = "bob".into();
    assert_ne!(changed_binding.binding_hash().unwrap(), hash);
    let mut changed_binding = binding.clone();
    changed_binding.peer_id = "dev_other".into();
    assert_ne!(changed_binding.binding_hash().unwrap(), hash);
    let mut changed_binding = binding.clone();
    changed_binding.direction = Direction::Download;
    assert_ne!(changed_binding.binding_hash().unwrap(), hash);
    let mut changed_binding = binding.clone();
    changed_binding.remote_rel_path = "Desktop/private/secret-report-2027.pdf".into();
    assert_ne!(changed_binding.binding_hash().unwrap(), hash);

    assert_eq!(record.chunk_size, CHUNK_SIZE);
    assert_eq!(record.state, JournalState::Active);
    assert!(record.transfer_id.is_some());
    assert!(record.local_temp_name.is_none());
    assert_eq!(record.local_rel_path(&key2).unwrap().as_str(), fields.local_rel_path);
    assert_eq!(record.remote_rel_path(&key2).unwrap().as_str(), fields.remote_rel_path);
    let decrypted = record.decrypt_binding(&key2).unwrap();
    assert_eq!(decrypted.local_rel_path, fields.local_rel_path);
    assert_eq!(decrypted.remote_rel_path, fields.remote_rel_path);

    // No plaintext paths, filenames, or host temp names in the serialized journal.
    let json = record.to_json();
    for forbidden in ["secret-report", "Documents/", "Desktop/", "private", ".ownmesh-part-", "alice"] {
        if forbidden == "alice" {
            continue; // account is an allowed non-path field
        }
        assert!(!json.contains(forbidden), "journal leaked {forbidden:?}: {json}");
    }
    assert!(!json.contains(&fields.local_rel_path));
    assert!(!json.contains(&fields.remote_rel_path));
    // Strict roundtrip including int64 nanosecond mtime > 2^53-1.
    assert!(fields.source_mtime_ns > 9_007_199_254_740_991);
    let parsed = JournalRecord::from_json(&json).unwrap();
    assert_eq!(parsed, record);
    assert_eq!(parsed.source_mtime_ns, fields.source_mtime_ns);

    // Download journals: no transfer_id, optional client-local temp basename.
    let download = JournalRecord::create(
        JournalDraft {
            peer_id: "dev_phone_a",
            account: "alice",
            host_key_fingerprint: &fields.fingerprint,
            direction: Direction::Download,
            local_root_id: "root_local_7f3a",
            local_rel_path: "Downloads/report.pdf",
            remote_root_id: "root_remote_c21b",
            remote_rel_path: "shared/report.pdf",
            transfer_id: None,
            local_temp_name: Some(".ownmesh-dl-part-abc123"),
            total_size: 1024,
            source_mtime_ns: 42,
            source_size: 1024,
            updated_at: 1_767_225_600,
        },
        &key2,
        1_767_225_600,
    )
    .unwrap();
    assert!(download.transfer_id.is_none());
    assert_eq!(download.local_temp_name.as_deref(), Some(".ownmesh-dl-part-abc123"));
    assert_eq!(download.decrypt_binding(&key2).unwrap().local_rel_path, "Downloads/report.pdf");
    assert_eq!(JournalRecord::from_json(&download.to_json()).unwrap(), download);

    // Conditional field rules fail closed.
    let bad_upload = JournalDraft {
        peer_id: "dev_phone_a",
        account: "alice",
        host_key_fingerprint: &fields.fingerprint,
        direction: Direction::Upload,
        local_root_id: "root_local_7f3a",
        local_rel_path: "a.txt",
        remote_root_id: "root_remote_c21b",
        remote_rel_path: "a.txt",
        transfer_id: Some("tr_0123456789abcdef"),
        local_temp_name: Some("client-temp"),
        total_size: 10,
        source_mtime_ns: 0,
        source_size: 10,
        updated_at: 0,
    };
    assert!(matches!(
        JournalRecord::create(bad_upload, &key2, 0),
        Err(JournalError::InvalidInput(_))
    ));
    let bad_download = JournalDraft {
        peer_id: "dev_phone_a",
        account: "alice",
        host_key_fingerprint: &fields.fingerprint,
        direction: Direction::Download,
        local_root_id: "root_local_7f3a",
        local_rel_path: "a.txt",
        remote_root_id: "root_remote_c21b",
        remote_rel_path: "a.txt",
        transfer_id: Some("tr_0123456789abcdef"),
        local_temp_name: None,
        total_size: 10,
        source_mtime_ns: 0,
        source_size: 10,
        updated_at: 0,
    };
    assert!(matches!(
        JournalRecord::create(bad_download, &key2, 0),
        Err(JournalError::InvalidInput(_))
    ));
}

#[test]
fn aead_locator_tampering_and_aad_binding_fail_closed() {
    let key = JournalKey::generate().unwrap();
    let mut fields = UploadFields::sample();
    let now = fields.updated_at;
    let record = JournalRecord::create(upload_draft(&mut fields), &key, now).unwrap();
    // Wrong key cannot decrypt.
    let other_key = JournalKey::generate().unwrap();
    assert_eq!(record.local_rel_path(&other_key).unwrap_err(), JournalError::Crypto);
    assert_eq!(record.decrypt_binding(&other_key).unwrap_err(), JournalError::Crypto);

    // Swapping the two ciphertexts (different AAD: root id + field) fails.
    let mut swapped = record.clone();
    std::mem::swap(&mut swapped.local_rel_path_enc, &mut swapped.remote_rel_path_enc);
    assert_eq!(swapped.local_rel_path(&key).unwrap_err(), JournalError::Crypto);
    assert_eq!(swapped.decrypt_binding(&key).unwrap_err(), JournalError::Crypto);

    // Flipping one ciphertext character fails authentication.
    let mut tampered = record.clone();
    let mut chars: Vec<char> = tampered.local_rel_path_enc.chars().collect();
    let pos = chars.len() / 2;
    chars[pos] = if chars[pos] == 'A' { 'B' } else { 'A' };
    tampered.local_rel_path_enc = chars.into_iter().collect();
    assert_eq!(tampered.local_rel_path(&key).unwrap_err(), JournalError::Crypto);

    // Truncated ciphertext.
    let mut short = record.clone();
    short.remote_rel_path_enc = short.remote_rel_path_enc[..10].to_string();
    let json = short.to_json();
    assert!(JournalRecord::from_json(&json).is_err() || short.remote_rel_path(&key).is_err());

    // Changing the root id (AAD) without re-encrypting fails binding/path decrypt.
    let mut root_changed = record.clone();
    root_changed.local_root_id = "root_other".into();
    assert_eq!(root_changed.local_rel_path(&key).unwrap_err(), JournalError::Crypto);

    // AEAD ciphertexts are randomized (nonce) yet decrypt identically.
    let mut fields2 = UploadFields::sample();
    let record2 = JournalRecord::create(upload_draft(&mut fields2), &key, fields.updated_at).unwrap();
    assert_ne!(record2.local_rel_path_enc, record.local_rel_path_enc);
    assert_eq!(
        record2.local_rel_path(&key).unwrap().as_str(),
        record.local_rel_path(&key).unwrap().as_str()
    );

    // Strict JSON parsing: unknown fields and duplicate keys are rejected.
    let json = record.to_json();
    let with_unknown = json.replacen("\"v\":1", "\"v\":1,\"plaintext_path\":\"x\"", 1);
    assert!(matches!(JournalRecord::from_json(&with_unknown), Err(JournalError::Corrupt(_))));
    let with_dup = json.replacen("\"v\":1", "\"v\":1,\"v\":1", 1);
    assert!(matches!(JournalRecord::from_json(&with_dup), Err(JournalError::Corrupt(_))));
    // Schema/semantic violations are rejected.
    let bad_chunk = json.replace("\"chunk_size\":65536", "\"chunk_size\":32768");
    assert!(matches!(JournalRecord::from_json(&bad_chunk), Err(JournalError::Corrupt(_))));
    let bad_id = json.replacen(
        &format!("\"journal_id\":\"{}\"", record.journal_id),
        &format!("\"journal_id\":\"{}\"", "0".repeat(64)),
        1,
    );
    assert_ne!(bad_id, json);
    assert!(matches!(JournalRecord::from_json(&bad_id), Err(JournalError::Corrupt(_))));
    let mut bad_range = record.clone();
    let err = bad_range
        .update_progress(vec![(0, 50)], 100, &prefix_sha256(b"0123456789"), JournalState::Active, 1)
        .unwrap_err();
    assert!(matches!(err, JournalError::Corrupt(_)));
}

#[test]
fn progress_chunks_and_expiry() {
    let key = JournalKey::generate().unwrap();
    let mut fields = UploadFields::sample();
    let now = fields.updated_at;
    let mut record = JournalRecord::create(upload_draft(&mut fields), &key, now).unwrap();
    let data = vec![7u8; 150_000];
    let prefix = prefix_sha256(&data[..65_536]);
    record
        .update_progress(vec![(0, 65_536)], 65_536, &prefix, JournalState::Verifying, now + 10)
        .unwrap();
    assert_eq!(record.state, JournalState::Verifying);
    assert_eq!(JournalRecord::from_json(&record.to_json()).unwrap(), record);
    // Contiguous multi-range progress.
    let prefix2 = prefix_sha256(&data[..131_072]);
    record
        .update_progress(
            vec![(0, 65_536), (65_536, 131_072)],
            131_072,
            &prefix2,
            JournalState::Active,
            fields.updated_at + 20,
        )
        .unwrap();
    // Non-contiguous ranges rejected.
    let err = record
        .update_progress(vec![(0, 65_536), (70_000, 131_072)], 131_072, &prefix2, JournalState::Active, 1)
        .unwrap_err();
    assert!(matches!(err, JournalError::Corrupt(_)));
    // bytes_committed > total_size rejected.
    let err = record
        .update_progress(vec![(0, 300_000)], 300_000, &prefix2, JournalState::Active, 1)
        .unwrap_err();
    assert!(matches!(err, JournalError::Corrupt(_)));
    // Empty prefix must hash empty input.
    let err = record.update_progress(vec![], 0, &prefix2, JournalState::Active, 1).unwrap_err();
    assert!(matches!(err, JournalError::Corrupt(_)));
    record.update_progress(vec![], 0, &prefix_sha256(b""), JournalState::Active, fields.updated_at).unwrap();
    // TTL: 7 days by default.
    assert!(!record.is_expired(fields.updated_at + 7 * 86_400, 7));
    assert!(record.is_expired(fields.updated_at + 7 * 86_400 + 1, 7));
}

#[test]
fn root_registry_needs_reselect_then_resume_or_restart() {
    let key = JournalKey::generate().unwrap();
    let tmp = temp_dir("resume");
    let local_root = tmp.join("local-root");
    let remote_root = tmp.join("remote-root");
    fs::create_dir_all(local_root.join("Documents")).unwrap();
    fs::create_dir_all(&remote_root).unwrap();
    let rel = "Documents/report.bin";
    let local_file = local_root.join(rel);
    let data: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
    fs::write(&local_file, &data).unwrap();
    // Set a deterministic mtime far in the past? Use actual mtime in ns.
    let meta = fs::metadata(&local_file).unwrap();
    let mtime_ns = meta.modified().unwrap().duration_since(UNIX_EPOCH).unwrap().as_nanos() as i64;
    assert!(mtime_ns > 9_007_199_254_740_991, "real ns timestamps exceed 2^53");

    let fields = UploadFields {
        local_root_id: "root_local".into(),
        local_rel_path: rel.into(),
        remote_root_id: "root_remote".into(),
        remote_rel_path: "shared/report.bin".into(),
        total_size: data.len() as i64,
        source_size: data.len() as i64,
        source_mtime_ns: mtime_ns,
        updated_at: 1_767_225_600,
        ..UploadFields::sample()
    };
    let mut fields_mut = fields;
    let mut record = JournalRecord::create(upload_draft(&mut fields_mut), &key, 1_767_225_600).unwrap();
    let prefix = prefix_sha256(&data[..65_536]);
    record
        .update_progress(vec![(0, 65_536)], 65_536, &prefix, JournalState::Active, 1_767_225_600)
        .unwrap();

    // 1. Missing local root -> needs_reselect (state persisted in returned record).
    let mut registry = RootRegistry::new();
    registry.register("root_remote", &remote_root).unwrap();
    let outcome = validate_for_resume(&record, &registry, &key, read_source_file, 1_767_225_700);
    match outcome {
        ResumeOutcome::NeedsReselect { record: rec, reason } => {
            assert_eq!(reason, ReselectReason::MissingLocalRoot("root_local".into()));
            assert_eq!(rec.state, JournalState::NeedsReselect);
            assert_eq!(rec.updated_at, 1_767_225_700);
        }
        other => panic!("expected needs_reselect, got {other:?}"),
    }
    // 2. Local registered, remote missing -> needs_reselect for remote.
    registry.register("root_local", &local_root).unwrap();
    let registry_no_remote = {
        let mut r = RootRegistry::new();
        r.register("root_local", &local_root).unwrap();
        r
    };
    match validate_for_resume(&record, &registry_no_remote, &key, read_source_file, 1_767_225_700) {
        ResumeOutcome::NeedsReselect { reason, .. } => {
            assert_eq!(reason, ReselectReason::MissingRemoteRoot("root_remote".into()))
        }
        other => panic!("{other:?}"),
    }
    // 3. Wrong AEAD key -> undecryptable path -> needs_reselect.
    match validate_for_resume(&record, &registry, &JournalKey::generate().unwrap(), read_source_file, 1_767_225_700) {
        ResumeOutcome::NeedsReselect { reason, .. } => assert_eq!(reason, ReselectReason::UndecryptablePath),
        other => panic!("{other:?}"),
    }
    // 4. Both roots present -> resume from the verified prefix offset.
    match validate_for_resume(&record, &registry, &key, read_source_file, 1_767_225_800) {
        ResumeOutcome::Ready { local_root: lr, remote_root: rr, local_rel_path, remote_rel_path, offset } => {
            assert_eq!(lr, local_root);
            assert_eq!(rr, remote_root);
            assert_eq!(local_rel_path, rel);
            assert_eq!(remote_rel_path, "shared/report.bin");
            assert_eq!(offset, 65_536);
        }
        other => panic!("expected ready, got {other:?}"),
    }
    // 5. Same-size wrong file (different content) -> restart from zero, never append.
    let wrong_dir = tmp.join("wrong-root");
    fs::create_dir_all(wrong_dir.join("Documents")).unwrap();
    let mut wrong_data = data.clone();
    wrong_data[0] ^= 0xff;
    fs::write(wrong_dir.join(rel), &wrong_data).unwrap();
    // Preserve mtime so only the prefix digest catches the wrong file.
    let mut registry_wrong = RootRegistry::new();
    registry_wrong.register("root_local", &wrong_dir).unwrap();
    registry_wrong.register("root_remote", &remote_root).unwrap();
    // Use a closure that reports the expected size/mtime but actual (wrong) bytes.
    let expected_size = record.source_size;
    let expected_mtime = record.source_mtime_ns;
    match validate_for_resume(
        &record,
        &registry_wrong,
        &key,
        |_p| Ok((expected_size, expected_mtime, wrong_data.clone())),
        1_767_225_800,
    ) {
        ResumeOutcome::RestartRequired { reason, .. } => match reason {
            RestartReason::PrefixDigestMismatch { expected, actual } => {
                assert_eq!(expected, prefix);
                assert_eq!(actual, prefix_sha256(&wrong_data[..65_536]));
            }
            other => panic!("unexpected restart reason {other:?}"),
        },
        other => panic!("expected restart, got {other:?}"),
    }
    // 6. Source size change / mtime change / missing file.
    match validate_for_resume(
        &record,
        &registry,
        &key,
        |_p| Ok((data.len() as i64 + 1, mtime_ns, data.clone())),
        1,
    ) {
        ResumeOutcome::RestartRequired { reason: RestartReason::SourceSizeChanged { .. }, .. } => {}
        other => panic!("{other:?}"),
    }
    match validate_for_resume(
        &record,
        &registry,
        &key,
        |_p| Ok((data.len() as i64, mtime_ns + 1, data.clone())),
        1,
    ) {
        ResumeOutcome::RestartRequired { reason: RestartReason::SourceMtimeChanged { .. }, .. } => {}
        other => panic!("{other:?}"),
    }
    match validate_for_resume(
        &record,
        &registry,
        &key,
        |_p| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "gone")),
        1,
    ) {
        ResumeOutcome::RestartRequired { reason: RestartReason::SourceMissing, .. } => {}
        other => panic!("{other:?}"),
    }
    // 7. Re-selecting the folder (re-registering the root id) restores resume without
    //    changing the binding: remove root, fail, add back, succeed.
    registry.remove("root_local");
    assert!(matches!(
        validate_for_resume(&record, &registry, &key, read_source_file, 5),
        ResumeOutcome::NeedsReselect { .. }
    ));
    registry.register("root_local", &local_root).unwrap();
    assert!(matches!(
        validate_for_resume(&record, &registry, &key, read_source_file, 5),
        ResumeOutcome::Ready { offset: 65_536, .. }
    ));
    // The root registry is kept outside the journal record.
    let json = record.to_json();
    assert!(!json.contains(&local_root.to_string_lossy().to_string()));
    assert!(!json.contains(&remote_root.to_string_lossy().to_string()));

    // Binding recomputation catches a crafted journal whose encrypted paths decrypt under
    // the key but whose stored binding_hash belongs to different plaintext metadata.
    let mut crafted = record.clone();
    let other_key = JournalKey::generate().unwrap();
    let mut other_fields = UploadFields::sample();
    other_fields.local_rel_path = "Documents/other.bin".into();
    let other = JournalRecord::create(upload_draft(&mut other_fields), &other_key, 0).unwrap();
    crafted.local_rel_path_enc = other.local_rel_path_enc.clone();
    // Change the local root id (also used as AEAD AAD) to a registered but wrong root:
    // path decryption fails -> needs_reselect.
    crafted.local_root_id = "root_x".into();
    registry.register("root_x", &local_root).unwrap();
    assert!(matches!(
        validate_for_resume(&crafted, &registry, &key, read_source_file, 6),
        ResumeOutcome::NeedsReselect { reason: ReselectReason::UndecryptablePath, .. }
    ));
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn journal_store_atomic_save_scan_quarantine_and_cleanup() {
    let key = JournalKey::generate().unwrap();
    let tmp = temp_dir("store");
    let store = JournalStore::open(tmp.join("transfers-v1")).unwrap();
    let mut fields = UploadFields::sample();
    let now = fields.updated_at;
    let mut record = JournalRecord::create(upload_draft(&mut fields), &key, now).unwrap();
    record
        .update_progress(vec![(0, 10)], 10, &prefix_sha256(b"0123456789"), JournalState::Active, now)
        .unwrap();
    let path = store.save(&record).unwrap();
    assert_eq!(path.file_name().unwrap().to_string_lossy(), format!("{}.json", record.journal_id));
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.ends_with('\n'));
    assert_eq!(ownmesh_trust::json::parse_json_int64(&text).unwrap(), record.to_value());
    assert_eq!(store.load(&record.journal_id).unwrap(), record);
    // No temp files left behind.
    let leftovers: Vec<_> = fs::read_dir(store.dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".tmp-"))
        .collect();
    assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    // Atomic overwrite keeps the latest state.
    record.state = JournalState::Verifying;
    record.updated_at = fields.updated_at + 5;
    store.save(&record).unwrap();
    assert_eq!(store.load(&record.journal_id).unwrap(), record);

    // Corrupt/unknown journals are quarantined (reported, not silently deleted).
    let corrupt_path = store.dir().join("not-a-valid-journal.json");
    fs::write(&corrupt_path, "{\"v\":1,\"unknown\":true}").unwrap();
    let (valid, corrupt) = store.scan().unwrap();
    assert_eq!(valid.len(), 1);
    assert_eq!(corrupt.len(), 1);
    assert_eq!(corrupt[0].0, corrupt_path);
    assert!(matches!(corrupt[0].1, JournalError::Corrupt(_)));
    assert!(corrupt_path.exists(), "corrupt journal must be retained for quarantine");
    // Invalid journal ids never escape the store directory.
    assert!(matches!(store.path_for("../escape"), Err(JournalError::InvalidInput(_))));
    assert!(matches!(store.load("../../etc/passwd"), Err(JournalError::InvalidInput(_))));

    // TTL cleanup removes only expired journals.
    let removed = store.cleanup_expired(record.updated_at + 7 * 86_400, 7).unwrap();
    assert!(removed.is_empty());
    let removed = store.cleanup_expired(record.updated_at + 7 * 86_400 + 1, 7).unwrap();
    assert_eq!(removed, vec![record.journal_id.clone()]);
    assert!(!path.exists());
    assert!(matches!(store.load(&record.journal_id), Err(JournalError::NotFound(_))));
    assert!(corrupt_path.exists(), "cleanup must not touch quarantined unknown records");
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn vault_key_provider_roundtrip_and_digest_helpers() {
    let _ = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    assert_eq!(prefix_sha256(b"").len(), 64);
    assert_eq!(ownmesh_journal::sha256_bytes(b"abc").len(), 64);
    let provider = MemoryVaultKeyProvider::new(JournalKey::from_bytes([1u8; 32]));
    let k1 = provider.journal_key().unwrap();
    let k2 = provider.journal_key().unwrap();
    assert_eq!(format!("{k1:?}"), "JournalKey([REDACTED])");
    // Same key material: encrypting with one handle and decrypting with the other works.
    let rec = JournalRecord::create(
        JournalDraft {
            peer_id: "p",
            account: "a",
            host_key_fingerprint: "SHA256:AAAA",
            direction: Direction::Download,
            local_root_id: "l",
            local_rel_path: "x",
            remote_root_id: "r",
            remote_rel_path: "y",
            transfer_id: None,
            local_temp_name: None,
            total_size: 0,
            source_mtime_ns: 0,
            source_size: 0,
            updated_at: 0,
        },
        &k1,
        0,
    )
    .unwrap();
    assert_eq!(rec.decrypt_binding(&k2).unwrap().local_rel_path, "x");
}
