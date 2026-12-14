//! Local root registry + encrypted journal commands backed by `ownmesh-journal`.

mod common;

use std::time::UNIX_EPOCH;

use common::*;
use ownmesh_desktop_lib::core::TestHarness;
use ownmesh_desktop_lib::vault::{SecretVault, VAULT_KEY_JOURNAL_AEAD};
use ownmesh_journal::{Direction, JournalDraft, JournalKey, JournalRecord, JournalStore};

fn mtime_ns(path: &std::path::Path) -> i64 {
    std::fs::metadata(path)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64
}

#[test]
fn root_registry_and_journal_commands_use_core_journal() {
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

    // --- local root registry ---
    assert!(core.files_list_roots().unwrap().is_empty());
    let local_root = dir.path().join("local-root");
    std::fs::create_dir_all(&local_root).unwrap();
    let file = local_root.join("report.bin");
    std::fs::write(&file, b"hello journal world").unwrap();
    let remote_root = dir.path().join("remote-root");
    std::fs::create_dir_all(&remote_root).unwrap();

    assert_eq!(
        core.files_register_root("relative/path").unwrap_err().code,
        "INVALID_INPUT"
    );
    assert_eq!(
        core.files_register_root(file.to_str().unwrap()).unwrap_err().code,
        "PATH_REJECTED",
        "a file is not a folder root"
    );
    assert_eq!(
        core.files_register_root(dir.path().join("missing").to_str().unwrap())
            .unwrap_err()
            .code,
        "PATH_REJECTED"
    );
    let root = core.files_register_root(local_root.to_str().unwrap()).unwrap();
    assert!(root.root_id.starts_with("root_"));
    assert_eq!(root.root_id.len(), 5 + 32);
    assert_eq!(root.display_name, "local-root");
    let listed = core.files_list_roots().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].root_id, root.root_id);
    let listed_json = serde_json::to_string(&listed).unwrap();
    assert!(
        !listed_json.contains(&local_root.to_string_lossy().replace('\\', "\\\\")),
        "full folder paths never leave Rust"
    );
    // Registering the same folder again is idempotent.
    let again = core.files_register_root(local_root.to_str().unwrap()).unwrap();
    assert_eq!(again.root_id, root.root_id);
    let remote = core.files_register_root(remote_root.to_str().unwrap()).unwrap();
    assert_ne!(remote.root_id, root.root_id);
    assert_eq!(core.files_list_roots().unwrap().len(), 2);

    // --- journal store + commands ---
    assert!(core.journal_scan().unwrap().journals.is_empty());

    let journal_key = JournalKey::from_bytes([0x44; 32]);
    let key_b64 = ownmesh_trust::encoding::b64url_encode(&[0x44; 32]);
    harness.vault.set(VAULT_KEY_JOURNAL_AEAD, &key_b64).unwrap();

    let meta = std::fs::metadata(&file).unwrap();
    let size = meta.len() as i64;
    let mtime = mtime_ns(&file);
    let now = now_s();
    let draft = JournalDraft {
        peer_id: "dev_work_pc",
        account: "alice",
        host_key_fingerprint: "SHA256:esqOr1izuomIuejyf9GUEWNgWTw1ZaxCHkV6uq39rIU=",
        direction: Direction::Upload,
        local_root_id: &root.root_id,
        local_rel_path: "report.bin",
        remote_root_id: &remote.root_id,
        remote_rel_path: "Desktop/report.bin",
        transfer_id: Some("tr_0123456789abcdef0123456789abcdef"),
        local_temp_name: None,
        total_size: size,
        source_mtime_ns: mtime,
        source_size: size,
        updated_at: now,
    };
    let record = JournalRecord::create(draft, &journal_key, now).unwrap();
    let journal_id = record.journal_id.clone();
    let store = JournalStore::open(dir.path().join("transfers-v1")).unwrap();
    store.save(&record).unwrap();

    // A second, older journal to exercise 7-day cleanup.
    let old_rel = remote_root.join("old.bin");
    std::fs::write(&old_rel, b"old").unwrap();
    let old_draft = JournalDraft {
        peer_id: "dev_work_pc",
        account: "alice",
        host_key_fingerprint: "SHA256:esqOr1izuomIuejyf9GUEWNgWTw1ZaxCHkV6uq39rIU=",
        direction: Direction::Upload,
        local_root_id: &remote.root_id,
        local_rel_path: "old.bin",
        remote_root_id: &remote.root_id,
        remote_rel_path: "Desktop/old.bin",
        transfer_id: Some("tr_ffffffffffffffffffffffffffffffff"),
        local_temp_name: None,
        total_size: 3,
        source_mtime_ns: mtime_ns(&old_rel),
        source_size: 3,
        updated_at: now - 8 * 86_400,
    };
    let old_record = JournalRecord::create(old_draft, &journal_key, now - 8 * 86_400).unwrap();
    let old_id = old_record.journal_id.clone();
    store.save(&old_record).unwrap();

    let scan = core.journal_scan().unwrap();
    assert_eq!(scan.journals.len(), 2);
    assert_eq!(scan.corrupt_count, 0);
    let summary = scan.journals.iter().find(|j| j.journal_id == journal_id).unwrap();
    assert_eq!(summary.peer_id, "dev_work_pc");
    assert_eq!(summary.direction, "upload");
    assert_eq!(summary.state, "active");
    assert_eq!(summary.bytes_committed, 0);
    assert_eq!(summary.total_size, size);
    let scan_json = serde_json::to_string(&scan).unwrap();
    for plaintext in ["report.bin", "Desktop", "old.bin", "local-root", "remote-root"] {
        assert!(!scan_json.contains(plaintext), "journal scan leaked {plaintext:?}");
    }
    // The on-disk journal record itself contains no plaintext path components.
    let on_disk = std::fs::read_to_string(dir.path().join("transfers-v1").join(format!("{journal_id}.json"))).unwrap();
    for plaintext in ["report.bin", "Desktop", "local-root", "remote-root"] {
        assert!(!on_disk.contains(plaintext), "journal file leaked {plaintext:?}");
    }

    // Validates against local source file metadata and prefix digest.
    let resume = core.journal_validate_for_resume(&journal_id).unwrap();
    assert_eq!(resume.outcome, "ready");
    assert_eq!(resume.offset, Some(0));
    assert!(resume.reason.is_none());

    // Invalid / unknown journal ids.
    assert_eq!(
        core.journal_validate_for_resume("not-a-journal").unwrap_err().code,
        "INVALID_INPUT"
    );
    assert_eq!(
        core.journal_validate_for_resume(&"0".repeat(64)).unwrap_err().code,
        "JOURNAL_NOT_FOUND"
    );

    // Source changed -> restart_required (never resumes into a wrong file).
    std::fs::write(&file, b"hello journal world - now longer").unwrap();
    let resume = core.journal_validate_for_resume(&journal_id).unwrap();
    assert_eq!(resume.outcome, "restart_required");
    assert_eq!(resume.reason.as_deref(), Some("source_size_changed"));
    assert!(resume.offset.is_none());
    std::fs::write(&file, b"hello journal world").unwrap();
    // Restore original mtime by recreating metadata is not portable; reselect root to a
    // folder with a valid identical file instead.
    let reselect_dir = dir.path().join("reselect-root");
    std::fs::create_dir_all(&reselect_dir).unwrap();
    std::fs::write(reselect_dir.join("report.bin"), b"hello journal world").unwrap();
    // mtime differs by design -> restart_required(source_mtime_changed)
    let reselected = core
        .files_reselect_root(&root.root_id, reselect_dir.to_str().unwrap())
        .unwrap();
    assert_eq!(reselected.root_id, root.root_id);
    assert_eq!(reselected.display_name, "reselect-root");
    let resume = core.journal_validate_for_resume(&journal_id).unwrap();
    assert_eq!(resume.outcome, "restart_required");
    assert_eq!(resume.reason.as_deref(), Some("source_mtime_changed"));

    // Removed root -> needs_reselect, persisted on the record and shown by scan.
    let removed = core.files_remove_root(&root.root_id).unwrap();
    assert_eq!(removed["removed"], true);
    let resume = core.journal_validate_for_resume(&journal_id).unwrap();
    assert_eq!(resume.outcome, "needs_reselect");
    assert_eq!(resume.reason.as_deref(), Some("missing_local_root"));
    let scan = core.journal_scan().unwrap();
    let summary = scan.journals.iter().find(|j| j.journal_id == journal_id).unwrap();
    assert_eq!(summary.state, "needs_reselect");

    // Cleanup removes only the expired journal (7-day TTL).
    let cleanup = core.journal_cleanup().unwrap();
    assert_eq!(cleanup.removed_journal_ids, vec![old_id]);
    let scan = core.journal_scan().unwrap();
    assert_eq!(scan.journals.len(), 1);
    assert_eq!(scan.journals[0].journal_id, journal_id);

    // Reselect for an unknown root id fails cleanly.
    assert_eq!(
        core.files_reselect_root("root_missing", reselect_dir.to_str().unwrap())
            .unwrap_err()
            .code,
        "NOT_FOUND"
    );

    // Missing vault key fails closed (never falls back to a plaintext key).
    harness.vault.delete(VAULT_KEY_JOURNAL_AEAD).unwrap();
    let err = core.journal_validate_for_resume(&journal_id).unwrap_err();
    assert_eq!(err.code, "JOURNAL_KEY_MISSING");
}

#[test]
fn journal_corrupt_entries_are_quarantined_not_hidden() {
    let dir = tempfile::tempdir().unwrap();
    let harness = TestHarness::new(
        dir.path().to_path_buf(),
        now_s(),
        SIGNER_SEED,
        TEST_PASSPHRASE,
        true,
        None,
    );
    let store_dir = dir.path().join("transfers-v1");
    std::fs::create_dir_all(&store_dir).unwrap();
    std::fs::write(store_dir.join(format!("{}.json", "a".repeat(64))), b"{\"v\":1,\"corrupt\":true}").unwrap();
    let scan = harness.core.journal_scan().unwrap();
    assert!(scan.journals.is_empty());
    assert_eq!(scan.corrupt_count, 1);
    let json = serde_json::to_string(&scan).unwrap();
    assert!(!json.contains(&"a".repeat(64)), "corrupt journal file names are not returned");
}
