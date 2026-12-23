// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::{ContainmentAction, ContainmentOrigin, ContainmentRecord, KillScope};
use grdr_store_local::{
    CODE_STORE_MISSING_SEAL, CODE_STORE_ROLLBACK, PersistedDaemonSnapshot, SNAPSHOT_SCHEMA_VERSION,
};

use super::*;
use crate::snapshot_custody::open_daemon_snapshot_store;
use crate::snapshot_custody::tests::{
    Dirs, assert_planted_permissions_absent, assert_planted_trust_absent,
    assert_planted_trust_loaded, assert_recovery, has_planted_revocation, planted_trust_snapshot,
    seal_planted_trust,
};
use crate::state::DaemonState;
use crate::types::DaemonLifecycle;

fn request(dirs: &Dirs) -> PathBuf {
    request_state_reset(&dirs.data, KeyFileScope::User).unwrap()
}

fn assert_healthy_fresh(state: &DaemonState) {
    let guard = state.inner.lock().unwrap();
    assert_eq!(
        guard.lifecycle,
        DaemonLifecycle::Healthy,
        "{}",
        guard.degraded_reason
    );
    assert_eq!(guard.device_id, derive_device_id(&guard.signing_key));
    drop(guard);
    assert_planted_permissions_absent(state);
}

#[test]
fn reset_after_refused_state_starts_healthy_without_the_old_trust() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    let plaintext = serde_json::to_vec(&planted_trust_snapshot(2)).unwrap();
    std::fs::write(dirs.snapshot_path(), &plaintext).unwrap();
    assert_recovery(&dirs.start(), CODE_STORE_MISSING_SEAL);

    let backup_dir = request(&dirs);
    let reset = dirs.start();
    assert_healthy_fresh(&reset);
    assert!(reset.inner.lock().unwrap().containments.is_empty());
    assert!(
        !has_planted_revocation(&reset),
        "kept a revocation from unsealed state"
    );
    drop(reset);
    assert_eq!(
        std::fs::read(backup_dir.join(SNAPSHOT_FILE_NAME)).unwrap(),
        plaintext
    );
    assert!(backup_dir.join(SNAPSHOT_HWM_FILE).is_file());
    assert!(!dirs.data.join(RESET_REQUEST_FILE).exists());
    assert_healthy_fresh(&dirs.start());
}

#[test]
fn reset_of_verified_state_keeps_its_revocations_and_last_check_in() {
    const LAST_CHECKIN_S: i64 = 1_700_000_000;
    let dirs = Dirs::create();
    let signing_key = dirs.start().inner.lock().unwrap().signing_key.clone();
    open_daemon_snapshot_store(
        &dirs.data,
        &dirs.state,
        &signing_key,
        KeyFileScope::User,
        false,
    )
    .unwrap()
    .save_snapshot(&PersistedDaemonSnapshot {
        last_checkin_server_s: Some(LAST_CHECKIN_S),
        ..planted_trust_snapshot(SNAPSHOT_SCHEMA_VERSION)
    })
    .unwrap();

    request(&dirs);
    let reset = dirs.start();
    assert_healthy_fresh(&reset);
    assert!(has_planted_revocation(&reset), "revocation dropped");
    assert_eq!(
        reset.inner.lock().unwrap().last_checkin_server_s,
        Some(LAST_CHECKIN_S)
    );
    assert!(
        reset
            .inner
            .lock()
            .unwrap()
            .containments
            .iter()
            .any(|record| record.action == ContainmentAction::Kill),
        "active kill switch dropped across reset"
    );
}

#[test]
fn reset_of_verified_state_keeps_active_frozen_kill_switch_and_drops_expired() {
    let dirs = Dirs::create();
    let signing_key = dirs.start().inner.lock().unwrap().signing_key.clone();
    let now = crate::state::now_wall();
    let active_frozen = vec![ContainmentRecord::freeze(
        "cnt-active".to_owned(),
        ContainmentOrigin::Server,
        (KillScope::Device, derive_device_id(&signing_key)),
        "active freeze".to_owned(),
        now,
        now.checked_add(jiff::SignedDuration::from_secs(3600))
            .unwrap(),
    )];
    open_daemon_snapshot_store(
        &dirs.data,
        &dirs.state,
        &signing_key,
        KeyFileScope::User,
        false,
    )
    .unwrap()
    .save_snapshot(&PersistedDaemonSnapshot {
        containments: active_frozen.clone(),
        ..planted_trust_snapshot(SNAPSHOT_SCHEMA_VERSION)
    })
    .unwrap();

    request(&dirs);
    let reset_active = dirs.start();
    assert_healthy_fresh(&reset_active);
    assert_eq!(
        reset_active.inner.lock().unwrap().containments,
        active_frozen
    );
    drop(reset_active);

    let expired_frozen = vec![ContainmentRecord::freeze(
        "cnt-expired".to_owned(),
        ContainmentOrigin::Server,
        (KillScope::Device, derive_device_id(&signing_key)),
        "expired freeze".to_owned(),
        jiff::Timestamp::UNIX_EPOCH,
        jiff::Timestamp::from_second(1).unwrap(),
    )];
    open_daemon_snapshot_store(
        &dirs.data,
        &dirs.state,
        &signing_key,
        KeyFileScope::User,
        false,
    )
    .unwrap()
    .save_snapshot(&PersistedDaemonSnapshot {
        containments: expired_frozen,
        ..planted_trust_snapshot(SNAPSHOT_SCHEMA_VERSION)
    })
    .unwrap();

    request(&dirs);
    let reset_expired = dirs.start();
    assert_healthy_fresh(&reset_expired);
    assert!(reset_expired.inner.lock().unwrap().containments.is_empty());
}

#[test]
fn the_request_changes_no_state_or_key_until_the_daemon_starts() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    let snapshot = std::fs::read(dirs.snapshot_path()).unwrap();
    let keystore = dirs.data.join(SNAPSHOT_KEYSTORE_DIR);
    let fallback = dirs.data.join(SNAPSHOT_FALLBACK_KEY_FILE);
    let key_stores = (keystore.exists(), fallback.exists());

    let backup_dir = request(&dirs);
    assert!(!backup_dir.exists(), "the request moved files");
    assert_eq!(std::fs::read(dirs.snapshot_path()).unwrap(), snapshot);
    assert!(dirs.hwm_path().is_file());
    assert_eq!((keystore.exists(), fallback.exists()), key_stores);

    assert_healthy_fresh(&dirs.start());
    assert!(backup_dir.join(SNAPSHOT_FILE_NAME).is_file());
}

#[test]
fn reset_after_the_whole_snapshot_directory_was_moved_starts_healthy() {
    let dirs = Dirs::create();
    drop(dirs.start());
    {
        // A checkpoint at epoch 2 sits above the epoch a recreated store directory restarts at.
        let state = dirs.start();
        let mut guard = state.inner.lock().unwrap();
        assert_eq!(guard.epoch, 2);
        let now = crate::state::now_wall();
        crate::receipt_audit::persist_checkpoint(&mut guard, now, 0).unwrap();
    }
    std::fs::remove_dir_all(dirs.data.join(SNAPSHOT_DIR_NAME)).unwrap();
    assert_recovery(&dirs.start(), CODE_STORE_ROLLBACK);

    request(&dirs);
    assert_healthy_fresh(&dirs.start());
}

#[test]
fn reset_moves_aside_a_checkpoint_the_fresh_state_cannot_verify() {
    let dirs = Dirs::create();
    drop(dirs.start());
    let other_key = grdr_crypto::SigningKeypair::generate().unwrap();
    let payload = grdr_store_local::checkpoint::AuditCheckpointPayload {
        schema_version: 1,
        updated_at_unix_s: 0,
        gap_count: 0,
        lanes: Default::default(),
        device_id: derive_device_id(&other_key),
        epoch: 99,
        recorder_head_seq: 0,
    };
    let checkpoint = dirs.state.join(AUDIT_CHECKPOINT_FILE);
    grdr_store_local::checkpoint::save_audit_checkpoint(&checkpoint, &payload, &other_key).unwrap();
    assert!(
        dirs.try_start().is_err(),
        "unverifiable checkpoint fails start"
    );

    let backup_dir = request(&dirs);
    assert_healthy_fresh(&dirs.start());
    assert!(backup_dir.join(AUDIT_CHECKPOINT_FILE).is_file());
}

#[test]
fn reset_refuses_a_directory_where_the_daemon_never_ran() {
    let dirs = Dirs::create();
    let err = request_state_reset(&dirs.data, KeyFileScope::User).unwrap_err();
    assert!(err.contains("never run"), "{err}");
}

#[test]
fn reset_refuses_while_a_daemon_holds_the_data_directory() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    let running = crate::data_dir_lock::lock_data_dir(&dirs.data, DirTrust::UserOwned).unwrap();

    let err = request_state_reset(&dirs.data, KeyFileScope::User).unwrap_err();
    assert!(err.contains("daemon is running"), "{err}");
    assert!(!dirs.data.join(RESET_REQUEST_FILE).exists());

    drop(running);
    request(&dirs);
    assert_healthy_fresh(&dirs.start());
}

fn plant_request(dirs: &Dirs, request_id: &str, device_id: &str, signer: &SigningKeypair) {
    let request = ResetRequest {
        signature: signer.sign_bytes(
            RESET_REQUEST_DOMAIN,
            request_payload(request_id, device_id).as_bytes(),
        ),
        request_id: request_id.to_owned(),
        device_id: device_id.to_owned(),
    };
    write_request(dirs, &serde_json::to_vec(&request).unwrap());
}

fn write_request(dirs: &Dirs, bytes: &[u8]) {
    atomic_write_private_in_verified_dir(&dirs.data.join(RESET_REQUEST_FILE), bytes).unwrap();
}

fn has_backup_dir(dirs: &Dirs) -> bool {
    std::fs::read_dir(&dirs.data).unwrap().any(|entry| {
        let entry = entry.unwrap();
        entry.file_type().unwrap().is_dir()
            && entry
                .file_name()
                .to_string_lossy()
                .starts_with(BACKUP_DIR_PREFIX)
    })
}

#[test]
fn a_request_this_device_did_not_sign_is_removed_and_changes_nothing() {
    let dirs = Dirs::create();
    let device_key = seal_planted_trust(&dirs);
    let device_id = derive_device_id(&device_key);
    let other_key = SigningKeypair::generate().unwrap();
    let request_id = uuid::Uuid::now_v7().simple().to_string();
    let forged: [(&str, &str, &SigningKeypair); 3] = [
        (&request_id, &device_id, &other_key),
        (&request_id, &derive_device_id(&other_key), &device_key),
        ("../../escape", &device_id, &device_key),
    ];
    for (request_id, device_id, signer) in forged {
        plant_request(&dirs, request_id, device_id, signer);
        let state = dirs.start();
        assert!(!dirs.data.join(RESET_REQUEST_FILE).exists(), "{request_id}");
        assert_planted_trust_loaded(&state);
        assert!(!has_backup_dir(&dirs), "{request_id} {device_id}");
    }
}

#[test]
fn a_retried_reset_keeps_the_original_files_in_the_backup() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    let original = std::fs::read(dirs.snapshot_path()).unwrap();
    let backup_dir = request(&dirs);
    let request_bytes = std::fs::read(dirs.data.join(RESET_REQUEST_FILE)).unwrap();
    assert_healthy_fresh(&dirs.start());

    // A power loss after the old files moved, before the fresh state was sealed.
    std::fs::remove_file(backup_dir.join(RESET_DONE_FILE)).unwrap();
    std::fs::remove_file(dirs.snapshot_path()).unwrap();
    std::fs::remove_file(dirs.hwm_path()).unwrap();
    let _ = std::fs::remove_file(dirs.data.join(STATE_RESET_LEDGER_FILE));
    write_request(&dirs, &request_bytes);
    assert_healthy_fresh(&dirs.start());
    assert!(
        backup_dir.join(RESET_DONE_FILE).is_file(),
        "the retry did not run"
    );
    assert_eq!(
        std::fs::read(backup_dir.join(SNAPSHOT_FILE_NAME)).unwrap(),
        original
    );
}

#[test]
fn a_request_left_after_its_reset_finished_keeps_the_state_saved_since() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    let backup_dir = request(&dirs);
    let request_bytes = std::fs::read(dirs.data.join(RESET_REQUEST_FILE)).unwrap();
    assert_healthy_fresh(&dirs.start());
    let backed_up = std::fs::read(backup_dir.join(SNAPSHOT_FILE_NAME)).unwrap();

    seal_planted_trust(&dirs);
    write_request(&dirs, &request_bytes);
    assert_planted_trust_loaded(&dirs.start());
    assert!(!dirs.data.join(RESET_REQUEST_FILE).exists());
    assert_eq!(
        std::fs::read(backup_dir.join(SNAPSHOT_FILE_NAME)).unwrap(),
        backed_up
    );
}

fn snapshot_generation(path: &Path) -> u64 {
    let envelope: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    envelope["generation"].as_u64().unwrap()
}

#[test]
fn a_snapshot_moved_aside_by_a_reset_never_loads_again() {
    let dirs = Dirs::create();
    let device_key = seal_planted_trust(&dirs);
    let backup_dir = request(&dirs);
    assert_healthy_fresh(&dirs.start());
    let moved = backup_dir.join(SNAPSHOT_FILE_NAME);
    assert!(snapshot_generation(&dirs.snapshot_path()) > snapshot_generation(&moved));

    // Save until the mark is one below the moved snapshot, if it ever was.
    let store = open_daemon_snapshot_store(
        &dirs.data,
        &dirs.state,
        &device_key,
        KeyFileScope::User,
        false,
    )
    .unwrap();
    let fresh = store.load_snapshot().unwrap().unwrap();
    while snapshot_generation(&dirs.snapshot_path()) + 1 < snapshot_generation(&moved) {
        store.save_snapshot(&fresh).unwrap();
    }
    std::fs::copy(&moved, dirs.snapshot_path()).unwrap();
    let state = dirs.start();
    assert_recovery(&state, CODE_STORE_ROLLBACK);
    assert_planted_trust_absent(&state);
}

#[test]
fn a_retried_reset_seals_above_the_snapshot_it_already_moved() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    let backup_dir = request(&dirs);
    let request_bytes = std::fs::read(dirs.data.join(RESET_REQUEST_FILE)).unwrap();
    assert_healthy_fresh(&dirs.start());

    // A power loss after the old files moved, before the fresh state was sealed.
    std::fs::remove_file(backup_dir.join(RESET_DONE_FILE)).unwrap();
    std::fs::remove_file(dirs.snapshot_path()).unwrap();
    std::fs::remove_file(dirs.hwm_path()).unwrap();
    let _ = std::fs::remove_file(dirs.data.join(STATE_RESET_LEDGER_FILE));
    write_request(&dirs, &request_bytes);
    assert_healthy_fresh(&dirs.start());
    let moved = backup_dir.join(SNAPSHOT_FILE_NAME);
    assert!(snapshot_generation(&dirs.snapshot_path()) > snapshot_generation(&moved));
}

fn saved_reset_id(dirs: &Dirs, signing_key: &SigningKeypair) -> Option<String> {
    saved_state(&dirs.data, signing_key, KeyFileScope::User)
        .unwrap()
        .and_then(|saved| saved.last_state_reset_id)
}

/// Seals the planted trust again as state saved after the reset `last_reset_id` ran.
fn seal_planted_trust_after_reset(dirs: &Dirs, device_key: &SigningKeypair, last_reset_id: String) {
    open_daemon_snapshot_store(
        &dirs.data,
        &dirs.state,
        device_key,
        KeyFileScope::User,
        false,
    )
    .unwrap()
    .save_snapshot(&PersistedDaemonSnapshot {
        last_state_reset_id: Some(last_reset_id),
        ..planted_trust_snapshot(SNAPSHOT_SCHEMA_VERSION)
    })
    .unwrap();
}

fn made_request_id(made_s: u64) -> String {
    let stamp = uuid::Timestamp::from_unix(uuid::NoContext, made_s, 0);
    uuid::Uuid::new_v7(stamp).simple().to_string()
}

#[test]
fn a_replayed_request_is_refused_after_its_backup_folder_is_deleted() {
    let dirs = Dirs::create();
    let device_key = seal_planted_trust(&dirs);
    let backup_dir = request(&dirs);
    let request_bytes = std::fs::read(dirs.data.join(RESET_REQUEST_FILE)).unwrap();
    let state = dirs.start();
    assert_healthy_fresh(&state);
    let consumed = saved_reset_id(&dirs, &device_key).unwrap();
    assert!(backup_dir.ends_with(format!("{BACKUP_DIR_PREFIX}{consumed}")));

    // Every later save keeps the consumed id.
    crate::receipt_audit::persist_snapshot(&mut state.inner.lock().unwrap()).unwrap();
    drop(state);
    assert_eq!(saved_reset_id(&dirs, &device_key), Some(consumed.clone()));
    seal_planted_trust_after_reset(&dirs, &device_key, consumed);

    std::fs::remove_dir_all(&backup_dir).unwrap();
    write_request(&dirs, &request_bytes);
    assert_planted_trust_loaded(&dirs.start());
    assert!(!dirs.data.join(RESET_REQUEST_FILE).exists());
    assert!(!has_backup_dir(&dirs));

    let newer_backup = request(&dirs);
    assert_healthy_fresh(&dirs.start());
    assert!(newer_backup.join(RESET_DONE_FILE).is_file());
    assert!(newer_backup.join(SNAPSHOT_FILE_NAME).is_file());
}

#[test]
fn a_request_whose_reset_finished_before_the_marker_is_removed_without_a_failure() {
    let dirs = Dirs::create();
    let device_key = seal_planted_trust(&dirs);
    let backup_dir = request(&dirs);
    let request_bytes = std::fs::read(dirs.data.join(RESET_REQUEST_FILE)).unwrap();
    assert_healthy_fresh(&dirs.start());
    let consumed = saved_reset_id(&dirs, &device_key).unwrap();
    seal_planted_trust_after_reset(&dirs, &device_key, consumed);
    std::fs::remove_dir_all(&backup_dir).unwrap();
    write_request(&dirs, &request_bytes);

    let outcome =
        apply_requested_state_reset(&dirs.data, &dirs.state, &device_key, KeyFileScope::User);
    assert_eq!(outcome, Ok(None));
    assert!(!dirs.data.join(RESET_REQUEST_FILE).exists());
    assert!(!has_backup_dir(&dirs));
    assert_planted_trust_loaded(&dirs.start());
}

#[test]
fn a_request_older_than_the_last_reset_is_refused() {
    let dirs = Dirs::create();
    let device_key = seal_planted_trust(&dirs);
    let older_backup = request(&dirs);
    let older_bytes = std::fs::read(dirs.data.join(RESET_REQUEST_FILE)).unwrap();
    std::fs::remove_file(dirs.data.join(RESET_REQUEST_FILE)).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    let newer_backup = request(&dirs);
    assert_healthy_fresh(&dirs.start());
    let newer = saved_reset_id(&dirs, &device_key).unwrap();
    assert!(newer_backup.ends_with(format!("{BACKUP_DIR_PREFIX}{newer}")));
    seal_planted_trust_after_reset(&dirs, &device_key, newer.clone());

    write_request(&dirs, &older_bytes);
    assert_planted_trust_loaded(&dirs.start());
    assert!(!dirs.data.join(RESET_REQUEST_FILE).exists());
    assert!(!older_backup.exists());
    assert_eq!(saved_reset_id(&dirs, &device_key), Some(newer));
}

#[test]
fn a_request_dated_ahead_of_the_clock_is_removed_and_changes_nothing() {
    let dirs = Dirs::create();
    let device_key = seal_planted_trust(&dirs);
    let max_future_s = grdr_wire::limits::embedded_limits()
        .unwrap()
        .state_reset_request_max_future_s;
    let request_id = made_request_id(unix_now_s().saturating_add(max_future_s + 600));

    plant_request(
        &dirs,
        &request_id,
        &derive_device_id(&device_key),
        &device_key,
    );
    assert_planted_trust_loaded(&dirs.start());
    assert!(!dirs.data.join(RESET_REQUEST_FILE).exists());
    assert!(!has_backup_dir(&dirs));
}

#[test]
fn a_last_reset_made_under_a_clock_ahead_does_not_block_later_resets() {
    let dirs = Dirs::create();
    let device_key = seal_planted_trust(&dirs);
    let limits = grdr_wire::limits::embedded_limits().unwrap();
    let now_s = unix_now_s();
    let skewed =
        made_request_id(now_s.saturating_add(limits.state_reset_request_max_future_s + 600));
    assert!(is_replay(&skewed, &skewed, now_s, &limits));
    seal_planted_trust_after_reset(&dirs, &device_key, skewed);

    let backup_dir = request(&dirs);
    assert_healthy_fresh(&dirs.start());
    assert!(backup_dir.join(RESET_DONE_FILE).is_file());
}

#[cfg(windows)]
#[test]
fn a_replay_is_kept_while_the_saved_state_cannot_be_read() {
    use std::os::windows::fs::OpenOptionsExt;

    let dirs = Dirs::create();
    let device_key = seal_planted_trust(&dirs);
    let backup_dir = request(&dirs);
    let request_bytes = std::fs::read(dirs.data.join(RESET_REQUEST_FILE)).unwrap();
    assert_healthy_fresh(&dirs.start());
    let consumed = saved_reset_id(&dirs, &device_key).unwrap();
    seal_planted_trust_after_reset(&dirs, &device_key, consumed);
    std::fs::remove_dir_all(&backup_dir).unwrap();
    write_request(&dirs, &request_bytes);

    let held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(dirs.snapshot_path())
        .unwrap();
    let err = apply_requested_state_reset(&dirs.data, &dirs.state, &device_key, KeyFileScope::User)
        .unwrap_err();
    assert!(err.contains("kept the request"), "{err}");
    assert!(dirs.data.join(RESET_REQUEST_FILE).is_file());
    assert!(!backup_dir.exists());
    drop(held);

    assert_planted_trust_loaded(&dirs.start());
    assert!(!dirs.data.join(RESET_REQUEST_FILE).exists());
    assert!(!has_backup_dir(&dirs));
}

#[test]
fn a_checkpoint_that_is_not_a_plain_file_is_moved_aside() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    let checkpoint = dirs.state.join(AUDIT_CHECKPOINT_FILE);
    let _ = std::fs::remove_file(&checkpoint);
    std::fs::create_dir(&checkpoint).unwrap();
    let backup_dir = request(&dirs);

    assert_healthy_fresh(&dirs.start());
    assert!(backup_dir.join(AUDIT_CHECKPOINT_FILE).is_dir());
}

#[test]
fn an_oversized_checkpoint_is_moved_aside() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    let checkpoint = dirs.state.join(AUDIT_CHECKPOINT_FILE);
    std::fs::write(&checkpoint, vec![b'x'; MAX_CHECKPOINT_BYTES + 1]).unwrap();
    let backup_dir = request(&dirs);

    assert_healthy_fresh(&dirs.start());
    assert!(backup_dir.join(AUDIT_CHECKPOINT_FILE).is_file());
}

#[cfg(windows)]
#[test]
fn a_checkpoint_that_cannot_be_read_yet_fails_the_reset_before_anything_moves() {
    use std::os::windows::fs::OpenOptionsExt;

    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    {
        let state = dirs.start();
        let mut guard = state.inner.lock().unwrap();
        let now = crate::state::now_wall();
        crate::receipt_audit::persist_checkpoint(&mut guard, now, 0).unwrap();
    }
    let snapshot = std::fs::read(dirs.snapshot_path()).unwrap();
    let keystore = dirs.data.join(SNAPSHOT_KEYSTORE_DIR);
    let fallback = dirs.data.join(SNAPSHOT_FALLBACK_KEY_FILE);
    let key_stores = (keystore.exists(), fallback.exists());
    let checkpoint = dirs.state.join(AUDIT_CHECKPOINT_FILE);
    let backup_dir = request(&dirs);
    let held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&checkpoint)
        .unwrap();

    let _ = dirs.try_start();
    assert!(dirs.data.join(RESET_REQUEST_FILE).is_file());
    assert!(!backup_dir.exists());
    assert_eq!(std::fs::read(dirs.snapshot_path()).unwrap(), snapshot);
    assert_eq!((keystore.exists(), fallback.exists()), key_stores);

    drop(held);
    assert_healthy_fresh(&dirs.start());
}

#[test]
fn a_request_that_cannot_be_read_is_kept_for_the_next_start() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    let backup_dir = request(&dirs);
    let request_path = dirs.data.join(RESET_REQUEST_FILE);
    let request_bytes = std::fs::read(&request_path).unwrap();
    std::fs::remove_file(&request_path).unwrap();
    // A directory in the request's place cannot be opened as a file.
    std::fs::create_dir(&request_path).unwrap();

    assert_planted_trust_loaded(&dirs.start());
    assert!(request_path.is_dir(), "the request was removed");

    std::fs::remove_dir(&request_path).unwrap();
    write_request(&dirs, &request_bytes);
    assert_healthy_fresh(&dirs.start());
    assert!(backup_dir.join(RESET_DONE_FILE).is_file());
}

#[test]
fn an_expired_request_is_removed_and_changes_nothing() {
    let dirs = Dirs::create();
    let device_key = seal_planted_trust(&dirs);
    let device_id = derive_device_id(&device_key);
    let ttl_s = grdr_wire::limits::embedded_limits()
        .unwrap()
        .state_reset_request_ttl_s;
    let request_id = made_request_id(unix_now_s().saturating_sub(ttl_s.saturating_add(60)));

    plant_request(&dirs, &request_id, &device_id, &device_key);
    let state = dirs.start();
    assert!(!dirs.data.join(RESET_REQUEST_FILE).exists());
    assert_planted_trust_loaded(&state);
    assert!(!has_backup_dir(&dirs));
}

#[test]
fn a_reset_whose_marker_cannot_be_written_still_finishes_and_removes_its_request() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    let backup_dir = request(&dirs);
    ensure_private_dir_all(&backup_dir.join(RESET_DONE_FILE)).unwrap();

    assert_healthy_fresh(&dirs.start());
    assert!(!dirs.data.join(RESET_REQUEST_FILE).exists());
    assert!(backup_dir.join(SNAPSHOT_FILE_NAME).is_file());
    assert_healthy_fresh(&dirs.start());
}

#[test]
fn copying_aside_leaves_only_the_whole_copy() {
    let dirs = Dirs::create();
    let source_dir = dirs.state.join("source");
    let backup_dir = dirs.data.join("state-reset-copy");
    ensure_private_dir_all(&source_dir).unwrap();
    ensure_private_dir_all(&backup_dir).unwrap();
    let source = source_dir.join(ENGINE_SNAPSHOT_FILE);
    std::fs::write(&source, b"engine state").unwrap();
    let target = backup_dir.join(ENGINE_SNAPSHOT_FILE);

    copy_aside(&source, &target).unwrap();
    assert!(!source.exists());
    assert_eq!(std::fs::read(&target).unwrap(), b"engine state");
    assert_eq!(std::fs::read_dir(&backup_dir).unwrap().count(), 1);
}

#[test]
fn reset_replaces_a_sealing_key_that_cannot_be_read() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    let _ = std::fs::remove_dir_all(dirs.data.join(SNAPSHOT_KEYSTORE_DIR));
    let _ = std::fs::remove_file(dirs.data.join(SNAPSHOT_FALLBACK_KEY_FILE));
    std::fs::create_dir(dirs.data.join(SNAPSHOT_FALLBACK_KEY_FILE)).unwrap();
    assert!(dirs.start().inner.lock().unwrap().lifecycle.is_recovery());

    let backup_dir = request(&dirs);
    assert_healthy_fresh(&dirs.start());
    assert!(backup_dir.join(SNAPSHOT_FALLBACK_KEY_FILE).is_dir());
    assert!(backup_dir.join(SNAPSHOT_FILE_NAME).is_file());
    assert_healthy_fresh(&dirs.start());
}

#[test]
fn a_failed_key_replacement_puts_the_old_key_back() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    let keystore = dirs.data.join(SNAPSHOT_KEYSTORE_DIR);
    let fallback = dirs.data.join(SNAPSHOT_FALLBACK_KEY_FILE);
    let key_stores = (keystore.exists(), fallback.exists());
    let backup_dir = dirs.data.join("state-reset-test");
    ensure_private_dir_all(&backup_dir).unwrap();

    let err = replace_sealing_key(&dirs.data, &backup_dir, || {
        // The failed attempt leaves a half-made key store in the old key's place.
        std::fs::create_dir_all(&keystore).unwrap();
        Err(StoreError::Key("keystore unavailable".to_owned()))
    })
    .unwrap_err();
    assert!(err.contains("keystore unavailable"), "{err}");
    assert!(!err.contains("by hand"), "{err}");
    assert_eq!((keystore.exists(), fallback.exists()), key_stores);
    assert!(!backup_dir.join(SNAPSHOT_KEYSTORE_DIR).exists());
    assert!(!backup_dir.join(SNAPSHOT_FALLBACK_KEY_FILE).exists());

    let state = dirs.start();
    assert!(!state.inner.lock().unwrap().lifecycle.is_recovery());
}

#[test]
fn a_failed_key_replacement_clears_key_stores_that_did_not_exist() {
    let dirs = Dirs::create();
    let keystore = dirs.data.join(SNAPSHOT_KEYSTORE_DIR);
    let fallback = dirs.data.join(SNAPSHOT_FALLBACK_KEY_FILE);
    let backup_dir = dirs.data.join("state-reset-test");
    ensure_private_dir_all(&backup_dir).unwrap();

    let err = replace_sealing_key(&dirs.data, &backup_dir, || {
        std::fs::create_dir_all(&keystore).unwrap();
        std::fs::write(&fallback, b"half-made key").unwrap();
        Err(StoreError::Key("keystore unavailable".to_owned()))
    })
    .unwrap_err();
    assert!(!err.contains("by hand"), "{err}");
    assert!(!keystore.exists());
    assert!(!fallback.exists());
}

#[cfg(windows)]
#[test]
fn a_key_store_that_cannot_be_moved_puts_the_moved_one_back() {
    use std::os::windows::fs::OpenOptionsExt;

    let dirs = Dirs::create();
    let keystore = dirs.data.join(SNAPSHOT_KEYSTORE_DIR);
    let fallback = dirs.data.join(SNAPSHOT_FALLBACK_KEY_FILE);
    let backup_dir = dirs.data.join("state-reset-test");
    ensure_private_dir_all(&keystore).unwrap();
    ensure_private_dir_all(&backup_dir).unwrap();
    std::fs::write(keystore.join("key"), b"old key").unwrap();
    std::fs::write(&fallback, b"old fallback").unwrap();
    let _held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&fallback)
        .unwrap();

    let err = replace_sealing_key(&dirs.data, &backup_dir, || {
        Err(StoreError::Key("not reached".to_owned()))
    })
    .unwrap_err();
    assert!(err.contains("aside"), "{err}");
    assert!(!err.contains("by hand"), "{err}");
    assert_eq!(std::fs::read(keystore.join("key")).unwrap(), b"old key");
    assert!(!backup_dir.join(SNAPSHOT_KEYSTORE_DIR).exists());
}

#[test]
fn reset_with_garbled_state_and_hwm_refuses_backup_at_hwm_plus_one() {
    let dirs = Dirs::create();
    let signing_key = seal_planted_trust(&dirs);
    let earlier_backup = request(&dirs);
    assert_healthy_fresh(&dirs.start());
    let moved_gen2 = earlier_backup.join(SNAPSHOT_FILE_NAME);
    assert_eq!(snapshot_generation(&moved_gen2), 2);

    std::fs::write(dirs.snapshot_path(), b"garbled-snapshot").unwrap();
    std::fs::write(dirs.hwm_path(), b"garbled-hwm").unwrap();
    request(&dirs);
    let reset = dirs.start();
    assert_healthy_fresh(&reset);
    assert_eq!(snapshot_generation(&dirs.snapshot_path()), 1);
    drop(reset);

    let hwm_before = std::fs::read(dirs.hwm_path()).unwrap();
    std::fs::copy(&moved_gen2, dirs.snapshot_path()).unwrap();
    let refused = dirs.start();
    assert_recovery(&refused, CODE_STORE_ROLLBACK);
    assert_planted_trust_absent(&refused);
    drop(refused);
    assert_eq!(std::fs::read(dirs.hwm_path()).unwrap(), hwm_before);
    let hwm =
        grdr_store_local::snapshot_seal::read_verified_snapshot_hwm(&dirs.hwm_path(), &signing_key)
            .unwrap()
            .unwrap();
    assert_eq!(hwm.generation, 1);
}

#[test]
fn a_replayed_request_is_refused_even_when_state_and_hwm_are_corrupt_and_backup_deleted() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    let backup_dir = request(&dirs);
    let request_bytes = std::fs::read(dirs.data.join(RESET_REQUEST_FILE)).unwrap();
    assert_healthy_fresh(&dirs.start());

    // 1. Corrupt snapshot only (HWM and ledger intact), remove backup, replay request.
    std::fs::remove_dir_all(&backup_dir).unwrap();
    std::fs::write(dirs.snapshot_path(), b"corrupt-snapshot").unwrap();
    write_request(&dirs, &request_bytes);
    let still_corrupt = dirs.start();
    assert_recovery(&still_corrupt, "GRDR-LSTORE-0017");
    assert!(!dirs.data.join(RESET_REQUEST_FILE).exists());
    assert!(!has_backup_dir(&dirs));
    drop(still_corrupt);

    // 2. Corrupt both snapshot and HWM (ledger still intact), replay request.
    std::fs::write(dirs.hwm_path(), b"corrupt-hwm").unwrap();
    write_request(&dirs, &request_bytes);
    let still_corrupt = dirs.start();
    assert_recovery(&still_corrupt, "GRDR-LSTORE-0017");
    assert!(!dirs.data.join(RESET_REQUEST_FILE).exists());
    assert!(!has_backup_dir(&dirs));
    drop(still_corrupt);

    // 3. Corrupt snapshot and delete ledger (HWM still intact).
    let (req2_bytes, hwm2_bytes) = {
        let fresh_backup = request(&dirs);
        assert_healthy_fresh(&dirs.start());
        std::fs::remove_dir_all(&fresh_backup).unwrap();
        let backup2_dir = request(&dirs);
        let req2_bytes = std::fs::read(dirs.data.join(RESET_REQUEST_FILE)).unwrap();
        assert_healthy_fresh(&dirs.start());
        std::fs::remove_dir_all(&backup2_dir).unwrap();
        (req2_bytes, std::fs::read(dirs.hwm_path()).unwrap())
    };
    std::fs::write(dirs.snapshot_path(), b"corrupt-snapshot").unwrap();
    std::fs::write(dirs.hwm_path(), &hwm2_bytes).unwrap();
    let _ = std::fs::remove_file(dirs.data.join(STATE_RESET_LEDGER_FILE));
    write_request(&dirs, &req2_bytes);
    let refused = dirs.start();
    assert_recovery(&refused, "GRDR-LSTORE-0017");
    assert!(!dirs.data.join(RESET_REQUEST_FILE).exists());
    assert!(!has_backup_dir(&dirs));
    drop(refused);

    // 4. A fresh operator reset request recovers cleanly.
    std::thread::sleep(std::time::Duration::from_millis(5));
    let recovery_backup = request(&dirs);
    assert_healthy_fresh(&dirs.start());
    assert!(recovery_backup.join(RESET_DONE_FILE).is_file());
}

#[test]
fn an_oversized_snapshot_hwm_enters_recovery_and_resets_cleanly() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    let _ = request(&dirs);
    assert_healthy_fresh(&dirs.start());

    let oversized = vec![b'x'; max_hwm_bytes().unwrap().saturating_add(1)];
    std::fs::write(dirs.hwm_path(), &oversized).unwrap();
    let refused = dirs.start();
    assert_recovery(&refused, grdr_store_local::CODE_STORE_SEAL_INVALID);
    assert_planted_trust_absent(&refused);
    drop(refused);

    let backup_dir = request(&dirs);
    assert_healthy_fresh(&dirs.start());
    assert_eq!(
        std::fs::read(backup_dir.join(SNAPSHOT_HWM_FILE)).unwrap(),
        oversized
    );
    assert!(backup_dir.join(RESET_DONE_FILE).is_file());
    assert!(dirs.hwm_path().is_file());
    assert_healthy_fresh(&dirs.start());
}

#[test]
fn a_directory_snapshot_hwm_enters_recovery_and_resets_cleanly() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    std::fs::remove_file(dirs.hwm_path()).unwrap();
    std::fs::create_dir(dirs.hwm_path()).unwrap();
    std::fs::write(dirs.hwm_path().join("nested"), b"not-a-mark").unwrap();

    let refused = dirs.start();
    assert_recovery(&refused, grdr_store_local::CODE_STORE_SEAL_INVALID);
    assert_planted_trust_absent(&refused);
    drop(refused);

    let backup_dir = request(&dirs);
    assert_healthy_fresh(&dirs.start());
    assert!(backup_dir.join(SNAPSHOT_HWM_FILE).join("nested").is_file());
    assert!(backup_dir.join(RESET_DONE_FILE).is_file());
    assert!(dirs.hwm_path().is_file());
    assert_healthy_fresh(&dirs.start());
}

#[test]
fn a_symlink_or_reparse_snapshot_hwm_enters_recovery_and_resets_cleanly() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    #[cfg(unix)]
    {
        let target = dirs.data.join("hwm-target.sig");
        std::fs::rename(dirs.hwm_path(), &target).unwrap();
        std::os::unix::fs::symlink(&target, dirs.hwm_path()).unwrap();
    }
    #[cfg(windows)]
    {
        let target = dirs.data.join("hwm-junction-target");
        std::fs::create_dir(&target).unwrap();
        std::fs::remove_file(dirs.hwm_path()).unwrap();
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(dirs.hwm_path())
            .arg(&target)
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed: {status}");
    }

    let refused = dirs.start();
    assert_recovery(&refused, grdr_store_local::CODE_STORE_SEAL_INVALID);
    assert_planted_trust_absent(&refused);
    drop(refused);

    let backup_dir = request(&dirs);
    assert_healthy_fresh(&dirs.start());
    let backed_up = std::fs::symlink_metadata(backup_dir.join(SNAPSHOT_HWM_FILE)).unwrap();
    assert!(is_symlink_or_reparse(&backed_up));
    assert!(backup_dir.join(RESET_DONE_FILE).is_file());
    let fresh_hwm_meta = std::fs::symlink_metadata(dirs.hwm_path()).unwrap();
    assert!(fresh_hwm_meta.is_file() && !is_symlink_or_reparse(&fresh_hwm_meta));
    assert_healthy_fresh(&dirs.start());
}

#[test]
fn an_oversized_or_directory_snapshot_enters_recovery_and_resets_cleanly() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    let oversized = vec![b'x'; max_snapshot_bytes().unwrap().saturating_add(1)];
    std::fs::write(dirs.snapshot_path(), &oversized).unwrap();
    let refused = dirs.start();
    assert_recovery(&refused, grdr_store_local::CODE_STORE_SEAL_INVALID);
    drop(refused);

    let backup_dir = request(&dirs);
    assert_healthy_fresh(&dirs.start());
    assert_eq!(
        std::fs::read(backup_dir.join(SNAPSHOT_FILE_NAME)).unwrap(),
        oversized
    );

    std::fs::remove_file(dirs.snapshot_path()).unwrap();
    std::fs::create_dir(dirs.snapshot_path()).unwrap();
    let refused_dir = dirs.start();
    assert_recovery(&refused_dir, grdr_store_local::CODE_STORE_SEAL_INVALID);
    drop(refused_dir);

    let dir_backup = request(&dirs);
    assert_healthy_fresh(&dirs.start());
    assert!(dir_backup.join(SNAPSHOT_FILE_NAME).is_dir());
}

#[cfg(windows)]
#[test]
fn a_locked_snapshot_hwm_keeps_the_reset_request_for_the_next_start() {
    use std::os::windows::fs::OpenOptionsExt;

    let dirs = Dirs::create();
    let device_key = seal_planted_trust(&dirs);
    let backup_dir = request(&dirs);
    let request_bytes = std::fs::read(dirs.data.join(RESET_REQUEST_FILE)).unwrap();
    assert_healthy_fresh(&dirs.start());
    let consumed = saved_reset_id(&dirs, &device_key).unwrap();
    seal_planted_trust_after_reset(&dirs, &device_key, consumed);
    std::fs::remove_dir_all(&backup_dir).unwrap();
    write_request(&dirs, &request_bytes);

    let held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(dirs.hwm_path())
        .unwrap();
    assert!(hwm_reset_id(&dirs.data, &device_key).is_err());
    let err = apply_requested_state_reset(&dirs.data, &dirs.state, &device_key, KeyFileScope::User)
        .unwrap_err();
    assert!(err.contains("kept the request"), "{err}");
    assert!(dirs.data.join(RESET_REQUEST_FILE).is_file());
    assert!(!backup_dir.exists());
    drop(held);

    assert_planted_trust_loaded(&dirs.start());
    assert!(!dirs.data.join(RESET_REQUEST_FILE).exists());
    assert!(!has_backup_dir(&dirs));
}

#[test]
fn an_unusable_reset_ledger_or_retried_reparse_hwm_recovers_cleanly() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    let _ = request(&dirs);
    assert_healthy_fresh(&dirs.start());

    // 1. Oversized reset ledger is moved aside cleanly.
    let ledger_path = dirs.data.join(STATE_RESET_LEDGER_FILE);
    let oversized = vec![b'x'; max_hwm_bytes().unwrap().saturating_add(1)];
    std::fs::write(&ledger_path, &oversized).unwrap();
    let backup_over = request(&dirs);
    assert_healthy_fresh(&dirs.start());
    assert_eq!(
        std::fs::read(backup_over.join(STATE_RESET_LEDGER_FILE)).unwrap(),
        oversized
    );

    // 2. Directory reset ledger is moved aside cleanly.
    std::fs::remove_file(&ledger_path).unwrap();
    std::fs::create_dir(&ledger_path).unwrap();
    let backup_dir = request(&dirs);
    assert_healthy_fresh(&dirs.start());
    assert!(backup_dir.join(STATE_RESET_LEDGER_FILE).is_dir());
    assert!(ledger_path.is_file());

    // 3. Symlink / junction HWM already in backup_dir on a retried reset recovers cleanly.
    #[cfg(windows)]
    {
        let target = dirs.data.join("retry-junction-target");
        std::fs::create_dir(&target).unwrap();
        std::fs::remove_file(dirs.hwm_path()).unwrap();
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(dirs.hwm_path())
            .arg(&target)
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed: {status}");
        let retry_backup = request(&dirs);
        ensure_private_dir_all(&retry_backup).unwrap();
        let backed_up_target = dirs.data.join("backed-up-junction-target");
        std::fs::create_dir(&backed_up_target).unwrap();
        let status2 = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(retry_backup.join(SNAPSHOT_HWM_FILE))
            .arg(&backed_up_target)
            .status()
            .unwrap();
        assert!(status2.success(), "mklink /J backup failed: {status2}");
        assert_healthy_fresh(&dirs.start());
        let fresh_hwm_meta = std::fs::symlink_metadata(dirs.hwm_path()).unwrap();
        assert!(fresh_hwm_meta.is_file() && !is_symlink_or_reparse(&fresh_hwm_meta));
    }

    // 4. Oversized unmarked snapshot (without HWM) enters recovery and resets cleanly.
    std::fs::remove_file(dirs.hwm_path()).unwrap();
    let over_snap = vec![b'x'; max_snapshot_bytes().unwrap().saturating_add(1)];
    std::fs::write(dirs.snapshot_path(), &over_snap).unwrap();
    let refused = dirs.start();
    assert_recovery(&refused, CODE_STORE_ROLLBACK);
    drop(refused);
    let unmarked_backup = request(&dirs);
    assert_healthy_fresh(&dirs.start());
    assert_eq!(
        std::fs::read(unmarked_backup.join(SNAPSHOT_FILE_NAME)).unwrap(),
        over_snap
    );
}
