// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_store_local::{CODE_STORE_MISSING_SEAL, CODE_STORE_ROLLBACK};

use super::*;
use crate::snapshot_custody::tests::{
    Dirs, assert_planted_trust_absent, assert_recovery, planted_trust_snapshot, seal_planted_trust,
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
    assert_planted_trust_absent(state);
}

#[test]
fn reset_after_refused_state_starts_healthy_without_the_old_trust() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    let plaintext = serde_json::to_vec(&planted_trust_snapshot(2)).unwrap();
    std::fs::write(dirs.snapshot_path(), &plaintext).unwrap();
    assert_recovery(&dirs.start(), CODE_STORE_MISSING_SEAL);

    let backup_dir = request(&dirs);
    assert_healthy_fresh(&dirs.start());
    assert_eq!(
        std::fs::read(backup_dir.join(SNAPSHOT_FILE_NAME)).unwrap(),
        plaintext
    );
    assert!(backup_dir.join(SNAPSHOT_HWM_FILE).is_file());
    assert!(!dirs.data.join(RESET_REQUEST_FILE).exists());
    assert_healthy_fresh(&dirs.start());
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
    let running = crate::data_dir_lock::lock_data_dir(&dirs.data).unwrap();

    let err = request_state_reset(&dirs.data, KeyFileScope::User).unwrap_err();
    assert!(err.contains("daemon is running"), "{err}");
    assert!(!dirs.data.join(RESET_REQUEST_FILE).exists());

    drop(running);
    request(&dirs);
    assert_healthy_fresh(&dirs.start());
}

#[test]
fn a_request_this_device_did_not_sign_is_removed_and_changes_nothing() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    let other_key = grdr_crypto::SigningKeypair::generate().unwrap();
    let request_id = uuid::Uuid::now_v7().simple().to_string();
    let device_id = derive_device_id(&dirs.start().inner.lock().unwrap().signing_key);
    let forged = ResetRequest {
        signature: other_key.sign_bytes(
            RESET_REQUEST_DOMAIN,
            request_payload(&request_id, &device_id).as_bytes(),
        ),
        request_id,
        device_id,
    };
    let request_path = dirs.data.join(RESET_REQUEST_FILE);
    std::fs::write(&request_path, serde_json::to_vec(&forged).unwrap()).unwrap();

    let state = dirs.start();
    assert!(!request_path.exists(), "the forged request stays");
    assert!(!state.inner.lock().unwrap().lifecycle.is_recovery());
    assert!(
        dirs.snapshot_path().is_file(),
        "the forged request reset state"
    );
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
