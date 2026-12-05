// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_store_local::{CODE_STORE_MISSING_SEAL, CODE_STORE_ROLLBACK};

use super::*;
use crate::snapshot_custody::tests::{
    Dirs, assert_planted_trust_absent, assert_recovery, planted_trust_snapshot, seal_planted_trust,
};
use crate::state::DaemonState;
use crate::types::DaemonLifecycle;

fn reset(dirs: &Dirs) -> PathBuf {
    reset_daemon_state(&dirs.data, &dirs.state, KeyFileScope::User).unwrap()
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

    let backup_dir = reset(&dirs);
    assert_eq!(
        std::fs::read(backup_dir.join(SNAPSHOT_FILE_NAME)).unwrap(),
        plaintext
    );
    assert!(backup_dir.join(SNAPSHOT_HWM_FILE).is_file());
    assert_healthy_fresh(&dirs.start());
    assert_healthy_fresh(&dirs.start());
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

    reset(&dirs);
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

    let backup_dir = reset(&dirs);
    assert!(backup_dir.join(AUDIT_CHECKPOINT_FILE).is_file());
    assert_healthy_fresh(&dirs.start());
}

#[test]
fn reset_refuses_a_directory_where_the_daemon_never_ran() {
    let dirs = Dirs::create();
    let err = reset_daemon_state(&dirs.data, &dirs.state, KeyFileScope::User).unwrap_err();
    assert!(err.contains("never run"), "{err}");
}

#[test]
fn reset_refuses_while_a_daemon_holds_the_data_directory() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    let running = crate::data_dir_lock::lock_data_dir(&dirs.data).unwrap();

    let err = reset_daemon_state(&dirs.data, &dirs.state, KeyFileScope::User).unwrap_err();
    assert!(err.contains("daemon is running"), "{err}");
    assert!(dirs.snapshot_path().is_file(), "refused reset moved state");
    assert!(dirs.hwm_path().is_file(), "refused reset moved the HWM");

    drop(running);
    reset(&dirs);
    assert_healthy_fresh(&dirs.start());
}

#[test]
fn reset_replaces_a_sealing_key_that_cannot_be_read() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    let _ = std::fs::remove_dir_all(dirs.data.join(SNAPSHOT_KEYSTORE_DIR));
    let _ = std::fs::remove_file(dirs.data.join(SNAPSHOT_FALLBACK_KEY_FILE));
    std::fs::create_dir(dirs.data.join(SNAPSHOT_FALLBACK_KEY_FILE)).unwrap();
    assert!(dirs.start().inner.lock().unwrap().lifecycle.is_recovery());

    let backup_dir = reset(&dirs);
    assert!(backup_dir.join(SNAPSHOT_FALLBACK_KEY_FILE).is_dir());
    assert!(backup_dir.join(SNAPSHOT_FILE_NAME).is_file());
    assert_healthy_fresh(&dirs.start());
    assert_healthy_fresh(&dirs.start());
}
