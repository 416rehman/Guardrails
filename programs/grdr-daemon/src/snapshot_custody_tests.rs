// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;

use grdr_model::{
    ActionClass, ApprovalGrade, ContainmentAction, ContainmentOrigin, ContainmentRecord, Grant,
    GrantScope, InstallProfile, KeyPurpose, KillScope, PolicyPack, SigningKeypairExt as _,
};
use grdr_store_local::{
    CODE_STORE_MISSING_SEAL, CODE_STORE_ROLLBACK, OperatorPin, SNAPSHOT_SCHEMA_VERSION,
};

use super::*;
use crate::state::{DaemonState, now_wall};

const PLANTED_DEVICE_ID: &str = "dev-planted";
const PLANTED_PACK_ID: &str = "pack-planted";
const PLANTED_GRANT_ID: &str = "gr-planted";
const PLANTED_REVOKED_ID: &str = "gr-planted-revoked";

pub(crate) struct Dirs {
    root: PathBuf,
    pub(crate) data: PathBuf,
    pub(crate) state: PathBuf,
}

impl Dirs {
    pub(crate) fn create() -> Self {
        let root = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-snapshot-custody-{}",
            uuid::Uuid::now_v7().simple()
        ));
        Self {
            data: root.join("data"),
            state: root.join("state"),
            root,
        }
    }

    pub(crate) fn try_start(&self) -> Result<DaemonState, String> {
        DaemonState::initialize_unprivileged_for_test(
            self.data.clone(),
            self.state.clone(),
            InstallProfile::User,
        )
    }

    pub(crate) fn start(&self) -> DaemonState {
        self.try_start().unwrap()
    }

    pub(crate) fn snapshot_path(&self) -> PathBuf {
        self.data.join(SNAPSHOT_DIR_NAME).join(SNAPSHOT_FILE_NAME)
    }

    pub(crate) fn hwm_path(&self) -> PathBuf {
        self.data.join(SNAPSHOT_HWM_FILE)
    }

    /// Deletes the key wherever the platform keeps it, the macOS Keychain included.
    fn remove_sealing_key(&self, signing_key: &SigningKeypair) {
        grdr_identity::delete_snapshot_sealing_key(SnapshotSealingRequest {
            vault_dir: &self.data.join(SNAPSHOT_KEYSTORE_DIR),
            fallback_key_path: &self.data.join(SNAPSHOT_FALLBACK_KEY_FILE),
            key_id: &sealing_key_id(signing_key),
            key_scope: KeyFileScope::User,
            create_if_missing: false,
        })
        .unwrap();
    }

    /// A key store that cannot be read counts as holding a key.
    fn has_sealing_key(&self, signing_key: &SigningKeypair) -> bool {
        !matches!(
            resolve_sealing_key(&self.data, signing_key, KeyFileScope::User, false),
            Ok(None)
        )
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A snapshot carrying every kind of persisted trust: a pack, a grant signed by a trusted key that
/// is also operator-pinned, a revoked grant id and an active kill switch.
pub(crate) fn planted_trust_snapshot(schema_version: u32) -> PersistedDaemonSnapshot {
    let grant_key = SigningKeypair::generate().unwrap();
    let now = now_wall();
    let mut grant = Grant {
        grant_id: PLANTED_GRANT_ID.into(),
        rule_id: "essentials.credential-read".into(),
        session_id: "sess-planted".into(),
        device_id: PLANTED_DEVICE_ID.into(),
        action_class: ActionClass::FileRead,
        target_pattern: "/home/user/.ssh/id_rsa".into(),
        scope: GrantScope::Session,
        grade: ApprovalGrade::G0,
        granted_at: now,
        expires_at: now.checked_add(jiff::SignedDuration::from_secs(3600)).ok(),
        remaining_uses: None,
        note: String::new(),
        key_id: None,
        signature: None,
    };
    grant_key.sign_grant(&mut grant).unwrap();
    PersistedDaemonSnapshot {
        schema_version,
        device_id: PLANTED_DEVICE_ID.into(),
        hostname: "workstation".into(),
        packs: vec![PolicyPack {
            id: PLANTED_PACK_ID.into(),
            name: "Planted".into(),
            description: String::new(),
            version: "1".into(),
            channel: "local".into(),
            rules: Vec::new(),
            declared_reads: Default::default(),
            key_id: None,
            signature: None,
        }],
        grants: vec![grant],
        approvals: Vec::new(),
        approval_streaks: Default::default(),
        revoked_grant_ids: vec![PLANTED_REVOKED_ID.into()],
        trusted_keys: vec![grant_key.public_info_for(&[KeyPurpose::Grant])],
        operator_pins: vec![OperatorPin {
            key_id: grant_key.key_id().to_owned(),
        }],
        containments: vec![ContainmentRecord::kill(
            "cnt-planted".into(),
            ContainmentOrigin::Server,
            (KillScope::Device, PLANTED_DEVICE_ID.into()),
            "planted".into(),
            now,
        )],
        attempts: Vec::new(),
        receipts: Vec::new(),
        pending_attempts: Vec::new(),
        pending_receipts: Vec::new(),
        session_owners: Vec::new(),
        receipt_owners: Vec::new(),
        last_checkin_server_s: None,
        last_state_reset_id: None,
        org_intel_packs: Vec::new(),
        org_intel_watermarks: Default::default(),
    }
}

/// Fails if any part of [`planted_trust_snapshot`] reached the running state.
pub(crate) fn assert_planted_trust_absent(state: &DaemonState) {
    assert_planted_permissions_absent(state);
    assert!(!has_planted_revocation(state), "planted revocation loaded");
    assert!(state.inner.lock().unwrap().containments.is_empty());
}

/// Fails if anything [`planted_trust_snapshot`] allows or grants, other than its revocation and
/// kill switch, reached the running state.
pub(crate) fn assert_planted_permissions_absent(state: &DaemonState) {
    let guard = state.inner.lock().unwrap();
    assert_ne!(guard.device_id, PLANTED_DEVICE_ID);
    assert!(guard.packs.iter().all(|p| p.id != PLANTED_PACK_ID));
    assert!(guard.grants.is_empty(), "planted grant loaded");
    assert!(guard.trusted_keys.is_empty(), "planted trusted key loaded");
    assert!(
        guard.operator_pinned_keys.is_empty(),
        "planted operator pin loaded"
    );
}

pub(crate) fn has_planted_revocation(state: &DaemonState) -> bool {
    state
        .inner
        .lock()
        .unwrap()
        .revoked_grant_ids
        .iter()
        .any(|id| id == PLANTED_REVOKED_ID)
}

pub(crate) fn assert_planted_trust_loaded(state: &DaemonState) {
    let guard = state.inner.lock().unwrap();
    assert!(!guard.lifecycle.is_recovery(), "{}", guard.degraded_reason);
    assert_eq!(guard.device_id, PLANTED_DEVICE_ID);
    assert!(guard.packs.iter().any(|p| p.id == PLANTED_PACK_ID));
    assert!(guard.grants.iter().any(|g| g.grant_id == PLANTED_GRANT_ID));
    assert_eq!(guard.trusted_keys.len(), 1);
    assert_eq!(guard.operator_pinned_keys, guard.trusted_keys);
    assert!(
        guard
            .revoked_grant_ids
            .iter()
            .any(|id| id == PLANTED_REVOKED_ID)
    );
    assert!(
        guard
            .containments
            .iter()
            .any(|record| record.action == ContainmentAction::Kill)
    );
}

pub(crate) fn assert_recovery(state: &DaemonState, snapshot_code: &str) {
    let reason = state.health_summary().degraded_reason;
    assert!(reason.contains(CODE_DAEM_SAFE_RECOVERY), "{reason}");
    assert!(reason.contains(snapshot_code), "{reason}");
    assert!(state.inner.lock().unwrap().lifecycle.is_recovery());
}

pub(crate) fn seal_planted_trust(dirs: &Dirs) -> SigningKeypair {
    let signing_key = dirs.start().inner.lock().unwrap().signing_key.clone();
    open_daemon_snapshot_store(
        &dirs.data,
        &dirs.state,
        &signing_key,
        KeyFileScope::User,
        false,
    )
    .unwrap()
    .save_snapshot(&planted_trust_snapshot(SNAPSHOT_SCHEMA_VERSION))
    .unwrap();
    signing_key
}

#[test]
fn planted_trust_loads_when_sealed_and_never_when_unsealed() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    assert_planted_trust_loaded(&dirs.start());

    let plaintext = serde_json::to_vec(&planted_trust_snapshot(2)).unwrap();
    std::fs::write(dirs.snapshot_path(), &plaintext).unwrap();
    let refused = dirs.start();
    assert_recovery(&refused, CODE_STORE_MISSING_SEAL);
    assert_planted_trust_absent(&refused);
    assert_eq!(std::fs::read(dirs.snapshot_path()).unwrap(), plaintext);
}

#[test]
fn unsealed_state_in_a_data_dir_that_never_ran_is_refused_without_creating_custody() {
    for schema_version in [1, 2, 3, SNAPSHOT_SCHEMA_VERSION] {
        let dirs = Dirs::create();
        let snapshot_dir = dirs.data.join(SNAPSHOT_DIR_NAME);
        for dir in [&dirs.data, &snapshot_dir] {
            crate::dir_guard::ensure_dir_secure(dir, false, crate::dir_guard::DirTrust::UserOwned)
                .unwrap();
        }
        let plaintext = serde_json::to_vec(&planted_trust_snapshot(schema_version)).unwrap();
        std::fs::write(dirs.snapshot_path(), &plaintext).unwrap();

        let refused = dirs.start();
        assert_recovery(&refused, CODE_STORE_MISSING_SEAL);
        assert_planted_trust_absent(&refused);
        let signing_key = refused.inner.lock().unwrap().signing_key.clone();
        drop(refused);
        assert_eq!(std::fs::read(dirs.snapshot_path()).unwrap(), plaintext);
        assert!(!dirs.hwm_path().exists(), "v{schema_version} wrote a mark");
        assert!(
            !dirs.has_sealing_key(&signing_key),
            "v{schema_version} created a sealing key"
        );
    }
}

#[test]
fn restart_after_first_start_reloads_the_sealed_snapshot() {
    let dirs = Dirs::create();
    drop(dirs.start());
    assert!(
        dirs.snapshot_path().is_file(),
        "first start seals a snapshot"
    );
    assert!(dirs.hwm_path().is_file(), "first start writes its HWM");
    let restarted = dirs.start();
    assert!(!restarted.inner.lock().unwrap().lifecycle.is_recovery());
}

#[test]
fn deleting_snapshot_and_hwm_beside_the_sealing_key_enters_safe_recovery() {
    let dirs = Dirs::create();
    let signing_key = seal_planted_trust(&dirs);
    std::fs::remove_file(dirs.snapshot_path()).unwrap();
    std::fs::remove_file(dirs.hwm_path()).unwrap();

    let wiped = dirs.start();
    assert_recovery(&wiped, CODE_STORE_ROLLBACK);
    assert_planted_trust_absent(&wiped);
    drop(wiped);
    assert!(
        !dirs.snapshot_path().exists(),
        "recovery must not reseed state"
    );
    assert!(
        !dirs.hwm_path().exists(),
        "recovery must not reseed the HWM"
    );

    let err = open_daemon_snapshot_store(
        &dirs.data,
        &dirs.state,
        &signing_key,
        KeyFileScope::User,
        true,
    )
    .unwrap_err();
    let SnapshotOpenError::SavedState(err) = err else {
        panic!("a deleted snapshot is saved state: {err}");
    };
    assert_eq!(err.code(), CODE_STORE_ROLLBACK);
}

#[test]
fn first_start_that_cannot_read_its_sealing_key_fails_and_the_retry_is_healthy() {
    let dirs = Dirs::create();
    let unreadable_key = dirs.data.join(SNAPSHOT_FALLBACK_KEY_FILE);
    std::fs::create_dir_all(&unreadable_key).unwrap();

    let err = dirs
        .try_start()
        .err()
        .expect("first start without a key fails");
    assert!(err.contains("nothing was saved"), "{err}");
    for written_after_seal in [
        dirs.data.join(RECORDER_FILE),
        dirs.data.join(SNAPSHOT_DIR_NAME).join(STORE_EPOCH_FILE),
        dirs.state.join(AUDIT_CHECKPOINT_FILE),
    ] {
        assert!(
            !written_after_seal.exists(),
            "{} written by a failed first start",
            written_after_seal.display()
        );
    }

    std::fs::remove_dir(&unreadable_key).unwrap();
    let retried = dirs.start();
    let guard = retried.inner.lock().unwrap();
    assert_eq!(
        guard.lifecycle,
        crate::types::DaemonLifecycle::Healthy,
        "{}",
        guard.degraded_reason
    );
}

#[test]
fn safe_recovery_reason_names_the_reset_command() {
    let dirs = Dirs::create();
    seal_planted_trust(&dirs);
    std::fs::remove_file(dirs.hwm_path()).unwrap();
    std::fs::remove_file(dirs.snapshot_path()).unwrap();
    let reason = dirs.start().health_summary().degraded_reason;
    assert!(reason.contains("grdr-daemon --reset-state"), "{reason}");
}

#[test]
fn deleting_state_and_sealing_key_on_a_device_that_ran_enters_safe_recovery() {
    let dirs = Dirs::create();
    let signing_key = seal_planted_trust(&dirs);
    std::fs::remove_file(dirs.snapshot_path()).unwrap();
    std::fs::remove_file(dirs.hwm_path()).unwrap();
    dirs.remove_sealing_key(&signing_key);

    let wiped = dirs.start();
    assert_recovery(&wiped, CODE_STORE_ROLLBACK);
    assert_planted_trust_absent(&wiped);
    drop(wiped);
    assert!(
        !dirs.has_sealing_key(&signing_key),
        "recovery must not create a key"
    );
    assert!(!dirs.snapshot_path().exists());
}

#[test]
fn failed_first_start_leaves_sealed_state_so_the_retry_is_healthy() {
    let dirs = Dirs::create();
    let engine_dir = crate::engine_snapshot::engine_state_dir(&dirs.state);
    crate::dir_guard::ensure_dir_secure(&dirs.state, true, crate::dir_guard::DirTrust::UserOwned)
        .unwrap();
    crate::dir_guard::ensure_dir_secure(&engine_dir, false, crate::dir_guard::DirTrust::UserOwned)
        .unwrap();
    let stale = engine_dir.join(crate::engine_snapshot::ENGINE_SNAPSHOT_FILE);
    std::fs::write(&stale, b"left by an earlier install").unwrap();

    assert!(
        dirs.try_start().is_err(),
        "a stale engine snapshot fails start"
    );
    assert!(dirs.snapshot_path().is_file(), "first start sealed state");
    assert!(dirs.hwm_path().is_file(), "first start wrote its HWM");

    std::fs::remove_file(&stale).unwrap();
    let retried = dirs.start();
    let guard = retried.inner.lock().unwrap();
    assert_eq!(guard.lifecycle, crate::types::DaemonLifecycle::Healthy);
}

#[test]
fn first_start_interrupted_after_key_creation_reuses_the_key() {
    let dirs = Dirs::create();
    crate::dir_guard::ensure_dir_secure(&dirs.data, false, crate::dir_guard::DirTrust::UserOwned)
        .unwrap();
    let signing_key = grdr_crypto::load_or_create_keypair_with_scope(
        &dirs.data.join(DAEMON_SIGNING_KEY_FILE),
        KeyFileScope::User,
    )
    .unwrap();
    let created = resolve_sealing_key(&dirs.data, &signing_key, KeyFileScope::User, true)
        .unwrap()
        .expect("key created");

    let started = dirs.start();
    assert!(!started.inner.lock().unwrap().lifecycle.is_recovery());
    let reloaded = resolve_sealing_key(&dirs.data, &signing_key, KeyFileScope::User, false)
        .unwrap()
        .expect("key kept");
    let token = grdr_crypto::seal_token(&created, "test.seal.v1", b"aad", b"same key").unwrap();
    assert!(grdr_crypto::open_token(&reloaded, "test.seal.v1", b"aad", &token).is_ok());
}

#[test]
fn sealed_state_whose_sealing_key_was_deleted_reports_an_unreadable_key() {
    let dirs = Dirs::create();
    let signing_key = seal_planted_trust(&dirs);
    dirs.remove_sealing_key(&signing_key);

    let state = dirs.start();
    assert_recovery(&state, StoreError::Key(String::new()).code());
    assert_planted_trust_absent(&state);
}

#[test]
fn first_start_that_cannot_check_its_files_fails_instead_of_entering_safe_recovery() {
    let dirs = Dirs::create();
    crate::dir_guard::ensure_dir_secure(&dirs.data, false, crate::dir_guard::DirTrust::UserOwned)
        .unwrap();
    let blocked = dirs.data.join(SNAPSHOT_DIR_NAME);
    std::fs::write(&blocked, b"not a directory").unwrap();

    let err = dirs.try_start().err().expect("start fails");
    assert!(err.contains("nothing was saved"), "{err}");
    assert!(!dirs.data.join(RECORDER_FILE).exists());

    std::fs::remove_file(&blocked).unwrap();
    let retried = dirs.start();
    assert!(!retried.inner.lock().unwrap().lifecycle.is_recovery());
}

#[test]
fn a_file_that_cannot_be_checked_beside_evidence_is_still_saved_state() {
    let dirs = Dirs::create();
    drop(dirs.start());
    std::fs::remove_dir_all(dirs.data.join(SNAPSHOT_DIR_NAME)).unwrap();
    std::fs::write(dirs.data.join(SNAPSHOT_DIR_NAME), b"not a directory").unwrap();
    std::fs::remove_file(dirs.hwm_path()).unwrap();
    let signing_key = grdr_crypto::read_existing_keypair_with_scope(
        &dirs.data.join(DAEMON_SIGNING_KEY_FILE),
        KeyFileScope::User,
    )
    .unwrap()
    .unwrap();

    let err = open_daemon_snapshot_store(
        &dirs.data,
        &dirs.state,
        &signing_key,
        KeyFileScope::User,
        false,
    )
    .unwrap_err();
    assert!(matches!(err, SnapshotOpenError::SavedState(_)), "{err}");
}

/// Seals the empty snapshot a first start writes, without starting the daemon, and returns its
/// bytes and the device key.
fn seal_first_snapshot(dirs: &Dirs) -> (Vec<u8>, SigningKeypair) {
    crate::dir_guard::ensure_dir_secure(&dirs.data, false, crate::dir_guard::DirTrust::UserOwned)
        .unwrap();
    let signing_key = grdr_crypto::load_or_create_keypair_with_scope(
        &dirs.data.join(DAEMON_SIGNING_KEY_FILE),
        KeyFileScope::User,
    )
    .unwrap();
    open_daemon_snapshot_store(
        &dirs.data,
        &dirs.state,
        &signing_key,
        KeyFileScope::User,
        false,
    )
    .unwrap();
    (std::fs::read(dirs.snapshot_path()).unwrap(), signing_key)
}

#[test]
fn first_snapshot_put_back_without_its_mark_on_a_device_that_ran_is_refused() {
    let dirs = Dirs::create();
    let (first_snapshot, _) = seal_first_snapshot(&dirs);
    seal_planted_trust(&dirs);
    assert_planted_trust_loaded(&dirs.start());

    std::fs::write(dirs.snapshot_path(), &first_snapshot).unwrap();
    std::fs::remove_file(dirs.hwm_path()).unwrap();
    let refused = dirs.start();
    assert_recovery(&refused, CODE_STORE_ROLLBACK);
    assert_planted_trust_absent(&refused);
    drop(refused);
    assert!(!dirs.hwm_path().exists(), "recovery rewrote the mark");
    assert_eq!(std::fs::read(dirs.snapshot_path()).unwrap(), first_snapshot);
}

#[test]
fn first_start_interrupted_before_its_mark_is_healthy_on_retry() {
    let dirs = Dirs::create();
    seal_first_snapshot(&dirs);
    std::fs::remove_file(dirs.hwm_path()).unwrap();

    let retried = dirs.start();
    assert!(!retried.inner.lock().unwrap().lifecycle.is_recovery());
    assert!(dirs.hwm_path().is_file(), "the mark is brought up to date");
}

#[test]
fn plaintext_beside_a_mark_with_no_sealing_key_reports_the_missing_seal() {
    let dirs = Dirs::create();
    let signing_key = seal_planted_trust(&dirs);
    std::fs::write(
        dirs.snapshot_path(),
        serde_json::to_vec(&planted_trust_snapshot(SNAPSHOT_SCHEMA_VERSION)).unwrap(),
    )
    .unwrap();
    dirs.remove_sealing_key(&signing_key);

    let refused = dirs.start();
    assert_recovery(&refused, CODE_STORE_MISSING_SEAL);
    assert_planted_trust_absent(&refused);
}

#[test]
fn deleting_all_evidence_and_planting_backup_at_hwm_plus_one_is_refused() {
    let dirs = Dirs::create();
    let signing_key = seal_planted_trust(&dirs);
    let backup_gen2 = std::fs::read(dirs.snapshot_path()).unwrap();

    for path in [
        dirs.snapshot_path(),
        dirs.hwm_path(),
        dirs.data.join(SNAPSHOT_DIR_NAME).join(STORE_EPOCH_FILE),
        dirs.data.join(RECORDER_FILE),
        dirs.data.join(ENGINE_SNAPSHOT_HWM_FILE),
        dirs.state.join(AUDIT_CHECKPOINT_FILE),
        dirs.data.join(STATE_RESET_LEDGER_FILE),
    ] {
        let _ = std::fs::remove_file(path);
    }

    let fresh = dirs.start();
    assert!(!fresh.inner.lock().unwrap().lifecycle.is_recovery());
    assert_planted_trust_absent(&fresh);
    let fresh_hwm =
        grdr_store_local::snapshot_seal::read_verified_snapshot_hwm(&dirs.hwm_path(), &signing_key)
            .unwrap()
            .expect("fresh HWM");
    assert_eq!(fresh_hwm.generation, 1);
    drop(fresh);

    let hwm_before = std::fs::read(dirs.hwm_path()).unwrap();
    std::fs::write(dirs.snapshot_path(), &backup_gen2).unwrap();
    let refused = dirs.start();
    assert_recovery(&refused, CODE_STORE_ROLLBACK);
    assert_planted_trust_absent(&refused);
    drop(refused);
    assert_eq!(std::fs::read(dirs.hwm_path()).unwrap(), hwm_before);
}

#[test]
fn reset_ledger_alone_counts_as_prior_run_evidence() {
    let dirs = Dirs::create();
    let signing_key = seal_planted_trust(&dirs);
    crate::state_reset_ledger::write_reset_ledger(
        &dirs.data,
        &signing_key,
        "01930000000070008000000000000001",
    )
    .unwrap();
    for path in [
        dirs.snapshot_path(),
        dirs.hwm_path(),
        dirs.data.join(SNAPSHOT_DIR_NAME).join(STORE_EPOCH_FILE),
        dirs.data.join(RECORDER_FILE),
        dirs.data.join(ENGINE_SNAPSHOT_HWM_FILE),
        dirs.state.join(AUDIT_CHECKPOINT_FILE),
    ] {
        let _ = std::fs::remove_file(path);
    }

    let refused = dirs.start();
    assert_recovery(&refused, CODE_STORE_ROLLBACK);
    assert_planted_trust_absent(&refused);
}
