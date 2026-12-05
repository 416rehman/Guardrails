// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;

use grdr_model::{
    ActionClass, ApprovalGrade, Grant, GrantScope, InstallProfile, KeyPurpose, KillScope,
    KillSwitchState, PolicyPack, SigningKeypairExt as _,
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

struct Dirs {
    root: PathBuf,
    data: PathBuf,
    state: PathBuf,
}

impl Dirs {
    fn create() -> Self {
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

    fn start(&self) -> DaemonState {
        DaemonState::initialize_unprivileged_for_test(
            self.data.clone(),
            self.state.clone(),
            InstallProfile::User,
        )
        .unwrap()
    }

    fn snapshot_path(&self) -> PathBuf {
        self.data.join(SNAPSHOT_DIR_NAME).join(SNAPSHOT_FILE_NAME)
    }

    fn hwm_path(&self) -> PathBuf {
        self.data.join(SNAPSHOT_HWM_FILE)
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
        expires_at: now.checked_add(jiff::SignedDuration::from_secs(300)).ok(),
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
        kill_switch: KillSwitchState::Killed {
            scope: KillScope::Device,
            target_id: PLANTED_DEVICE_ID.into(),
            reason: "planted".into(),
            issued_at: now,
        },
        attempts: Vec::new(),
        receipts: Vec::new(),
        pending_attempts: Vec::new(),
        pending_receipts: Vec::new(),
        last_checkin_server_s: None,
    }
}

/// Fails if any part of [`planted_trust_snapshot`] reached the running state.
pub(crate) fn assert_planted_trust_absent(state: &DaemonState) {
    let guard = state.inner.lock().unwrap();
    assert_ne!(guard.device_id, PLANTED_DEVICE_ID);
    assert!(guard.packs.iter().all(|p| p.id != PLANTED_PACK_ID));
    assert!(guard.grants.is_empty(), "planted grant loaded");
    assert!(guard.trusted_keys.is_empty(), "planted trusted key loaded");
    assert!(
        guard.operator_pinned_keys.is_empty(),
        "planted operator pin loaded"
    );
    assert!(
        !guard
            .revoked_grant_ids
            .iter()
            .any(|id| id == PLANTED_REVOKED_ID),
        "planted revocation loaded"
    );
    assert_eq!(guard.kill_switch, KillSwitchState::Inactive);
}

fn assert_planted_trust_loaded(state: &DaemonState) {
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
    assert!(matches!(guard.kill_switch, KillSwitchState::Killed { .. }));
}

fn assert_recovery(state: &DaemonState, snapshot_code: &str) {
    let reason = state.health_summary().degraded_reason;
    assert!(reason.contains(CODE_DAEM_SAFE_RECOVERY), "{reason}");
    assert!(reason.contains(snapshot_code), "{reason}");
    assert!(state.inner.lock().unwrap().lifecycle.is_recovery());
}

fn seal_planted_trust(dirs: &Dirs) -> SigningKeypair {
    let signing_key = dirs.start().inner.lock().unwrap().signing_key.clone();
    open_daemon_snapshot_store(&dirs.data, &signing_key, KeyFileScope::User, false)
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

    let err =
        open_daemon_snapshot_store(&dirs.data, &signing_key, KeyFileScope::User, true).unwrap_err();
    assert_eq!(err.code(), CODE_STORE_ROLLBACK);
}
