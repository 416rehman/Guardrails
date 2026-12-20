// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Device snapshot sealing key resolution and fail-closed recovery bootstrap.

use std::path::{Path, PathBuf};

use grdr_crypto::{AeadKey, KeyFileScope, SigningKeypair};
use grdr_identity::{SnapshotSealingRequest, resolve_snapshot_sealing_key};
use grdr_model::KillSwitchState;
use grdr_store_local::{
    LocalStore, PersistedDaemonSnapshot, PersistedSnapshotState, SNAPSHOT_SCHEMA_VERSION,
    SnapshotSealConfig, StoreError, persisted_snapshot_state,
};

use crate::brand::platform_hostname;
use crate::dir_guard::derive_device_id;
use crate::engine_snapshot::ENGINE_SNAPSHOT_HWM_FILE;
use crate::p8_scrub::scrub_p8_text;
use crate::receipt_audit::now_wall_checked;
use crate::state_reset_ledger::STATE_RESET_LEDGER_FILE;

pub(crate) const CODE_DAEM_SAFE_RECOVERY: &str = "GRDR-DAEM-0012";

pub(crate) const SNAPSHOT_DIR_NAME: &str = "snapshot-store";
pub(crate) const SNAPSHOT_FILE_NAME: &str = "state.json";
pub(crate) const SNAPSHOT_HWM_FILE: &str = "daemon-snapshot-hwm.sig";
pub(crate) const AUDIT_CHECKPOINT_FILE: &str = "audit.checkpoint";
pub(crate) const RECORDER_FILE: &str = "recorder.db";
pub(crate) const DAEMON_SIGNING_KEY_FILE: &str = "daemon-signing.key";
pub(crate) const SNAPSHOT_KEYSTORE_DIR: &str = "snapshot-keystore";
pub(crate) const SNAPSHOT_FALLBACK_KEY_FILE: &str = "snapshot-sealing.key";
const STORE_EPOCH_FILE: &str = "store.epoch";
const RESET_HINT: &str = "to discard the saved state and start over, stop the daemon and run `grdr-daemon --reset-state`";

/// Why the sealed daemon state could not be opened.
#[derive(Debug)]
pub(crate) enum SnapshotOpenError {
    /// Nothing shows the daemon has saved state here, and the start could not check its files,
    /// create its sealing key or seal its first snapshot. Nothing was saved, so the start fails
    /// and is retried instead of entering safe recovery.
    FirstStart(StoreError),
    /// Saved state exists, or was deleted, and cannot be verified.
    SavedState(StoreError),
}

pub(crate) struct RecoveryDetails {
    pub(crate) code: &'static str,
    pub(crate) snapshot_code: &'static str,
    pub(crate) detail: String,
    pub(crate) summary: String,
}

impl std::fmt::Display for SnapshotOpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FirstStart(err) | Self::SavedState(err) => err.fmt(f),
        }
    }
}

/// Opens the sealed daemon state. A first start seals an empty snapshot before it returns, so
/// every later start finds sealed state; state missing on a device that has run before is refused.
pub(crate) fn open_daemon_snapshot_store(
    data_dir: &Path,
    state_dir: &Path,
    signing_key: &SigningKeypair,
    key_scope: KeyFileScope,
    read_only: bool,
) -> Result<LocalStore, SnapshotOpenError> {
    use SnapshotOpenError::{FirstStart, SavedState};
    let snapshot_path = data_dir.join(SNAPSHOT_DIR_NAME).join(SNAPSHOT_FILE_NAME);
    let persisted =
        match persisted_snapshot_state(&snapshot_path, &data_dir.join(SNAPSHOT_HWM_FILE)) {
            Ok(persisted) => persisted,
            Err(err) => {
                return Err(match prior_run_evidence(data_dir, state_dir) {
                    Ok(Some(_)) => SavedState(err),
                    _ => FirstStart(err),
                });
            }
        };
    let lost = match persisted {
        // Refusing plaintext needs no key, so an unreadable key store cannot hide why it was refused.
        PersistedSnapshotState::Unsealed => {
            return Err(SavedState(StoreError::MissingSeal(
                "snapshot lacks the required cryptographic seal".to_owned(),
            )));
        }
        PersistedSnapshotState::Sealed => None,
        PersistedSnapshotState::Missing => Some("sealed snapshot and its high-water mark are"),
        // Only a first save interrupted before its mark leaves a snapshot without one, and a
        // first start writes no evidence file before that mark.
        PersistedSnapshotState::Unmarked => Some("high-water mark of the sealed snapshot is"),
    };
    if let Some(lost) = lost {
        match prior_run_evidence(data_dir, state_dir) {
            Ok(None) => {}
            Ok(Some(evidence)) => {
                return Err(SavedState(StoreError::Rollback(format!(
                    "{lost} missing on a device that has run before ({evidence} remains)"
                ))));
            }
            Err(err) if persisted == PersistedSnapshotState::Missing => {
                return Err(FirstStart(err));
            }
            Err(err) => return Err(SavedState(err)),
        }
    }
    let first_start = persisted == PersistedSnapshotState::Missing && !read_only;
    let classify = |err| {
        if first_start {
            FirstStart(err)
        } else {
            SavedState(err)
        }
    };
    let sealing_key =
        resolve_sealing_key(data_dir, signing_key, key_scope, first_start).map_err(classify)?;
    if persisted != PersistedSnapshotState::Missing && sealing_key.is_none() {
        return Err(SavedState(StoreError::Key(
            "snapshot sealing key missing for existing sealed snapshot".to_owned(),
        )));
    }
    let store = open_store(data_dir, signing_key, sealing_key, read_only).map_err(classify)?;
    if first_start {
        store
            .save_snapshot(&first_start_snapshot(signing_key, None))
            .map_err(FirstStart)?;
    }
    Ok(store)
}

/// Seals an empty snapshot that records `reset_id` in a store whose saved state the caller has
/// moved aside, starting a fresh snapshot lineage and raising the store epoch to at least
/// `min_epoch`. The revocations, last check-in time and any active kill switch of `saved`, the
/// moved state when its seal verified, are kept: all three only narrow what the fresh state
/// trusts, so a reset never revives a revoked grant, reopens replay of an older check-in or
/// clears a kill switch.
pub(crate) fn seal_fresh_daemon_state(
    store: &LocalStore,
    signing_key: &SigningKeypair,
    min_epoch: u64,
    reset_id: &str,
    saved: Option<&PersistedDaemonSnapshot>,
) -> Result<(), StoreError> {
    store.raise_epoch_to(min_epoch)?;
    store.reset_snapshot_lineage()?;
    let mut fresh = first_start_snapshot(signing_key, Some(reset_id.to_owned()));
    if let Some(saved) = saved {
        fresh.revoked_grant_ids.clone_from(&saved.revoked_grant_ids);
        fresh.last_checkin_server_s = saved.last_checkin_server_s;
        fresh.kill_switch = preserved_kill_switch(&saved.kill_switch);
    }
    store.save_snapshot(&fresh)
}

fn preserved_kill_switch(saved: &KillSwitchState) -> KillSwitchState {
    match saved {
        KillSwitchState::Inactive => KillSwitchState::Inactive,
        KillSwitchState::Killed { .. } => saved.clone(),
        KillSwitchState::Frozen { expires_at, .. } => {
            if now_wall_checked().is_ok_and(|now| *expires_at <= now) {
                KillSwitchState::Inactive
            } else {
                saved.clone()
            }
        }
    }
}

/// Names the first file still on disk that the daemon writes only after its first sealed snapshot
/// (a first start that cannot seal fails before writing any of them). A file that cannot be
/// checked is an error only when none of the others is found.
fn prior_run_evidence(
    data_dir: &Path,
    state_dir: &Path,
) -> Result<Option<&'static str>, StoreError> {
    let candidates: [(PathBuf, &'static str); 5] = [
        (
            data_dir.join(SNAPSHOT_DIR_NAME).join(STORE_EPOCH_FILE),
            STORE_EPOCH_FILE,
        ),
        (data_dir.join(RECORDER_FILE), RECORDER_FILE),
        (
            data_dir.join(ENGINE_SNAPSHOT_HWM_FILE),
            ENGINE_SNAPSHOT_HWM_FILE,
        ),
        (state_dir.join(AUDIT_CHECKPOINT_FILE), AUDIT_CHECKPOINT_FILE),
        (
            data_dir.join(STATE_RESET_LEDGER_FILE),
            STATE_RESET_LEDGER_FILE,
        ),
    ];
    let mut unchecked = None;
    for (path, label) in candidates {
        match std::fs::symlink_metadata(&path) {
            Ok(_) => return Ok(Some(label)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                unchecked.get_or_insert(StoreError::Io {
                    path: label.to_owned(),
                    detail: err.to_string(),
                });
            }
        }
    }
    unchecked.map_or(Ok(None), Err)
}

pub(crate) fn resolve_sealing_key(
    data_dir: &Path,
    signing_key: &SigningKeypair,
    key_scope: KeyFileScope,
    create_if_missing: bool,
) -> Result<Option<AeadKey>, StoreError> {
    let seal_key_id = sealing_key_id(signing_key);
    resolve_snapshot_sealing_key(SnapshotSealingRequest {
        vault_dir: &data_dir.join(SNAPSHOT_KEYSTORE_DIR),
        fallback_key_path: &data_dir.join(SNAPSHOT_FALLBACK_KEY_FILE),
        key_id: &seal_key_id,
        key_scope,
        create_if_missing,
    })
    .map(|resolved| resolved.map(|resolved| resolved.key))
    .map_err(|e| StoreError::Key(e.to_string()))
}

pub(crate) fn sealing_key_id(signing_key: &SigningKeypair) -> String {
    format!("snapshot-seal-{}", signing_key.key_id())
}

pub(crate) fn open_store(
    data_dir: &Path,
    signing_key: &SigningKeypair,
    sealing_key: Option<AeadKey>,
    read_only: bool,
) -> Result<LocalStore, StoreError> {
    LocalStore::open_sealed(
        data_dir.join(SNAPSHOT_DIR_NAME),
        SnapshotSealConfig {
            sealing_key,
            signing_key: signing_key.clone(),
            hwm_path: data_dir.join(SNAPSHOT_HWM_FILE),
            read_only,
        },
    )
}

fn first_start_snapshot(
    signing_key: &SigningKeypair,
    last_state_reset_id: Option<String>,
) -> PersistedDaemonSnapshot {
    PersistedDaemonSnapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        device_id: derive_device_id(signing_key),
        hostname: platform_hostname(),
        packs: Vec::new(),
        grants: Vec::new(),
        approvals: Vec::new(),
        approval_streaks: Default::default(),
        revoked_grant_ids: Vec::new(),
        trusted_keys: Vec::new(),
        operator_pins: Vec::new(),
        kill_switch: KillSwitchState::Inactive,
        attempts: Vec::new(),
        receipts: Vec::new(),
        pending_attempts: Vec::new(),
        pending_receipts: Vec::new(),
        session_owners: Vec::new(),
        receipt_owners: Vec::new(),
        last_checkin_server_s: None,
        last_state_reset_id,
        org_intel_packs: Vec::new(),
        org_intel_watermarks: Default::default(),
        policy_revisions: Vec::new(),
    }
}

pub(crate) fn load_daemon_snapshot_or_recover(
    data_dir: &Path,
    state_dir: &Path,
    signing_key: &SigningKeypair,
    key_scope: KeyFileScope,
) -> Result<
    (
        LocalStore,
        Option<PersistedDaemonSnapshot>,
        Option<RecoveryDetails>,
    ),
    String,
> {
    match open_daemon_snapshot_store(data_dir, state_dir, signing_key, key_scope, false) {
        Ok(store) => match store.load_snapshot() {
            Ok(snap) => Ok((store, snap, None)),
            Err(err) => {
                let recovery = build_recovery_details(&err);
                tracing::error!(
                    recovery_code = recovery.code,
                    snapshot_code = recovery.snapshot_code,
                    detail = %recovery.detail,
                    "daemon snapshot verification failed; starting in safe recovery without stale trust"
                );
                eprintln!("{}", recovery.summary);
                Ok((store, None, Some(recovery)))
            }
        },
        Err(SnapshotOpenError::FirstStart(err)) => Err(format!(
            "GRDR-DAEM-0001: start without saved state: {}; nothing was saved, so the next start tries again",
            scrub_p8_text(&err.to_string())
        )),
        Err(SnapshotOpenError::SavedState(err)) => {
            let store = open_store(data_dir, signing_key, None, true)
                .map_err(|open_err| format!("{CODE_DAEM_SAFE_RECOVERY}: {open_err}"))?;
            let recovery = build_recovery_details(&err);
            tracing::error!(
                recovery_code = recovery.code,
                snapshot_code = recovery.snapshot_code,
                detail = %recovery.detail,
                "daemon snapshot keystore initialization failed; starting in safe recovery without stale trust"
            );
            eprintln!("{}", recovery.summary);
            Ok((store, None, Some(recovery)))
        }
    }
}

fn build_recovery_details(err: &StoreError) -> RecoveryDetails {
    let snapshot_code = err.code();
    let detail = format!("{}; {RESET_HINT}", scrub_p8_text(&err.to_string()));
    let summary = format!(
        "{CODE_DAEM_SAFE_RECOVERY}: safe-recovery ({snapshot_code}): {detail}; running fail-closed floor without stale persisted trust"
    );
    RecoveryDetails {
        code: CODE_DAEM_SAFE_RECOVERY,
        snapshot_code,
        detail,
        summary,
    }
}

#[cfg(test)]
#[path = "snapshot_custody_tests.rs"]
pub(crate) mod tests;
