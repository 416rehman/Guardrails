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
use crate::dir_guard::{derive_device_id, scrub_p8_text};
use crate::engine_snapshot::ENGINE_SNAPSHOT_HWM_FILE;

pub(crate) const CODE_DAEM_SAFE_RECOVERY: &str = "GRDR-DAEM-0012";

pub(crate) const SNAPSHOT_DIR_NAME: &str = "snapshot-store";
pub(crate) const SNAPSHOT_FILE_NAME: &str = "state.json";
pub(crate) const SNAPSHOT_HWM_FILE: &str = "daemon-snapshot-hwm.sig";
pub(crate) const AUDIT_CHECKPOINT_FILE: &str = "audit.checkpoint";
pub(crate) const RECORDER_FILE: &str = "recorder.db";
pub(crate) const DAEMON_SIGNING_KEY_FILE: &str = "daemon-signing.key";
const SNAPSHOT_KEYSTORE_DIR: &str = "snapshot-keystore";
const SNAPSHOT_FALLBACK_KEY_FILE: &str = "snapshot-sealing.key";
const STORE_EPOCH_FILE: &str = "store.epoch";

pub(crate) struct RecoveryDetails {
    pub(crate) code: &'static str,
    pub(crate) snapshot_code: &'static str,
    pub(crate) detail: String,
    pub(crate) summary: String,
}

/// Opens the sealed daemon state. A first start seals an empty snapshot before it returns, so
/// every later start finds sealed state; state missing on a device that has run before is refused.
pub(crate) fn open_daemon_snapshot_store(
    data_dir: &Path,
    state_dir: &Path,
    signing_key: &SigningKeypair,
    key_scope: KeyFileScope,
    read_only: bool,
) -> Result<LocalStore, StoreError> {
    let snapshot_path = data_dir.join(SNAPSHOT_DIR_NAME).join(SNAPSHOT_FILE_NAME);
    let persisted = persisted_snapshot_state(&snapshot_path, &data_dir.join(SNAPSHOT_HWM_FILE))?;
    if persisted == PersistedSnapshotState::Missing
        && let Some(evidence) = prior_run_evidence(data_dir, state_dir)?
    {
        return Err(StoreError::Rollback(format!(
            "sealed snapshot and its high-water mark are missing on a device that has run before ({evidence} remains)"
        )));
    }
    let first_start = persisted == PersistedSnapshotState::Missing && !read_only;
    let sealing_key = resolve_sealing_key(data_dir, signing_key, key_scope, first_start)?;
    if persisted == PersistedSnapshotState::Sealed && sealing_key.is_none() {
        return Err(StoreError::SealInvalid(
            "snapshot sealing key missing for existing sealed snapshot".to_owned(),
        ));
    }
    let store = open_store(data_dir, signing_key, sealing_key, read_only)?;
    if first_start {
        store.save_snapshot(&first_start_snapshot(signing_key))?;
    }
    Ok(store)
}

/// Seals an empty snapshot in a directory whose state the caller has moved aside, keeping the
/// sealing key and raising the store epoch to at least `min_epoch`.
pub(crate) fn seal_fresh_daemon_state(
    data_dir: &Path,
    signing_key: &SigningKeypair,
    key_scope: KeyFileScope,
    min_epoch: u64,
) -> Result<(), StoreError> {
    let sealing_key = resolve_sealing_key(data_dir, signing_key, key_scope, true)?;
    let store = open_store(data_dir, signing_key, sealing_key, false)?;
    store.raise_epoch_to(min_epoch)?;
    store.save_snapshot(&first_start_snapshot(signing_key))
}

/// Names the first file still on disk that the daemon writes only after its first sealed snapshot.
fn prior_run_evidence(
    data_dir: &Path,
    state_dir: &Path,
) -> Result<Option<&'static str>, StoreError> {
    let candidates: [(PathBuf, &'static str); 4] = [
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
    ];
    for (path, label) in candidates {
        match std::fs::symlink_metadata(&path) {
            Ok(_) => return Ok(Some(label)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(StoreError::Io {
                    path: label.to_owned(),
                    detail: err.to_string(),
                });
            }
        }
    }
    Ok(None)
}

fn resolve_sealing_key(
    data_dir: &Path,
    signing_key: &SigningKeypair,
    key_scope: KeyFileScope,
    create_if_missing: bool,
) -> Result<Option<AeadKey>, StoreError> {
    let seal_key_id = format!("snapshot-seal-{}", signing_key.key_id());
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

fn open_store(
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

fn first_start_snapshot(signing_key: &SigningKeypair) -> PersistedDaemonSnapshot {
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
        last_checkin_server_s: None,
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
        Err(err) => {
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
    let detail = scrub_p8_text(&err.to_string());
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
