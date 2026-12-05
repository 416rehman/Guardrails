// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Device snapshot sealing key resolution and fail-closed recovery bootstrap.

use std::path::Path;

use grdr_crypto::{KeyFileScope, SigningKeypair};
use grdr_identity::{SealingKeyOrigin, SnapshotSealingRequest, resolve_snapshot_sealing_key};
use grdr_store_local::{
    LocalStore, PersistedDaemonSnapshot, PersistedSnapshotState, SnapshotSealConfig, StoreError,
    persisted_snapshot_state,
};

use crate::dir_guard::scrub_p8_text;

pub(crate) const CODE_DAEM_SAFE_RECOVERY: &str = "GRDR-DAEM-0012";

const SNAPSHOT_DIR_NAME: &str = "snapshot-store";
const SNAPSHOT_FILE_NAME: &str = "state.json";
const SNAPSHOT_KEYSTORE_DIR: &str = "snapshot-keystore";
const SNAPSHOT_FALLBACK_KEY_FILE: &str = "snapshot-sealing.key";
const SNAPSHOT_HWM_FILE: &str = "daemon-snapshot-hwm.sig";

pub(crate) struct RecoveryDetails {
    pub(crate) code: &'static str,
    pub(crate) snapshot_code: &'static str,
    pub(crate) detail: String,
    pub(crate) summary: String,
}

pub(crate) fn open_daemon_snapshot_store(
    data_dir: &Path,
    signing_key: &SigningKeypair,
    key_scope: KeyFileScope,
    read_only: bool,
) -> Result<LocalStore, StoreError> {
    let snap_dir = data_dir.join(SNAPSHOT_DIR_NAME);
    let snapshot_path = snap_dir.join(SNAPSHOT_FILE_NAME);
    let hwm_path = data_dir.join(SNAPSHOT_HWM_FILE);
    let vault_dir = data_dir.join(SNAPSHOT_KEYSTORE_DIR);
    let fallback_key_path = data_dir.join(SNAPSHOT_FALLBACK_KEY_FILE);
    let seal_key_id = format!("snapshot-seal-{}", signing_key.key_id());

    let persisted = persisted_snapshot_state(&snapshot_path, &hwm_path)?;
    let create_if_missing = !read_only && persisted == PersistedSnapshotState::Missing;
    let sealing_key = resolve_snapshot_sealing_key(SnapshotSealingRequest {
        vault_dir: &vault_dir,
        fallback_key_path: &fallback_key_path,
        key_id: &seal_key_id,
        key_scope,
        create_if_missing,
    })
    .map_err(|e| StoreError::Key(e.to_string()))?;

    match (
        persisted,
        sealing_key.as_ref().map(|resolved| resolved.origin),
    ) {
        (PersistedSnapshotState::Sealed, None) => {
            return Err(StoreError::SealInvalid(
                "snapshot sealing key missing for existing sealed snapshot".to_owned(),
            ));
        }
        // The key outlives the state it sealed, so a lone key means the state was deleted.
        (PersistedSnapshotState::Missing, Some(SealingKeyOrigin::Existing)) => {
            return Err(StoreError::Rollback(
                "sealed snapshot and its high-water mark are missing while the sealing key remains"
                    .to_owned(),
            ));
        }
        _ => {}
    }

    LocalStore::open_sealed(
        snap_dir,
        SnapshotSealConfig {
            sealing_key: sealing_key.map(|resolved| resolved.key),
            signing_key: signing_key.clone(),
            hwm_path,
            read_only,
        },
    )
}

pub(crate) fn load_daemon_snapshot_or_recover(
    data_dir: &Path,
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
    match open_daemon_snapshot_store(data_dir, signing_key, key_scope, false) {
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
            let store = LocalStore::open_sealed(
                data_dir.join(SNAPSHOT_DIR_NAME),
                SnapshotSealConfig {
                    sealing_key: None,
                    signing_key: signing_key.clone(),
                    hwm_path: data_dir.join(SNAPSHOT_HWM_FILE),
                    read_only: true,
                },
            )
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
