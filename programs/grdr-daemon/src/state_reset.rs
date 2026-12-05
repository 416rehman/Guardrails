// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Operator reset of the daemon's saved state (`grdr-daemon --reset-state`): moves the sealed
//! snapshot, its high-water mark and the engine snapshot aside, then seals an empty snapshot.
//! It refuses while a daemon holds the data directory, and readies a usable sealing key before it
//! moves any state, so a failed reset leaves the saved state where it was.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use grdr_crypto::{KeyFileScope, read_existing_keypair_with_scope};
use grdr_store_local::checkpoint::load_and_verify_checkpoint_checked;
use grdr_store_local::fs_hardening::{ensure_private_dir_all, redact_path_label};

use crate::data_dir_lock::{DataDirLockError, lock_data_dir};
use crate::dir_guard::derive_device_id;
use crate::engine_snapshot::{ENGINE_SNAPSHOT_FILE, ENGINE_SNAPSHOT_HWM_FILE, engine_state_dir};
use crate::snapshot_custody::{
    AUDIT_CHECKPOINT_FILE, DAEMON_SIGNING_KEY_FILE, SNAPSHOT_DIR_NAME, SNAPSHOT_FALLBACK_KEY_FILE,
    SNAPSHOT_FILE_NAME, SNAPSHOT_HWM_FILE, SNAPSHOT_KEYSTORE_DIR, open_store, resolve_sealing_key,
    seal_fresh_daemon_state,
};

const BACKUP_DIR_PREFIX: &str = "state-reset-";

/// Resets the saved state and returns the folder holding the files it moved aside.
pub(crate) fn reset_daemon_state(
    data_dir: &Path,
    state_dir: &Path,
    key_scope: KeyFileScope,
) -> Result<PathBuf, String> {
    let signing_key =
        read_existing_keypair_with_scope(&data_dir.join(DAEMON_SIGNING_KEY_FILE), key_scope)
            .map_err(|e| format!("read the daemon signing key: {e}"))?
            .ok_or_else(|| {
                "the data directory has no daemon signing key, so the daemon has never run here and there is no state to reset"
                    .to_owned()
            })?;
    let _lock = lock_data_dir(data_dir).map_err(|err| match err {
        DataDirLockError::Held => {
            "the daemon is running; stop the daemon service, then reset its state".to_owned()
        }
        DataDirLockError::Io(detail) => detail,
    })?;
    let backup_dir = data_dir.join(format!(
        "{BACKUP_DIR_PREFIX}{}",
        uuid::Uuid::now_v7().simple()
    ));
    ensure_private_dir_all(&backup_dir)?;
    let sealing_key = match resolve_sealing_key(data_dir, &signing_key, key_scope, true) {
        Ok(key) => key,
        // The key cannot be read, so neither can the state it sealed; that state is moved aside
        // below, and a new key replaces the old one.
        Err(_) => {
            move_aside(&data_dir.join(SNAPSHOT_KEYSTORE_DIR), &backup_dir)?;
            move_aside(&data_dir.join(SNAPSHOT_FALLBACK_KEY_FILE), &backup_dir)?;
            resolve_sealing_key(data_dir, &signing_key, key_scope, true)
                .map_err(|e| format!("create a new snapshot sealing key: {e}"))?
        }
    };
    let store = open_store(data_dir, &signing_key, sealing_key, false)
        .map_err(|e| format!("open the snapshot store: {e}"))?;
    for path in [
        data_dir.join(SNAPSHOT_DIR_NAME).join(SNAPSHOT_FILE_NAME),
        data_dir.join(SNAPSHOT_HWM_FILE),
        engine_state_dir(state_dir).join(ENGINE_SNAPSHOT_FILE),
        data_dir.join(ENGINE_SNAPSHOT_HWM_FILE),
    ] {
        move_aside(&path, &backup_dir)?;
    }

    // The next start advances the store epoch and must land above the last signed checkpoint.
    let checkpoint_path = state_dir.join(AUDIT_CHECKPOINT_FILE);
    let min_epoch = match load_and_verify_checkpoint_checked(
        &checkpoint_path,
        &signing_key.public_key_b64(),
        &derive_device_id(&signing_key),
        0,
    ) {
        Ok(checkpoint) => checkpoint.map_or(0, |c| c.payload.epoch),
        // Signed for another key or device id, so the reset state could never start beside it.
        Err(_) => {
            move_aside(&checkpoint_path, &backup_dir)?;
            0
        }
    };
    seal_fresh_daemon_state(&store, &signing_key, min_epoch)
        .map_err(|e| format!("seal fresh daemon state: {e}"))?;
    Ok(backup_dir)
}

fn move_aside(path: &Path, backup_dir: &Path) -> Result<(), String> {
    let name = path
        .file_name()
        .ok_or_else(|| format!("{} has no file name", redact_path_label(path)))?;
    match std::fs::rename(path, backup_dir.join(name)) {
        Err(err) if err.kind() != ErrorKind::NotFound => {
            Err(format!("move {} aside: {err}", redact_path_label(path)))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
#[path = "state_reset_tests.rs"]
mod tests;
