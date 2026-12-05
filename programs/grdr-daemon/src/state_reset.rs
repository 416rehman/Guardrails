// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Operator reset of the daemon's saved state. `grdr-daemon --reset-state` runs as the operator,
//! who on a Protected install is not the service account that owns the snapshot sealing key, so it
//! only records a reset request signed with the device key. The daemon carries the reset out at
//! its next start, under its own identity: it moves the sealed snapshot, its high-water mark and
//! the engine snapshot aside, then seals an empty snapshot.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use grdr_crypto::{AeadKey, KeyFileScope, SigningKeypair, read_existing_keypair_with_scope};
use grdr_store_local::StoreError;
use grdr_store_local::checkpoint::{CheckpointError, load_and_verify_checkpoint_checked};
use grdr_store_local::fs_hardening::{
    atomic_write_private_in_verified_dir, ensure_private_dir_all, redact_path_label,
};
use serde::{Deserialize, Serialize};

use crate::data_dir_lock::{DataDirLockError, lock_data_dir};
use crate::dir_guard::derive_device_id;
use crate::engine_snapshot::{
    ENGINE_SNAPSHOT_FILE, ENGINE_SNAPSHOT_HWM_FILE, MAX_HWM_FILE_BYTES, engine_state_dir,
    read_verified_private_text,
};
use crate::snapshot_custody::{
    AUDIT_CHECKPOINT_FILE, DAEMON_SIGNING_KEY_FILE, SNAPSHOT_DIR_NAME, SNAPSHOT_FALLBACK_KEY_FILE,
    SNAPSHOT_FILE_NAME, SNAPSHOT_HWM_FILE, SNAPSHOT_KEYSTORE_DIR, open_store, resolve_sealing_key,
    seal_fresh_daemon_state,
};

const BACKUP_DIR_PREFIX: &str = "state-reset-";
const RESET_DONE_FILE: &str = "reset-complete";
const PARTIAL_COPY_SUFFIX: &str = ".partial";
pub(crate) const RESET_REQUEST_FILE: &str = "state-reset.request";
const RESET_REQUEST_DOMAIN: &str = "grdr.daemon.state-reset-request.v1";
const REQUEST_ID_LEN: usize = 32;

#[derive(Serialize, Deserialize)]
struct ResetRequest {
    request_id: String,
    device_id: String,
    signature: String,
}

/// Records a reset for the daemon's next start and returns the folder the old files will go to.
pub(crate) fn request_state_reset(
    data_dir: &Path,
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
    let request_id = uuid::Uuid::now_v7().simple().to_string();
    let device_id = derive_device_id(&signing_key);
    let request = ResetRequest {
        signature: signing_key.sign_bytes(
            RESET_REQUEST_DOMAIN,
            request_payload(&request_id, &device_id).as_bytes(),
        ),
        request_id,
        device_id,
    };
    let bytes = serde_json::to_vec_pretty(&request).map_err(|e| e.to_string())?;
    atomic_write_private_in_verified_dir(&data_dir.join(RESET_REQUEST_FILE), &bytes)?;
    Ok(backup_dir(data_dir, &request.request_id))
}

/// Carries out a requested reset before the daemon opens its saved state. A reset that fails
/// keeps the request, so the start carries on into safe recovery and the next start tries again;
/// files it already moved stay in the backup folder and are never overwritten by a retry.
pub(crate) fn run_requested_state_reset(
    data_dir: &Path,
    state_dir: &Path,
    signing_key: &SigningKeypair,
    key_scope: KeyFileScope,
) {
    match apply_requested_state_reset(data_dir, state_dir, signing_key, key_scope) {
        Ok(None) => {}
        Ok(Some(dir)) => tracing::warn!(
            backup_dir = %redact_path_label(&dir),
            "reset the saved daemon state as requested by grdr-daemon --reset-state"
        ),
        Err(detail) => {
            tracing::error!(detail = %detail, "requested daemon state reset failed");
            eprintln!("requested daemon state reset failed: {detail}");
        }
    }
}

fn apply_requested_state_reset(
    data_dir: &Path,
    state_dir: &Path,
    signing_key: &SigningKeypair,
    key_scope: KeyFileScope,
) -> Result<Option<PathBuf>, String> {
    let request_path = data_dir.join(RESET_REQUEST_FILE);
    match std::fs::symlink_metadata(&request_path) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "inspect {}: {err}",
                redact_path_label(&request_path)
            ));
        }
        Ok(_) => {}
    }
    let request_id = match read_verified_request(&request_path, signing_key) {
        Ok(request_id) => request_id,
        Err(detail) => {
            remove_request(&request_path)?;
            return Err(format!("ignored and removed a reset request: {detail}"));
        }
    };
    let backup_dir = backup_dir(data_dir, &request_id);
    // A request left behind after its reset finished must not wipe the state saved since.
    if backup_dir.join(RESET_DONE_FILE).is_file() {
        remove_request(&request_path)?;
        return Ok(None);
    }
    reset_daemon_state(data_dir, state_dir, signing_key, key_scope, &backup_dir)?;
    remove_request(&request_path)?;
    Ok(Some(backup_dir))
}

fn read_verified_request(path: &Path, signing_key: &SigningKeypair) -> Result<String, String> {
    let text = read_verified_private_text(path, MAX_HWM_FILE_BYTES)?;
    let request: ResetRequest =
        serde_json::from_str(&text).map_err(|e| format!("malformed request: {e}"))?;
    let well_formed = request.request_id.len() == REQUEST_ID_LEN
        && request
            .request_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !well_formed {
        return Err("malformed request id".to_owned());
    }
    if request.device_id != derive_device_id(signing_key) {
        return Err("the request names another device".to_owned());
    }
    grdr_crypto::verify_bytes(
        &signing_key.public_key_b64(),
        RESET_REQUEST_DOMAIN,
        request_payload(&request.request_id, &request.device_id).as_bytes(),
        &request.signature,
    )
    .map_err(|e| format!("the request is not signed by this device: {e}"))?;
    Ok(request.request_id)
}

fn request_payload(request_id: &str, device_id: &str) -> String {
    format!("{request_id}|{device_id}")
}

fn backup_dir(data_dir: &Path, request_id: &str) -> PathBuf {
    data_dir.join(format!("{BACKUP_DIR_PREFIX}{request_id}"))
}

fn remove_request(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Err(err) if err.kind() != ErrorKind::NotFound => Err(format!(
            "remove the reset request {}: {err}",
            redact_path_label(path)
        )),
        _ => Ok(()),
    }
}

fn reset_daemon_state(
    data_dir: &Path,
    state_dir: &Path,
    signing_key: &SigningKeypair,
    key_scope: KeyFileScope,
    backup_dir: &Path,
) -> Result<(), String> {
    ensure_private_dir_all(backup_dir)?;
    let create_key = || resolve_sealing_key(data_dir, signing_key, key_scope, true);
    let sealing_key = match create_key() {
        Ok(key) => key,
        // The daemon's own account cannot read the key, so the state it sealed is lost anyway;
        // the old key is kept in the backup folder beside that state.
        Err(_) => replace_sealing_key(data_dir, backup_dir, create_key)?,
    };
    let store = open_store(data_dir, signing_key, sealing_key, false)
        .map_err(|e| format!("open the snapshot store: {e}"))?;

    // The next start advances the store epoch and must land above the last signed checkpoint.
    let checkpoint_path = state_dir.join(AUDIT_CHECKPOINT_FILE);
    let (min_epoch, move_checkpoint) = match load_and_verify_checkpoint_checked(
        &checkpoint_path,
        &signing_key.public_key_b64(),
        &derive_device_id(signing_key),
        0,
    ) {
        Ok(checkpoint) => (checkpoint.map_or(0, |c| c.payload.epoch), false),
        // Signed for another key or device id, so the reset state could never start beside it.
        Err(CheckpointError::InvalidSignature | CheckpointError::Malformed { .. }) => (0, true),
        Err(err @ CheckpointError::Io { .. }) => {
            return Err(format!("read the audit checkpoint: {err}"));
        }
    };
    for path in [
        data_dir.join(SNAPSHOT_DIR_NAME).join(SNAPSHOT_FILE_NAME),
        data_dir.join(SNAPSHOT_HWM_FILE),
        engine_state_dir(state_dir).join(ENGINE_SNAPSHOT_FILE),
        data_dir.join(ENGINE_SNAPSHOT_HWM_FILE),
    ] {
        move_aside(&path, backup_dir)?;
    }
    if move_checkpoint {
        move_aside(&checkpoint_path, backup_dir)?;
    }
    seal_fresh_daemon_state(&store, signing_key, min_epoch)
        .map_err(|e| format!("seal fresh daemon state: {e}"))?;
    atomic_write_private_in_verified_dir(&backup_dir.join(RESET_DONE_FILE), b"")
}

/// Moves both key stores into `backup_dir` and creates a new key; if any step fails, the key
/// stores already moved go back where they were.
fn replace_sealing_key(
    data_dir: &Path,
    backup_dir: &Path,
    create_key: impl FnOnce() -> Result<Option<AeadKey>, StoreError>,
) -> Result<Option<AeadKey>, String> {
    let key_stores = [
        data_dir.join(SNAPSHOT_KEYSTORE_DIR),
        data_dir.join(SNAPSHOT_FALLBACK_KEY_FILE),
    ];
    key_stores
        .iter()
        .try_for_each(|path| move_aside(path, backup_dir))
        .and_then(|()| create_key().map_err(|e| format!("create a new snapshot sealing key: {e}")))
        .map_err(|detail| {
            match key_stores
                .iter()
                .try_for_each(|path| restore_key_store(path, backup_dir))
            {
                Ok(()) => detail,
                Err(restore) => format!("{detail}; put the old key back by hand: {restore}"),
            }
        })
}

fn restore_key_store(path: &Path, backup_dir: &Path) -> Result<(), String> {
    let moved = backup_dir.join(file_name(path)?);
    if std::fs::symlink_metadata(&moved).is_err() {
        return Ok(());
    }
    // Whatever the failed attempt left in the old key's place holds no key that sealed anything.
    remove_any(path)
        .and_then(|()| std::fs::rename(&moved, path))
        .map_err(|err| format!("restore {}: {err}", redact_path_label(path)))
}

/// Moves `path` into `backup_dir`, copying it across volumes. A file already in `backup_dir` is the
/// original, moved there by an earlier attempt of the same reset, so it is kept and what that
/// attempt left at `path` is discarded.
fn move_aside(path: &Path, backup_dir: &Path) -> Result<(), String> {
    let target = backup_dir.join(file_name(path)?);
    let moved = if std::fs::symlink_metadata(&target).is_ok() {
        remove_any(path)
    } else {
        match std::fs::rename(path, &target) {
            Err(err) if err.kind() == ErrorKind::CrossesDevices => copy_aside(path, &target),
            other => other,
        }
    };
    match moved {
        Err(err) if err.kind() != ErrorKind::NotFound => {
            Err(format!("move {} aside: {err}", redact_path_label(path)))
        }
        _ => Ok(()),
    }
}

/// Copies a file to `target` through a partial name, so `target` exists only once it is whole,
/// then removes the original.
fn copy_aside(path: &Path, target: &Path) -> std::io::Result<()> {
    let mut partial = target.as_os_str().to_owned();
    partial.push(PARTIAL_COPY_SUFFIX);
    let partial = PathBuf::from(partial);
    std::fs::copy(path, &partial)?;
    std::fs::OpenOptions::new()
        .write(true)
        .open(&partial)?
        .sync_all()?;
    std::fs::rename(&partial, target)?;
    std::fs::remove_file(path)
}

fn remove_any(path: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn file_name(path: &Path) -> Result<&std::ffi::OsStr, String> {
    path.file_name()
        .ok_or_else(|| format!("{} has no file name", redact_path_label(path)))
}

#[cfg(test)]
#[path = "state_reset_tests.rs"]
mod tests;
