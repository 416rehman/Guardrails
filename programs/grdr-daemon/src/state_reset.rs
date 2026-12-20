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
use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file};
use grdr_store_local::checkpoint::{
    CheckpointError, MAX_CHECKPOINT_BYTES, load_and_verify_checkpoint_checked,
};
use grdr_store_local::fs_hardening::{
    atomic_write_private_in_verified_dir, ensure_private_dir_all, is_symlink_or_reparse,
    open_nofollow_read, redact_path_label, sync_parent_dir,
};
use grdr_store_local::snapshot_seal::{max_hwm_bytes, max_snapshot_bytes};
use grdr_store_local::{PersistedDaemonSnapshot, StoreError};
use grdr_wire::limits::EmbeddedLimits;
use serde::{Deserialize, Serialize};

use crate::data_dir_lock::{DataDirLockError, lock_data_dir};
use crate::dir_guard::{DirTrust, derive_device_id, read_verified_private_text};
use crate::engine_snapshot::{
    ENGINE_SNAPSHOT_FILE, ENGINE_SNAPSHOT_HWM_FILE, MAX_HWM_FILE_BYTES, engine_state_dir,
};
use crate::snapshot_custody::{
    AUDIT_CHECKPOINT_FILE, DAEMON_SIGNING_KEY_FILE, SNAPSHOT_DIR_NAME, SNAPSHOT_FALLBACK_KEY_FILE,
    SNAPSHOT_FILE_NAME, SNAPSHOT_HWM_FILE, SNAPSHOT_KEYSTORE_DIR, open_store, resolve_sealing_key,
    seal_fresh_daemon_state,
};
#[cfg(test)]
use crate::state_reset_ledger::is_replay;
use crate::state_reset_ledger::{
    STATE_RESET_LEDGER_FILE, check_replay, hwm_reset_id, plan_reset_ledger, read_reset_ledger,
    request_made_s, unix_now_s, write_reset_ledger,
};

const BACKUP_DIR_PREFIX: &str = "state-reset-";
const RESET_DONE_FILE: &str = "reset-complete";
const PARTIAL_COPY_SUFFIX: &str = ".partial";
pub(crate) const RESET_REQUEST_FILE: &str = "state-reset.request";
const RESET_REQUEST_DOMAIN: &str = "grdr.daemon.state-reset-request.v1";
const REQUEST_ID_LEN: usize = 32;
#[cfg(windows)]
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;

/// Why a request file was not accepted. A request the daemon could not read or trust-check is
/// kept for the next start; one that is not a valid request signed by this device is removed.
enum RequestError {
    Unreadable(String),
    Rejected(String),
}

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
    let _lock =
        lock_data_dir(data_dir, dir_trust_for_scope(key_scope)).map_err(|err| match err {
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
    let limits =
        grdr_wire::limits::embedded_limits().map_err(|e| format!("read the limits: {e}"))?;
    let dir_trust = dir_trust_for_scope(key_scope);
    let request_id =
        match read_verified_request(&request_path, signing_key, unix_now_s(), &limits, dir_trust) {
            Ok(request_id) => request_id,
            Err(RequestError::Unreadable(detail)) => {
                return Err(format!(
                    "could not check the reset request, kept for the next start: {detail}"
                ));
            }
            Err(RequestError::Rejected(detail)) => {
                remove_request(&request_path)?;
                return Err(format!("ignored and removed a reset request: {detail}"));
            }
        };
    let backup_dir = backup_dir(data_dir, &request_id);
    // A request left behind after its reset finished must not wipe the state saved since.
    let done_marker = backup_dir.join(RESET_DONE_FILE);
    let has_done_marker = std::fs::symlink_metadata(&done_marker)
        .is_ok_and(|meta| !is_symlink_or_reparse(&meta) && meta.is_file());
    if has_done_marker {
        remove_request(&request_path)?;
        return Ok(None);
    }
    let saved = saved_state(data_dir, signing_key, key_scope).map_err(|detail| {
        format!("could not read the last reset, kept the request for the next start: {detail}")
    })?;
    let hwm_last = hwm_reset_id(data_dir, signing_key).map_err(|detail| {
        format!("could not read the last reset mark, kept the request for the next start: {detail}")
    })?;
    let ledger_last = read_reset_ledger(data_dir, signing_key, dir_trust).map_err(|detail| {
        format!("could not read the reset ledger, kept the request for the next start: {detail}")
    })?;
    // Check every verified record of the last reset (sealed snapshot, signed HWM, signed ledger),
    // so a copied request cannot replay even when the state or HWM is corrupted and the backup gone.
    let now_s = unix_now_s();
    let known_resets = [
        saved
            .as_ref()
            .and_then(|saved| saved.last_state_reset_id.as_deref()),
        hwm_last.as_deref(),
        ledger_last.as_deref(),
    ];
    if let Some(rejection) = check_replay(&request_id, &known_resets, now_s, &limits) {
        remove_request(&request_path)?;
        return match rejection {
            Some(older_err) => Err(older_err),
            None => Ok(None),
        };
    }
    let recorded_done = reset_daemon_state(
        data_dir,
        state_dir,
        signing_key,
        key_scope,
        &backup_dir,
        &request_id,
        saved.as_ref(),
    )?;
    match remove_request(&request_path) {
        Ok(()) => {}
        // The fresh state is sealed and the ledger or marker stops a repeat, so the reset succeeded.
        Err(detail) if recorded_done => {
            tracing::error!(detail = %detail, "the state reset is done but its request is still there");
        }
        Err(detail) => return Err(detail),
    }
    Ok(Some(backup_dir))
}

const fn dir_trust_for_scope(key_scope: KeyFileScope) -> DirTrust {
    match key_scope {
        KeyFileScope::User => DirTrust::UserOwned,
        KeyFileScope::Protected => DirTrust::PrivilegedOwned,
    }
}

/// The sealed state the reset replaces. State the daemon cannot open (a sealing key it cannot
/// read, a file that is not a plain file of normal size, or a seal or mark that does not verify)
/// is none, so resetting it relies on the request age limit alone. A read that may succeed later
/// is an error, so the request waits for the next start.
fn saved_state(
    data_dir: &Path,
    signing_key: &SigningKeypair,
    key_scope: KeyFileScope,
) -> Result<Option<PersistedDaemonSnapshot>, String> {
    let files = [
        (
            data_dir.join(SNAPSHOT_DIR_NAME).join(SNAPSHOT_FILE_NAME),
            max_snapshot_bytes(),
        ),
        (data_dir.join(SNAPSHOT_HWM_FILE), max_hwm_bytes()),
    ];
    for (path, max_bytes) in files {
        let max_bytes = max_bytes.map_err(|e| e.to_string())?;
        let never_opens = std::fs::symlink_metadata(&path).is_ok_and(|meta| {
            is_symlink_or_reparse(&meta)
                || !meta.is_file()
                || u64::try_from(max_bytes).is_ok_and(|max| meta.len() > max)
        });
        if never_opens {
            return Ok(None);
        }
    }
    // Key store failures all look alike here, and the reset replaces a key it cannot read.
    let Ok(Some(sealing_key)) = resolve_sealing_key(data_dir, signing_key, key_scope, false) else {
        return Ok(None);
    };
    match open_store(data_dir, signing_key, Some(sealing_key), true)
        .and_then(|store| store.load_snapshot())
    {
        Ok(snapshot) => Ok(snapshot),
        Err(err @ StoreError::Io { .. }) => Err(err.to_string()),
        Err(_) => Ok(None),
    }
}

fn read_verified_request(
    path: &Path,
    signing_key: &SigningKeypair,
    now_s: u64,
    limits: &EmbeddedLimits,
    dir_trust: DirTrust,
) -> Result<String, RequestError> {
    let text = read_verified_private_text(path, MAX_HWM_FILE_BYTES, dir_trust)
        .map_err(RequestError::Unreadable)?;
    check_request(&text, signing_key, now_s, limits).map_err(RequestError::Rejected)
}

fn check_request(
    text: &str,
    signing_key: &SigningKeypair,
    now_s: u64,
    limits: &EmbeddedLimits,
) -> Result<String, String> {
    let request: ResetRequest =
        serde_json::from_str(text).map_err(|e| format!("malformed request: {e}"))?;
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
    let made_s =
        request_made_s(&request.request_id).ok_or_else(|| "malformed request id".to_owned())?;
    // A request dated ahead of the clock would stay valid longer than the age limit allows.
    if made_s > now_s.saturating_add(limits.state_reset_request_max_future_s) {
        return Err(
            "the request is dated ahead of this device's clock; check the clock and run --reset-state again"
                .to_owned(),
        );
    }
    // A copy of an old request must not wipe the state saved since, even once its backup
    // folder is gone.
    if now_s.saturating_sub(made_s) > limits.state_reset_request_ttl_s {
        return Err("the request has expired; run --reset-state again".to_owned());
    }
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
    request_id: &str,
    saved: Option<&PersistedDaemonSnapshot>,
) -> Result<bool, String> {
    // The next start advances the store epoch and must land above the last signed checkpoint.
    let checkpoint_path = state_dir.join(AUDIT_CHECKPOINT_FILE);
    let (min_epoch, move_checkpoint) = plan_checkpoint(&checkpoint_path, signing_key)?;
    let move_ledger = plan_reset_ledger(data_dir, signing_key, dir_trust_for_scope(key_scope))?;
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
    let snapshot_path = data_dir.join(SNAPSHOT_DIR_NAME).join(SNAPSHOT_FILE_NAME);
    let hwm_path = data_dir.join(SNAPSHOT_HWM_FILE);
    let moved = (
        backup_dir.join(SNAPSHOT_FILE_NAME),
        backup_dir.join(SNAPSHOT_HWM_FILE),
    );
    // Seal above every moved generation: a moved copy opens once the new mark is one below it.
    for (snapshot, hwm) in [(&snapshot_path, &hwm_path), (&moved.0, &moved.1)] {
        store
            .raise_snapshot_generation_floor(snapshot, hwm)
            .map_err(|e| format!("read the snapshot generation: {e}"))?;
    }
    for path in [
        snapshot_path,
        hwm_path,
        engine_state_dir(state_dir).join(ENGINE_SNAPSHOT_FILE),
        data_dir.join(ENGINE_SNAPSHOT_HWM_FILE),
    ] {
        move_aside(&path, backup_dir)?;
    }
    if move_checkpoint {
        move_aside(&checkpoint_path, backup_dir)?;
    }
    if move_ledger {
        move_aside(&data_dir.join(STATE_RESET_LEDGER_FILE), backup_dir)?;
    }
    seal_fresh_daemon_state(&store, signing_key, min_epoch, request_id, saved)
        .map_err(|e| format!("seal fresh daemon state: {e}"))?;
    let ledger_written = write_reset_ledger(data_dir, signing_key, request_id);
    if let Err(detail) = &ledger_written {
        tracing::error!(detail = %detail, "could not write the state reset ledger");
    }
    // The fresh state is sealed, so a marker that cannot be written must not fail the reset: the
    // marker and ledger only cover a crash before the request is removed.
    let marked_done = atomic_write_private_in_verified_dir(&backup_dir.join(RESET_DONE_FILE), b"");
    if let Err(detail) = &marked_done {
        tracing::error!(detail = %detail, "could not mark the state reset done");
    }
    Ok(marked_done.is_ok() || ledger_written.is_ok())
}

/// Returns the epoch the fresh state must stay above and whether the checkpoint has to move
/// aside. A checkpoint that cannot be verified or is not a plain file of normal size could never
/// start beside the reset state; only a read that may succeed later fails the reset.
fn plan_checkpoint(
    checkpoint_path: &Path,
    signing_key: &SigningKeypair,
) -> Result<(u64, bool), String> {
    let unusable = || {
        std::fs::symlink_metadata(checkpoint_path).is_ok_and(|meta| {
            let too_big = u64::try_from(MAX_CHECKPOINT_BYTES).is_ok_and(|max| meta.len() > max);
            is_symlink_or_reparse(&meta) || !meta.is_file() || too_big
        })
    };
    if unusable() {
        return Ok((0, true));
    }
    match load_and_verify_checkpoint_checked(
        checkpoint_path,
        &signing_key.public_key_b64(),
        &derive_device_id(signing_key),
        0,
    ) {
        Ok(checkpoint) => Ok((checkpoint.map_or(0, |c| c.payload.epoch), false)),
        Err(CheckpointError::InvalidSignature | CheckpointError::Malformed { .. }) => Ok((0, true)),
        Err(CheckpointError::Io { .. }) if unusable() => Ok((0, true)),
        Err(err @ CheckpointError::Io { .. }) => Err(format!("read the audit checkpoint: {err}")),
    }
}

/// Moves both key stores into `backup_dir` and creates a new key; if any step fails, the key
/// stores already moved go back where they were and whatever the attempt left at a path that held
/// no key store before is removed.
fn replace_sealing_key(
    data_dir: &Path,
    backup_dir: &Path,
    create_key: impl FnOnce() -> Result<Option<AeadKey>, StoreError>,
) -> Result<Option<AeadKey>, String> {
    let key_stores = [
        data_dir.join(SNAPSHOT_KEYSTORE_DIR),
        data_dir.join(SNAPSHOT_FALLBACK_KEY_FILE),
    ]
    .map(|path| {
        let existed = std::fs::symlink_metadata(&path).is_ok();
        (path, existed)
    });
    key_stores
        .iter()
        .try_for_each(|(path, _)| move_aside(path, backup_dir))
        .and_then(|()| create_key().map_err(|e| format!("create a new snapshot sealing key: {e}")))
        .map_err(|detail| {
            match key_stores
                .iter()
                .try_for_each(|(path, existed)| restore_key_store(path, *existed, backup_dir))
            {
                Ok(()) => detail,
                Err(restore) => format!("{detail}; put the old key back by hand: {restore}"),
            }
        })
}

/// Puts the key store moved into `backup_dir` back at `path`. With nothing moved, a path that held
/// no key store before the attempt is cleared and one that did still holds its original.
fn restore_key_store(path: &Path, existed: bool, backup_dir: &Path) -> Result<(), String> {
    let moved = backup_dir.join(file_name(path)?);
    let restored = if std::fs::symlink_metadata(&moved).is_ok() {
        remove_any(path).and_then(|()| std::fs::rename(&moved, path))
    } else if existed {
        Ok(())
    } else {
        remove_any(path)
    };
    restored.map_err(|err| format!("restore {}: {err}", redact_path_label(path)))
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
/// then removes the original without following symlinks on either path.
fn copy_aside(path: &Path, target: &Path) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return remove_any(path);
    }
    let mut partial = target.as_os_str().to_owned();
    partial.push(PARTIAL_COPY_SUFFIX);
    let partial = PathBuf::from(partial);
    remove_any(&partial)?;
    let mut src = open_nofollow_read(path)?;
    let mut dst = open_nofollow_file(&partial, OpenNofollowAccess::TruncateCreate, 0o600)
        .map_err(std::io::Error::other)?;
    std::io::copy(&mut src, &mut dst)?;
    dst.sync_all()?;
    drop(dst);
    drop(src);
    std::fs::rename(&partial, target)?;
    // The copy must be durable in the backup folder before the original goes.
    sync_parent_dir(target).map_err(std::io::Error::other)?;
    std::fs::remove_file(path)
}

fn remove_any(path: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if is_symlink_or_reparse(&meta) => {
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt as _;
                if (meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                    return std::fs::remove_dir(path);
                }
            }
            std::fs::remove_file(path)
        }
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
