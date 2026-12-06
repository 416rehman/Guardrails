// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The files a join writes: the enrolment record in the protected state folder and the one-time
//! enrolment key for the uplink in the private data folder. Only the service writes either.

use std::path::Path;

use grdr_model::enrolment::{DeviceLifecycleState, ENROLMENT_RECORD_FILE};
use grdr_peer_os::local_fs::atomic_write_private_in_verified_dir;
use grdr_store_local::fs_hardening::{is_symlink_or_reparse, redact_path_label, reject_traversal};
use grdr_wire::limits::embedded_limits;
use jiff::Timestamp;
use zeroize::Zeroizing;

use crate::dir_guard::{DirTrust, ensure_dir_secure};
use crate::enrolment_record::read_trusted_file;
use crate::uplink_transport::{EnrolmentAuth, UPLINK_CONFIG_FILE};

/// The record the service holds now. A missing or unreadable record reads as none: a join or
/// leave replaces it with one the service wrote.
pub(crate) fn current_record(state_dir: &Path) -> Option<DeviceLifecycleState> {
    let max_bytes = embedded_limits().ok()?.enrolment_record_max_bytes;
    let raw = match read_trusted_file(&state_dir.join(ENROLMENT_RECORD_FILE), max_bytes) {
        Ok(raw) => raw?,
        Err(reason) => {
            tracing::warn!(%reason, "replacing an unreadable enrolment record");
            return None;
        }
    };
    serde_json::from_str(&raw).ok()
}

pub(crate) fn write_record(
    state_dir: &Path,
    trust: DirTrust,
    record: &DeviceLifecycleState,
) -> Result<(), String> {
    record.validate().map_err(|e| e.to_string())?;
    let max_bytes = embedded_limits()
        .map_err(|e| format!("limits unavailable: {e}"))?
        .enrolment_record_max_bytes;
    let json = serde_json::to_vec_pretty(record).map_err(|e| e.to_string())?;
    if u64::try_from(json.len()).map_or(true, |len| len > max_bytes) {
        return Err("the enrolment record exceeds its size limit".to_owned());
    }
    write_private(state_dir, trust, ENROLMENT_RECORD_FILE, &json)
}

/// Puts the record back as it was before the join that started at `started_at`: the record that
/// join replaced, or none. A record that has moved on since, such as one a later join or a leave
/// wrote, stays as it is.
pub(crate) fn rollback_join(
    state_dir: &Path,
    trust: DirTrust,
    started_at: Timestamp,
) -> Result<(), String> {
    match current_record(state_dir) {
        Some(DeviceLifecycleState::Enrolling {
            started_at: written,
            previous,
            ..
        }) if written == started_at => match previous {
            Some(record) => write_record(state_dir, trust, &record),
            None => remove_private(state_dir, ENROLMENT_RECORD_FILE),
        },
        _ => Ok(()),
    }
}

pub(crate) fn write_enrolment_key(
    data_dir: &Path,
    trust: DirTrust,
    auth: &EnrolmentAuth,
) -> Result<(), String> {
    let json = Zeroizing::new(serde_json::to_vec(auth).map_err(|e| e.to_string())?);
    write_private(data_dir, trust, UPLINK_CONFIG_FILE, &json)
}

pub(crate) fn remove_enrolment_key(data_dir: &Path) -> Result<(), String> {
    remove_private(data_dir, UPLINK_CONFIG_FILE)
}

fn write_private(dir: &Path, trust: DirTrust, name: &str, bytes: &[u8]) -> Result<(), String> {
    reject_traversal(dir)?;
    ensure_dir_secure(dir, false, trust)?;
    atomic_write_private_in_verified_dir(&dir.join(name), bytes)
}

fn remove_private(dir: &Path, name: &str) -> Result<(), String> {
    reject_traversal(dir)?;
    let path = dir.join(name);
    let label = redact_path_label(&path);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if is_symlink_or_reparse(&meta) || !meta.is_file() => {
            Err(format!("refusing to remove non-regular {label}"))
        }
        Ok(_) => std::fs::remove_file(&path).map_err(|err| format!("remove {label}: {err}")),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("inspect {label}: {err}")),
    }
}
