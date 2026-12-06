// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The files a join writes: the enrolment record in the protected state folder and the one-time
//! enrolment key for the uplink in the private data folder. Only the service writes either. The
//! service signs every record it writes with its own key and checks that signature on every
//! load: a record changed outside the service is refused and the last verified one stays in force.

use std::path::{Path, PathBuf};

use grdr_crypto::SigningKeypair;
use grdr_model::enrolment::{DeviceLifecycleState, ENROLMENT_RECORD_FILE};
use grdr_model::enrolment_seal::SignedEnrolmentRecord;
use grdr_peer_os::local_fs::atomic_write_private_in_verified_dir;
use grdr_store_local::fs_hardening::{is_symlink_or_reparse, redact_path_label, reject_traversal};
use grdr_wire::limits::embedded_limits;
use jiff::Timestamp;
use zeroize::Zeroizing;

use crate::dir_guard::{DirTrust, ensure_dir_secure};
use crate::enrolment_record::{read_signed_record, refusal};
use crate::state::DaemonState;
use crate::uplink_transport::{EnrolmentAuth, UPLINK_CONFIG_FILE};

/// The enrolment record as the service last verified or wrote it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum VerifiedRecord {
    /// Nothing verified since the service started.
    #[default]
    Unread,
    /// The record the service holds; `None` when the machine has none.
    Held(Option<Box<DeviceLifecycleState>>),
}

/// Where the record lives and the key that signs it.
struct RecordFiles {
    state_dir: PathBuf,
    trust: DirTrust,
    key: SigningKeypair,
    held: VerifiedRecord,
}

impl RecordFiles {
    fn of(state: &DaemonState) -> Result<Self, String> {
        let guard = state
            .inner
            .lock()
            .map_err(|_| "daemon state lock poisoned".to_owned())?;
        Ok(Self {
            state_dir: guard.state_dir.clone(),
            trust: guard.dir_trust,
            key: guard.signing_key.clone(),
            held: guard.verified_record.clone(),
        })
    }
}

/// The record the service holds now. The file is verified against the service's key on every
/// read; when it was changed outside the service, the last verified record is returned and the
/// refusal is reported. With nothing verified yet, the refusal is the error.
pub(crate) fn current_record(state: &DaemonState) -> Result<Option<DeviceLifecycleState>, String> {
    let files = RecordFiles::of(state)?;
    let read = read_signed_record(
        &files.state_dir,
        &files.key,
        files.trust == DirTrust::PrivilegedOwned,
    );
    let refused_because = match (&read, &files.held) {
        (Ok(None), VerifiedRecord::Held(Some(_))) => {
            Some("the record was removed outside the service".to_owned())
        }
        (Ok(_), _) => None,
        (Err(reason), _) => Some(reason.clone()),
    };
    match (refused_because, files.held) {
        (None, _) => {
            let record = read.unwrap_or_default();
            remember(state, VerifiedRecord::Held(record.clone().map(Box::new)));
            Ok(record)
        }
        (Some(reason), VerifiedRecord::Held(record)) => {
            let refused = refusal(&reason);
            tracing::warn!(refusal = %refused, "keeping the last verified enrolment record");
            if let Ok(mut guard) = state.inner.lock() {
                guard.record_refusal = Some(refused);
            }
            Ok(record.map(|r| *r))
        }
        (Some(reason), VerifiedRecord::Unread) => {
            let refused = refusal(&reason);
            tracing::warn!(refusal = %refused, "refusing unsigned or tampered enrolment record");
            if let Ok(mut guard) = state.inner.lock() {
                guard.record_refusal = Some(refused.clone());
            }
            Err(refused)
        }
    }
}

pub(crate) fn write_record(
    state: &DaemonState,
    record: &DeviceLifecycleState,
) -> Result<(), String> {
    record.validate().map_err(|e| e.to_string())?;
    let files = RecordFiles::of(state)?;
    let max_bytes = embedded_limits()
        .map_err(|e| format!("limits unavailable: {e}"))?
        .enrolment_record_max_bytes;
    let signed =
        SignedEnrolmentRecord::sign(record.clone(), &files.key).map_err(|e| e.to_string())?;
    let json = serde_json::to_vec_pretty(&signed).map_err(|e| e.to_string())?;
    if u64::try_from(json.len()).map_or(true, |len| len > max_bytes) {
        return Err("the enrolment record exceeds its size limit".to_owned());
    }
    write_private(&files.state_dir, files.trust, ENROLMENT_RECORD_FILE, &json)?;
    remember(state, VerifiedRecord::Held(Some(Box::new(record.clone()))));
    Ok(())
}

fn remove_record(state: &DaemonState) -> Result<(), String> {
    let files = RecordFiles::of(state)?;
    remove_private(&files.state_dir, ENROLMENT_RECORD_FILE)?;
    remember(state, VerifiedRecord::Held(None));
    Ok(())
}

fn remember(state: &DaemonState, held: VerifiedRecord) {
    if let Ok(mut guard) = state.inner.lock() {
        guard.verified_record = held;
        guard.record_refusal = None;
    }
}

/// Puts the record back as it was before the join that started at `started_at`: the record that
/// join replaced, or none. A record that has moved on since, such as one a later join or a leave
/// wrote, stays as it is.
pub(crate) fn rollback_join(state: &DaemonState, started_at: Timestamp) -> Result<(), String> {
    match current_record(state)? {
        Some(DeviceLifecycleState::Enrolling {
            started_at: written,
            previous,
            ..
        }) if written == started_at => match previous {
            Some(record) => write_record(state, &record),
            None => remove_record(state),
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
