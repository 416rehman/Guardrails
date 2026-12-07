// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Signed record of the last completed `grdr-daemon --reset-state` request, stored apart from the
//! snapshot and its high-water mark so replaying a used request still fails when both are corrupt.

use std::io::{ErrorKind, Read as _};
use std::path::Path;

use grdr_crypto::{SigningKeypair, verify_bytes};
use grdr_peer_os::PeerError;
use grdr_peer_os::fs_open::{check_no_ancestor_symlinks, verify_open_file_trust};
use grdr_store_local::StoreError;
use grdr_store_local::fs_hardening::{
    atomic_write_private_in_verified_dir, is_symlink_or_reparse, open_nofollow_read,
    redact_path_label,
};
use grdr_store_local::snapshot_seal::max_hwm_bytes;
use grdr_wire::limits::EmbeddedLimits;
use serde::{Deserialize, Serialize};

use crate::dir_guard::{DirTrust, derive_device_id};
use crate::snapshot_custody::SNAPSHOT_HWM_FILE;

pub(crate) const STATE_RESET_LEDGER_FILE: &str = "state-reset.ledger.sig";
const STATE_RESET_LEDGER_DOMAIN: &str = "grdr.daemon.state-reset-ledger.v1";
const LEDGER_SCHEMA_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateResetLedgerPayload {
    schema_version: u32,
    device_id: String,
    last_reset_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedStateResetLedger {
    payload: StateResetLedgerPayload,
    signature: String,
}

pub(crate) fn read_reset_ledger(
    data_dir: &Path,
    signing_key: &SigningKeypair,
    trust: DirTrust,
) -> Result<Option<String>, String> {
    let path = data_dir.join(STATE_RESET_LEDGER_FILE);
    check_no_ancestor_symlinks(&path)
        .map_err(|e| format!("unsafe {}: {e}", redact_path_label(&path)))?;
    let max_bytes = max_hwm_bytes().map_err(|e| e.to_string())?;
    let max_bytes_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    match std::fs::symlink_metadata(&path) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("inspect {}: {err}", redact_path_label(&path))),
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_file() || meta.len() > max_bytes_u64 {
                return Ok(None);
            }
        }
    }
    let file = match open_nofollow_read(&path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) if err.kind() == ErrorKind::InvalidData => return Ok(None),
        Err(err) => {
            if std::fs::symlink_metadata(&path).is_ok_and(|meta| {
                is_symlink_or_reparse(&meta) || !meta.is_file() || meta.len() > max_bytes_u64
            }) {
                return Ok(None);
            }
            return Err(format!("open {}: {err}", redact_path_label(&path)));
        }
    };
    match verify_open_file_trust(&file, trust == DirTrust::PrivilegedOwned) {
        Ok(()) => {}
        Err(PeerError::PathForeign | PeerError::PathUnsafe(_)) => return Ok(None),
        Err(err) => return Err(format!("verify {}: {err}", redact_path_label(&path))),
    }
    let mut raw = Vec::new();
    (&file)
        .take(max_bytes_u64.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| format!("read {}: {e}", redact_path_label(&path)))?;
    if raw.len() > max_bytes {
        return Ok(None);
    }
    let Ok(parsed) = serde_json::from_slice::<SignedStateResetLedger>(&raw) else {
        return Ok(None);
    };
    if parsed.payload.schema_version != LEDGER_SCHEMA_VERSION
        || parsed.payload.device_id != derive_device_id(signing_key)
    {
        return Ok(None);
    }
    let Ok(canonical) = serde_json::to_vec(&parsed.payload) else {
        return Ok(None);
    };
    if verify_bytes(
        &signing_key.public_key_b64(),
        STATE_RESET_LEDGER_DOMAIN,
        &canonical,
        &parsed.signature,
    )
    .is_err()
    {
        return Ok(None);
    }
    Ok(Some(parsed.payload.last_reset_id))
}

/// Returns whether a leftover unusable ledger file must be moved aside before writing a fresh one.
pub(crate) fn plan_reset_ledger(
    data_dir: &Path,
    signing_key: &SigningKeypair,
    trust: DirTrust,
) -> Result<bool, String> {
    if read_reset_ledger(data_dir, signing_key, trust)?.is_some() {
        return Ok(false);
    }
    let path = data_dir.join(STATE_RESET_LEDGER_FILE);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!("inspect {}: {err}", redact_path_label(&path))),
    }
}

pub(crate) fn write_reset_ledger(
    data_dir: &Path,
    signing_key: &SigningKeypair,
    reset_id: &str,
) -> Result<(), String> {
    let payload = StateResetLedgerPayload {
        schema_version: LEDGER_SCHEMA_VERSION,
        device_id: derive_device_id(signing_key),
        last_reset_id: reset_id.to_owned(),
    };
    let canonical =
        serde_json::to_vec(&payload).map_err(|e| format!("encode reset ledger payload: {e}"))?;
    let envelope = SignedStateResetLedger {
        payload,
        signature: signing_key.sign_bytes(STATE_RESET_LEDGER_DOMAIN, &canonical),
    };
    let encoded =
        serde_json::to_vec_pretty(&envelope).map_err(|e| format!("encode reset ledger: {e}"))?;
    atomic_write_private_in_verified_dir(&data_dir.join(STATE_RESET_LEDGER_FILE), &encoded)
}

pub(crate) fn hwm_reset_id(
    data_dir: &Path,
    signing_key: &SigningKeypair,
) -> Result<Option<String>, String> {
    match grdr_store_local::snapshot_seal::read_verified_snapshot_hwm(
        &data_dir.join(SNAPSHOT_HWM_FILE),
        signing_key,
    ) {
        Ok(hwm) => Ok(hwm.and_then(|hwm| hwm.last_state_reset_id)),
        Err(err @ StoreError::Io { .. }) => Err(err.to_string()),
        Err(_) => Ok(None),
    }
}

/// Returns `Some(None)` if `request_id` matches the last finished reset (a leftover request),
/// `Some(Some(err))` if `request_id` is older than a known reset, or `None` if it may proceed.
pub(crate) fn check_replay(
    request_id: &str,
    known_resets: &[Option<&str>],
    now_s: u64,
    limits: &EmbeddedLimits,
) -> Option<Option<String>> {
    let mut matched_exact = false;
    for last in known_resets.iter().flatten() {
        if !is_replay(request_id, last, now_s, limits) {
            continue;
        }
        if request_id != *last {
            return Some(Some(format!(
                "ignored and removed a reset request older than the last reset carried out (request {request_id}, last reset {last})"
            )));
        }
        matched_exact = true;
    }
    matched_exact.then_some(None)
}

/// Whether `request_id` is the last reset or older. A last reset dated ahead of the clock was
/// carried out under a skewed clock, so only that exact request is refused and the age limit covers
/// the rest; otherwise every request after the clock is corrected would be refused.
pub(crate) fn is_replay(request_id: &str, last: &str, now_s: u64, limits: &EmbeddedLimits) -> bool {
    let skewed = request_made_s(last).is_some_and(|made_s| {
        made_s > now_s.saturating_add(limits.state_reset_request_max_future_s)
    });
    if skewed {
        request_id == last
    } else {
        request_id <= last
    }
}

pub(crate) fn unix_now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// When the request was made, read from the time in its UUIDv7 id.
pub(crate) fn request_made_s(request_id: &str) -> Option<u64> {
    let (made_s, _) = uuid::Uuid::parse_str(request_id)
        .ok()?
        .get_timestamp()?
        .to_unix();
    Some(made_s)
}
