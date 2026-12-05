// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Seals the hook shim's offline spool into the hash-chained audit spool (`docs/design/07`).
//!
//! Under the shim's own lock the spool file is renamed to a pending batch, so a shim that runs
//! meanwhile starts a fresh file. Each batch line becomes one Spine record marked as an
//! unverified claim (P3) and keyed by the batch digest and line number, so a batch replayed after
//! a crash between sealing and clean-up is recognisable. The pending files are removed only after
//! the records and the audit checkpoint are written.

use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use grdr_model::InstallProfile;
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, open_nofollow_file, sync_parent_dir, verify_open_file_trust,
};
use grdr_store_local::spool_io::SpoolLane;
use grdr_wire::data_dirs::{
    HOOK_OFFLINE_DROPS_FILE, HOOK_OFFLINE_SPOOL_FILE, HOOK_OFFLINE_SPOOL_LOCK_FILE,
};
use grdr_wire::limits::embedded_limits;
use serde::{Deserialize, Serialize};

use crate::p8_scrub::scrub_p8_text;
use crate::receipt_audit::{now_wall_checked, persist_checkpoint};
use crate::state::DaemonState;

const PENDING_SUFFIX: &str = "ingest";
const LOCK_WAIT: Duration = Duration::from_millis(250);
const LOCK_POLL: Duration = Duration::from_millis(5);
/// Room for the line the shim appends while it rotates a full spool.
const ROTATE_OVERHEAD_BYTES: u64 = 64 * 1024;
const MAX_DROPS_FILE_BYTES: u64 = 64;
const MAX_LABEL_CHARS: usize = 64;
const MAX_REASON_CHARS: usize = 256;
const MAX_DIGEST_CHARS: usize = 64;
const RECORD_TYPE: &str = "hook_offline_decision";
const SUMMARY_TYPE: &str = "hook_offline_ingest";

/// One line the shim wrote while the daemon was unreachable.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OfflineHookLine {
    ts_ms: i64,
    agent: String,
    session_sha: String,
    target_sha: String,
    verdict: String,
    reason: String,
}

#[derive(Serialize)]
struct SealedOfflineRecord<'a> {
    record_type: &'static str,
    claim: &'static str,
    batch_sha: &'a str,
    line: usize,
    ts_ms: i64,
    agent: String,
    session_sha: &'a str,
    target_sha: &'a str,
    verdict: String,
    reason: String,
}

#[derive(Serialize)]
struct IngestSummary<'a> {
    record_type: &'static str,
    batch_sha: &'a str,
    sealed: usize,
    malformed: usize,
    truncated: bool,
    dropped_by_shim: u64,
}

/// What one ingest pass sealed.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct IngestReport {
    pub(crate) sealed: usize,
    pub(crate) malformed: usize,
    pub(crate) dropped_by_shim: u64,
}

struct PendingBatch {
    bytes: Vec<u8>,
    truncated: bool,
    dropped_by_shim: u64,
}

/// Seals every offline hook record in `state_dir` and clears the spool. Nothing to seal, or a
/// shim holding the spool lock past the wait, returns an empty report and leaves the next pass
/// to try again.
pub(crate) fn ingest_hook_offline_spool(
    state: &DaemonState,
    state_dir: &Path,
) -> Result<IngestReport, String> {
    let protected = state
        .inner
        .lock()
        .map_err(|_| "GRDR-DAEM-0002: daemon state lock poisoned".to_owned())?
        .install_profile
        == InstallProfile::Protected;
    let pending_spool = pending_path(state_dir, HOOK_OFFLINE_SPOOL_FILE);
    let pending_drops = pending_path(state_dir, HOOK_OFFLINE_DROPS_FILE);
    if !pending_spool.exists() && !claim_spool(state_dir, &pending_spool, &pending_drops)? {
        return Ok(IngestReport::default());
    }
    let batch = read_pending(&pending_spool, &pending_drops, protected)?;
    let report = seal_batch(state, &batch)?;
    for path in [&pending_spool, &pending_drops] {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(format!("GRDR-DAEM-0002: clear offline hook batch: {err}")),
        }
    }
    sync_parent_dir(state_dir).map_err(|e| format!("GRDR-DAEM-0002: {e}"))?;
    Ok(report)
}

fn pending_path(state_dir: &Path, name: &str) -> PathBuf {
    state_dir.join(format!("{name}.{PENDING_SUFFIX}"))
}

/// Moves the live spool and its drop counter aside under the shim's lock.
fn claim_spool(
    state_dir: &Path,
    pending_spool: &Path,
    pending_drops: &Path,
) -> Result<bool, String> {
    let spool = state_dir.join(HOOK_OFFLINE_SPOOL_FILE);
    if !spool.exists() {
        return Ok(false);
    }
    let lock = open_nofollow_file(
        &state_dir.join(HOOK_OFFLINE_SPOOL_LOCK_FILE),
        OpenNofollowAccess::ReadWriteCreate,
        0o600,
    )
    .map_err(|e| format!("GRDR-DAEM-0002: open offline hook spool lock: {e}"))?;
    if !lock_within(&lock, LOCK_WAIT)? {
        return Ok(false);
    }
    std::fs::rename(&spool, pending_spool)
        .map_err(|e| format!("GRDR-DAEM-0002: claim offline hook spool: {e}"))?;
    let drops = state_dir.join(HOOK_OFFLINE_DROPS_FILE);
    if drops.exists() {
        std::fs::rename(&drops, pending_drops)
            .map_err(|e| format!("GRDR-DAEM-0002: claim offline hook drop count: {e}"))?;
    }
    sync_parent_dir(state_dir).map_err(|e| format!("GRDR-DAEM-0002: {e}"))?;
    Ok(true)
}

fn lock_within(lock: &File, wait: Duration) -> Result<bool, String> {
    let started = Instant::now();
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(true),
            Err(std::fs::TryLockError::WouldBlock) => {
                if started.elapsed() >= wait {
                    return Ok(false);
                }
                std::thread::sleep(LOCK_POLL);
            }
            Err(std::fs::TryLockError::Error(err)) => {
                return Err(format!("GRDR-DAEM-0002: lock offline hook spool: {err}"));
            }
        }
    }
}

fn read_pending(
    pending_spool: &Path,
    pending_drops: &Path,
    protected: bool,
) -> Result<PendingBatch, String> {
    let cap = embedded_limits()
        .map_err(|e| format!("GRDR-DAEM-0002: {e}"))?
        .hook_offline_spool_cap_bytes
        .saturating_add(ROTATE_OVERHEAD_BYTES);
    let (bytes, truncated) = read_trusted(pending_spool, cap, protected)?;
    let dropped_by_shim = if pending_drops.exists() {
        let (raw, _) = read_trusted(pending_drops, MAX_DROPS_FILE_BYTES, protected)?;
        String::from_utf8_lossy(&raw)
            .trim()
            .parse::<u64>()
            .unwrap_or(0)
    } else {
        0
    };
    Ok(PendingBatch {
        bytes,
        truncated,
        dropped_by_shim,
    })
}

fn read_trusted(path: &Path, cap: u64, protected: bool) -> Result<(Vec<u8>, bool), String> {
    let file = open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o600)
        .map_err(|e| format!("GRDR-DAEM-0002: open offline hook batch: {e}"))?;
    verify_open_file_trust(&file, protected)
        .map_err(|e| format!("GRDR-DAEM-0002: untrusted offline hook batch: {e}"))?;
    let mut bytes = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("GRDR-DAEM-0002: read offline hook batch: {e}"))?;
    let limit = usize::try_from(cap).unwrap_or(usize::MAX);
    let truncated = bytes.len() > limit;
    bytes.truncate(limit);
    Ok((bytes, truncated))
}

fn seal_batch(state: &DaemonState, batch: &PendingBatch) -> Result<IngestReport, String> {
    let batch_sha = grdr_crypto::sha256_hex(&batch.bytes);
    let text = String::from_utf8_lossy(&batch.bytes);
    let mut records = Vec::new();
    let mut malformed = 0usize;
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match seal_line(&batch_sha, index.saturating_add(1), line) {
            Some(record) => records.push(record),
            None => malformed = malformed.saturating_add(1),
        }
    }
    let summary = serde_json::to_vec(&IngestSummary {
        record_type: SUMMARY_TYPE,
        batch_sha: &batch_sha,
        sealed: records.len(),
        malformed,
        truncated: batch.truncated,
        dropped_by_shim: batch.dropped_by_shim,
    })
    .map_err(|e| format!("GRDR-DAEM-0002: encode offline hook summary: {e}"))?;

    let now = now_wall_checked()?;
    let mut guard = state
        .inner
        .lock()
        .map_err(|_| "GRDR-DAEM-0002: daemon state lock poisoned".to_owned())?;
    for payload in records.iter().chain(std::iter::once(&summary)) {
        guard
            .spool
            .append(SpoolLane::Spine, payload, false)
            .map_err(|e| format!("GRDR-DAEM-0002: seal offline hook record: {e}"))?;
    }
    let recorder_seq = guard.last_recorder_head_seq;
    persist_checkpoint(&mut guard, now, recorder_seq)?;
    Ok(IngestReport {
        sealed: records.len(),
        malformed,
        dropped_by_shim: batch.dropped_by_shim,
    })
}

/// One shim line as a sealed record; a line that is not the shim's format is counted, not kept.
fn seal_line(batch_sha: &str, line_no: usize, line: &str) -> Option<Vec<u8>> {
    let parsed: OfflineHookLine = serde_json::from_str(line).ok()?;
    if !is_digest(&parsed.session_sha) || !is_digest(&parsed.target_sha) {
        return None;
    }
    serde_json::to_vec(&SealedOfflineRecord {
        record_type: RECORD_TYPE,
        claim: "unverified",
        batch_sha,
        line: line_no,
        ts_ms: parsed.ts_ms,
        agent: bounded_label(&parsed.agent, MAX_LABEL_CHARS),
        session_sha: &parsed.session_sha,
        target_sha: &parsed.target_sha,
        verdict: bounded_label(&parsed.verdict, MAX_LABEL_CHARS),
        reason: bounded_label(&parsed.reason, MAX_REASON_CHARS),
    })
    .ok()
}

fn is_digest(raw: &str) -> bool {
    !raw.is_empty() && raw.len() <= MAX_DIGEST_CHARS && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

fn bounded_label(raw: &str, max_chars: usize) -> String {
    scrub_p8_text(raw)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max_chars)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spine_records(state: &DaemonState) -> Vec<serde_json::Value> {
        let guard = state.inner.lock().expect("state lock");
        guard
            .spool
            .read_lane_records_paginated(SpoolLane::Spine, 0, 1024, 16 * 1024 * 1024)
            .expect("read spine lane")
            .into_iter()
            .filter_map(|r| serde_json::from_slice(&r.payload).ok())
            .collect()
    }

    #[test]
    fn offline_hook_spool_written_while_stopped_is_sealed_on_startup_and_cleared() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            ".grdr-daemon-hook-spool-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let data_dir = base.join("data");
        let state_dir = base.join("state");
        let state = DaemonState::initialize_unprivileged_for_test(
            data_dir.clone(),
            state_dir.clone(),
            InstallProfile::User,
        )
        .expect("init daemon state");
        drop(state);

        let spool = [
            r#"{"ts_ms":1,"agent":"claude-code","session_sha":"00aa","target_sha":"11bb","verdict":"block","reason":"offline rule"}"#,
            "not a shim record",
            r#"{"ts_ms":2,"agent":"cursor","session_sha":"not-hex","target_sha":"22cc","verdict":"allow","reason":"x"}"#,
            r#"{"ts_ms":3,"agent":"cursor","session_sha":"33dd","target_sha":"44ee","verdict":"allow","reason":"post-action logged offline"}"#,
        ]
        .join("\n");
        std::fs::write(
            state_dir.join(HOOK_OFFLINE_SPOOL_FILE),
            format!("{spool}\n"),
        )
        .expect("write spool");
        std::fs::write(state_dir.join(HOOK_OFFLINE_DROPS_FILE), "5").expect("write drops");

        let state = DaemonState::initialize_unprivileged_for_test(
            data_dir.clone(),
            state_dir.clone(),
            InstallProfile::User,
        )
        .expect("restart daemon state");
        let report = ingest_hook_offline_spool(&state, &state_dir).expect("ingest");
        assert_eq!(
            report,
            IngestReport {
                sealed: 2,
                malformed: 2,
                dropped_by_shim: 5,
            }
        );
        for leftover in [
            state_dir.join(HOOK_OFFLINE_SPOOL_FILE),
            state_dir.join(HOOK_OFFLINE_DROPS_FILE),
            pending_path(&state_dir, HOOK_OFFLINE_SPOOL_FILE),
            pending_path(&state_dir, HOOK_OFFLINE_DROPS_FILE),
        ] {
            assert!(!leftover.exists(), "{} must be cleared", leftover.display());
        }

        let records = spine_records(&state);
        let sealed: Vec<_> = records
            .iter()
            .filter(|r| r["record_type"] == RECORD_TYPE)
            .collect();
        assert_eq!(sealed.len(), 2);
        assert_eq!(sealed[0]["verdict"], "block");
        assert_eq!(sealed[0]["claim"], "unverified");
        assert_eq!(sealed[0]["line"], 1);
        assert_eq!(sealed[1]["line"], 4);
        let summary = records
            .iter()
            .find(|r| r["record_type"] == SUMMARY_TYPE)
            .expect("summary record");
        assert_eq!(summary["dropped_by_shim"], 5);
        assert_eq!(summary["malformed"], 2);

        let again = ingest_hook_offline_spool(&state, &state_dir).expect("second pass");
        assert_eq!(again, IngestReport::default());
        assert_eq!(spine_records(&state).len(), records.len());
        let _ = std::fs::remove_dir_all(&base);
    }
}
