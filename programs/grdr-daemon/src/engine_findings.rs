// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Bounded `findings-spool.jsonl` sinks for daemon and engine-authored findings.

use std::io::Write as _;
use std::path::Path;

use grdr_peer_os::fs_open::check_no_ancestor_symlinks;
use grdr_store_local::fs_hardening::{
    is_symlink_or_reparse, open_nofollow_append_create, redact_path_label,
};

use crate::dir_guard::{DirTrust, ensure_dir_secure};
use crate::engine_snapshot::engine_state_dir;
use crate::p8_scrub::scrub_p8_json_bytes;

const FINDINGS_LOG_FILE_NAME: &str = "findings-spool.jsonl";
const FINDINGS_ROTATED_1: &str = "findings-spool.jsonl.1";
const FINDINGS_ROTATED_2: &str = "findings-spool.jsonl.2";

pub(crate) fn append_daemon_finding(
    state_dir: &Path,
    dir_trust: DirTrust,
    finding: &grdr_model::Finding,
) -> Result<(), String> {
    let line = serde_json::to_vec(finding).map_err(|e| format!("encode finding: {e}"))?;
    let eng_dir = engine_state_dir(state_dir);
    append_finding_jsonl(&eng_dir, dir_trust, &scrub_p8_json_bytes(&line))
}

pub(crate) fn append_finding_jsonl(
    eng_dir: &Path,
    dir_trust: DirTrust,
    payload: &[u8],
) -> Result<(), String> {
    let (line_cap, log_cap) = finding_line_and_log_caps()?;
    if payload.is_empty() || payload.len() > line_cap {
        return Err(format!(
            "finding payload empty or exceeds {line_cap} byte cap"
        ));
    }
    if payload.contains(&b'\n') || payload.contains(&b'\r') {
        return Err("finding payload contains disallowed newline byte".to_owned());
    }
    ensure_dir_secure(eng_dir, false, dir_trust)?;
    let path = eng_dir.join(FINDINGS_LOG_FILE_NAME);
    check_no_ancestor_symlinks(&path).map_err(|e| e.to_string())?;
    rotate_finding_logs_if_full(eng_dir, &path, log_cap)?;
    let mut file =
        open_nofollow_append_create(&path).map_err(|e| format!("open findings log: {e}"))?;
    file.write_all(payload)
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write finding entry: {e}"))
}

fn finding_line_and_log_caps() -> Result<(usize, u64), String> {
    let limits = grdr_wire::limits::embedded_limits()
        .map_err(|e| format!("finding limits unavailable: {e}"))?;
    let line_cap = usize::try_from(limits.enrolment_record_max_bytes)
        .map_err(|_| "finding line limit overflows usize".to_owned())?;
    let log_cap = u64::try_from(limits.max_frame_bytes)
        .unwrap_or(u64::MAX)
        .saturating_mul(2);
    Ok((line_cap, log_cap))
}

fn ensure_regular_or_missing_finding_file(
    path: &Path,
    kind: &str,
) -> Result<Option<std::fs::Metadata>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_file() {
                return Err(format!(
                    "refusing symlink or non-regular {kind} at {}",
                    redact_path_label(path)
                ));
            }
            Ok(Some(meta))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("stat {kind} {}: {err}", redact_path_label(path))),
    }
}

fn rotate_finding_logs_if_full(
    eng_dir: &Path,
    path: &Path,
    max_log_bytes: u64,
) -> Result<(), String> {
    let Some(meta) = ensure_regular_or_missing_finding_file(path, "file")? else {
        return Ok(());
    };
    if meta.len() < max_log_bytes {
        return Ok(());
    }
    let r1 = eng_dir.join(FINDINGS_ROTATED_1);
    let r2 = eng_dir.join(FINDINGS_ROTATED_2);
    check_no_ancestor_symlinks(&r1).map_err(|e| e.to_string())?;
    check_no_ancestor_symlinks(&r2).map_err(|e| e.to_string())?;
    if ensure_regular_or_missing_finding_file(&r1, "rotated log")?.is_some() {
        let _ = ensure_regular_or_missing_finding_file(&r2, "rotated log")?;
        std::fs::rename(&r1, &r2).map_err(|e| format!("rotate finding log .2: {e}"))?;
    } else {
        let _ = ensure_regular_or_missing_finding_file(&r2, "rotated log")?;
    }
    std::fs::rename(path, &r1).map_err(|e| format!("rotate finding log .1: {e}"))
}
