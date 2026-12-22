// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Snapshot store discovery, validation, and bounded JSON record reading for `grdr restore`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use grdr_store_local::fs_hardening::redact_path_label;
use grdr_store_local::workspace_baseline::BaselineError;
use grdr_strings::{is_hidden_or_control, sanitize_untrusted_text};
use serde::Deserialize;

use crate::check::active_default_profile;
use crate::cli_term::ExitStatusCode;
use crate::fs_safe::{
    FsSafeError, is_symlink_or_reparse, read_bounded_utf8, reject_symlinks_on_existing_prefixes,
};

pub(super) const DEFAULT_EXCLUDED: &[&str] = &[".git"];
pub(super) const RESTORES_DIR: &str = "restores";
const WORKSPACE_BASELINE_DIR: &str = "workspace-baseline";
const HEADER_FILE: &str = "header.json";
const MANIFEST_FILE: &str = "manifest.json";
const LIFECYCLE_FILE: &str = "lifecycle.json";
const HEADER_MAX_BYTES: u64 = 65_536;
const SNAPSHOT_ID_PREFIX: &str = "wb_";
const SNAPSHOT_ID_HEX_LEN: usize = 32;
const MAX_SESSION_ID_BYTES: usize = 128;
// TODO(#1299): move into `contracts/limits.toml` `[workspace_baseline]` after #1299 lands.
const MAX_SNAPSHOT_DIRS_SCAN: usize = 1_024;
const MAX_STORE_ENTRIES_SCAN: usize = MAX_SNAPSHOT_DIRS_SCAN.saturating_mul(4);
const MAX_HEADER_WARNINGS: usize = 5;
const UNSAFE_PATH_MARKERS: &[&str] = &[
    "refusing symlink",
    "symlink",
    "reparse",
    "not a regular directory",
    "not a regular file",
    "refusing non-regular",
    "opened non-regular",
    "non-directory ancestor",
    "swapped during open",
];

#[derive(Debug, Deserialize)]
struct DiskHeader {
    snapshot_id: String,
    session_id: String,
    created_at_ms: i64,
}

#[derive(Debug, Deserialize)]
pub(super) struct DiskManifest {
    pub files: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(super) enum DiskLifecycle {
    Recording,
    Frozen {
        changes: BTreeMap<String, Option<String>>,
    },
    PartiallyRestored {
        changes: BTreeMap<String, Option<String>>,
    },
    Restored {
        changes: BTreeMap<String, Option<String>>,
    },
}

pub(super) struct SnapshotCandidate {
    pub snapshot_id: String,
    pub dir: PathBuf,
    pub created_at_ms: i64,
    pub lifecycle: DiskLifecycle,
}

pub(super) struct RestoreError {
    pub code: &'static str,
    pub reason: &'static str,
    pub class: &'static str,
    pub message: String,
    pub fix: &'static str,
    pub status: ExitStatusCode,
}

impl DiskLifecycle {
    pub(super) fn name(&self) -> &'static str {
        match self {
            Self::Recording => "recording",
            Self::Frozen { .. } => "frozen",
            Self::PartiallyRestored { .. } => "partially_restored",
            Self::Restored { .. } => "restored",
        }
    }

    pub(super) fn is_recording(&self) -> bool {
        matches!(self, Self::Recording)
    }

    pub(super) fn changes(&self) -> Option<&BTreeMap<String, Option<String>>> {
        match self {
            Self::Recording => None,
            Self::Frozen { changes }
            | Self::PartiallyRestored { changes }
            | Self::Restored { changes } => Some(changes),
        }
    }
}

pub(super) fn validate_session_id(session_id: &str) -> Result<(), RestoreError> {
    if session_id.is_empty()
        || session_id.trim() != session_id
        || session_id.len() > MAX_SESSION_ID_BYTES
        || session_id
            .chars()
            .any(|c| is_hidden_or_control(c) || c == '\u{00AD}' || c == '/' || c == '\\')
    {
        return Err(cli_err(
            "GRDR-CLI-0001",
            "INVALID_SESSION_ID",
            "INVALID_ARGUMENT",
            format!(
                "Session ID must be 1 to {MAX_SESSION_ID_BYTES} UTF-8 bytes with no leading or trailing spaces, slashes, or hidden or control characters."
            ),
            "Pass the session ID shown by `grdr sessions list`.",
            ExitStatusCode::Usage,
        ));
    }
    Ok(())
}

pub(super) fn resolve_store_dir(
    state_dir_override: Option<&Path>,
) -> Result<PathBuf, RestoreError> {
    let state_dir =
        match state_dir_override {
            Some(dir) => dir.to_path_buf(),
            None => grdr_wire::data_dirs::data_dirs(active_default_profile())
                .ok_or_else(|| {
                    cli_err(
                        "GRDR-CLI-0001",
                        "STATE_DIR_UNAVAILABLE",
                        "NOT_FOUND",
                        "Unable to resolve the local state directory.".to_owned(),
                        "Pass `--state-dir` to name the directory containing `workspace-baseline`.",
                        ExitStatusCode::NegativeAnswer,
                    )
                })?
                .state_dir,
        };
    let store_dir = state_dir.join(WORKSPACE_BASELINE_DIR);
    reject_symlinks_on_existing_prefixes(&store_dir).map_err(|err| {
        let message = match err {
            FsSafeError::ParentDirForbidden(_) => {
                "Snapshot store path was refused because it contains a '..' parent directory component."
            }
            _ => "Snapshot store path was refused because it contains a symlink or reparse point.",
        };
        cli_err(
            "GRDR-CLI-0001",
            "UNSAFE_STORE_PATH",
            "PERMISSION_DENIED",
            message.to_owned(),
            "Check that the state directory contains no symlinks, reparse points, or '..' segments.",
            ExitStatusCode::Refused,
        )
    })?;
    Ok(store_dir)
}

pub(super) fn find_session_snapshot(
    store_dir: &Path,
    session_id: &str,
    manifest_max_bytes: u64,
) -> Result<SnapshotCandidate, RestoreError> {
    let header_max_bytes = HEADER_MAX_BYTES.min(manifest_max_bytes);
    let not_found = || {
        cli_err(
            "GRDR-CLI-0001",
            "SNAPSHOT_NOT_FOUND",
            "NOT_FOUND",
            format!(
                "No snapshot found for session '{}'.",
                sanitize_untrusted_text(session_id)
            ),
            "Check the session ID, or pass `--state-dir` if snapshots are stored elsewhere.",
            ExitStatusCode::NegativeAnswer,
        )
    };
    let meta = match fs::symlink_metadata(store_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Err(not_found()),
        Err(err) => {
            return Err(cli_err(
                "GRDR-CLI-0001",
                "STORE_UNREADABLE",
                "IO_ERROR",
                format!(
                    "Could not inspect snapshot store ({}).",
                    sanitize_untrusted_text(&err.kind().to_string())
                ),
                "Check permissions on the state directory.",
                ExitStatusCode::NegativeAnswer,
            ));
        }
    };
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return Err(unsafe_store_path(
            "Snapshot store path is not a regular directory.",
        ));
    }

    let entries = fs::read_dir(store_dir).map_err(|err| {
        cli_err(
            "GRDR-CLI-0001",
            "STORE_UNREADABLE",
            "IO_ERROR",
            format!(
                "Could not list snapshot store ({}).",
                sanitize_untrusted_text(&err.kind().to_string())
            ),
            "Check permissions on the state directory.",
            ExitStatusCode::NegativeAnswer,
        )
    })?;

    let mut best: Option<SnapshotCandidate> = None;
    let mut entries_seen = 0usize;
    let mut scanned = 0usize;
    let mut skipped_headers = 0usize;
    for entry in entries {
        entries_seen = entries_seen.saturating_add(1);
        if entries_seen > MAX_STORE_ENTRIES_SCAN {
            return Err(cli_err(
                "GRDR-CLI-0001",
                "STORE_TOO_LARGE",
                "LIMIT_EXCEEDED",
                format!(
                    "Snapshot store holds more than {MAX_STORE_ENTRIES_SCAN} directory entries."
                ),
                "Remove extra files or old snapshots from the store directory before running restore again.",
                ExitStatusCode::NegativeAnswer,
            ));
        }
        let entry = entry.map_err(|err| {
            cli_err(
                "GRDR-CLI-0001",
                "STORE_UNREADABLE",
                "IO_ERROR",
                format!(
                    "Could not read snapshot entry ({}).",
                    sanitize_untrusted_text(&err.kind().to_string())
                ),
                "Check the snapshot store directory is intact.",
                ExitStatusCode::NegativeAnswer,
            )
        })?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !is_valid_snapshot_id(&name) {
            continue;
        }
        scanned = scanned.saturating_add(1);
        if scanned > MAX_SNAPSHOT_DIRS_SCAN {
            return Err(cli_err(
                "GRDR-CLI-0001",
                "STORE_TOO_LARGE",
                "LIMIT_EXCEEDED",
                format!("Snapshot store holds more than {MAX_SNAPSHOT_DIRS_SCAN} snapshots."),
                "Remove old finished snapshots before running restore again.",
                ExitStatusCode::NegativeAnswer,
            ));
        }
        let dir = store_dir.join(&name);
        let dir_meta = match fs::symlink_metadata(&dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(cli_err(
                    "GRDR-CLI-0001",
                    "STORE_UNREADABLE",
                    "IO_ERROR",
                    format!(
                        "Could not inspect snapshot '{}' ({}).",
                        sanitize_untrusted_text(&redact_path_label(&dir)),
                        sanitize_untrusted_text(&err.kind().to_string())
                    ),
                    "Check the snapshot store directory is intact.",
                    ExitStatusCode::NegativeAnswer,
                ));
            }
        };
        if is_symlink_or_reparse(&dir_meta) || !dir_meta.is_dir() {
            return Err(unsafe_store_path(
                "Snapshot directory entry is a symlink, reparse point, or non-directory.",
            ));
        }
        let header = match read_json::<DiskHeader>(&dir.join(HEADER_FILE), header_max_bytes) {
            Ok(header) => header,
            Err(err) if err.status == ExitStatusCode::Refused => return Err(err),
            Err(err) => {
                skipped_headers = skipped_headers.saturating_add(1);
                if skipped_headers <= MAX_HEADER_WARNINGS {
                    eprintln!("warning: {}", err.message);
                }
                continue;
            }
        };
        if header.snapshot_id != name || header.session_id != session_id {
            continue;
        }
        let lifecycle = read_lifecycle(&dir, manifest_max_bytes)?;
        let candidate = SnapshotCandidate {
            snapshot_id: header.snapshot_id,
            dir,
            created_at_ms: header.created_at_ms,
            lifecycle,
        };
        if is_preferred_snapshot(&candidate, best.as_ref()) {
            best = Some(candidate);
        }
    }
    if skipped_headers > MAX_HEADER_WARNINGS {
        let extra = skipped_headers.saturating_sub(MAX_HEADER_WARNINGS);
        eprintln!("warning: skipped {extra} more unreadable snapshot headers.");
    }

    best.ok_or_else(not_found)
}

pub(super) fn read_lifecycle(dir: &Path, max_bytes: u64) -> Result<DiskLifecycle, RestoreError> {
    read_json(&dir.join(LIFECYCLE_FILE), max_bytes)
}

pub(super) fn read_manifest(dir: &Path, max_bytes: u64) -> Result<DiskManifest, RestoreError> {
    read_json(&dir.join(MANIFEST_FILE), max_bytes)
}

pub(super) fn has_excluded_component(rel_path: &str) -> bool {
    rel_path.split('/').any(|seg| {
        DEFAULT_EXCLUDED.iter().any(|excl| {
            if cfg!(any(windows, target_os = "macos")) {
                seg.eq_ignore_ascii_case(excl)
            } else {
                seg == *excl
            }
        })
    })
}

pub(super) fn baseline_err_to_restore(err: BaselineError) -> RestoreError {
    let code = err.code();
    if is_unsafe_baseline_error(&err) {
        return RestoreError {
            code,
            reason: "UNSAFE_STORE_PATH",
            class: "PERMISSION_DENIED",
            message: "Snapshot store or workspace path was refused because it contains a symlink, reparse point, or non-regular entry.".to_owned(),
            fix: "Verify the state directory and workspace paths contain only regular directories and files.",
            status: ExitStatusCode::Refused,
        };
    }
    let message = match err {
        BaselineError::Record(_) => {
            "Snapshot record is missing, corrupt, or could not be parsed.".to_owned()
        }
        other => sanitize_untrusted_text(&other.to_string()),
    };
    RestoreError {
        code,
        reason: "BASELINE_RESTORE_FAILED",
        class: "FAILED_PRECONDITION",
        message,
        fix: "Check the snapshot store and workspace paths, then try again.",
        status: ExitStatusCode::NegativeAnswer,
    }
}

pub(super) fn cli_err(
    code: &'static str,
    reason: &'static str,
    class: &'static str,
    message: String,
    fix: &'static str,
    status: ExitStatusCode,
) -> RestoreError {
    RestoreError {
        code,
        reason,
        class,
        message: sanitize_untrusted_text(&message),
        fix,
        status,
    }
}

fn unsafe_store_path(message: &str) -> RestoreError {
    cli_err(
        "GRDR-CLI-0001",
        "UNSAFE_STORE_PATH",
        "PERMISSION_DENIED",
        message.to_owned(),
        "Verify `workspace-baseline` inside the state directory contains only regular folders and files.",
        ExitStatusCode::Refused,
    )
}

fn is_unsafe_path_detail(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    UNSAFE_PATH_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

fn is_unsafe_baseline_error(err: &BaselineError) -> bool {
    match err {
        BaselineError::NotRegular(_) => true,
        BaselineError::Io(detail) | BaselineError::Record(detail) | BaselineError::Root(detail) => {
            is_unsafe_path_detail(detail)
        }
        _ => false,
    }
}

fn is_preferred_snapshot(
    candidate: &SnapshotCandidate,
    current: Option<&SnapshotCandidate>,
) -> bool {
    let Some(existing) = current else {
        return true;
    };
    match (
        candidate.lifecycle.is_recording(),
        existing.lifecycle.is_recording(),
    ) {
        (true, false) => true,
        (false, true) => false,
        _ => {
            (candidate.created_at_ms, candidate.snapshot_id.as_str())
                > (existing.created_at_ms, existing.snapshot_id.as_str())
        }
    }
}

fn is_valid_snapshot_id(name: &str) -> bool {
    name.strip_prefix(SNAPSHOT_ID_PREFIX).is_some_and(|rest| {
        rest.len() == SNAPSHOT_ID_HEX_LEN
            && rest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path, max_bytes: u64) -> Result<T, RestoreError> {
    let label = sanitize_untrusted_text(&redact_path_label(path));
    let raw = read_bounded_utf8(path, max_bytes).map_err(|err| match err {
        FsSafeError::SymlinkForbidden(_) | FsSafeError::ParentDirForbidden(_) => unsafe_store_path(
            "Snapshot record path was refused because it is a symlink or unsafe entry.",
        ),
        FsSafeError::PolicyViolation { .. } => cli_err(
            "GRDR-CLI-0001",
            "SNAPSHOT_RECORD_INVALID",
            "DATA_LOSS",
            format!("Snapshot record '{label}' exceeded the {max_bytes} byte limit."),
            "Check the snapshot store directory is intact.",
            ExitStatusCode::NegativeAnswer,
        ),
        FsSafeError::Io { .. } | FsSafeError::Crypto { .. } => cli_err(
            "GRDR-CLI-0001",
            "SNAPSHOT_RECORD_UNREADABLE",
            "IO_ERROR",
            format!("Could not read snapshot record '{label}'."),
            "Check the snapshot store directory is intact.",
            ExitStatusCode::NegativeAnswer,
        ),
    })?;
    serde_json::from_str(&raw).map_err(|_| {
        cli_err(
            "GRDR-CLI-0001",
            "SNAPSHOT_RECORD_INVALID",
            "DATA_LOSS",
            format!("Snapshot record '{label}' could not be parsed."),
            "Check the snapshot store directory is intact.",
            ExitStatusCode::NegativeAnswer,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_session_and_snapshot_identifiers() {
        assert!(validate_session_id("sess-123").is_ok());
        for bad in [
            "",
            "   ",
            " sess",
            "sess ",
            "a/b",
            "a\\b",
            "a\0b",
            "a\nb",
            "a\u{00AD}b",
            "a\u{2028}b",
            "a\u{2029}b",
            "a\u{202E}b",
            "\u{200B}",
            &"é".repeat(65),
        ] {
            assert!(validate_session_id(bad).is_err(), "should reject `{bad:?}`");
        }
        let err = validate_session_id(&"é".repeat(65)).err().unwrap();
        assert_eq!(err.status, ExitStatusCode::Usage);
        assert!(err.message.contains("128 UTF-8 bytes"), "{}", err.message);
        assert!(is_valid_snapshot_id("wb_0123456789abcdef0123456789abcdef"));
        assert!(!is_valid_snapshot_id("wb_0123456789ABCDEF0123456789abcdef"));
        assert!(!is_valid_snapshot_id("wb_short"));
        assert!(!is_valid_snapshot_id(
            ".staging-wb_0123456789abcdef0123456789abcdef"
        ));
    }

    #[test]
    fn maps_baseline_errors_without_leaking_record_payloads_and_refuses_links() {
        let parsed = baseline_err_to_restore(BaselineError::Record(
            "header.json: invalid digit found in string 'SECRET_TOKEN'".to_owned(),
        ));
        assert_eq!(parsed.status, ExitStatusCode::NegativeAnswer);
        assert!(!parsed.message.contains("SECRET_TOKEN"));
        assert_eq!(
            parsed.message,
            "Snapshot record is missing, corrupt, or could not be parsed."
        );

        for unsafe_err in [
            BaselineError::Io("refusing symlink ancestor near /x".to_owned()),
            BaselineError::Record("snapshot wb_1 is not a regular directory".to_owned()),
            BaselineError::NotRegular("a.txt".to_owned()),
            BaselineError::Root("refusing symlink directory at /ws".to_owned()),
        ] {
            let mapped = baseline_err_to_restore(unsafe_err);
            assert_eq!(mapped.status, ExitStatusCode::Refused);
            assert_eq!(mapped.reason, "UNSAFE_STORE_PATH");
        }
    }

    #[test]
    fn prefers_recording_snapshot_then_latest_created() {
        let frozen_old = SnapshotCandidate {
            snapshot_id: "wb_00000000000000000000000000000001".to_owned(),
            dir: PathBuf::from("a"),
            created_at_ms: 10,
            lifecycle: DiskLifecycle::Frozen {
                changes: BTreeMap::new(),
            },
        };
        let frozen_new = SnapshotCandidate {
            snapshot_id: "wb_00000000000000000000000000000002".to_owned(),
            dir: PathBuf::from("b"),
            created_at_ms: 20,
            lifecycle: DiskLifecycle::Frozen {
                changes: BTreeMap::new(),
            },
        };
        let recording_old = SnapshotCandidate {
            snapshot_id: "wb_00000000000000000000000000000000".to_owned(),
            dir: PathBuf::from("c"),
            created_at_ms: 5,
            lifecycle: DiskLifecycle::Recording,
        };
        assert!(is_preferred_snapshot(&frozen_new, Some(&frozen_old)));
        assert!(!is_preferred_snapshot(&frozen_old, Some(&frozen_new)));
        assert!(is_preferred_snapshot(&recording_old, Some(&frozen_new)));
        assert!(!is_preferred_snapshot(&frozen_new, Some(&recording_old)));
    }
}
