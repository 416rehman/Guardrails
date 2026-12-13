// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Protected-state-dir resolution (never `/tmp`) and the P8-redacted, size-capped offline hook
//! spool with bounded file locks and `0o600` permissions.

use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use grdr_crypto::{domain_sha256_hex, fill_random};
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_file, sync_parent_dir,
};
use grdr_peer_os::hook_spool_fs::{
    current_spool_principal_key, set_offline_spool_file_mode, verify_open_dropbox_claim_file_trust,
};
use grdr_wire::hook_spool::{
    HOOK_OFFLINE_DROPS_FILE, HOOK_OFFLINE_DROPS_MAX_BYTES, HOOK_OFFLINE_ROTATE_OVERHEAD_BYTES,
    HOOK_OFFLINE_SPOOL_FILE, HOOK_OFFLINE_SPOOL_LOCK_FILE, lock_spool_within, offline_spool_dir,
    protected_dropbox_dir_for,
};
use grdr_wire::limits::embedded_limits;
use grdr_wire::peer_auth::Profile;

use crate::dialect::escape_json;
pub use crate::handover::{HANDOVER_MARKER_MAX_MS, active_handover_remaining_ms};
use crate::offline_spool_bucket::{prepare_or_fallback_spool_dir, user_pointer_state_dir};

const MAX_OFFLINE_REASON_LEN: usize = 96;
const OFFLINE_LOCK_TIMEOUT: Duration = Duration::from_millis(50);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineQueueOutcome {
    pub path: PathBuf,
    pub total_bytes: u64,
    pub dropped_count: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct OfflineSpoolEntry<'a> {
    pub agent: &'a str,
    pub session_id: &'a str,
    pub target: &'a str,
    pub verdict: &'a str,
    pub reason: &'a str,
    pub ts_unix_ms: i64,
}

struct SpoolRotateCtx<'a> {
    protected: bool,
    spool_dir: &'a Path,
    dropbox_dir: Option<&'a Path>,
    cap_bytes: u64,
    queue_path: &'a Path,
    drops_path: &'a Path,
    line: &'a str,
    line_len: u64,
    existing_drops: u64,
}

#[must_use]
pub fn resolve_protected_state_dir(protected: bool) -> PathBuf {
    if protected {
        return system_state_dir();
    }
    user_default_state_dir().unwrap_or_else(system_state_dir)
}

#[must_use]
pub fn resolve_offline_spool_dir(protected: bool, state_dir: &Path) -> PathBuf {
    if !protected {
        return offline_spool_dir(Profile::User, state_dir, None);
    }
    let principal = current_spool_principal_key().ok();
    offline_spool_dir(Profile::Protected, state_dir, principal.as_deref())
}

#[must_use]
pub fn system_state_dir() -> PathBuf {
    grdr_wire::data_dirs::state_dir(Profile::Protected)
}

/// The offline spool size cap from `contracts/limits.toml` (`endpoint.hook.offline_spool_cap_bytes`).
pub fn hook_offline_spool_cap_bytes() -> std::io::Result<u64> {
    embedded_limits()
        .map(|limits| limits.hook_offline_spool_cap_bytes)
        .map_err(|err| std::io::Error::other(err.to_string()))
}

pub fn enqueue_offline_metadata(
    state_dir: &Path,
    agent: &str,
    session_id: &str,
    target: &str,
    verdict: &str,
    reason: &str,
    ts_unix_ms: i64,
) -> std::io::Result<OfflineQueueOutcome> {
    enqueue_offline_entry(
        false,
        state_dir,
        OfflineSpoolEntry {
            agent,
            session_id,
            target,
            verdict,
            reason,
            ts_unix_ms,
        },
    )
}

pub fn enqueue_offline_entry(
    protected: bool,
    spool_dir: &Path,
    entry: OfflineSpoolEntry<'_>,
) -> std::io::Result<OfflineQueueOutcome> {
    let pointer_dir = protected.then(user_pointer_state_dir).flatten();
    enqueue_offline_entry_with_pointer_dir(protected, spool_dir, pointer_dir.as_deref(), entry)
}

pub fn enqueue_offline_entry_with_pointer_dir(
    protected: bool,
    spool_dir: &Path,
    pointer_dir: Option<&Path>,
    entry: OfflineSpoolEntry<'_>,
) -> std::io::Result<OfflineQueueOutcome> {
    let limits = embedded_limits().map_err(|err| std::io::Error::other(err.to_string()))?;
    let cap_bytes = limits.hook_offline_spool_cap_bytes;
    let max_attempts = limits.hook_offline_write_max_attempts.max(1);
    enqueue_with_writer(
        protected,
        spool_dir,
        pointer_dir,
        max_attempts,
        |effective_dir, dropbox_dir| {
            write_to_prepared_dir(protected, effective_dir, dropbox_dir, cap_bytes, entry)
        },
    )
}

fn enqueue_with_writer<F>(
    protected: bool,
    spool_dir: &Path,
    pointer_dir: Option<&Path>,
    max_attempts: usize,
    mut writer: F,
) -> std::io::Result<OfflineQueueOutcome>
where
    F: FnMut(&Path, Option<&Path>) -> std::io::Result<OfflineQueueOutcome>,
{
    let total_attempts = max_attempts.max(1);
    for attempt in 0..total_attempts {
        let can_retry = protected && attempt.saturating_add(1) < total_attempts;
        let (effective_dir, _dir) =
            match prepare_or_fallback_spool_dir(protected, spool_dir, pointer_dir) {
                Ok(prepared) => prepared,
                Err(err) if can_retry && err.kind() == std::io::ErrorKind::NotFound => {
                    std::thread::yield_now();
                    continue;
                }
                Err(err) => return Err(err),
            };
        let dropbox_dir = protected_dropbox_dir_for(protected, &effective_dir);
        match writer(&effective_dir, dropbox_dir) {
            Ok(outcome) => return Ok(outcome),
            Err(err)
                if can_retry
                    && (err.kind() == std::io::ErrorKind::NotFound
                        || (cfg!(windows)
                            && err.kind() == std::io::ErrorKind::PermissionDenied)) =>
            {
                std::thread::yield_now();
                continue;
            }
            Err(err) => return Err(err),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "offline spool bucket vanished during write",
    ))
}

fn write_to_prepared_dir(
    protected: bool,
    spool_dir: &Path,
    dropbox_dir: Option<&Path>,
    cap_bytes: u64,
    entry: OfflineSpoolEntry<'_>,
) -> std::io::Result<OfflineQueueOutcome> {
    let lock_path = spool_dir.join(HOOK_OFFLINE_SPOOL_LOCK_FILE);
    let lock_file = open_nofollow_file(&lock_path, OpenNofollowAccess::ReadWriteCreate, 0o600)
        .map_err(peer_to_io)?;
    set_offline_spool_file_mode(&lock_file, protected, dropbox_dir).map_err(peer_to_io)?;
    if !lock_spool_within(&lock_file, OFFLINE_LOCK_TIMEOUT)? {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "offline spool file lock timed out",
        ));
    }
    if !grdr_peer_os::hook_spool_claim::verify_open_lock_file_linked(&lock_file, &lock_path)
        .map_err(peer_to_io)?
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "offline spool lock file was unlinked before write",
        ));
    }

    let queue_path = spool_dir.join(HOOK_OFFLINE_SPOOL_FILE);
    let drops_path = spool_dir.join(HOOK_OFFLINE_DROPS_FILE);
    let existing_drops = read_drops_count(&drops_path);

    let session_digest =
        domain_sha256_hex("grdr.offline.session.v1\0", entry.session_id.as_bytes());
    let target_digest = domain_sha256_hex("grdr.offline.target.v1\0", entry.target.as_bytes());
    let safe_reason = sanitize_offline_reason(entry.reason);
    let line = format!(
        "{{\"ts_ms\":{},\"agent\":\"{}\",\"session_sha\":\"{}\",\"target_sha\":\"{}\",\"verdict\":\"{}\",\"reason\":\"{}\"}}\n",
        entry.ts_unix_ms,
        escape_json(entry.agent),
        short_hex(&session_digest),
        short_hex(&target_digest),
        escape_json(entry.verdict),
        escape_json(&safe_reason),
    );
    let line_len = u64::try_from(line.len()).unwrap_or(0);

    let mut file = open_nofollow_file(&queue_path, OpenNofollowAccess::AppendCreate, 0o600)
        .map_err(peer_to_io)?;
    set_offline_spool_file_mode(&file, protected, dropbox_dir).map_err(peer_to_io)?;
    verify_open_dropbox_claim_file_trust(&file, protected).map_err(peer_to_io)?;
    let current_len = file.metadata()?.len();

    if current_len.saturating_add(line_len) > cap_bytes {
        drop(file);
        return rotate_spool_queue(&SpoolRotateCtx {
            protected,
            spool_dir,
            dropbox_dir,
            cap_bytes,
            queue_path: &queue_path,
            drops_path: &drops_path,
            line: &line,
            line_len,
            existing_drops,
        });
    }

    file.write_all(line.as_bytes())?;
    file.sync_data()?;
    Ok(OfflineQueueOutcome {
        path: queue_path,
        total_bytes: current_len.saturating_add(line_len),
        dropped_count: existing_drops,
    })
}

fn user_default_state_dir() -> Option<PathBuf> {
    Some(grdr_wire::data_dirs::state_dir(Profile::User))
        .filter(|dir| is_safe_non_temp_candidate(dir))
}

fn rotate_spool_queue(ctx: &SpoolRotateCtx<'_>) -> std::io::Result<OfflineQueueOutcome> {
    let SpoolRotateCtx {
        protected,
        spool_dir,
        dropbox_dir,
        cap_bytes,
        queue_path,
        drops_path,
        line,
        line_len,
        existing_drops,
    } = *ctx;
    let mut retained = Vec::new();
    let mut dropped = 0u64;
    if let Ok(existing_file) = open_nofollow_file(queue_path, OpenNofollowAccess::ReadOnly, 0o600) {
        let mut raw = Vec::new();
        let read_cap = cap_bytes.saturating_add(HOOK_OFFLINE_ROTATE_OVERHEAD_BYTES);
        if existing_file
            .take(read_cap.saturating_add(1))
            .read_to_end(&mut raw)
            .is_ok()
        {
            let text = String::from_utf8_lossy(&raw);
            let mut running = 0u64;
            let keep_budget = cap_bytes.saturating_div(2).saturating_sub(line_len);
            for old_line in text.lines().rev() {
                let sz = u64::try_from(old_line.len().saturating_add(1)).unwrap_or(0);
                if running.saturating_add(sz) <= keep_budget {
                    running = running.saturating_add(sz);
                    retained.push(old_line.to_string());
                } else {
                    dropped = dropped.saturating_add(1);
                }
            }
            retained.reverse();
        }
    }

    let tmp_queue = unique_tmp_path(spool_dir, &format!("{HOOK_OFFLINE_SPOOL_FILE}.tmp"))?;
    {
        let mut tmp = open_nofollow_file(&tmp_queue, OpenNofollowAccess::TruncateCreate, 0o600)
            .map_err(peer_to_io)?;
        set_offline_spool_file_mode(&tmp, protected, dropbox_dir).map_err(peer_to_io)?;
        for kept in &retained {
            writeln!(tmp, "{kept}")?;
        }
        tmp.write_all(line.as_bytes())?;
        tmp.sync_all()?;
    }
    fs::rename(&tmp_queue, queue_path)?;
    sync_parent_dir(spool_dir).map_err(peer_to_io)?;

    let next_drops = existing_drops.saturating_add(dropped.max(1));
    let tmp_drops = unique_tmp_path(spool_dir, &format!("{HOOK_OFFLINE_DROPS_FILE}.tmp"))?;
    {
        let mut tmp = open_nofollow_file(&tmp_drops, OpenNofollowAccess::TruncateCreate, 0o600)
            .map_err(peer_to_io)?;
        set_offline_spool_file_mode(&tmp, protected, dropbox_dir).map_err(peer_to_io)?;
        tmp.write_all(next_drops.to_string().as_bytes())?;
        tmp.sync_all()?;
    }
    fs::rename(&tmp_drops, drops_path)?;
    sync_parent_dir(spool_dir).map_err(peer_to_io)?;

    let total = open_nofollow_file(queue_path, OpenNofollowAccess::ReadOnly, 0o600)
        .and_then(|f| {
            f.metadata()
                .map_err(|e| grdr_peer_os::PeerError::PathUnsafe(e.to_string()))
        })
        .map_or(line_len, |m| m.len());
    Ok(OfflineQueueOutcome {
        path: queue_path.to_path_buf(),
        total_bytes: total,
        dropped_count: next_drops,
    })
}

fn read_drops_count(drops_path: &Path) -> u64 {
    let Ok(f) = open_nofollow_file(drops_path, OpenNofollowAccess::ReadOnly, 0o600) else {
        return 0;
    };
    let mut s = String::new();
    if f.take(HOOK_OFFLINE_DROPS_MAX_BYTES)
        .read_to_string(&mut s)
        .is_ok()
    {
        s.trim().parse::<u64>().unwrap_or(0)
    } else {
        0
    }
}

pub(crate) fn unique_tmp_path(dir: &Path, prefix: &str) -> std::io::Result<PathBuf> {
    let mut rand = [0u8; 8];
    fill_random(&mut rand)
        .map_err(|e| std::io::Error::other(format!("random temp filename failed: {e}")))?;
    let mut suffix = String::with_capacity(16);
    for b in rand {
        suffix.push_str(&format!("{b:02x}"));
    }
    Ok(dir.join(format!("{prefix}.{}.{suffix}", std::process::id())))
}

pub(crate) fn is_safe_non_temp_candidate(path: &Path) -> bool {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
    {
        return false;
    }
    if matches_temp_prefix(path, &std::env::temp_dir()) {
        return false;
    }
    for env_key in ["TEMP", "TMP", "TMPDIR"] {
        if let Some(val) = std::env::var_os(env_key)
            && matches_temp_prefix(path, Path::new(&val))
        {
            return false;
        }
    }
    for prefix in ["/tmp", "/var/tmp", "/private/tmp", "/dev/shm"] {
        if matches_temp_prefix(path, Path::new(prefix)) {
            return false;
        }
    }
    check_no_ancestor_symlinks(path).is_ok()
}

fn matches_temp_prefix(path: &Path, prefix: &Path) -> bool {
    let norm = |p: &Path| {
        p.to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_ascii_lowercase()
    };
    let lhs = norm(path);
    let rhs = norm(prefix);
    !rhs.is_empty()
        && (lhs == rhs
            || lhs
                .strip_prefix(&rhs)
                .is_some_and(|rest| rest.starts_with('/')))
}

fn sanitize_offline_reason(reason: &str) -> String {
    let mut tokens = Vec::new();
    for raw_tok in reason.split_whitespace() {
        let stripped = raw_tok.trim_matches(|c: char| matches!(c, '"' | '\'' | '`'));
        let has_sensitive_marker = stripped.contains("://")
            || stripped.contains('\\')
            || stripped.starts_with('/')
            || stripped.contains("/home/")
            || stripped.contains("/Users/")
            || stripped.contains("/etc/")
            || stripped.contains("/var/")
            || stripped.contains("/tmp/")
            || stripped.contains('=');
        let tok = if has_sensitive_marker && !stripped.starts_with("GRDR-") {
            "[redacted]"
        } else {
            stripped
        };
        tokens.push(tok);
    }
    let joined = tokens.join(" ");
    let clean: String = joined
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '"' | '`') {
                ' '
            } else {
                c
            }
        })
        .take(MAX_OFFLINE_REASON_LEN)
        .collect();
    if clean.trim().is_empty() {
        "offline".to_string()
    } else {
        clean
    }
}

fn short_hex(hex: &str) -> &str {
    let end = hex.len().min(16);
    hex.get(..end).unwrap_or(hex)
}

pub(crate) fn peer_to_io(err: grdr_peer_os::PeerError) -> std::io::Error {
    let kind = match err {
        grdr_peer_os::PeerError::PathNotFound(_) => std::io::ErrorKind::NotFound,
        _ => std::io::ErrorKind::PermissionDenied,
    };
    std::io::Error::new(kind, err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_peer_os::fs_open::create_private_dir_all;
    use grdr_peer_os::hook_spool_fs::ensure_protected_spool_dropbox_dir;
    use grdr_wire::hook_spool::{
        HOOK_OFFLINE_BUCKET_POINTER_FILE, HOOK_OFFLINE_DROPBOX_DIR, parse_protected_bucket_name,
    };

    fn private_test_base() -> PathBuf {
        let mut candidates = Vec::new();
        #[cfg(unix)]
        let keys = ["XDG_RUNTIME_DIR", "HOME"];
        #[cfg(windows)]
        let keys = ["LOCALAPPDATA", "USERPROFILE"];
        #[cfg(any(unix, windows))]
        for key in keys {
            if let Some(val) = std::env::var_os(key).filter(|v| !v.is_empty()) {
                candidates.push(PathBuf::from(val));
            }
        }
        if let Ok(exe) = std::env::current_exe()
            && let Some(parent) = exe.parent()
        {
            candidates.push(parent.to_path_buf());
        }
        for raw in candidates {
            let candidate = fs::canonicalize(&raw).unwrap_or(raw);
            if candidate.is_absolute()
                && is_safe_non_temp_candidate(&candidate)
                && grdr_peer_os::fs_open::open_nofollow_dir(&candidate)
                    .and_then(|dir| {
                        grdr_peer_os::fs_open::verify_open_dir_trust(&dir, &candidate, false)
                    })
                    .is_ok()
            {
                return candidate;
            }
        }
        let temp = std::env::temp_dir();
        fs::canonicalize(&temp).unwrap_or(temp)
    }

    #[test]
    fn canonical_collision_falls_back_caches_pointer_reuses_and_regenerates() {
        let base =
            private_test_base().join(format!(".grdr-hook-fallback-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let state_dir = base.join("prot-state");
        let dropbox = state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
        let pointer_dir = base.join("user-pointer");
        create_private_dir_all(&state_dir).expect("create state_dir");
        ensure_protected_spool_dropbox_dir(&dropbox).expect("init dropbox");

        let principal = current_spool_principal_key().expect("principal");
        let canonical = dropbox.join(&principal);
        // Simulate another principal creating a non-directory or unsafe obstacle at canonical.
        fs::write(&canonical, b"squatted").expect("squat canonical");

        let entry = OfflineSpoolEntry {
            agent: "claude-code",
            session_id: "sess-1",
            target: "echo one",
            verdict: "allow",
            reason: "offline",
            ts_unix_ms: 100,
        };
        let first =
            enqueue_offline_entry_with_pointer_dir(true, &canonical, Some(&pointer_dir), entry)
                .expect("first fallback write");
        let first_bucket = first.path.parent().expect("bucket parent");
        let first_name = first_bucket
            .file_name()
            .expect("bucket name")
            .to_str()
            .expect("utf8");
        let parsed = parse_protected_bucket_name(first_name).expect("valid fallback name");
        assert!(parsed.is_fallback);
        assert_eq!(parsed.principal_key, principal);
        assert_eq!(
            fs::read_to_string(pointer_dir.join(HOOK_OFFLINE_BUCKET_POINTER_FILE))
                .expect("read pointer")
                .trim(),
            first_name
        );

        let second = enqueue_offline_entry_with_pointer_dir(
            true,
            &canonical,
            Some(&pointer_dir),
            OfflineSpoolEntry {
                ts_unix_ms: 101,
                ..entry
            },
        )
        .expect("second fallback write");
        assert_eq!(
            second.path, first.path,
            "consecutive writes reuse cached fallback bucket"
        );
        let spool_lines = fs::read_to_string(&second.path).expect("read reused spool");
        assert_eq!(spool_lines.lines().count(), 2);

        // Replace cached bucket with an unsafe file so the next write regenerates and updates pointer.
        fs::remove_dir_all(first_bucket).expect("remove first fallback");
        fs::write(first_bucket, b"tampered").expect("replace cached fallback with file");

        let third = enqueue_offline_entry_with_pointer_dir(
            true,
            &canonical,
            Some(&pointer_dir),
            OfflineSpoolEntry {
                ts_unix_ms: 102,
                ..entry
            },
        )
        .expect("regenerated fallback write");
        let third_bucket = third.path.parent().expect("third bucket parent");
        assert_ne!(third_bucket, first_bucket);
        let third_name = third_bucket
            .file_name()
            .expect("third name")
            .to_str()
            .expect("utf8");
        let parsed_third = parse_protected_bucket_name(third_name).expect("valid regenerated");
        assert!(parsed_third.is_fallback);
        assert_eq!(parsed_third.principal_key, principal);
        assert_eq!(
            fs::read_to_string(pointer_dir.join(HOOK_OFFLINE_BUCKET_POINTER_FILE))
                .expect("read updated pointer")
                .trim(),
            third_name
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn unsafe_or_foreign_pointer_file_is_ignored_and_reallocated() {
        let base =
            private_test_base().join(format!(".grdr-hook-bad-ptr-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let state_dir = base.join("prot-state");
        let dropbox = state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
        let pointer_dir = base.join("user-pointer");
        create_private_dir_all(&state_dir).expect("create state_dir");
        ensure_protected_spool_dropbox_dir(&dropbox).expect("init dropbox");
        create_private_dir_all(&pointer_dir).expect("create pointer_dir");

        let principal = current_spool_principal_key().expect("principal");
        let canonical = dropbox.join(&principal);
        fs::write(&canonical, b"squatted").expect("squat canonical");

        // Plant a pointer containing another principal's bucket name.
        let other_bucket = "u-999999999-0123456789abcdef0123456789abcdef";
        fs::write(
            pointer_dir.join(HOOK_OFFLINE_BUCKET_POINTER_FILE),
            other_bucket,
        )
        .expect("plant foreign pointer");

        let outcome = enqueue_offline_entry_with_pointer_dir(
            true,
            &canonical,
            Some(&pointer_dir),
            OfflineSpoolEntry {
                agent: "claude-code",
                session_id: "sess-2",
                target: "echo two",
                verdict: "block",
                reason: "offline",
                ts_unix_ms: 200,
            },
        )
        .expect("allocate own fallback ignoring foreign pointer");
        let bucket_name = outcome
            .path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .expect("bucket name");
        assert_ne!(bucket_name, other_bucket);
        let parsed = parse_protected_bucket_name(bucket_name).expect("valid fallback");
        assert!(parsed.is_fallback);
        assert_eq!(parsed.principal_key, principal);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn peer_to_io_preserves_path_not_found() {
        assert_eq!(
            peer_to_io(grdr_peer_os::PeerError::PathNotFound("missing".into())).kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(
            peer_to_io(grdr_peer_os::PeerError::PathForeign).kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn vanished_bucket_write_retries_once_and_persists_entry() {
        let base =
            private_test_base().join(format!(".grdr-hook-retry-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let state_dir = base.join("prot-state");
        let dropbox = state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
        let pointer_dir = base.join("user-pointer");
        create_private_dir_all(&state_dir).expect("create state_dir");
        ensure_protected_spool_dropbox_dir(&dropbox).expect("init dropbox");

        let principal = current_spool_principal_key().expect("principal");
        let canonical = dropbox.join(&principal);
        let entry = OfflineSpoolEntry {
            agent: "claude-code",
            session_id: "sess-retry",
            target: "echo retry",
            verdict: "allow",
            reason: "retry-reap",
            ts_unix_ms: 300,
        };
        let cap_bytes = hook_offline_spool_cap_bytes().expect("cap");
        let mut calls = 0usize;
        let outcome = enqueue_with_writer(true, &canonical, Some(&pointer_dir), 2, |dir, db| {
            calls = calls.saturating_add(1);
            if calls == 1 {
                let _ = fs::remove_dir_all(dir);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "simulated daemon reap mid-write",
                ));
            }
            write_to_prepared_dir(true, dir, db, cap_bytes, entry)
        })
        .expect("retry write succeeds");
        assert_eq!(calls, 2);
        assert!(outcome.path.exists());
        let _ = fs::remove_dir_all(&base);
    }
}
