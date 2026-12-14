// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Protected-state-dir resolution (never `/tmp`) and the P8-redacted, size-capped offline hook
//! spool with bounded file locks and `0o600` permissions.

use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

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
use crate::offline_spool_bucket::{
    PreparedSpoolDir, prepare_or_fallback_spool_dir, user_pointer_state_dir,
    write_cached_bucket_name,
};

const MAX_OFFLINE_REASON_LEN: usize = 96;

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

/// Computes the hard exit deadline from `started` and `endpoint.latency_ms.shim_hang_max`.
#[must_use]
pub fn shim_deadline_from(started: Instant) -> Instant {
    embedded_limits().map_or(started, |limits| {
        started
            .checked_add(Duration::from_millis(limits.shim_hang_max_ms))
            .unwrap_or(started)
    })
}

pub fn enqueue_offline_entry(
    protected: bool,
    spool_dir: &Path,
    entry: OfflineSpoolEntry<'_>,
) -> std::io::Result<OfflineQueueOutcome> {
    enqueue_offline_entry_within(
        protected,
        spool_dir,
        entry,
        shim_deadline_from(Instant::now()),
    )
}

pub fn enqueue_offline_entry_within(
    protected: bool,
    spool_dir: &Path,
    entry: OfflineSpoolEntry<'_>,
    deadline: Instant,
) -> std::io::Result<OfflineQueueOutcome> {
    let pointer_dir = protected.then(user_pointer_state_dir).flatten();
    enqueue_offline_entry_with_pointer_dir_within(
        protected,
        spool_dir,
        pointer_dir.as_deref(),
        entry,
        deadline,
    )
}

pub fn enqueue_offline_entry_with_pointer_dir(
    protected: bool,
    spool_dir: &Path,
    pointer_dir: Option<&Path>,
    entry: OfflineSpoolEntry<'_>,
) -> std::io::Result<OfflineQueueOutcome> {
    enqueue_offline_entry_with_pointer_dir_within(
        protected,
        spool_dir,
        pointer_dir,
        entry,
        shim_deadline_from(Instant::now()),
    )
}

pub fn enqueue_offline_entry_with_pointer_dir_within(
    protected: bool,
    spool_dir: &Path,
    pointer_dir: Option<&Path>,
    entry: OfflineSpoolEntry<'_>,
    deadline: Instant,
) -> std::io::Result<OfflineQueueOutcome> {
    let limits = embedded_limits().map_err(|err| std::io::Error::other(err.to_string()))?;
    let cap_bytes = limits.hook_offline_spool_cap_bytes;
    let max_attempts = limits.hook_offline_write_max_attempts.max(1);
    let lock_timeout = Duration::from_millis(limits.hook_offline_lock_timeout_ms);
    enqueue_with_writer(
        protected,
        spool_dir,
        pointer_dir,
        max_attempts,
        deadline,
        |effective_dir, dropbox_dir, attempt_deadline| {
            write_to_prepared_dir(
                protected,
                effective_dir,
                dropbox_dir,
                cap_bytes,
                lock_timeout,
                attempt_deadline,
                entry,
            )
        },
    )
}

fn enqueue_with_writer<F>(
    protected: bool,
    spool_dir: &Path,
    pointer_dir: Option<&Path>,
    max_attempts: usize,
    deadline: Instant,
    mut writer: F,
) -> std::io::Result<OfflineQueueOutcome>
where
    F: FnMut(&Path, Option<&Path>, Instant) -> std::io::Result<OfflineQueueOutcome>,
{
    let total_attempts = max_attempts.max(1);
    let mut avoid_dirs: Vec<PathBuf> = Vec::new();
    let mut current_prepared: Option<PreparedSpoolDir> = None;

    for attempt in 0..total_attempts {
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "offline spool write deadline exceeded",
            ));
        }
        let has_more_attempts = attempt.saturating_add(1) < total_attempts;
        let can_retry_bucket = protected && has_more_attempts;

        let prepared = match current_prepared.take() {
            Some(existing) => existing,
            None => {
                match prepare_or_fallback_spool_dir(protected, spool_dir, pointer_dir, &avoid_dirs)
                {
                    Ok(prepared) => prepared,
                    Err(err) if can_retry_bucket && err.kind() == std::io::ErrorKind::NotFound => {
                        if Instant::now() >= deadline {
                            return Err(err);
                        }
                        std::thread::yield_now();
                        continue;
                    }
                    Err(err) => return Err(err),
                }
            }
        };

        let dropbox_dir = protected_dropbox_dir_for(protected, &prepared.dir);
        match writer(&prepared.dir, dropbox_dir, deadline) {
            Ok(outcome) => {
                if let (Some(p_dir), Some(bucket_name)) = (
                    pointer_dir,
                    prepared.newly_allocated_fallback_name.as_deref(),
                ) {
                    let _ = write_cached_bucket_name(p_dir, bucket_name);
                }
                return Ok(outcome);
            }
            Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {
                if !has_more_attempts || Instant::now() >= deadline {
                    return Err(err);
                }
                current_prepared = Some(prepared);
                std::thread::yield_now();
            }
            Err(err) if can_retry_bucket && err.kind() == std::io::ErrorKind::NotFound => {
                if Instant::now() >= deadline {
                    return Err(err);
                }
                std::thread::yield_now();
            }
            Err(err) if can_retry_bucket && err.kind() == std::io::ErrorKind::PermissionDenied => {
                if Instant::now() >= deadline {
                    return Err(err);
                }
                push_avoided_dir(&mut avoid_dirs, prepared.dir);
                std::thread::yield_now();
            }
            Err(err) => return Err(err),
        }
    }

    Err(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "offline spool write attempts exhausted",
    ))
}

fn push_avoided_dir(avoid_dirs: &mut Vec<PathBuf>, dir: PathBuf) {
    if !avoid_dirs.iter().any(|p| p == &dir) {
        avoid_dirs.push(dir);
    }
}

fn write_to_prepared_dir(
    protected: bool,
    spool_dir: &Path,
    dropbox_dir: Option<&Path>,
    cap_bytes: u64,
    lock_timeout: Duration,
    deadline: Instant,
    entry: OfflineSpoolEntry<'_>,
) -> std::io::Result<OfflineQueueOutcome> {
    let lock_path = spool_dir.join(HOOK_OFFLINE_SPOOL_LOCK_FILE);
    let lock_file = open_nofollow_file(&lock_path, OpenNofollowAccess::ReadWriteCreate, 0o600)
        .map_err(peer_to_io)?;
    set_offline_spool_file_mode(&lock_file, protected, dropbox_dir).map_err(peer_to_io)?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if !lock_spool_within(&lock_file, lock_timeout.min(remaining))? {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "offline spool file lock timed out",
        ));
    }
    if !grdr_peer_os::hook_spool_fs::verify_open_lock_file_linked(&lock_file, &lock_path)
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
pub(crate) mod tests {
    use super::*;
    use grdr_peer_os::fs_open::create_private_dir_all;
    use grdr_peer_os::hook_spool_fs::ensure_protected_spool_dropbox_dir;
    use grdr_wire::hook_spool::{
        HOOK_OFFLINE_BUCKET_POINTER_FILE, HOOK_OFFLINE_DROPBOX_DIR, parse_protected_bucket_name,
    };

    static FIXTURE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

    struct DropboxTestFixture {
        base: PathBuf,
        dropbox: PathBuf,
        pointer_dir: PathBuf,
        principal: String,
        canonical: PathBuf,
    }

    impl Drop for DropboxTestFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    impl DropboxTestFixture {
        fn new(label: &str) -> Self {
            let seq = FIXTURE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let base = private_test_base().join(format!(
                ".grdr-hook-{label}-unit-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&base);
            let state_dir = base.join("prot-state");
            let dropbox = state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
            let pointer_dir = base.join("user-pointer");
            create_private_dir_all(&state_dir).expect("create state_dir");
            ensure_protected_spool_dropbox_dir(&dropbox).expect("init dropbox");

            let principal = current_spool_principal_key().expect("principal");
            let canonical = dropbox.join(&principal);
            Self {
                base,
                dropbox,
                pointer_dir,
                principal,
                canonical,
            }
        }

        fn squat_canonical(&self) {
            fs::write(&self.canonical, b"squatted").expect("squat canonical");
        }

        fn pointer_path(&self) -> PathBuf {
            self.pointer_dir.join(HOOK_OFFLINE_BUCKET_POINTER_FILE)
        }

        fn dropbox_entries(&self) -> Vec<String> {
            let mut entries: Vec<String> = fs::read_dir(&self.dropbox)
                .expect("read dropbox")
                .filter_map(Result::ok)
                .filter_map(|e| e.file_name().into_string().ok())
                .collect();
            entries.sort();
            entries
        }
    }

    struct AvoidRetryFixture {
        _dropbox: DropboxTestFixture,
        pointer_dir: PathBuf,
        canonical: PathBuf,
        cached_fb: PathBuf,
        cached_name: String,
    }

    fn setup_avoid_retry_fixture(label: &str) -> AvoidRetryFixture {
        use grdr_peer_os::hook_spool_fs::{
            allocate_protected_fallback_bucket_dir, prepare_hook_offline_spool_dir,
        };

        let fixture = DropboxTestFixture::new(label);
        let canon_handle =
            prepare_hook_offline_spool_dir(true, Some(&fixture.dropbox), &fixture.canonical)
                .expect("prep canon");
        drop(canon_handle);
        fs::create_dir_all(fixture.canonical.join(HOOK_OFFLINE_SPOOL_LOCK_FILE))
            .expect("plant unusable dir at canonical lock");

        let (cached_name, cached_fb, cached_handle) =
            allocate_protected_fallback_bucket_dir(&fixture.dropbox, &fixture.principal)
                .expect("allocate cached fallback");
        drop(cached_handle);
        write_cached_bucket_name(&fixture.pointer_dir, &cached_name)
            .expect("cache fallback pointer");

        let pointer_dir = fixture.pointer_dir.clone();
        let canonical = fixture.canonical.clone();
        AvoidRetryFixture {
            _dropbox: fixture,
            pointer_dir,
            canonical,
            cached_fb,
            cached_name,
        }
    }

    fn test_entry<'a>(
        session_id: &'a str,
        reason: &'a str,
        ts_unix_ms: i64,
    ) -> OfflineSpoolEntry<'a> {
        OfflineSpoolEntry {
            agent: "claude-code",
            session_id,
            target: "echo test",
            verdict: "allow",
            reason,
            ts_unix_ms,
        }
    }

    fn test_lock_timeout() -> Duration {
        Duration::from_millis(
            embedded_limits()
                .expect("embedded limits")
                .hook_offline_lock_timeout_ms,
        )
    }

    fn open_exclusive_spool_for_claim_test(path: &Path) -> fs::File {
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            opts.share_mode(0);
        }
        opts.open(path)
            .expect("open spool for exclusive claim test")
    }

    pub(crate) fn private_test_base() -> PathBuf {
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
        let lock_timeout = test_lock_timeout();
        let deadline = shim_deadline_from(Instant::now());
        let mut calls = 0usize;
        let outcome = enqueue_with_writer(
            true,
            &canonical,
            Some(&pointer_dir),
            2,
            deadline,
            |dir, db, dl| {
                calls = calls.saturating_add(1);
                if calls == 1 {
                    let _ = fs::remove_dir_all(dir);
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "simulated daemon reap mid-write",
                    ));
                }
                write_to_prepared_dir(true, dir, db, cap_bytes, lock_timeout, dl, entry)
            },
        )
        .expect("retry write succeeds");
        assert_eq!(calls, 2);
        assert!(outcome.path.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn failed_write_does_not_cache_dead_fallback_pointer() {
        let base =
            private_test_base().join(format!(".grdr-hook-dead-ptr-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let state_dir = base.join("prot-state");
        let dropbox = state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
        let pointer_dir = base.join("user-pointer");
        create_private_dir_all(&state_dir).expect("create state_dir");
        ensure_protected_spool_dropbox_dir(&dropbox).expect("init dropbox");

        let principal = current_spool_principal_key().expect("principal");
        let canonical = dropbox.join(&principal);
        fs::write(&canonical, b"squatted").expect("squat canonical");

        let entry = OfflineSpoolEntry {
            agent: "claude-code",
            session_id: "sess-dead-ptr",
            target: "echo dead-ptr",
            verdict: "allow",
            reason: "reap-race",
            ts_unix_ms: 350,
        };
        let cap_bytes = hook_offline_spool_cap_bytes().expect("cap");
        let lock_timeout = test_lock_timeout();
        let deadline = shim_deadline_from(Instant::now());
        let pointer_path = pointer_dir.join(HOOK_OFFLINE_BUCKET_POINTER_FILE);
        let mut seen_dirs = Vec::new();
        let mut calls = 0usize;
        let outcome = enqueue_with_writer(
            true,
            &canonical,
            Some(&pointer_dir),
            2,
            deadline,
            |dir, db, dl| {
                calls = calls.saturating_add(1);
                seen_dirs.push(dir.to_path_buf());
                assert!(
                    !pointer_path.exists(),
                    "fallback pointer must not be cached before write succeeds (attempt {calls})"
                );
                if calls == 1 {
                    let _ = fs::remove_dir_all(dir);
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "simulated daemon reap before lock",
                    ));
                }
                write_to_prepared_dir(true, dir, db, cap_bytes, lock_timeout, dl, entry)
            },
        )
        .expect("retry on second fallback bucket succeeds");

        assert_eq!(calls, 2);
        assert_eq!(seen_dirs.len(), 2);
        let failed_bucket = &seen_dirs[0];
        let surviving_bucket = outcome.path.parent().expect("surviving bucket parent");
        assert_ne!(failed_bucket.as_path(), canonical.as_path());
        assert_ne!(surviving_bucket, canonical.as_path());
        assert_ne!(surviving_bucket, failed_bucket.as_path());

        let failed_name = failed_bucket
            .file_name()
            .and_then(|n| n.to_str())
            .expect("failed bucket name");
        let surviving_name = surviving_bucket
            .file_name()
            .and_then(|n| n.to_str())
            .expect("surviving bucket name");
        let cached = fs::read_to_string(&pointer_path).expect("read cached pointer");
        assert_eq!(cached.trim(), surviving_name);
        assert_ne!(cached.trim(), failed_name);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn permission_denied_on_canonical_or_cached_fallback_reallocates_bucket() {
        let base = private_test_base().join(format!(".grdr-hook-perm-unit-{}", std::process::id()));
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
            session_id: "sess-perm",
            target: "echo perm",
            verdict: "allow",
            reason: "perm-denied",
            ts_unix_ms: 400,
        };

        // Case 1: canonical bucket exists and is user-owned, but its lock file is inaccessible.
        fs::create_dir_all(canonical.join(HOOK_OFFLINE_SPOOL_LOCK_FILE))
            .expect("plant inaccessible dir at canonical lock");
        let from_canon =
            enqueue_offline_entry_with_pointer_dir(true, &canonical, Some(&pointer_dir), entry)
                .expect("canonical lock failure must fall back");
        let first_fb = from_canon.path.parent().expect("first fallback dir");
        assert_ne!(first_fb, canonical.as_path());
        assert!(from_canon.path.exists());
        let first_name = first_fb
            .file_name()
            .and_then(|n| n.to_str())
            .expect("first fb name")
            .to_owned();
        assert_eq!(
            fs::read_to_string(pointer_dir.join(HOOK_OFFLINE_BUCKET_POINTER_FILE))
                .expect("read cached pointer")
                .trim(),
            first_name
        );

        // Case 2: cached fallback bucket also develops an inaccessible lock file -> reallocates.
        fs::remove_file(first_fb.join(HOOK_OFFLINE_SPOOL_LOCK_FILE)).expect("remove fb lock");
        fs::create_dir_all(first_fb.join(HOOK_OFFLINE_SPOOL_LOCK_FILE))
            .expect("plant inaccessible dir at cached fallback lock");
        let reallocated = enqueue_offline_entry_with_pointer_dir(
            true,
            &canonical,
            Some(&pointer_dir),
            OfflineSpoolEntry {
                ts_unix_ms: 401,
                ..entry
            },
        )
        .expect("cached fallback lock failure must reallocate");
        let second_fb = reallocated.path.parent().expect("second fallback dir");
        assert_ne!(second_fb, canonical.as_path());
        assert_ne!(second_fb, first_fb);
        assert!(reallocated.path.exists());
        let second_name = second_fb
            .file_name()
            .and_then(|n| n.to_str())
            .expect("second fb name")
            .to_owned();
        assert_eq!(
            fs::read_to_string(pointer_dir.join(HOOK_OFFLINE_BUCKET_POINTER_FILE))
                .expect("read updated cached pointer")
                .trim(),
            second_name
        );

        let cap_bytes = hook_offline_spool_cap_bytes().expect("cap");
        let lock_timeout = test_lock_timeout();
        let deadline = shim_deadline_from(Instant::now());
        let mut calls = 0usize;
        let retried = enqueue_with_writer(
            true,
            &canonical,
            Some(&pointer_dir),
            2,
            deadline,
            |dir, db, dl| {
                calls = calls.saturating_add(1);
                if calls == 1 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "simulated daemon lock EACCES on Unix or Windows",
                    ));
                }
                write_to_prepared_dir(true, dir, db, cap_bytes, lock_timeout, dl, entry)
            },
        )
        .expect("PermissionDenied retries across Unix and Windows");
        assert_eq!(calls, 2);
        assert!(retried.path.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn concurrent_claim_reap_and_protected_writes_drop_zero_entries() {
        use grdr_peer_os::hook_spool_fs::claim_spool_dir_entries_for_bucket;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let base =
            private_test_base().join(format!(".grdr-hook-contend-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let state_dir = base.join("prot-state");
        let dropbox = state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
        let pointer_dir = base.join("user-pointer");
        create_private_dir_all(&state_dir).expect("create state_dir");
        ensure_protected_spool_dropbox_dir(&dropbox).expect("init dropbox");

        let principal = current_spool_principal_key().expect("principal");
        let canonical = dropbox.join(&principal);
        fs::write(&canonical, b"squatted").expect("squat canonical");

        let stop = Arc::new(AtomicBool::new(false));
        let stop_claimer = Arc::clone(&stop);
        let dropbox_claimer = dropbox.clone();
        let state_claimer = state_dir.clone();

        let claimer = std::thread::spawn(move || {
            let mut claimed_lines = Vec::new();
            let mut batch_idx = 0usize;
            while !stop_claimer.load(Ordering::Relaxed) {
                let Ok(entries) = fs::read_dir(&dropbox_claimer) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !path.is_dir() {
                        continue;
                    }
                    let name = entry.file_name();
                    let Some(name_str) = name.to_str() else {
                        continue;
                    };
                    let Some(parsed) = parse_protected_bucket_name(name_str) else {
                        continue;
                    };
                    let p_spool = format!("pending-{batch_idx}.jsonl");
                    let p_drops = format!("pending-{batch_idx}.count");
                    if let Ok(true) = claim_spool_dir_entries_for_bucket(
                        &path,
                        &state_claimer,
                        Duration::ZERO,
                        &p_spool,
                        &p_drops,
                        true,
                        parsed.is_fallback,
                    ) {
                        batch_idx = batch_idx.saturating_add(1);
                        let claimed_path = state_claimer.join(&p_spool);
                        if let Ok(text) = fs::read_to_string(&claimed_path) {
                            for line in text.lines() {
                                claimed_lines.push(line.to_owned());
                            }
                        }
                        let _ = fs::remove_file(&claimed_path);
                        let _ = fs::remove_file(state_claimer.join(&p_drops));
                    }
                }
                std::thread::yield_now();
            }
            claimed_lines
        });

        let total_writes = 24i64;
        for idx in 0..total_writes {
            let outcome = enqueue_offline_entry_with_pointer_dir(
                true,
                &canonical,
                Some(&pointer_dir),
                OfflineSpoolEntry {
                    agent: "claude-code",
                    session_id: &format!("sess-contend-{idx}"),
                    target: "echo contend",
                    verdict: "allow",
                    reason: "contend",
                    ts_unix_ms: 10_000 + idx,
                },
            );
            assert!(
                outcome.is_ok(),
                "protected write {idx} dropped under claim/reap contention: {outcome:?}"
            );
        }

        stop.store(true, Ordering::Relaxed);
        let mut observed_lines = claimer.join().expect("claimer thread");
        if let Ok(entries) = fs::read_dir(&dropbox) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir()
                    && let Ok(text) = fs::read_to_string(path.join(HOOK_OFFLINE_SPOOL_FILE))
                {
                    for line in text.lines() {
                        observed_lines.push(line.to_owned());
                    }
                }
            }
        }
        assert_eq!(
            i64::try_from(observed_lines.len()).unwrap_or(-1),
            total_writes,
            "every written record must be accounted for across claimed batches and remaining spools"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn permission_denied_across_canonical_and_cached_fallback_allocates_new_bucket() {
        let fixture = setup_avoid_retry_fixture("avoid-multi");
        let entry = OfflineSpoolEntry {
            agent: "claude-code",
            session_id: "sess-avoid-multi",
            target: "echo avoid-multi",
            verdict: "allow",
            reason: "avoid-multi",
            ts_unix_ms: 500,
        };
        let cap_bytes = hook_offline_spool_cap_bytes().expect("cap");
        let lock_timeout = test_lock_timeout();
        let deadline = shim_deadline_from(Instant::now());
        let mut seen_dirs = Vec::new();
        let outcome = enqueue_with_writer(
            true,
            &fixture.canonical,
            Some(&fixture.pointer_dir),
            4,
            deadline,
            |dir, db, dl| {
                seen_dirs.push(dir.to_path_buf());
                if dir == fixture.cached_fb.as_path() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "simulated cached fallback permission denied",
                    ));
                }
                write_to_prepared_dir(true, dir, db, cap_bytes, lock_timeout, dl, entry)
            },
        )
        .expect("fresh fallback write succeeds without oscillating");

        assert_eq!(seen_dirs.len(), 3, "seen dirs: {seen_dirs:?}");
        assert_eq!(seen_dirs[0], fixture.canonical);
        assert_eq!(seen_dirs[1], fixture.cached_fb);
        let fresh_fb = &seen_dirs[2];
        assert_ne!(fresh_fb.as_path(), fixture.canonical.as_path());
        assert_ne!(fresh_fb.as_path(), fixture.cached_fb.as_path());
        assert_eq!(outcome.path.parent(), Some(fresh_fb.as_path()));
        assert!(outcome.path.exists());

        let fresh_name = fresh_fb
            .file_name()
            .and_then(|n| n.to_str())
            .expect("fresh fallback name");
        let cached_pointer =
            fs::read_to_string(fixture.pointer_dir.join(HOOK_OFFLINE_BUCKET_POINTER_FILE))
                .expect("read updated pointer");
        assert_eq!(cached_pointer.trim(), fresh_name);
        assert_ne!(cached_pointer.trim(), fixture.cached_name);
    }

    #[test]
    fn not_found_after_permission_denied_keeps_avoided_buckets() {
        let fixture = setup_avoid_retry_fixture("reap-keep-avoid");
        let entry = OfflineSpoolEntry {
            agent: "claude-code",
            session_id: "sess-reap-keep",
            target: "echo reap-keep",
            verdict: "allow",
            reason: "reap-keep",
            ts_unix_ms: 600,
        };
        let cap_bytes = hook_offline_spool_cap_bytes().expect("cap");
        let lock_timeout = test_lock_timeout();
        let deadline = shim_deadline_from(Instant::now());
        let mut seen_dirs = Vec::new();
        let mut reaped_once = false;
        let outcome = enqueue_with_writer(
            true,
            &fixture.canonical,
            Some(&fixture.pointer_dir),
            4,
            deadline,
            |dir, db, dl| {
                seen_dirs.push(dir.to_path_buf());
                if dir == fixture.cached_fb.as_path() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "simulated cached fallback permission denied",
                    ));
                }
                if dir != fixture.canonical.as_path() && !reaped_once {
                    reaped_once = true;
                    let _ = fs::remove_dir_all(dir);
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "simulated daemon reap mid-write",
                    ));
                }
                write_to_prepared_dir(true, dir, db, cap_bytes, lock_timeout, dl, entry)
            },
        )
        .expect("second fresh fallback succeeds without revisiting avoided buckets");

        assert_eq!(seen_dirs.len(), 4, "seen dirs: {seen_dirs:?}");
        assert_eq!(seen_dirs[0], fixture.canonical);
        assert_eq!(seen_dirs[1], fixture.cached_fb);
        let reaped_fb = &seen_dirs[2];
        let surviving_fb = &seen_dirs[3];
        assert_ne!(reaped_fb.as_path(), fixture.canonical.as_path());
        assert_ne!(reaped_fb.as_path(), fixture.cached_fb.as_path());
        assert_ne!(surviving_fb.as_path(), fixture.canonical.as_path());
        assert_ne!(surviving_fb.as_path(), fixture.cached_fb.as_path());
        assert_ne!(surviving_fb.as_path(), reaped_fb.as_path());
        assert_eq!(outcome.path.parent(), Some(surviving_fb.as_path()));
        assert!(outcome.path.exists());

        let surviving_name = surviving_fb
            .file_name()
            .and_then(|n| n.to_str())
            .expect("surviving fallback name");
        let cached_pointer =
            fs::read_to_string(fixture.pointer_dir.join(HOOK_OFFLINE_BUCKET_POINTER_FILE))
                .expect("read surviving pointer");
        assert_eq!(cached_pointer.trim(), surviving_name);
        assert_ne!(cached_pointer.trim(), fixture.cached_name);
    }

    #[test]
    fn timed_out_lock_retries_and_reuses_bucket_without_fallback_leak() {
        let fixture = DropboxTestFixture::new("timeout-retry");
        let entry = test_entry("sess-timeout-retry", "lock-timeout", 700);
        let cap_bytes = hook_offline_spool_cap_bytes().expect("cap");
        let lock_timeout = test_lock_timeout();
        let deadline = shim_deadline_from(Instant::now());
        let mut seen_dirs = Vec::new();
        let mut calls = 0usize;
        let outcome = enqueue_with_writer(
            true,
            &fixture.canonical,
            Some(&fixture.pointer_dir),
            3,
            deadline,
            |dir, db, dl| {
                calls = calls.saturating_add(1);
                seen_dirs.push(dir.to_path_buf());
                if calls == 1 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "simulated transient lock timeout",
                    ));
                }
                write_to_prepared_dir(true, dir, db, cap_bytes, lock_timeout, dl, entry)
            },
        )
        .expect("timed out lock write retries and succeeds");

        assert_eq!(calls, 2);
        assert_eq!(
            seen_dirs,
            vec![fixture.canonical.clone(), fixture.canonical.clone()]
        );
        assert_eq!(outcome.path.parent(), Some(fixture.canonical.as_path()));
        assert!(outcome.path.exists());
        let spool_text = fs::read_to_string(&outcome.path).expect("read persisted spool entry");
        assert_eq!(spool_text.lines().count(), 1);
        assert!(spool_text.contains("\"reason\":\"lock-timeout\""));
        assert_eq!(
            fixture.dropbox_entries(),
            vec![fixture.principal.clone()],
            "lock timeout must reuse healthy bucket without allocating fallback dirs"
        );
        assert!(
            !fixture.pointer_path().exists(),
            "canonical reuse must not write a fallback bucket pointer"
        );
    }

    #[test]
    fn exhausted_timed_out_lock_returns_timed_out_error() {
        let fixture = DropboxTestFixture::new("timeout-exhaust");
        let deadline = shim_deadline_from(Instant::now());
        let mut seen_dirs = Vec::new();
        let mut calls = 0usize;
        let err = enqueue_with_writer(
            true,
            &fixture.canonical,
            Some(&fixture.pointer_dir),
            3,
            deadline,
            |dir, _db, _dl| {
                calls = calls.saturating_add(1);
                seen_dirs.push(dir.to_path_buf());
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "simulated persistent lock timeout",
                ))
            },
        )
        .expect_err("exhausted timed out lock must return an error");

        assert_eq!(calls, 3);
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(
            seen_dirs,
            vec![
                fixture.canonical.clone(),
                fixture.canonical.clone(),
                fixture.canonical.clone()
            ]
        );
        assert_eq!(fixture.dropbox_entries(), vec![fixture.principal.clone()]);
    }

    #[test]
    fn squatted_canonical_without_pointer_reuses_allocated_fallback_on_timed_out() {
        let fixture = DropboxTestFixture::new("timeout-squat-reuse");
        fixture.squat_canonical();

        let entry = test_entry("sess-squat-timeout", "squat-lock-timeout", 710);
        let cap_bytes = hook_offline_spool_cap_bytes().expect("cap");
        let lock_timeout = test_lock_timeout();
        let deadline = shim_deadline_from(Instant::now());
        let mut seen_dirs = Vec::new();
        let mut calls = 0usize;
        let outcome = enqueue_with_writer(
            true,
            &fixture.canonical,
            Some(&fixture.pointer_dir),
            3,
            deadline,
            |dir, db, dl| {
                calls = calls.saturating_add(1);
                seen_dirs.push(dir.to_path_buf());
                assert!(
                    !fixture.pointer_path().exists(),
                    "pointer must not be cached before write succeeds (attempt {calls})"
                );
                if calls == 1 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "simulated transient lock timeout on newly allocated fallback",
                    ));
                }
                write_to_prepared_dir(true, dir, db, cap_bytes, lock_timeout, dl, entry)
            },
        )
        .expect("squatted canonical retry reuses same allocated fallback and succeeds");

        assert_eq!(calls, 2);
        assert_eq!(seen_dirs.len(), 2);
        assert_eq!(
            seen_dirs[0], seen_dirs[1],
            "TimedOut must reuse the already-prepared fallback dir without reallocating"
        );
        let fallback_dir = &seen_dirs[0];
        assert_ne!(fallback_dir.as_path(), fixture.canonical.as_path());
        assert_eq!(outcome.path.parent(), Some(fallback_dir.as_path()));
        let fb_name = fallback_dir
            .file_name()
            .and_then(|n| n.to_str())
            .expect("fallback dir name");
        let parsed = parse_protected_bucket_name(fb_name).expect("valid fallback name");
        assert!(parsed.is_fallback);
        assert_eq!(parsed.principal_key, fixture.principal);

        let mut expected_entries = vec![fixture.principal.clone(), fb_name.to_owned()];
        expected_entries.sort();
        assert_eq!(
            fixture.dropbox_entries(),
            expected_entries,
            "zero extra fallback directories may be leaked across TimedOut retries"
        );
        let cached = fs::read_to_string(fixture.pointer_path()).expect("cached pointer written");
        assert_eq!(cached.trim(), fb_name);

        let exhaust_fixture = DropboxTestFixture::new("timeout-squat-exhaust");
        exhaust_fixture.squat_canonical();
        let mut exhaust_dirs = Vec::new();
        let mut exhaust_calls = 0usize;
        let err = enqueue_with_writer(
            true,
            &exhaust_fixture.canonical,
            Some(&exhaust_fixture.pointer_dir),
            3,
            shim_deadline_from(Instant::now()),
            |dir, _db, _dl| {
                exhaust_calls = exhaust_calls.saturating_add(1);
                exhaust_dirs.push(dir.to_path_buf());
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "simulated persistent lock timeout",
                ))
            },
        )
        .expect_err("all attempts TimedOut returns error");
        assert_eq!(exhaust_calls, 3);
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(exhaust_dirs[0], exhaust_dirs[1]);
        assert_eq!(exhaust_dirs[1], exhaust_dirs[2]);
        assert_eq!(exhaust_fixture.dropbox_entries().len(), 2);
        assert!(!exhaust_fixture.pointer_path().exists());
    }

    #[test]
    fn cached_fallback_survives_exclusive_claim_lock_contention_without_reallocation() {
        use std::sync::mpsc;

        let fixture = DropboxTestFixture::new("cached-excl-claim");
        fixture.squat_canonical();

        let first = enqueue_offline_entry_with_pointer_dir_within(
            true,
            &fixture.canonical,
            Some(&fixture.pointer_dir),
            test_entry("sess-excl-1", "seed", 800),
            shim_deadline_from(Instant::now()),
        )
        .expect("seed cached fallback");
        let cached_fb = first
            .path
            .parent()
            .expect("cached fallback parent")
            .to_path_buf();
        let cached_name = cached_fb
            .file_name()
            .and_then(|n| n.to_str())
            .expect("cached fb name")
            .to_owned();
        let mut expected_entries = vec![fixture.principal.clone(), cached_name.clone()];
        expected_entries.sort();
        assert_eq!(fixture.dropbox_entries(), expected_entries);

        // Deterministic barrier check: prepare_or_fallback_spool_dir must keep the cached fallback
        // even while the spool file is held with exclusive sharing and the lock file is held.
        let lock_file = open_nofollow_file(
            &cached_fb.join(HOOK_OFFLINE_SPOOL_LOCK_FILE),
            OpenNofollowAccess::ReadWriteCreate,
            0o600,
        )
        .expect("open lock");
        assert!(lock_spool_within(&lock_file, Duration::from_secs(1)).expect("acquire lock"));
        let spool_file = open_exclusive_spool_for_claim_test(&first.path);

        let prepared = prepare_or_fallback_spool_dir(
            true,
            &fixture.canonical,
            Some(&fixture.pointer_dir),
            &[],
        )
        .expect("prepare while spool held exclusively");
        assert_eq!(prepared.dir, cached_fb);
        assert!(prepared.newly_allocated_fallback_name.is_none());
        assert_eq!(fixture.dropbox_entries(), expected_entries);
        drop(spool_file);
        drop(lock_file);

        // End-to-end timed contention: hold lock and exclusive spool file past one 50ms timeout,
        // then release and confirm the hook retries and appends to the same cached bucket.
        let (ready_tx, ready_rx) = mpsc::channel();
        let bg_lock_path = cached_fb.join(HOOK_OFFLINE_SPOOL_LOCK_FILE);
        let bg_spool_path = first.path.clone();
        let holder = std::thread::spawn(move || {
            let lock =
                open_nofollow_file(&bg_lock_path, OpenNofollowAccess::ReadWriteCreate, 0o600)
                    .expect("bg open lock");
            assert!(lock_spool_within(&lock, Duration::from_secs(2)).expect("bg acquire lock"));
            let spool = open_exclusive_spool_for_claim_test(&bg_spool_path);
            ready_tx.send(()).expect("signal ready");
            std::thread::sleep(Duration::from_millis(90));
            drop(spool);
            drop(lock);
        });

        ready_rx.recv().expect("holder locked");
        let second = enqueue_offline_entry_with_pointer_dir_within(
            true,
            &fixture.canonical,
            Some(&fixture.pointer_dir),
            test_entry("sess-excl-2", "under-exclusive-claim", 801),
            shim_deadline_from(Instant::now()),
        )
        .expect("write succeeds after claim finishes");
        holder.join().expect("holder thread");

        assert_eq!(second.path, first.path);
        assert_eq!(fixture.dropbox_entries(), expected_entries);
        let body = fs::read_to_string(&second.path).expect("read spool");
        assert_eq!(body.lines().count(), 2);
        assert_eq!(
            fs::read_to_string(fixture.pointer_path())
                .expect("pointer")
                .trim(),
            cached_name
        );
    }

    #[test]
    fn real_lock_contention_retries_and_persists_without_fallback_leak() {
        use grdr_peer_os::hook_spool_fs::prepare_hook_offline_spool_dir;
        use std::sync::mpsc;

        let fixture = DropboxTestFixture::new("real-lock-contend");
        let _dir_handle =
            prepare_hook_offline_spool_dir(true, Some(&fixture.dropbox), &fixture.canonical)
                .expect("prep canonical");
        let lock_path = fixture.canonical.join(HOOK_OFFLINE_SPOOL_LOCK_FILE);
        let cap_bytes = hook_offline_spool_cap_bytes().expect("cap");
        let entry = test_entry("sess-real-lock", "real-lock-contention", 900);

        let (ready_tx, ready_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let bg_lock = lock_path.clone();
        let barrier_holder = std::thread::spawn(move || {
            let file = open_nofollow_file(&bg_lock, OpenNofollowAccess::ReadWriteCreate, 0o600)
                .expect("open lock");
            assert!(lock_spool_within(&file, Duration::from_secs(2)).expect("acquire lock"));
            ready_tx.send(()).expect("signal locked");
            let _ = release_rx.recv();
        });

        ready_rx.recv().expect("wait for held lock");
        let busy_err = write_to_prepared_dir(
            true,
            &fixture.canonical,
            Some(&fixture.dropbox),
            cap_bytes,
            Duration::from_millis(20),
            Instant::now() + Duration::from_millis(20),
            entry,
        )
        .expect_err("held real lock file must return TimedOut");
        assert_eq!(busy_err.kind(), std::io::ErrorKind::TimedOut);
        release_tx.send(()).expect("release lock");
        barrier_holder.join().expect("barrier holder");

        let (timed_ready_tx, timed_ready_rx) = mpsc::channel();
        let timed_bg_lock = lock_path;
        let timed_holder = std::thread::spawn(move || {
            let file =
                open_nofollow_file(&timed_bg_lock, OpenNofollowAccess::ReadWriteCreate, 0o600)
                    .expect("open timed lock");
            assert!(lock_spool_within(&file, Duration::from_secs(2)).expect("acquire timed lock"));
            timed_ready_tx.send(()).expect("signal timed lock");
            std::thread::sleep(Duration::from_millis(90));
        });

        timed_ready_rx.recv().expect("wait for timed lock");
        let outcome = enqueue_offline_entry_with_pointer_dir_within(
            true,
            &fixture.canonical,
            Some(&fixture.pointer_dir),
            entry,
            shim_deadline_from(Instant::now()),
        )
        .expect("real lock contention retries and writes");
        timed_holder.join().expect("timed holder");

        assert_eq!(outcome.path.parent(), Some(fixture.canonical.as_path()));
        assert_eq!(fixture.dropbox_entries(), vec![fixture.principal.clone()]);
        assert!(!fixture.pointer_path().exists());
    }

    #[test]
    fn expired_and_tight_deadlines_bound_lock_wait_and_stop_retrying() {
        use grdr_peer_os::hook_spool_fs::prepare_hook_offline_spool_dir;
        use std::sync::mpsc;

        // Case 1: already-expired deadline fails fast without touching disk or allocating fallbacks.
        let expired_fixture = DropboxTestFixture::new("deadline-expired");
        expired_fixture.squat_canonical();
        let expired_start = Instant::now();
        let expired_at = expired_start
            .checked_sub(Duration::from_millis(10))
            .unwrap_or(expired_start);
        let expired_err = enqueue_offline_entry_with_pointer_dir_within(
            true,
            &expired_fixture.canonical,
            Some(&expired_fixture.pointer_dir),
            test_entry("sess-expired", "expired-budget", 950),
            expired_at,
        )
        .expect_err("expired deadline must return TimedOut");
        assert_eq!(expired_err.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            expired_start.elapsed() < Duration::from_millis(50),
            "expired deadline waited {:?}",
            expired_start.elapsed()
        );
        assert_eq!(
            expired_fixture.dropbox_entries(),
            vec![expired_fixture.principal.clone()]
        );

        // Case 2: tight deadline under a permanently held real lock caps lock wait and stops retrying.
        let tight_fixture = DropboxTestFixture::new("deadline-tight");
        let _dir_handle = prepare_hook_offline_spool_dir(
            true,
            Some(&tight_fixture.dropbox),
            &tight_fixture.canonical,
        )
        .expect("prep canonical");
        let lock_path = tight_fixture.canonical.join(HOOK_OFFLINE_SPOOL_LOCK_FILE);
        let (ready_tx, ready_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let holder = std::thread::spawn(move || {
            let file = open_nofollow_file(&lock_path, OpenNofollowAccess::ReadWriteCreate, 0o600)
                .expect("open lock");
            assert!(lock_spool_within(&file, Duration::from_secs(2)).expect("acquire lock"));
            ready_tx.send(()).expect("signal lock held");
            let _ = release_rx.recv();
        });

        ready_rx.recv().expect("lock held");
        let started = Instant::now();
        let tight_deadline = started + Duration::from_millis(25);
        let tight_err = enqueue_offline_entry_with_pointer_dir_within(
            true,
            &tight_fixture.canonical,
            Some(&tight_fixture.pointer_dir),
            test_entry("sess-tight", "tight-budget", 951),
            tight_deadline,
        )
        .expect_err("tight deadline under held lock must fail with TimedOut");
        let elapsed = started.elapsed();
        let _ = release_tx.send(());
        holder.join().expect("holder");

        assert_eq!(tight_err.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            elapsed < Duration::from_millis(150),
            "tight 25ms deadline took {elapsed:?}, exceeding bounded lock budget"
        );
        assert_eq!(
            tight_fixture.dropbox_entries(),
            vec![tight_fixture.principal.clone()]
        );

        // Case 3: enqueue_with_writer stops retrying TimedOut once deadline passes, ignoring extra attempts.
        let mut calls = 0usize;
        let writer_err = enqueue_with_writer(
            true,
            &tight_fixture.canonical,
            Some(&tight_fixture.pointer_dir),
            8,
            Instant::now() + Duration::from_millis(20),
            |_dir, _db, _dl| {
                calls = calls.saturating_add(1);
                std::thread::sleep(Duration::from_millis(30));
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "simulated slow lock timeout",
                ))
            },
        )
        .expect_err("budget spent after first TimedOut must not retry");
        assert_eq!(writer_err.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(calls, 1);
    }
}
