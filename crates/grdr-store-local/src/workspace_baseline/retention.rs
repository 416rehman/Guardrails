// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Snapshot store retention (docs/design/16 section 9): enforces per-device byte cap, session
//! count cap, finished-session retention window, and orphaned `.staging-wb_<hex>` cleanup. Active
//! recording and unreadable/corrupt snapshots are never evicted.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use super::blobs::io_error;
use super::error::BaselineError;
use super::fs_safety::{STAGING_LOCK_FILE, is_staging_dir_locked};
use super::records::{Lifecycle, PruneReport};
use super::scan::MAX_SCAN_DEPTH;
use super::session_index::{MAX_SNAPSHOT_DIRS_SCAN, SessionIndex};
use super::store::{STAGING_PREFIX, WorkspaceBaselineStore, is_valid_snapshot_id};
use crate::fs_hardening::{is_symlink_or_reparse, sync_parent_dir};

const MS_PER_SEC: u64 = 1_000;
const MS_PER_HOUR: u64 = 3_600_000;
const ENTRY_SCAN_MULTIPLIER: u64 = 4;
const MIN_ENTRY_BUDGET: u64 = 1_024;
const MAX_STORE_ENTRIES_SCAN: usize = MAX_SNAPSHOT_DIRS_SCAN.saturating_mul(4);

struct FinishedEntry {
    dir_name: String,
    session_id: String,
    dir: PathBuf,
    finished_at_ms: i64,
    created_at_ms: i64,
    bytes: u64,
}

impl WorkspaceBaselineStore {
    /// Applies retention caps and removes stale orphaned `.staging-wb_<hex>` directories using
    /// `now_ms`. Recording and corrupt snapshots are never evicted.
    pub fn prune(&self, now_ms: i64) -> Result<PruneReport, BaselineError> {
        let mut guard = self.lock_store()?;
        self.prune_locked(&mut guard.index, now_ms)
    }

    pub(super) fn prune_locked(
        &self,
        index: &mut SessionIndex,
        now_ms: i64,
    ) -> Result<PruneReport, BaselineError> {
        let mut report = PruneReport::default();
        let staging_max_age_ms = self
            .limits
            .staging_max_age_secs
            .checked_mul(MS_PER_SEC)
            .and_then(|ms| i64::try_from(ms).ok());
        let retention_ms = self
            .limits
            .finished_retention_hours
            .checked_mul(MS_PER_HOUR)
            .and_then(|ms| i64::try_from(ms).ok());
        let max_entries = u64::from(self.limits.files_max)
            .saturating_mul(ENTRY_SCAN_MULTIPLIER)
            .max(MIN_ENTRY_BUDGET);

        let mut remaining_entries = max_entries;
        let mut store_entries_scanned: usize = 0;
        let mut active_count: usize = 0;
        let mut total_bytes: u64 = 0;
        let mut finished: Vec<FinishedEntry> = Vec::new();

        let entries = fs::read_dir(&self.dir).map_err(|err| io_error("list", &self.dir, &err))?;
        for entry in entries {
            store_entries_scanned = store_entries_scanned.saturating_add(1);
            if store_entries_scanned > MAX_STORE_ENTRIES_SCAN {
                report.skipped_errors = report.skipped_errors.saturating_add(1);
                break;
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(_) => {
                    report.skipped_errors = report.skipped_errors.saturating_add(1);
                    continue;
                }
            };
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let path = entry.path();
            if is_staging_dir_name(&name) {
                let removed = match staging_max_age_ms {
                    Some(max_age_ms) => self.try_remove_stale_staging(&path, now_ms, max_age_ms),
                    None => Ok(false),
                };
                match removed {
                    Ok(true) => {
                        report.removed_staging = report.removed_staging.saturating_add(1);
                    }
                    Ok(false) => {
                        let (bytes, had_err) = dir_size_nofollow(&path, &mut remaining_entries);
                        total_bytes = total_bytes.saturating_add(bytes);
                        if had_err {
                            report.skipped_errors = report.skipped_errors.saturating_add(1);
                        }
                    }
                    Err(_) => {
                        report.skipped_errors = report.skipped_errors.saturating_add(1);
                        let (bytes, _) = dir_size_nofollow(&path, &mut remaining_entries);
                        total_bytes = total_bytes.saturating_add(bytes);
                    }
                }
                continue;
            }
            if !name.starts_with("wb_") {
                continue;
            }
            let dir = match self.snapshot_dir(&name) {
                Ok(dir) => dir,
                Err(_) => continue,
            };
            let (bytes, had_err) = dir_size_nofollow(&dir, &mut remaining_entries);
            total_bytes = total_bytes.saturating_add(bytes);
            if had_err {
                report.skipped_errors = report.skipped_errors.saturating_add(1);
            }
            let Ok(lifecycle) = self.read_lifecycle(&dir) else {
                continue;
            };
            let Ok(header) = self.read_header(&dir) else {
                continue;
            };
            match lifecycle {
                Lifecycle::Recording => {
                    active_count = active_count.saturating_add(1);
                }
                Lifecycle::Frozen { frozen_at_ms, .. }
                | Lifecycle::PartiallyRestored { frozen_at_ms, .. }
                | Lifecycle::Restored { frozen_at_ms, .. } => {
                    finished.push(FinishedEntry {
                        dir_name: name,
                        session_id: header.session_id,
                        dir,
                        finished_at_ms: frozen_at_ms,
                        created_at_ms: header.created_at_ms,
                        bytes,
                    });
                }
            }
        }

        // Oldest finished snapshot first; tie-break by creation time and validated dir name.
        finished.sort_by(|a, b| {
            a.finished_at_ms
                .cmp(&b.finished_at_ms)
                .then_with(|| a.created_at_ms.cmp(&b.created_at_ms))
                .then_with(|| a.dir_name.cmp(&b.dir_name))
        });

        let max_sessions = usize::try_from(self.limits.max_sessions).unwrap_or(usize::MAX);
        let mut kept: Vec<FinishedEntry> = Vec::with_capacity(finished.len());
        for item in finished {
            let expired = retention_ms.is_some_and(|ttl| {
                i128::from(now_ms).saturating_sub(i128::from(item.finished_at_ms))
                    >= i128::from(ttl)
            });
            if expired {
                evict_entry(index, &item, &mut total_bytes, &mut report);
            } else {
                kept.push(item);
            }
        }

        let mut remaining_start: usize = 0;
        while remaining_start < kept.len() {
            let live_total =
                active_count.saturating_add(kept.len().saturating_sub(remaining_start));
            let over_sessions = live_total > max_sessions;
            let over_bytes = total_bytes > self.limits.device_max_bytes;
            if !over_sessions && !over_bytes {
                break;
            }
            if let Some(item) = kept.get(remaining_start) {
                evict_entry(index, item, &mut total_bytes, &mut report);
            }
            remaining_start = remaining_start.saturating_add(1);
        }
        Ok(report)
    }

    fn try_remove_stale_staging(
        &self,
        path: &Path,
        now_ms: i64,
        max_age_ms: i64,
    ) -> Result<bool, BaselineError> {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(io_error("inspect", path, &err)),
        };
        if is_symlink_or_reparse(&meta) || !meta.is_dir() {
            return Ok(false);
        }
        let Ok(modified) = meta.modified() else {
            return Ok(false);
        };
        let Ok(duration) = modified.duration_since(UNIX_EPOCH) else {
            return Ok(false);
        };
        let modified_ms = i64::try_from(duration.as_millis()).unwrap_or(i64::MAX);
        if i128::from(now_ms).saturating_sub(i128::from(modified_ms)) < i128::from(max_age_ms) {
            return Ok(false);
        }
        if is_staging_dir_locked(path)? {
            return Ok(false);
        }
        fs::remove_dir_all(path).map_err(|err| io_error("remove staging", path, &err))?;
        sync_parent_dir(path).map_err(BaselineError::Io)?;
        Ok(true)
    }
}

fn is_staging_dir_name(name: &str) -> bool {
    name.strip_prefix(STAGING_PREFIX)
        .is_some_and(is_valid_snapshot_id)
}

fn evict_entry(
    index: &mut SessionIndex,
    item: &FinishedEntry,
    total_bytes: &mut u64,
    report: &mut PruneReport,
) {
    match fs::symlink_metadata(&item.dir) {
        Ok(meta) if !is_symlink_or_reparse(&meta) && meta.is_dir() => {}
        Ok(_) => {
            report.skipped_errors = report.skipped_errors.saturating_add(1);
            return;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return,
        Err(_) => {
            report.skipped_errors = report.skipped_errors.saturating_add(1);
            return;
        }
    }
    if fs::remove_dir_all(&item.dir).is_err() {
        report.skipped_errors = report.skipped_errors.saturating_add(1);
        return;
    }
    if index.recording_id(&item.session_id) == Some(item.dir_name.as_str()) {
        index.remove(&item.session_id);
    }
    *total_bytes = total_bytes.saturating_sub(item.bytes);
    report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(item.bytes);
    report.evicted_snapshots.push(item.dir_name.clone());
    if sync_parent_dir(&item.dir).is_err() {
        report.skipped_errors = report.skipped_errors.saturating_add(1);
    }
}

/// Sums regular file sizes under `root`, skipping symlinks and reparse points, bounded by
/// `MAX_SCAN_DEPTH` and the shared `remaining_entries` budget. Returns `(total_bytes, had_error)`.
pub(super) fn dir_size_nofollow(root: &Path, remaining_entries: &mut u64) -> (u64, bool) {
    let mut total: u64 = 0;
    let mut had_error = false;
    let mut pending = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = pending.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                had_error = true;
                continue;
            }
        };
        for entry in entries {
            if *remaining_entries == 0 {
                return (total, true);
            }
            *remaining_entries = remaining_entries.saturating_sub(1);
            let Ok(entry) = entry else {
                had_error = true;
                continue;
            };
            if entry.file_name() == STAGING_LOCK_FILE {
                continue;
            }
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => {
                    had_error = true;
                    continue;
                }
            };
            if is_symlink_or_reparse(&meta) {
                continue;
            }
            if meta.is_dir() {
                let next_depth = depth.saturating_add(1);
                if next_depth <= MAX_SCAN_DEPTH {
                    pending.push((path, next_depth));
                } else {
                    had_error = true;
                }
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    (total, had_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_dir_name_requires_exact_snapshot_id() {
        assert!(is_staging_dir_name(
            ".staging-wb_0123456789abcdef0123456789abcdef"
        ));
        assert!(!is_staging_dir_name(".staging-other"));
        assert!(!is_staging_dir_name(".staging-wb_UPPER"));
        assert!(!is_staging_dir_name(
            ".staging-wb_0123456789abcdef0123456789abcde"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn dir_size_nofollow_skips_symlinks() {
        let base = std::env::temp_dir().join(format!("grdr-wb-size-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("root");
        let outside = base.join("outside.bin");
        assert!(fs::create_dir_all(&root).is_ok());
        assert!(fs::write(root.join("real.bin"), b"12345").is_ok());
        assert!(fs::write(&outside, vec![0u8; 4096]).is_ok());
        assert!(std::os::unix::fs::symlink(&outside, root.join("link.bin")).is_ok());
        let mut budget = 128;
        let (bytes, had_err) = dir_size_nofollow(&root, &mut budget);
        assert_eq!(bytes, 5);
        assert!(!had_err);
        let _ = fs::remove_dir_all(&base);
    }
}
