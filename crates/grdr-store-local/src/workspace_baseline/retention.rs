// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Snapshot store retention (docs/design/16 section 9): enforces per-device byte cap, session
//! count cap, finished-session retention window, and orphaned `.staging-*` cleanup. Active
//! recording snapshots are never evicted.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use super::blobs::io_error;
use super::error::BaselineError;
use super::records::{Lifecycle, PruneReport};
use super::session_index::SessionIndex;
use super::store::{STAGING_PREFIX, WorkspaceBaselineStore};
use crate::fs_hardening::{is_symlink_or_reparse, sync_parent_dir};

const MS_PER_SEC: u64 = 1_000;
const MS_PER_HOUR: u64 = 3_600_000;

struct FinishedEntry {
    snapshot_id: String,
    session_id: String,
    dir: PathBuf,
    finished_at_ms: i64,
    created_at_ms: i64,
    bytes: u64,
}

impl WorkspaceBaselineStore {
    /// Applies retention caps and removes stale orphaned `.staging-*` directories using `now_ms`.
    /// Recording snapshots are never evicted.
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
        let staging_max_age_ms =
            i64::try_from(self.limits.staging_max_age_secs.saturating_mul(MS_PER_SEC))
                .unwrap_or(i64::MAX);
        let retention_ms = i64::try_from(
            self.limits
                .finished_retention_hours
                .saturating_mul(MS_PER_HOUR),
        )
        .unwrap_or(i64::MAX);

        let mut active_count: usize = 0;
        let mut total_bytes: u64 = 0;
        let mut finished: Vec<FinishedEntry> = Vec::new();

        let entries = fs::read_dir(&self.dir).map_err(|err| io_error("list", &self.dir, &err))?;
        for entry in entries {
            let entry = entry.map_err(|err| io_error("list", &self.dir, &err))?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let path = entry.path();
            if name.starts_with(STAGING_PREFIX) {
                if self.try_remove_stale_staging(&path, now_ms, staging_max_age_ms)? {
                    report.removed_staging = report.removed_staging.saturating_add(1);
                }
                continue;
            }
            if !name.starts_with("wb_") {
                continue;
            }
            let dir = match self.snapshot_dir(&name) {
                Ok(dir) => dir,
                Err(BaselineError::Record(_)) => continue,
                Err(err) => return Err(err),
            };
            let Ok(lifecycle) = self.read_lifecycle(&dir) else {
                continue;
            };
            let Ok(header) = self.read_header(&dir) else {
                continue;
            };
            let bytes = dir_size_nofollow(&dir)?;
            total_bytes = total_bytes.saturating_add(bytes);
            match lifecycle {
                Lifecycle::Recording => {
                    active_count = active_count.saturating_add(1);
                }
                Lifecycle::Frozen { frozen_at_ms, .. }
                | Lifecycle::PartiallyRestored { frozen_at_ms, .. }
                | Lifecycle::Restored { frozen_at_ms, .. } => {
                    finished.push(FinishedEntry {
                        snapshot_id: header.snapshot_id,
                        session_id: header.session_id,
                        dir,
                        finished_at_ms: frozen_at_ms,
                        created_at_ms: header.created_at_ms,
                        bytes,
                    });
                }
            }
        }

        // Oldest finished snapshot first; tie-break by creation time and id for determinism.
        finished.sort_by(|a, b| {
            a.finished_at_ms
                .cmp(&b.finished_at_ms)
                .then_with(|| a.created_at_ms.cmp(&b.created_at_ms))
                .then_with(|| a.snapshot_id.cmp(&b.snapshot_id))
        });

        let max_sessions = usize::try_from(self.limits.max_sessions).unwrap_or(usize::MAX);
        let mut kept: Vec<FinishedEntry> = Vec::with_capacity(finished.len());
        for item in finished {
            if now_ms.saturating_sub(item.finished_at_ms) >= retention_ms {
                evict_entry(index, &item, &mut total_bytes, &mut report)?;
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
                evict_entry(index, item, &mut total_bytes, &mut report)?;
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
        if now_ms.saturating_sub(modified_ms) < max_age_ms {
            return Ok(false);
        }
        fs::remove_dir_all(path).map_err(|err| io_error("remove staging", path, &err))?;
        sync_parent_dir(path).map_err(BaselineError::Io)?;
        Ok(true)
    }
}

fn evict_entry(
    index: &mut SessionIndex,
    item: &FinishedEntry,
    total_bytes: &mut u64,
    report: &mut PruneReport,
) -> Result<(), BaselineError> {
    fs::remove_dir_all(&item.dir).map_err(|err| io_error("evict", &item.dir, &err))?;
    sync_parent_dir(&item.dir).map_err(BaselineError::Io)?;
    index.remove(&item.session_id);
    *total_bytes = total_bytes.saturating_sub(item.bytes);
    report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(item.bytes);
    report.evicted_snapshots.push(item.snapshot_id.clone());
    Ok(())
}

/// Sums regular file sizes under `root`, skipping symlinks and reparse points.
fn dir_size_nofollow(root: &Path) -> Result<u64, BaselineError> {
    const MAX_DEPTH: usize = 16;
    let mut total: u64 = 0;
    let mut pending = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = pending.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(io_error("list", &dir, &err)),
        };
        for entry in entries {
            let entry = entry.map_err(|err| io_error("list", &dir, &err))?;
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(io_error("inspect", &path, &err)),
            };
            if is_symlink_or_reparse(&meta) {
                continue;
            }
            if meta.is_dir() {
                let next_depth = depth.saturating_add(1);
                if next_depth <= MAX_DEPTH {
                    pending.push((path, next_depth));
                }
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    Ok(total)
}
