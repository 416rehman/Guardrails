// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Bounded scan, owner-to-name verification, stale empty bucket reaping, and per-owner fair
//! round-robin ordering for Protected hook offline spool dropboxes (`docs/design/07`).

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::Instant;

use grdr_peer_os::fs_open::check_no_ancestor_symlinks;
use grdr_peer_os::hook_spool_fs::inspect_protected_bucket_owner;
use grdr_store_local::fs_hardening::is_symlink_or_reparse;
use grdr_wire::hook_spool::{
    HOOK_OFFLINE_SPOOL_FILE, SpoolBucketOwner, parse_protected_bucket_name,
};

use super::IngestBudget;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BucketKind {
    Canonical,
    Fallback,
    DropboxRoot,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct BucketCandidate {
    pub(super) path: PathBuf,
    pub(super) owner_key: String,
    pub(super) expected_owner: Option<SpoolBucketOwner>,
    pub(super) kind: BucketKind,
}

#[derive(Debug)]
pub(crate) enum DropboxScanCursor {
    AtStart {
        cycle: usize,
    },
    Scanning {
        root: PathBuf,
        entries: Box<std::fs::ReadDir>,
        cycle: usize,
    },
}

impl Default for DropboxScanCursor {
    fn default() -> Self {
        Self::AtStart { cycle: 0 }
    }
}

impl DropboxScanCursor {
    pub(crate) fn cycle(&self) -> usize {
        match self {
            Self::AtStart { cycle } | Self::Scanning { cycle, .. } => *cycle,
        }
    }
}

fn process_dropbox_entry(
    entry: std::io::Result<std::fs::DirEntry>,
    grouped: &mut BTreeMap<String, Vec<BucketCandidate>>,
) {
    let Ok(entry) = entry else {
        return;
    };
    let path = entry.path();
    let Ok(entry_meta) = std::fs::symlink_metadata(&path) else {
        return;
    };
    if is_symlink_or_reparse(&entry_meta) || !entry_meta.file_type().is_dir() {
        return;
    }
    let name = entry.file_name();
    let Some(name_str) = name.to_str() else {
        let _ = std::fs::remove_dir(&path);
        return;
    };
    if name_str == "." || name_str == ".." {
        return;
    }
    let Some(parsed) = parse_protected_bucket_name(name_str) else {
        let _ = std::fs::remove_dir(&path);
        return;
    };
    let owner_key = match inspect_protected_bucket_owner(&path, &parsed.owner) {
        Ok(owner) => owner,
        Err(err) => {
            tracing::warn!(
                %err,
                bucket = %name_str,
                "skipping owner-mismatched or unsafe protected hook spool bucket"
            );
            let _ = std::fs::remove_dir(&path);
            return;
        }
    };
    let kind = if parsed.is_fallback {
        BucketKind::Fallback
    } else {
        BucketKind::Canonical
    };
    grouped
        .entry(owner_key.clone())
        .or_default()
        .push(BucketCandidate {
            path,
            owner_key,
            expected_owner: Some(parsed.owner),
            kind,
        });
}

fn bucket_priority(kind: BucketKind) -> u8 {
    match kind {
        BucketKind::Canonical | BucketKind::DropboxRoot => 0,
        BucketKind::Fallback => 1,
    }
}

fn rotation_shift(pass_offset: usize, stride: usize, len: usize) -> usize {
    let Ok(len_u128) = u128::try_from(len) else {
        return 0;
    };
    if len_u128 == 0 {
        return 0;
    }
    let p = u128::try_from(pass_offset)
        .ok()
        .and_then(|v| v.checked_rem(len_u128))
        .unwrap_or(0);
    let s = u128::try_from(stride)
        .ok()
        .and_then(|v| v.checked_rem(len_u128))
        .unwrap_or(0);
    let shift = p
        .checked_mul(s)
        .and_then(|prod| prod.checked_rem(len_u128))
        .unwrap_or(0);
    usize::try_from(shift).unwrap_or(0)
}

fn open_dropbox_entries(root: &Path) -> Result<Box<std::fs::ReadDir>, String> {
    std::fs::read_dir(root)
        .map(Box::new)
        .map_err(|e| format!("GRDR-DAEM-0002: scan protected hook spool dropbox: {e}"))
}

pub(super) fn scan_dropbox_chunk(
    entries: &mut std::fs::ReadDir,
    max_scan: usize,
    deadline: Instant,
    grouped: &mut BTreeMap<String, Vec<BucketCandidate>>,
) -> (usize, bool) {
    let mut scanned = 0usize;
    while scanned < max_scan && Instant::now() < deadline {
        match entries.next() {
            None => return (scanned, true),
            Some(entry) => {
                scanned = scanned.saturating_add(1);
                process_dropbox_entry(entry, grouped);
            }
        }
    }
    (scanned, false)
}

pub(super) fn plan_protected_candidates(
    root: &Path,
    budget: IngestBudget,
    cursor: &mut DropboxScanCursor,
    deadline: Instant,
) -> Result<Vec<BucketCandidate>, String> {
    let reset_cycle = cursor.cycle();
    if let Err(err) = check_no_ancestor_symlinks(root) {
        *cursor = DropboxScanCursor::AtStart { cycle: reset_cycle };
        return Err(format!("GRDR-DAEM-0002: {err}"));
    }
    let meta = match std::fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            *cursor = DropboxScanCursor::AtStart { cycle: reset_cycle };
            return Ok(Vec::new());
        }
        Err(err) => {
            return Err(format!(
                "GRDR-DAEM-0002: stat protected hook spool dropbox: {err}"
            ));
        }
    };
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
        *cursor = DropboxScanCursor::AtStart { cycle: reset_cycle };
        return Err(
            "GRDR-DAEM-0002: protected hook spool dropbox is not a regular directory".into(),
        );
    }
    if Instant::now() >= deadline {
        return Ok(Vec::new());
    }

    let previous = std::mem::replace(cursor, DropboxScanCursor::AtStart { cycle: reset_cycle });
    let (mut active_cycle, mut entries, resumed) = match previous {
        DropboxScanCursor::Scanning {
            root: prev_root,
            entries,
            cycle,
        } if prev_root == root => (cycle, entries, true),
        DropboxScanCursor::AtStart { cycle } | DropboxScanCursor::Scanning { cycle, .. } => {
            (cycle, open_dropbox_entries(root)?, false)
        }
    };

    let max_scan = budget.max_scan_entries.max(1);
    let mut grouped: BTreeMap<String, Vec<BucketCandidate>> = BTreeMap::new();
    let (scanned, mut hit_eof) = scan_dropbox_chunk(&mut entries, max_scan, deadline, &mut grouped);

    if hit_eof && scanned == 0 && resumed && Instant::now() < deadline {
        active_cycle = active_cycle.wrapping_add(1);
        entries = open_dropbox_entries(root)?;
        (_, hit_eof) = scan_dropbox_chunk(&mut entries, max_scan, deadline, &mut grouped);
    }

    *cursor = if hit_eof {
        DropboxScanCursor::AtStart {
            cycle: active_cycle.wrapping_add(1),
        }
    } else {
        DropboxScanCursor::Scanning {
            root: root.to_path_buf(),
            entries,
            cycle: active_cycle,
        }
    };

    let direct_root = (Instant::now() < deadline
        && std::fs::symlink_metadata(root.join(HOOK_OFFLINE_SPOOL_FILE)).is_ok())
    .then(|| BucketCandidate {
        path: root.to_path_buf(),
        owner_key: String::new(),
        expected_owner: None,
        kind: BucketKind::DropboxRoot,
    });

    Ok(interleave_owner_buckets(
        grouped,
        direct_root,
        budget,
        active_cycle,
    ))
}

pub(super) fn interleave_owner_buckets(
    grouped: BTreeMap<String, Vec<BucketCandidate>>,
    direct_root: Option<BucketCandidate>,
    budget: IngestBudget,
    pass_offset: usize,
) -> Vec<BucketCandidate> {
    let per_owner = budget.max_buckets_per_owner.max(1);
    let per_pass = budget.max_buckets_per_pass.max(1);
    let mut owner_queues: Vec<VecDeque<BucketCandidate>> = Vec::with_capacity(grouped.len());

    for (_, mut buckets) in grouped {
        buckets.sort_by(|a, b| {
            bucket_priority(a.kind)
                .cmp(&bucket_priority(b.kind))
                .then_with(|| a.path.cmp(&b.path))
        });
        let shift = rotation_shift(pass_offset, per_owner, buckets.len());
        if shift > 0 {
            buckets.rotate_left(shift);
        }
        let queue: VecDeque<BucketCandidate> = buckets.into_iter().take(per_owner).collect();
        if !queue.is_empty() {
            owner_queues.push(queue);
        }
    }

    if let Some(owner_shift) = pass_offset.checked_rem(owner_queues.len()) {
        owner_queues.rotate_left(owner_shift);
    }

    let mut ordered = Vec::new();
    while ordered.len() < per_pass {
        let mut progressed = false;
        for queue in &mut owner_queues {
            if ordered.len() >= per_pass {
                break;
            }
            if let Some(candidate) = queue.pop_front() {
                ordered.push(candidate);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }

    if ordered.len() < per_pass
        && let Some(root_candidate) = direct_root
    {
        ordered.push(root_candidate);
    }
    ordered
}
