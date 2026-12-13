// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Bounded scan, owner-to-name verification, stale empty bucket reaping, and per-owner fair
//! round-robin ordering for Protected hook offline spool dropboxes (`docs/design/07`).

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};

use grdr_peer_os::hook_spool_fs::inspect_protected_bucket_owner;
use grdr_store_local::fs_hardening::is_symlink_or_reparse;
use grdr_wire::hook_spool::{HOOK_OFFLINE_SPOOL_FILE, parse_protected_bucket_name};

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
    pub(super) kind: BucketKind,
}

pub(super) fn plan_protected_candidates(
    root: &Path,
    budget: IngestBudget,
    pass_offset: usize,
) -> Result<Vec<BucketCandidate>, String> {
    let meta = match std::fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(format!(
                "GRDR-DAEM-0002: stat protected hook spool dropbox: {err}"
            ));
        }
    };
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
        return Err(
            "GRDR-DAEM-0002: protected hook spool dropbox is not a regular directory".into(),
        );
    }

    let entries = std::fs::read_dir(root)
        .map_err(|e| format!("GRDR-DAEM-0002: scan protected hook spool dropbox: {e}"))?;
    let mut grouped: BTreeMap<String, Vec<BucketCandidate>> = BTreeMap::new();

    for entry in entries.take(budget.max_scan_entries) {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        let Ok(entry_meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse(&entry_meta) || !entry_meta.file_type().is_dir() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            let _ = std::fs::remove_dir(&path);
            continue;
        };
        if name_str == "." || name_str == ".." {
            continue;
        }
        let Some(parsed) = parse_protected_bucket_name(name_str) else {
            let _ = std::fs::remove_dir(&path);
            continue;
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
                continue;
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
                kind,
            });
    }

    let direct_root = std::fs::symlink_metadata(root.join(HOOK_OFFLINE_SPOOL_FILE))
        .is_ok()
        .then(|| BucketCandidate {
            path: root.to_path_buf(),
            owner_key: String::new(),
            kind: BucketKind::DropboxRoot,
        });

    Ok(interleave_owner_buckets(
        grouped,
        direct_root,
        budget,
        pass_offset,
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

    for (_, buckets) in grouped {
        let mut canonicals = Vec::new();
        let mut fallbacks = Vec::new();
        for bucket in buckets {
            match bucket.kind {
                BucketKind::Canonical | BucketKind::DropboxRoot => canonicals.push(bucket),
                BucketKind::Fallback => fallbacks.push(bucket),
            }
        }
        canonicals.sort_by(|a, b| a.path.cmp(&b.path));
        fallbacks.sort_by(|a, b| a.path.cmp(&b.path));
        if let Some(shift) = pass_offset
            .saturating_mul(per_owner)
            .checked_rem(fallbacks.len())
        {
            fallbacks.rotate_left(shift);
        }
        let queue: VecDeque<BucketCandidate> = canonicals
            .into_iter()
            .chain(fallbacks)
            .take(per_owner)
            .collect();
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
