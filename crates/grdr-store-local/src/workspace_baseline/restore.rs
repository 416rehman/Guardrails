// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Restoring a frozen snapshot, and the receipt that records it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use grdr_crypto::{Sha256Hasher, encode_lower_hex, fill_random};

use super::error::BaselineError;
use super::freeze::now_ms;
use super::fs_safety::verify_root_dir;
use super::paths::{absolute_of, resolve_restore_target};
use super::records::{
    Header, Lifecycle, Manifest, Prior, RestoreAction, RestoreReceipt, RestoredPath,
};
use super::restore_apply::{PathOutcome, RestorePathInput};
use super::store::{LIFECYCLE_FILE, RESTORES_DIR, WorkspaceBaselineStore};
use super::target::{current_state, wanted_state};
use crate::fs_hardening::redact_path_label;

const RECEIPT_ID_PREFIX: &str = "rr_";
const RECEIPT_ID_RANDOM_BYTES: usize = 8;

fn is_selected(path: &str, selection: Option<&[String]>) -> bool {
    selection.is_none_or(|prefixes| {
        prefixes.iter().any(|prefix| {
            path == prefix
                || path
                    .strip_prefix(prefix.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    })
}

fn new_receipt_id() -> Result<String, BaselineError> {
    let mut random = [0u8; RECEIPT_ID_RANDOM_BYTES];
    fill_random(&mut random).map_err(|err| BaselineError::Io(format!("entropy failed: {err}")))?;
    Ok(format!("{RECEIPT_ID_PREFIX}{}", encode_lower_hex(&random)))
}

impl WorkspaceBaselineStore {
    /// Puts back every file the frozen session changed whose current state is still the frozen
    /// one. A file changed after the freeze is left as it is and listed in the receipt; each
    /// file replaced is first copied into the store. `targets` limits the restore to those paths
    /// and directories; empty means the whole workspace.
    pub fn restore(
        &self,
        snapshot_id: &str,
        targets: &[String],
    ) -> Result<RestoreReceipt, BaselineError> {
        let _guard = self.lock_store()?;
        let dir = self.snapshot_dir(snapshot_id)?;
        let header: Header = self.read_header(&dir)?;
        let (frozen_at_ms, changes) = match self.read_lifecycle(&dir)? {
            Lifecycle::Frozen {
                frozen_at_ms,
                changes,
            }
            | Lifecycle::PartiallyRestored {
                frozen_at_ms,
                changes,
            }
            | Lifecycle::Restored {
                frozen_at_ms,
                changes,
            } => (frozen_at_ms, changes),
            other @ Lifecycle::Recording => {
                return Err(BaselineError::WrongState {
                    id: header.snapshot_id,
                    actual: other.name(),
                    needed: "frozen",
                });
            }
        };
        let root = PathBuf::from(&header.root);
        verify_root_dir(&root)?;
        let selection = self.selection(&root, targets)?;
        let manifest = self.read_manifest(&dir)?;
        let captures = self.load_captures(&dir)?;
        let blobs = self.blobs(&dir);
        let mut used_bytes = self.blob_bytes_tally(&dir)?;

        let mut receipt = RestoreReceipt {
            receipt_id: new_receipt_id()?,
            snapshot_id: header.snapshot_id.clone(),
            session_id: header.session_id.clone(),
            restored_at_ms: now_ms(),
            restored: Vec::new(),
            unchanged: 0,
            changed_after_freeze: Vec::new(),
            not_restorable: Vec::new(),
            verified_digest_sha256: String::new(),
        };
        let mut skipped_any = false;
        for (path, frozen) in &changes {
            if !is_selected(path, selection.as_deref()) {
                skipped_any = true;
                continue;
            }
            let wanted = wanted_state(path, &manifest, &captures);
            let abs = absolute_of(&root, path);
            let outcome = self.restore_path(
                &blobs,
                RestorePathInput {
                    root: &root,
                    path,
                    abs: &abs,
                    frozen,
                    wanted: &wanted,
                },
                &mut used_bytes,
            );
            match outcome {
                Ok(PathOutcome::Unchanged) => {
                    receipt.unchanged = receipt.unchanged.saturating_add(1)
                }
                Ok(PathOutcome::Restored(done)) => receipt.restored.push(done),
                Ok(PathOutcome::ChangedAfterFreeze) => {
                    receipt.changed_after_freeze.push(path.clone());
                }
                Ok(PathOutcome::NotRestorable(entry)) => receipt.not_restorable.push(entry),
                Err(err) => {
                    if !receipt.restored.is_empty()
                        && let Err(persist_err) =
                            self.persist_partial_restore(&dir, frozen_at_ms, &changes, &receipt)
                    {
                        return Err(attach_persist_error(err, &persist_err));
                    }
                    return Err(err);
                }
            }
        }
        let verified = match verify_restored(
            &root,
            &receipt.restored,
            &manifest,
            &captures,
            self.limits.file_max_bytes,
        ) {
            Ok(digest) => digest,
            Err(err) => {
                if !receipt.restored.is_empty()
                    && let Err(persist_err) =
                        self.persist_partial_restore(&dir, frozen_at_ms, &changes, &receipt)
                {
                    return Err(attach_persist_error(err, &persist_err));
                }
                return Err(err);
            }
        };
        receipt.verified_digest_sha256 = verified;
        self.write_json(
            &dir.join(RESTORES_DIR)
                .join(format!("{}.json", receipt.receipt_id)),
            &receipt,
            self.limits.manifest_max_bytes,
        )?;
        let next_lifecycle = if receipt.is_complete() && !skipped_any {
            Lifecycle::Restored {
                frozen_at_ms,
                changes,
            }
        } else {
            Lifecycle::PartiallyRestored {
                frozen_at_ms,
                changes,
            }
        };
        self.write_json(
            &dir.join(LIFECYCLE_FILE),
            &next_lifecycle,
            self.limits.manifest_max_bytes,
        )?;
        Ok(receipt)
    }

    fn persist_partial_restore(
        &self,
        dir: &Path,
        frozen_at_ms: i64,
        changes: &BTreeMap<String, Option<String>>,
        receipt: &RestoreReceipt,
    ) -> Result<(), BaselineError> {
        let receipt_res = self.write_json(
            &dir.join(RESTORES_DIR)
                .join(format!("{}.json", receipt.receipt_id)),
            receipt,
            self.limits.manifest_max_bytes,
        );
        let lifecycle_res = self.write_json(
            &dir.join(LIFECYCLE_FILE),
            &Lifecycle::PartiallyRestored {
                frozen_at_ms,
                changes: changes.clone(),
            },
            self.limits.manifest_max_bytes,
        );
        receipt_res.and(lifecycle_res)
    }

    fn selection(
        &self,
        root: &Path,
        targets: &[String],
    ) -> Result<Option<Vec<String>>, BaselineError> {
        if targets.is_empty() {
            return Ok(None);
        }
        let mut selected = Vec::new();
        for target in targets {
            if let Some(rel) = resolve_restore_target(root, &self.excluded_keys, target)? {
                selected.push(rel);
            }
        }
        Ok(Some(selected))
    }
}

fn attach_persist_error(err: BaselineError, persist_err: &BaselineError) -> BaselineError {
    let suffix = match persist_err {
        BaselineError::Record(_) => "partial restore state record write failed".to_owned(),
        other => format!("partial restore state write failed: {other}"),
    };
    match err {
        BaselineError::Io(detail) => BaselineError::Io(format!("{detail}; {suffix}")),
        BaselineError::Record(detail) => BaselineError::Record(format!("{detail}; {suffix}")),
        BaselineError::Root(detail) => BaselineError::Root(format!("{detail}; {suffix}")),
        BaselineError::BadPath(detail) => BaselineError::BadPath(format!("{detail}; {suffix}")),
        BaselineError::NotRegular(detail) => {
            BaselineError::NotRegular(format!("{detail}; {suffix}"))
        }
        BaselineError::UnsafePath(detail) => {
            BaselineError::UnsafePath(format!("{detail}; {suffix}"))
        }
        other => BaselineError::Io(format!("{other}; {suffix}")),
    }
}

/// Re-reads every restored path and returns one digest over what is on disk now.
fn verify_restored(
    root: &Path,
    restored: &[RestoredPath],
    manifest: &Manifest,
    captures: &BTreeMap<String, Prior>,
    max_bytes: u64,
) -> Result<String, BaselineError> {
    let mut hasher = Sha256Hasher::new();
    let mut paths: Vec<&RestoredPath> = restored.iter().collect();
    paths.sort_by(|a, b| a.path.cmp(&b.path));
    for done in paths {
        let abs = absolute_of(root, &done.path);
        let on_disk = current_state(&abs, max_bytes)?.map(|(sha, _)| sha);
        let wanted = wanted_state(&done.path, manifest, captures);
        let expected = match done.action {
            RestoreAction::Rewritten => wanted.digest(),
            RestoreAction::Removed => None,
        };
        if on_disk.as_deref() != expected {
            return Err(BaselineError::Io(format!(
                "restored file {} does not match its snapshot state",
                redact_path_label(&abs)
            )));
        }
        hasher.update(done.path.as_bytes());
        hasher.update(&[0]);
        hasher.update(on_disk.as_deref().unwrap_or("absent").as_bytes());
        hasher.update(b"\n");
    }
    Ok(hasher.finalize_hex())
}
