// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Freezing: stop recording and note what the session changed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use grdr_ports::WorkspaceSnapshotRef;

use super::error::BaselineError;
use super::fs_safety::verify_root_dir;
use super::records::{FileRecord, FrozenChanges, Header, Lifecycle, Manifest, Prior};
use super::scan::{ScanScope, scan_workspace};
use super::store::{LIFECYCLE_FILE, WorkspaceBaselineStore};
use super::target::wanted_state;

pub(super) fn now_ms() -> i64 {
    jiff::Timestamp::now().as_millisecond()
}

fn frozen_changes(
    manifest: &Manifest,
    captures: &BTreeMap<String, Prior>,
    current: &BTreeMap<String, FileRecord>,
) -> FrozenChanges {
    let paths: BTreeSet<&String> = manifest
        .files
        .keys()
        .chain(current.keys())
        .chain(captures.keys())
        .collect();
    paths
        .into_iter()
        .filter_map(|path| {
            let now = current.get(path).map(|record| record.sha256.clone());
            let wanted = wanted_state(path, manifest, captures);
            if wanted.is_diverged() {
                return Some((path.clone(), now));
            }
            let expected = wanted.digest().map(str::to_owned);
            (now != expected).then(|| (path.clone(), now))
        })
        .collect()
}

impl WorkspaceBaselineStore {
    /// Stops recording snapshot `snapshot_id` and records the state of every file the session
    /// changed, so a later restore can tell the session's changes from a person's.
    pub fn freeze(&self, snapshot_id: &str) -> Result<WorkspaceSnapshotRef, BaselineError> {
        let mut guard = self.lock_store()?;
        let dir = self.snapshot_dir(snapshot_id)?;
        let header: Header = self.read_header(&dir)?;
        let lifecycle = self.read_lifecycle(&dir)?;
        if lifecycle != Lifecycle::Recording {
            return Err(BaselineError::WrongState {
                id: header.snapshot_id,
                actual: lifecycle.name(),
                needed: "recording",
            });
        }
        let manifest = self.read_manifest(&dir)?;
        let captures = self.load_captures(&dir)?;
        let root = PathBuf::from(&header.root);
        verify_root_dir(&root)?;
        let current = scan_workspace(&ScanScope {
            root: &root,
            excluded_keys: &self.excluded_keys,
            store_dir: &self.dir,
            files_max: self.limits.files_max,
            max_hash_bytes: self.limits.file_max_bytes,
        })?
        .files;
        let frozen_at_ms = now_ms();
        let frozen = Lifecycle::Frozen {
            frozen_at_ms,
            changes: frozen_changes(&manifest, &captures, &current),
        };
        self.write_json(
            &dir.join(LIFECYCLE_FILE),
            &frozen,
            self.limits.manifest_max_bytes,
        )?;
        guard.index.remove(&header.session_id);
        match self.prune_locked(&mut guard.index, frozen_at_ms) {
            Ok(report) => guard.index.record_prune(report),
            Err(err) => guard.index.record_prune_error(err.to_string()),
        }
        Ok(header.snapshot_ref(&frozen))
    }
}
