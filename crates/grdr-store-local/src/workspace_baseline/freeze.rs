// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Freezing: stop recording and note what the session changed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use grdr_ports::WorkspaceSnapshotRef;

use super::error::BaselineError;
use super::records::{FileRecord, FrozenChanges, Header, Lifecycle, Manifest, Prior};
use super::scan::{ScanScope, scan_workspace};
use super::store::{HEADER_FILE, LIFECYCLE_FILE, MANIFEST_FILE, WorkspaceBaselineStore};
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
            let wanted = wanted_state(path, manifest, captures)
                .digest()
                .map(str::to_owned);
            (now != wanted).then(|| (path.clone(), now))
        })
        .collect()
}

impl WorkspaceBaselineStore {
    /// Stops recording snapshot `snapshot_id` and records the state of every file the session
    /// changed, so a later restore can tell the session's changes from a person's.
    pub fn freeze(&self, snapshot_id: &str) -> Result<WorkspaceSnapshotRef, BaselineError> {
        let mut index = self.lock_index()?;
        let dir = self.snapshot_dir(snapshot_id)?;
        let header = self.read_json::<Header>(&dir.join(HEADER_FILE))?;
        let lifecycle = self.read_lifecycle(&dir)?;
        if lifecycle != Lifecycle::Recording {
            return Err(BaselineError::WrongState {
                id: header.snapshot_id,
                actual: lifecycle.name(),
                needed: "recording",
            });
        }
        let manifest = self.read_json::<Manifest>(&dir.join(MANIFEST_FILE))?;
        let captures = self.load_captures(&dir)?;
        let root = PathBuf::from(&header.root);
        let current = scan_workspace(&ScanScope {
            root: &root,
            excluded: &self.excluded,
            store_dir: &self.dir,
            files_max: self.limits.files_max,
        })?;
        let frozen = Lifecycle::Frozen {
            frozen_at_ms: now_ms(),
            changes: frozen_changes(&manifest, &captures, &current),
        };
        self.write_json(&dir.join(LIFECYCLE_FILE), &frozen)?;
        index.remove(&header.session_id);
        Ok(header.snapshot_ref(&frozen))
    }
}
