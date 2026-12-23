// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A [`LocalFsPort`] that lets the installer run against the files the daemon captured and
//! records what it would write, so the sandboxed engine plans a hook install and the privileged
//! daemon applies it (`docs/design/05`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use grdr_model::discovery_probe::{DiscoveryProbeSnapshot, ProbeRoot};
use grdr_model::hook_reconcile::{PlannedOp, WritePlace};
use grdr_ports::{LocalFsPort, RegularEntryKind};

use crate::snapshot_fs::{APPDATA_ROOT, HOME_ROOT, SnapshotLocalFs, normalise};

const POISONED: &str = "the planned writes are unavailable";

/// What the plan changed so far, in the order the installer asked.
#[derive(Debug, Default)]
struct Plan {
    /// The planned content of each touched path; `None` once the installer removed it.
    overlay: BTreeMap<String, Option<Vec<u8>>>,
    ops: Vec<PlannedOp>,
}

pub struct PlanningFs {
    base: SnapshotLocalFs,
    plan: Mutex<Plan>,
}

impl PlanningFs {
    #[must_use]
    pub fn new(snapshot: &DiscoveryProbeSnapshot) -> Self {
        Self {
            base: SnapshotLocalFs::from_snapshot(snapshot),
            plan: Mutex::new(Plan::default()),
        }
    }

    /// The writes and removals planned so far.
    #[must_use]
    pub fn into_ops(self) -> Vec<PlannedOp> {
        self.plan
            .into_inner()
            .map_or_else(|poisoned| poisoned.into_inner().ops, |plan| plan.ops)
    }

    fn record(
        &self,
        path: &Path,
        content: Option<Vec<u8>>,
        op: impl FnOnce(WritePlace) -> PlannedOp,
    ) -> Result<(), String> {
        let place = place_of(path)?;
        let mut plan = self.plan.lock().map_err(|_| POISONED.to_owned())?;
        plan.overlay.insert(normalise(path), content);
        plan.ops.push(op(place));
        Ok(())
    }

    fn overlaid(&self, path: &Path) -> Option<Option<Vec<u8>>> {
        self.plan
            .lock()
            .ok()
            .and_then(|plan| plan.overlay.get(&normalise(path)).cloned())
    }
}

fn place_of(path: &Path) -> Result<WritePlace, String> {
    let key = normalise(path);
    for (root, probe_root) in [(HOME_ROOT, ProbeRoot::Home), (APPDATA_ROOT, ProbeRoot::AppData)] {
        if let Some(rel) = key.strip_prefix(root).and_then(|rest| rest.strip_prefix('/')) {
            return Ok(WritePlace::Probe {
                root: probe_root,
                rel_path: rel.to_owned(),
            });
        }
    }
    Err("the installer asked to write outside the captured roots".to_owned())
}

impl LocalFsPort for PlanningFs {
    fn check_no_ancestor_symlinks(&self, path: &Path) -> Result<(), String> {
        self.base.check_no_ancestor_symlinks(path)
    }

    fn canonical_path(&self, path: &Path) -> PathBuf {
        self.base.canonical_path(path)
    }

    fn inspect_nofollow(&self, path: &Path) -> Result<RegularEntryKind, String> {
        match self.overlaid(path) {
            Some(Some(_)) => Ok(RegularEntryKind::File),
            Some(None) => Ok(RegularEntryKind::Missing),
            None => self.base.inspect_nofollow(path),
        }
    }

    fn read_bounded_regular_bytes(&self, path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
        match self.overlaid(path) {
            Some(Some(bytes)) => Ok(bytes),
            Some(None) => Err("the file was removed in this plan".to_owned()),
            None => self.base.read_bounded_regular_bytes(path, max_bytes),
        }
    }

    fn read_bounded_regular_string(&self, path: &Path, max_bytes: u64) -> Result<String, String> {
        String::from_utf8(self.read_bounded_regular_bytes(path, max_bytes)?)
            .map_err(|_| "the file is not UTF-8".to_owned())
    }

    fn read_dir_entries(&self, dir: &Path) -> Result<Vec<PathBuf>, String> {
        self.base.read_dir_entries(dir)
    }

    /// The daemon creates missing parent directories when it writes a file.
    fn ensure_dir_nofollow(&self, _dir: &Path, _private_dir: bool) -> Result<(), String> {
        Ok(())
    }

    fn atomic_write_nofollow(
        &self,
        path: &Path,
        bytes: &[u8],
        private_file: bool,
    ) -> Result<(), String> {
        self.record(path, Some(bytes.to_vec()), |place| PlannedOp::Write {
            place,
            bytes: bytes.to_vec(),
            private: private_file,
            executable: false,
        })
    }

    fn atomic_write_executable_nofollow(&self, path: &Path, bytes: &[u8]) -> Result<(), String> {
        self.record(path, Some(bytes.to_vec()), |place| PlannedOp::Write {
            place,
            bytes: bytes.to_vec(),
            private: false,
            executable: true,
        })
    }

    fn is_executable_nofollow(&self, path: &Path) -> Result<bool, String> {
        Ok(self.inspect_nofollow(path)? == RegularEntryKind::File)
    }

    fn remove_regular_file_nofollow(&self, path: &Path) -> Result<(), String> {
        self.record(path, None, |place| PlannedOp::Remove { place })
    }
}

#[cfg(test)]
mod tests {
    use grdr_model::discovery_probe::DiscoveryProbeFile;

    use super::*;

    fn fs_with_settings() -> PlanningFs {
        PlanningFs::new(&DiscoveryProbeSnapshot {
            has_home: true,
            has_appdata: false,
            dirs: Vec::new(),
            files: vec![DiscoveryProbeFile {
                root: ProbeRoot::Home,
                rel_path: ".claude/settings.json".to_owned(),
                bytes: b"{}".to_vec(),
            }],
        })
    }

    #[test]
    fn a_write_is_planned_and_read_back_but_never_reaches_a_disk() {
        let fs = fs_with_settings();
        let path = Path::new("$HOME/.claude/settings.json");
        fs.atomic_write_nofollow(path, b"{\"hooks\":{}}", false)
            .expect("plan");
        assert_eq!(
            fs.read_bounded_regular_bytes(path, 64).expect("read back"),
            b"{\"hooks\":{}}"
        );
        assert_eq!(
            fs.into_ops(),
            vec![PlannedOp::Write {
                place: WritePlace::Probe {
                    root: ProbeRoot::Home,
                    rel_path: ".claude/settings.json".to_owned(),
                },
                bytes: b"{\"hooks\":{}}".to_vec(),
                private: false,
                executable: false,
            }]
        );
    }

    #[test]
    fn a_removed_file_reads_as_missing_and_a_path_outside_the_roots_is_refused() {
        let fs = fs_with_settings();
        let path = Path::new("$HOME/.claude/settings.json");
        fs.remove_regular_file_nofollow(path).expect("plan");
        assert_eq!(
            fs.inspect_nofollow(path).expect("inspect"),
            RegularEntryKind::Missing
        );
        assert!(
            fs.atomic_write_nofollow(Path::new("/etc/passwd"), b"x", false)
                .is_err()
        );
    }
}
