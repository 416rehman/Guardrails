// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A read-only [`LocalFsPort`] over the files the daemon captured, so the sandboxed engine runs
//! the four-pass discovery without touching the disk.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use grdr_model::discovery_probe::{DiscoveryProbeSnapshot, ProbeRoot};
use grdr_ports::{LocalFsPort, RegularEntryKind, validate_safe_rel_path};

pub(crate) const HOME_ROOT: &str = "$HOME";
pub(crate) const APPDATA_ROOT: &str = "$APPDATA";
const READ_ONLY: &str = "the probe snapshot is read-only";

#[derive(Debug, Clone)]
pub struct SnapshotLocalFs {
    dirs: BTreeSet<String>,
    files: BTreeMap<String, Vec<u8>>,
}

const fn virtual_root(root: ProbeRoot) -> &'static str {
    match root {
        ProbeRoot::Home => HOME_ROOT,
        ProbeRoot::AppData => APPDATA_ROOT,
    }
}

impl SnapshotLocalFs {
    #[must_use]
    pub fn from_snapshot(snapshot: &DiscoveryProbeSnapshot) -> Self {
        let mut dirs = BTreeSet::new();
        let mut files = BTreeMap::new();
        if snapshot.has_home {
            dirs.insert(HOME_ROOT.to_owned());
        }
        if snapshot.has_appdata {
            dirs.insert(APPDATA_ROOT.to_owned());
        }
        for entry in &snapshot.dirs {
            if let Some(full) = join_virtual(entry.root, &entry.rel_path) {
                insert_with_ancestors(&mut dirs, virtual_root(entry.root), &full);
            }
        }
        for file in &snapshot.files {
            let Some(full) = join_virtual(file.root, &file.rel_path) else {
                continue;
            };
            if let Some((parent, _)) = full.rsplit_once('/') {
                insert_with_ancestors(&mut dirs, virtual_root(file.root), parent);
            }
            files.insert(full, file.bytes.clone());
        }
        Self { dirs, files }
    }

    /// The home root the four-pass reads, when the snapshot has one.
    #[must_use]
    pub fn home_root(snapshot: &DiscoveryProbeSnapshot) -> Option<&'static Path> {
        snapshot.has_home.then(|| Path::new(HOME_ROOT))
    }

    #[must_use]
    pub fn appdata_root(snapshot: &DiscoveryProbeSnapshot) -> Option<&'static Path> {
        snapshot.has_appdata.then(|| Path::new(APPDATA_ROOT))
    }
}

impl LocalFsPort for SnapshotLocalFs {
    /// Snapshot entries were opened nofollow by the daemon before serialization; here we reject
    /// traversal segments and any path outside the virtual roots.
    fn check_no_ancestor_symlinks(&self, path: &Path) -> Result<(), String> {
        let raw = path.to_string_lossy();
        if raw.chars().any(|c| c == '\0' || c.is_control()) {
            return Err("snapshot path contains NUL or control character".to_owned());
        }
        let slash = raw.replace('\\', "/");
        if slash == HOME_ROOT || slash == APPDATA_ROOT {
            return Ok(());
        }
        let rest = slash
            .strip_prefix(&format!("{HOME_ROOT}/"))
            .or_else(|| slash.strip_prefix(&format!("{APPDATA_ROOT}/")))
            .ok_or_else(|| "snapshot path is outside virtual roots".to_owned())?;
        validate_safe_rel_path(rest, false, false, false)
    }

    fn canonical_path(&self, path: &Path) -> PathBuf {
        PathBuf::from(normalise(path))
    }

    fn inspect_nofollow(&self, path: &Path) -> Result<RegularEntryKind, String> {
        let key = normalise(path);
        if self.files.contains_key(&key) {
            Ok(RegularEntryKind::File)
        } else if self.dirs.contains(&key) {
            Ok(RegularEntryKind::Dir)
        } else {
            Ok(RegularEntryKind::Missing)
        }
    }

    fn read_bounded_regular_bytes(&self, path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
        let bytes = self
            .files
            .get(&normalise(path))
            .ok_or_else(|| "the probe snapshot holds no such file".to_owned())?;
        if u64::try_from(bytes.len()).map_or(true, |len| len > max_bytes) {
            return Err("the file is over the read bound".to_owned());
        }
        Ok(bytes.clone())
    }

    fn read_bounded_regular_string(&self, path: &Path, max_bytes: u64) -> Result<String, String> {
        String::from_utf8(self.read_bounded_regular_bytes(path, max_bytes)?)
            .map_err(|_| "the file is not UTF-8".to_owned())
    }

    fn read_dir_entries(&self, dir: &Path) -> Result<Vec<PathBuf>, String> {
        let key = normalise(dir);
        if !self.dirs.contains(&key) {
            return Err("the probe snapshot holds no such directory".to_owned());
        }
        let prefix = format!("{key}/");
        let children: BTreeSet<&String> = self
            .dirs
            .iter()
            .chain(self.files.keys())
            .filter(|candidate| {
                candidate
                    .strip_prefix(&prefix)
                    .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'))
            })
            .collect();
        Ok(children.into_iter().map(PathBuf::from).collect())
    }

    fn ensure_dir_nofollow(&self, _dir: &Path, _private_dir: bool) -> Result<(), String> {
        Err(READ_ONLY.to_owned())
    }

    fn atomic_write_nofollow(
        &self,
        _path: &Path,
        _bytes: &[u8],
        _private_file: bool,
    ) -> Result<(), String> {
        Err(READ_ONLY.to_owned())
    }

    fn remove_regular_file_nofollow(&self, _path: &Path) -> Result<(), String> {
        Err(READ_ONLY.to_owned())
    }
}

fn join_virtual(root: ProbeRoot, rel: &str) -> Option<String> {
    let trimmed = rel.trim_matches('/');
    if trimmed.is_empty() {
        return Some(virtual_root(root).to_owned());
    }
    validate_safe_rel_path(trimmed, false, false, false).ok()?;
    Some(format!("{}/{trimmed}", virtual_root(root)))
}

fn insert_with_ancestors(dirs: &mut BTreeSet<String>, root: &str, full: &str) {
    dirs.insert(root.to_owned());
    let Some(rest) = full.strip_prefix(root) else {
        return;
    };
    let mut path = root.to_owned();
    for segment in rest.split('/').filter(|segment| !segment.is_empty()) {
        path.push('/');
        path.push_str(segment);
        dirs.insert(path.clone());
    }
}

pub(crate) fn normalise(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .split('/')
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use grdr_model::discovery_probe::{DiscoveryProbeFile, ProbeEntry};

    use super::*;

    fn snapshot() -> DiscoveryProbeSnapshot {
        DiscoveryProbeSnapshot {
            has_home: true,
            has_appdata: false,
            dirs: vec![ProbeEntry {
                root: ProbeRoot::Home,
                rel_path: ".codex".to_owned(),
            }],
            files: vec![DiscoveryProbeFile {
                root: ProbeRoot::Home,
                rel_path: ".claude/skills/review/SKILL.md".to_owned(),
                bytes: b"# review".to_vec(),
            }],
        }
    }

    #[test]
    fn files_imply_their_directories_and_listing_is_one_level() {
        let fs = SnapshotLocalFs::from_snapshot(&snapshot());
        let home = Path::new("$HOME");
        assert!(fs.is_regular_dir_nofollow(&home.join(".claude/skills")));
        assert!(fs.is_regular_file_nofollow(&home.join(".claude/skills/review/SKILL.md")));
        assert!(fs.is_regular_dir_nofollow(&home.join(".codex")));
        let top = fs.read_dir_entries(home).expect("home listing");
        assert_eq!(
            top,
            vec![
                PathBuf::from("$HOME/.claude"),
                PathBuf::from("$HOME/.codex")
            ]
        );
    }

    #[test]
    fn missing_paths_and_writes_are_refused() {
        let fs = SnapshotLocalFs::from_snapshot(&snapshot());
        let missing = Path::new("$HOME/.cursor/mcp.json");
        assert_eq!(
            fs.inspect_nofollow(missing).expect("inspect"),
            RegularEntryKind::Missing
        );
        assert!(fs.read_bounded_regular_bytes(missing, 10).is_err());
        assert!(fs.atomic_write_nofollow(missing, b"x", false).is_err());
        assert!(
            fs.read_bounded_regular_bytes(Path::new("$HOME/.claude/skills/review/SKILL.md"), 3)
                .is_err()
        );
    }

    #[test]
    fn traversal_in_a_probe_path_drops_the_entry() {
        let mut snap = snapshot();
        snap.files.push(DiscoveryProbeFile {
            root: ProbeRoot::Home,
            rel_path: "../etc/passwd".to_owned(),
            bytes: b"x".to_vec(),
        });
        let fs = SnapshotLocalFs::from_snapshot(&snap);
        assert!(!fs.is_regular_file_nofollow(Path::new("$HOME/../etc/passwd")));
        assert!(!fs.is_regular_file_nofollow(Path::new("etc/passwd")));
    }
}
