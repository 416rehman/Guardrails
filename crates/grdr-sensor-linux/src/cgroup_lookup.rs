// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Finds the cgroup of a container by its runtime id, so a CRI workload can be tied to the cgroup id
//! the kernel programs see.

use std::collections::VecDeque;
use std::fs;
use std::path::Path;

use crate::SensorError;

const MIN_CONTAINER_ID_CHARS: usize = 12;
const MAX_DEPTH: usize = 8;

/// The kernel cgroup id (the inode of the cgroup directory) of the first scope directory whose
/// name carries `container_id`. The walk never follows a symlink and reads at most `max_entries`
/// directory entries.
pub fn cgroup_id_of_container(
    cgroup_root: &Path,
    container_id: &str,
    max_entries: usize,
) -> Result<Option<u64>, SensorError> {
    if container_id.len() < MIN_CONTAINER_ID_CHARS {
        return Ok(None);
    }
    let mut queue = VecDeque::from([(cgroup_root.to_path_buf(), 0usize)]);
    let mut seen = 0usize;
    while let Some((dir, depth)) = queue.pop_front() {
        let entries = fs::read_dir(&dir).map_err(|err| SensorError::ProcIo {
            path: dir.display().to_string(),
            detail: err.to_string(),
        })?;
        for entry in entries.flatten() {
            seen = seen.saturating_add(1);
            if seen > max_entries {
                return Ok(None);
            }
            let Ok(meta) = entry.metadata() else { continue };
            if !meta.is_dir() || entry.file_type().is_ok_and(|kind| kind.is_symlink()) {
                continue;
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.ends_with(".scope") && name.contains(container_id) {
                return Ok(Some(inode_of(&meta)));
            }
            if depth < MAX_DEPTH {
                queue.push_back((entry.path(), depth.saturating_add(1)));
            }
        }
    }
    Ok(None)
}

#[cfg(unix)]
fn inode_of(meta: &fs::Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::ino(meta)
}

#[cfg(not(unix))]
fn inode_of(_meta: &fs::Metadata) -> u64 {
    0
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_scope_directory_that_carries_the_container_id() {
        let root = std::env::temp_dir().join(format!("grdr-cg-{}", std::process::id()));
        let scope = root.join("kubepods.slice/pod1.slice/cri-containerd-abcdef0123456789.scope");
        fs::create_dir_all(&scope).expect("scope dir");
        fs::create_dir_all(root.join("kubepods.slice/other.slice")).expect("other dir");
        let expected = inode_of(&fs::metadata(&scope).expect("stat"));
        assert_eq!(
            cgroup_id_of_container(&root, "abcdef0123456789", 1000).expect("walk"),
            Some(expected)
        );
        assert_eq!(
            cgroup_id_of_container(&root, "ffffffffffff", 1000).expect("walk"),
            None
        );
        assert_eq!(
            cgroup_id_of_container(&root, "short", 1000).expect("walk"),
            None
        );
        assert_eq!(
            cgroup_id_of_container(&root, "abcdef0123456789", 1).expect("walk"),
            None
        );
        fs::remove_dir_all(&root).expect("clean up");
    }
}
