// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Layer 2 port for symlink-safe, bounded local filesystem access (`ARCH-001`, `ARCH-027`).

use std::path::{Path, PathBuf};

pub use grdr_model::validate_safe_rel_path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegularEntryKind {
    Missing,
    File,
    Dir,
    UnsafeOrOther,
}

pub trait LocalFsPort: Send + Sync {
    fn check_no_ancestor_symlinks(&self, path: &Path) -> Result<(), String>;
    fn inspect_nofollow(&self, path: &Path) -> Result<RegularEntryKind, String>;

    fn is_regular_file_nofollow(&self, path: &Path) -> bool {
        self.inspect_nofollow(path)
            .is_ok_and(|kind| kind == RegularEntryKind::File)
    }

    fn is_regular_dir_nofollow(&self, path: &Path) -> bool {
        self.inspect_nofollow(path)
            .is_ok_and(|kind| kind == RegularEntryKind::Dir)
    }

    fn read_bounded_regular_bytes(&self, path: &Path, max_bytes: u64) -> Result<Vec<u8>, String>;
    fn read_bounded_regular_string(&self, path: &Path, max_bytes: u64) -> Result<String, String>;
    fn read_dir_entries(&self, dir: &Path) -> Result<Vec<PathBuf>, String>;
    /// Resolves symlinks for de-duplication; virtual filesystems return `path` unchanged.
    fn canonical_path(&self, path: &Path) -> PathBuf {
        path.to_path_buf()
    }
    fn ensure_dir_nofollow(&self, dir: &Path, private_dir: bool) -> Result<(), String>;
    fn atomic_write_nofollow(
        &self,
        path: &Path,
        bytes: &[u8],
        private_file: bool,
    ) -> Result<(), String>;
    fn atomic_write_executable_nofollow(&self, path: &Path, bytes: &[u8]) -> Result<(), String> {
        self.atomic_write_nofollow(path, bytes, false)
    }
    fn is_executable_nofollow(&self, path: &Path) -> Result<bool, String> {
        Ok(self.inspect_nofollow(path)? == RegularEntryKind::File)
    }
    fn remove_regular_file_nofollow(&self, path: &Path) -> Result<(), String>;
}
