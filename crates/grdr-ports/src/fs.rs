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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamReadOutcome {
    Complete(u64),
    Truncated(u64),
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

    fn is_symlink_nofollow(&self, _path: &Path) -> Result<bool, String> {
        Ok(false)
    }

    fn resolve_symlink_target(&self, path: &Path) -> Result<PathBuf, String> {
        Err(format!(
            "symlink resolution unsupported for {}",
            path.display()
        ))
    }

    fn canonicalize_dir(&self, path: &Path) -> Result<PathBuf, String> {
        if !crate::artifact_scan::is_local_non_network_path(path) {
            return Err(format!("non-local path refused: {}", path.display()));
        }
        Ok(path.to_path_buf())
    }

    fn stream_regular_file_chunks(
        &self,
        path: &Path,
        max_bytes: u64,
        chunk_size: usize,
        on_chunk: &mut dyn FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<StreamReadOutcome, String> {
        let bytes = self.read_bounded_regular_bytes(path, max_bytes)?;
        let step = chunk_size.max(1);
        for chunk in bytes.chunks(step) {
            on_chunk(chunk)?;
        }
        Ok(StreamReadOutcome::Complete(
            u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        ))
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
