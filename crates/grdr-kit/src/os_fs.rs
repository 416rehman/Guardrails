// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Strictly read-only local filesystem adapter implementing [`grdr_ports::LocalFsPort`].

use std::path::{Path, PathBuf};

use grdr_ports::{LocalFsPort, RegularEntryKind};

/// Default read-only filesystem adapter used when callers do not inject one.
pub(crate) struct ReadOnlyOsFs;

impl LocalFsPort for ReadOnlyOsFs {
    fn check_no_ancestor_symlinks(&self, path: &Path) -> Result<(), String> {
        for ancestor in path.ancestors() {
            if ancestor.as_os_str().is_empty() {
                continue;
            }
            match std::fs::symlink_metadata(ancestor) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(format!("symlink ancestor rejected: {}", ancestor.display()));
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.to_string()),
            }
        }
        Ok(())
    }

    fn inspect_nofollow(&self, path: &Path) -> Result<RegularEntryKind, String> {
        if let Some(parent) = path.parent()
            && self.check_no_ancestor_symlinks(parent).is_err()
        {
            return Ok(RegularEntryKind::UnsafeOrOther);
        }
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => Ok(RegularEntryKind::UnsafeOrOther),
            Ok(meta) if meta.is_file() => Ok(RegularEntryKind::File),
            Ok(meta) if meta.is_dir() => Ok(RegularEntryKind::Dir),
            Ok(_) => Ok(RegularEntryKind::UnsafeOrOther),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(RegularEntryKind::Missing),
            Err(err) => Err(err.to_string()),
        }
    }

    fn read_bounded_regular_bytes(&self, path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
        if self.inspect_nofollow(path)? != RegularEntryKind::File {
            return Err("not a regular file".to_owned());
        }
        let meta = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
        if meta.len() > max_bytes {
            return Err("file exceeds bounded read cap".to_owned());
        }
        let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
            return Err("file exceeds bounded read cap".to_owned());
        }
        Ok(bytes)
    }

    fn read_bounded_regular_string(&self, path: &Path, max_bytes: u64) -> Result<String, String> {
        let bytes = self.read_bounded_regular_bytes(path, max_bytes)?;
        String::from_utf8(bytes).map_err(|e| e.to_string())
    }

    fn read_dir_entries(&self, dir: &Path) -> Result<Vec<PathBuf>, String> {
        if self.inspect_nofollow(dir)? != RegularEntryKind::Dir {
            return Err("not a regular directory".to_owned());
        }
        let rd = std::fs::read_dir(dir).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for entry in rd {
            out.push(entry.map_err(|e| e.to_string())?.path());
        }
        out.sort();
        Ok(out)
    }

    fn ensure_dir_nofollow(&self, _dir: &Path, _private_dir: bool) -> Result<(), String> {
        Err("grdr-kit discovery is strictly read-only".to_owned())
    }

    fn atomic_write_nofollow(
        &self,
        _path: &Path,
        _bytes: &[u8],
        _private_file: bool,
    ) -> Result<(), String> {
        Err("grdr-kit discovery is strictly read-only".to_owned())
    }

    fn remove_regular_file_nofollow(&self, _path: &Path) -> Result<(), String> {
        Err("grdr-kit discovery is strictly read-only".to_owned())
    }
}
