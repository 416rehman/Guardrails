// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Bounded regular-file SHA-256 hashing cache for macOS sensor observations (`#566`).

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use grdr_crypto::{Sha256Hasher, encode_lower_hex};

const MAX_HASH_CACHE_ENTRIES: usize = 512;
const MAX_HASH_FILE_BYTES: u64 = 64 * 1024 * 1024;
const HASH_READ_CHUNK_BYTES: usize = 16_384;

#[derive(Debug, Clone)]
struct CachedMacFileHash {
    len: u64,
    modified: Option<SystemTime>,
    sha256: String,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct MacFileHashCache {
    entries: BTreeMap<PathBuf, CachedMacFileHash>,
}

impl MacFileHashCache {
    pub(crate) fn sha256_file(&mut self, path: &Path) -> Option<String> {
        let meta = fs::symlink_metadata(path).ok()?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return None;
        }
        let len = meta.len();
        if len == 0 || len > MAX_HASH_FILE_BYTES {
            return None;
        }
        let modified = meta.modified().ok();
        if let Some(hit) = self.entries.get(path)
            && hit.len == len
            && hit.modified == modified
        {
            return Some(hit.sha256.clone());
        }
        let digest = hash_regular_file_bounded(path, len)?;
        if self.entries.len() >= MAX_HASH_CACHE_ENTRIES
            && let Some(oldest_key) = self.entries.keys().next().cloned()
        {
            self.entries.remove(&oldest_key);
        }
        self.entries.insert(
            path.to_path_buf(),
            CachedMacFileHash {
                len,
                modified,
                sha256: digest.clone(),
            },
        );
        Some(digest)
    }
}

fn hash_regular_file_bounded(path: &Path, expected_len: u64) -> Option<String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file: File = opts.open(path).ok()?;
    let opened = file.metadata().ok()?;
    if opened.file_type().is_symlink() || !opened.is_file() || opened.len() != expected_len {
        return None;
    }

    let mut hasher = Sha256Hasher::new();
    let mut reader = file.take(MAX_HASH_FILE_BYTES.saturating_add(1));
    let mut buf = [0u8; HASH_READ_CHUNK_BYTES];
    let mut total: u64 = 0;
    loop {
        let read_n = reader.read(&mut buf).ok()?;
        if read_n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(read_n).unwrap_or(u64::MAX));
        if total > MAX_HASH_FILE_BYTES {
            return None;
        }
        if let Some(chunk) = buf.get(..read_n) {
            hasher.update(chunk);
        }
    }
    Some(encode_lower_hex(&hasher.finalize_digest()))
}

pub fn terminate_es_tree_members(
    members: &[crate::es_tree::ProcessTreeKey],
) -> Result<usize, crate::MacOsSensorError> {
    if members.is_empty() {
        return Err(crate::MacOsSensorError::EsTree(
            "no verified ES tree members to terminate".to_owned(),
        ));
    }
    #[cfg(target_os = "macos")]
    {
        let self_pid = std::process::id();
        let mut killed = 0usize;
        for key in members {
            if key.pid <= 2 || key.pid == self_pid {
                continue;
            }
            let Ok(raw_pid) = libc::pid_t::try_from(key.pid) else {
                continue;
            };
            #[allow(
                unsafe_code,
                reason = "Terminates verified ES tree process on Block verdict."
            )]
            // SAFETY: raw_pid > 2 and != self_pid, verified ES member.
            let rc = unsafe { libc::kill(raw_pid, libc::SIGKILL) };
            if rc == 0 {
                killed = killed.saturating_add(1);
            } else {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ESRCH) {
                    return Err(crate::MacOsSensorError::EsTree(format!(
                        "SIGKILL failed for ES member pid {}: {err}",
                        key.pid
                    )));
                }
            }
        }
        Ok(killed)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = members;
        Err(crate::MacOsSensorError::EsTree(
            "macOS ES process tree termination unavailable on non-macOS host".to_owned(),
        ))
    }
}
