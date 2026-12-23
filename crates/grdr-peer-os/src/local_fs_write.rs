// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Atomic no-follow file writes extracted from `local_fs.rs`.

use std::path::Path;

#[cfg(unix)]
use crate::unix_local_fs::{self, FilePrivacy, WriteParentPolicy};

#[cfg(not(unix))]
use {
    crate::local_fs::{
        check_no_ancestor_symlinks_impl, ensure_dir_nofollow_impl, is_symlink_or_reparse,
        reject_path_traversal,
    },
    std::fs::{self, OpenOptions},
    std::io::Write,
};

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

pub fn atomic_write_private_in_verified_dir(path: &Path, bytes: &[u8]) -> Result<(), String> {
    atomic_write_nofollow_inner(path, bytes, true, false)
}

pub(super) fn atomic_write_nofollow_impl(
    path: &Path,
    bytes: &[u8],
    private_file: bool,
) -> Result<(), String> {
    atomic_write_nofollow_inner(path, bytes, private_file, true)
}

fn atomic_write_nofollow_inner(
    path: &Path,
    bytes: &[u8],
    private_file: bool,
    harden_parent_dir: bool,
) -> Result<(), String> {
    #[cfg(unix)]
    {
        let privacy = if private_file {
            FilePrivacy::Private
        } else {
            FilePrivacy::Shared
        };
        let parent_policy = if harden_parent_dir {
            WriteParentPolicy::Harden
        } else {
            WriteParentPolicy::VerifiedOnly
        };
        unix_local_fs::atomic_write_nofollow(path, bytes, privacy, parent_policy)
    }
    #[cfg(not(unix))]
    {
        reject_path_traversal(path)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if harden_parent_dir {
            ensure_dir_nofollow_impl(parent, private_file)?;
        } else {
            check_no_ancestor_symlinks_impl(path)?;
            ensure_dir_nofollow_impl(parent, false)?;
        }

        if let Ok(meta) = fs::symlink_metadata(path)
            && (is_symlink_or_reparse(&meta) || !meta.file_type().is_file())
        {
            return Err(format!(
                "refusing symlink or non-regular target at {}",
                path.display()
            ));
        }

        let leaf = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("invalid UTF-8 target filename at {}", path.display()))?;
        let tmp_path = parent.join(format!(
            ".{leaf}.{}.{}.tmp",
            std::process::id(),
            uuid::Uuid::now_v7().simple()
        ));

        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            if private_file {
                // GENERIC_WRITE (0x4000_0000) | READ_CONTROL (0x0002_0000) | WRITE_DAC (0x0004_0000)
                opts.access_mode(0x4006_0000);
            }
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }

        let mut tmp = opts
            .open(&tmp_path)
            .map_err(|e| format!("failed creating {}: {e}", tmp_path.display()))?;
        let write_res = (|| -> Result<(), String> {
            tmp.write_all(bytes)
                .map_err(|e| format!("failed writing {}: {e}", tmp_path.display()))?;
            tmp.sync_all()
                .map_err(|e| format!("failed syncing {}: {e}", tmp_path.display()))?;
            #[cfg(windows)]
            if private_file {
                crate::fs_open::set_private_file_mode(&tmp).map_err(|e| {
                    format!("failed setting permissions on {}: {e}", tmp_path.display())
                })?;
            }
            Ok(())
        })();
        drop(tmp);

        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed committing {}: {err}", path.display()));
        }
        Ok(())
    }
}
