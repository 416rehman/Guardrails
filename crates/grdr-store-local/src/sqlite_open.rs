// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The one way the local store opens a SQLite file: verified parent, no symlinked family,
//! no swap during open, owner-only permissions.

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use rusqlite::Connection;

use crate::fs_hardening::{ensure_verified_parent_dir, redact_path_label, set_private_file_perms};
use crate::recorder::RecorderError;
use crate::recorder_retention::ensure_sqlite_family_not_symlink;

pub(crate) fn open_private_connection(target: &Path) -> Result<Connection, RecorderError> {
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_verified_parent_dir(parent)
            .map_err(|detail| RecorderError::InvalidArgument { detail })?;
    }
    ensure_sqlite_family_not_symlink(target)?;
    #[cfg(unix)]
    let pre_meta = std::fs::symlink_metadata(target).ok();

    let conn = Connection::open(target).map_err(|err| RecorderError::Sqlite {
        detail: format!("open {}: {err}", redact_path_label(target)),
    })?;
    ensure_sqlite_family_not_symlink(target)?;
    #[cfg(unix)]
    if let Some(pre) = pre_meta {
        let post = std::fs::symlink_metadata(target).map_err(|err| RecorderError::Sqlite {
            detail: format!("re-stat {}: {err}", redact_path_label(target)),
        })?;
        if pre.dev() != post.dev() || pre.ino() != post.ino() {
            return Err(RecorderError::InvalidArgument {
                detail: format!(
                    "recorder file swapped during open at {}",
                    redact_path_label(target)
                ),
            });
        }
    }
    set_private_file_perms(target).map_err(|detail| RecorderError::InvalidArgument { detail })?;
    Ok(conn)
}
