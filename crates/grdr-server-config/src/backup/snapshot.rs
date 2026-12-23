// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::Path;
use std::time::Duration;

use grdr_model::CodedError;
use rusqlite::{Connection, OpenFlags};

use super::error::{CODE_BACKUP_IO, sqlite_error};

/// Writes a consistent, compacted copy of a database that may be open for writing.
pub(super) fn copy_database(
    source: &Path,
    dest: &Path,
    busy_timeout: Duration,
) -> Result<(), CodedError> {
    let conn = Connection::open_with_flags(
        source,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|err| sqlite_error("open", source, &err))?;
    conn.busy_timeout(busy_timeout)
        .map_err(|err| sqlite_error("configure", source, &err))?;
    let dest_text = dest.to_str().ok_or_else(|| {
        CodedError::new(
            CODE_BACKUP_IO,
            format!("The path `{}` is not valid UTF-8.", dest.display()),
            "Use a backup folder whose path is plain text.",
        )
    })?;
    conn.execute("VACUUM INTO ?1", [dest_text])
        .map_err(|err| sqlite_error("copy", source, &err))?;
    Ok(())
}

/// Whether SQLite finds the database sound.
pub(super) fn check_database(path: &Path) -> Result<(), CodedError> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|err| sqlite_error("open", path, &err))?;
    let verdict: String = conn
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(|err| sqlite_error("check", path, &err))?;
    if verdict == "ok" {
        return Ok(());
    }
    Err(super::error::tampered(format!(
        "The database `{}` failed SQLite's integrity check: {verdict}.",
        path.display()
    )))
}
