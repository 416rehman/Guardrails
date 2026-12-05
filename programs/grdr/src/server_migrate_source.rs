// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::path::{Path, PathBuf};

use grdr_crypto::sha256_hex;
use grdr_model::CodedError;
use grdr_server_config::state_layout::{
    self, DEPLOYMENT_ID_FILE, EMBEDDED_STORE_LEASE, EntryKind, JOBS_FILE, LayoutEntry,
    OUTBOX_JOBS_FILE, OUTBOX_OPERATOR_TABLES,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension};

use crate::fs_safe;
use crate::server_migrate::{
    CODE_MIGRATE_OUTBOX_NOT_EMPTY, CODE_MIGRATE_SOURCE_INVALID, CODE_MIGRATE_SOURCE_RUNNING,
};

/// The embedded entries present in the source directory, checked before anything moves.
pub(super) struct SourceInventory {
    pub(super) entries: Vec<(&'static LayoutEntry, PathBuf)>,
    /// Identifies the embedded install, so a resumed run can prove it reads the same source.
    pub(super) fingerprint: String,
}

impl SourceInventory {
    pub(super) fn path_of(&self, name: &str) -> Option<&Path> {
        self.entries
            .iter()
            .find(|(e, _)| e.name == name)
            .map(|(_, p)| p.as_path())
    }
}

/// Lists the source directory, refusing anything the server does not own, a running server
/// and an outbox this release cannot move.
pub(super) fn inspect_source(dir: &Path, now_ms: i64) -> Result<SourceInventory, CodedError> {
    fs_safe::reject_symlinks_on_existing_prefixes(dir)
        .map_err(|e| invalid(format!("Refused source directory: {e}")))?;
    let listing = fs::read_dir(dir).map_err(|e| {
        invalid(format!(
            "Failed reading source directory `{}`: {e}",
            dir.display()
        ))
    })?;
    let mut entries = Vec::new();
    let mut unknown = Vec::new();
    for item in listing {
        let item = item.map_err(|e| invalid(format!("Failed listing the source: {e}")))?;
        let name = item.file_name().to_string_lossy().to_string();
        let Some(entry) = state_layout::embedded_entry_for(&name) else {
            unknown.push(name);
            continue;
        };
        let file_type = item
            .file_type()
            .map_err(|e| invalid(format!("Failed inspecting `{name}`: {e}")))?;
        let expected = match entry.kind {
            EntryKind::Dir => file_type.is_dir(),
            EntryKind::File | EntryKind::Sqlite => file_type.is_file(),
        };
        if file_type.is_symlink() || !expected {
            return Err(invalid(format!(
                "Source entry `{name}` is a link or the wrong kind of entry."
            )));
        }
        if entry.name == name {
            entries.push((entry, item.path()));
        }
    }
    if !unknown.is_empty() {
        unknown.sort();
        return Err(CodedError::new(
            CODE_MIGRATE_SOURCE_INVALID,
            format!(
                "The source directory holds entries the embedded server does not own: {}.",
                unknown.join(", ")
            ),
            "Move them out of the data directory; the migration only moves what the server keeps there.",
        ));
    }
    let inventory = SourceInventory {
        fingerprint: fingerprint(dir, &entries)?,
        entries,
    };
    for required in [state_layout::RELATIONAL_FILE, state_layout::BUS_FILE] {
        if inventory.path_of(required).is_none() {
            return Err(invalid(format!(
                "Source directory `{}` has no {required}.",
                dir.display()
            )));
        }
    }
    if let Some(jobs) = inventory.path_of(JOBS_FILE) {
        refuse_running_server(jobs, now_ms)?;
    }
    if let Some(outbox) = inventory.path_of(OUTBOX_JOBS_FILE) {
        refuse_outbox_state(outbox)?;
    }
    Ok(inventory)
}

/// The deployment ID when the install has one, otherwise the source directory's path.
fn fingerprint(dir: &Path, entries: &[(&LayoutEntry, PathBuf)]) -> Result<String, CodedError> {
    let identity = match entries.iter().find(|(e, _)| e.name == DEPLOYMENT_ID_FILE) {
        Some((_, path)) => {
            fs::read(path).map_err(|e| invalid(format!("Failed reading the deployment ID: {e}")))?
        }
        None => fs::canonicalize(dir)
            .map_err(|e| invalid(format!("Failed resolving the source directory: {e}")))?
            .to_string_lossy()
            .as_bytes()
            .to_vec(),
    };
    Ok(sha256_hex(&identity))
}

fn refuse_running_server(jobs: &Path, now_ms: i64) -> Result<(), CodedError> {
    let conn = open_sqlite_readonly(jobs)?;
    if !table_exists(&conn, "lease")? {
        return Ok(());
    }
    let held: Option<(Option<String>, i64)> = conn
        .query_row(
            "SELECT holder, expiry_ms FROM lease WHERE name = ?1",
            [EMBEDDED_STORE_LEASE],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(migrate_sql_err)?;
    match held {
        Some((Some(holder), expiry_ms)) if expiry_ms > now_ms => Err(CodedError::new(
            CODE_MIGRATE_SOURCE_RUNNING,
            format!(
                "The embedded server (`{holder}`) still holds its store lease, so it is running."
            ),
            "Stop the embedded server, wait for its lease to lapse (about a minute), then retry.",
        )),
        _ => Ok(()),
    }
}

fn refuse_outbox_state(outbox: &Path) -> Result<(), CodedError> {
    let conn = open_sqlite_readonly(outbox)?;
    let mut held = Vec::new();
    for table in OUTBOX_OPERATOR_TABLES {
        if !table_exists(&conn, table)? {
            continue;
        }
        let rows: i64 = conn
            .query_row(&format!("SELECT COUNT(*) FROM \"{table}\""), [], |r| {
                r.get(0)
            })
            .map_err(migrate_sql_err)?;
        if rows > 0 {
            held.push(format!("{table}: {rows}"));
        }
    }
    if held.is_empty() {
        return Ok(());
    }
    Err(CodedError::new(
        CODE_MIGRATE_OUTBOX_NOT_EMPTY,
        format!(
            "The export outbox still holds destinations, dead letters or egress settings ({}); a cluster keeps its outbox in PostgreSQL and this release cannot move them.",
            held.join(", ")
        ),
        "Note each export destination's settings, delete the destinations and resolve their dead letters, migrate, then add the destinations again on the cluster.",
    ))
}

pub(super) fn table_exists(conn: &Connection, table: &str) -> Result<bool, CodedError> {
    conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [table],
        |r| r.get::<_, i64>(0),
    )
    .map(|n| n > 0)
    .map_err(migrate_sql_err)
}

pub(super) fn open_sqlite_readonly(path: &Path) -> Result<Connection, CodedError> {
    Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(migrate_sql_err)
}

pub(super) fn migrate_sql_err(err: rusqlite::Error) -> CodedError {
    CodedError::new(
        CODE_MIGRATE_SOURCE_INVALID,
        format!("Migration SQLite query failed: {err}"),
        "Verify source SQLite databases are readable and valid.",
    )
}

fn invalid(detail: String) -> CodedError {
    CodedError::new(
        CODE_MIGRATE_SOURCE_INVALID,
        detail,
        "Point --from-data-dir at the stopped embedded server's data directory.",
    )
}
