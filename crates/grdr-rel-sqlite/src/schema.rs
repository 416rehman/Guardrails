// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::time::{Duration, Instant};

use jiff::Timestamp;
use rusqlite::{Connection, ErrorCode, OpenFlags, TransactionBehavior};

use grdr_model::CodedError;
use grdr_ports::{
    DEVICE_LAST_SEEN_INDEX_SQL, DialectMigration, MigrationRecord, MigrationStep,
    SQLITE_CORE_TABLES_SQL, SQLITE_JUDGE_VERDICT_CACHE_SQL, SQLITE_NO_OP_SQL,
    SQLITE_OPERATOR_KV_SQL, SQLITE_TOKEN_USE_LEDGER_SQL, STEP_CORE_TABLES,
    STEP_DEVICE_LAST_SEEN_INDEX, STEP_ENTITY_SEARCH, STEP_JOBS_AND_OUTBOX,
    STEP_JUDGE_VERDICT_CACHE, STEP_OPERATOR_KV, STEP_OPERATOR_KV_REALM, STEP_OPERATOR_KV_ROLE,
    STEP_TOKEN_USE_LEDGER, SchemaApply, SchemaLedger, SchemaReport, SchemaStatus, run_schema,
};

use crate::store::SqliteRelationalStore;

pub const CODE_REL_IO: &str = "GRDR-REL-0001";
pub const CODE_REL_MIGRATION: &str = "GRDR-REL-0002";
pub const CODE_REL_CODEC: &str = "GRDR-REL-0003";

const LEDGER_SQL: &str = "CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    phase TEXT NOT NULL,
    release TEXT NOT NULL,
    requires INTEGER NOT NULL,
    applied_at TEXT NOT NULL
);";

const LEGACY_CORE_NAME: &str = "0001_initial_embedded_schema";

const LEDGER_SELECT_SQL: &str = "SELECT version, name, phase, release, requires, applied_at
     FROM schema_migrations ORDER BY version ASC";

const ENTITY_SEARCH_SQL: &str = r#"
CREATE VIRTUAL TABLE IF NOT EXISTS entity_fts USING fts5(
    organisation_id UNINDEXED,
    entity_kind UNINDEXED,
    entity_id UNINDEXED,
    parent_key UNINDEXED,
    title,
    subtitle
);
"#;

const JOBS_AND_OUTBOX_SQL: &str =
    "SELECT 1; -- Jobs and outbox live in outbox-jobs.sqlite3 for embedded installs";

pub const SQLITE_MIGRATIONS: &[DialectMigration] = &[
    DialectMigration {
        step: &STEP_CORE_TABLES,
        sql: SQLITE_CORE_TABLES_SQL,
    },
    DialectMigration {
        step: &STEP_ENTITY_SEARCH,
        sql: ENTITY_SEARCH_SQL,
    },
    DialectMigration {
        step: &STEP_DEVICE_LAST_SEEN_INDEX,
        sql: DEVICE_LAST_SEEN_INDEX_SQL,
    },
    DialectMigration {
        step: &STEP_JOBS_AND_OUTBOX,
        sql: JOBS_AND_OUTBOX_SQL,
    },
    DialectMigration {
        step: &STEP_OPERATOR_KV,
        sql: SQLITE_OPERATOR_KV_SQL,
    },
    DialectMigration {
        step: &STEP_TOKEN_USE_LEDGER,
        sql: SQLITE_TOKEN_USE_LEDGER_SQL,
    },
    DialectMigration {
        step: &STEP_OPERATOR_KV_REALM,
        sql: SQLITE_NO_OP_SQL,
    },
    DialectMigration {
        step: &STEP_OPERATOR_KV_ROLE,
        sql: SQLITE_NO_OP_SQL,
    },
    DialectMigration {
        step: &STEP_JUDGE_VERDICT_CACHE,
        sql: SQLITE_JUDGE_VERDICT_CACHE_SQL,
    },
];

struct LockTiming {
    wait: Duration,
    poll: Duration,
    busy_timeout: Duration,
}

struct SqliteLedger<'t> {
    tx: &'t rusqlite::Transaction<'t>,
}

impl SchemaLedger for SqliteLedger<'_> {
    fn applied(&mut self) -> Result<Vec<MigrationRecord>, CodedError> {
        read_ledger(self.tx)
    }

    fn apply(&mut self, step: &MigrationStep, sql: &str) -> Result<(), CodedError> {
        self.tx
            .execute_batch(LEDGER_SQL)
            .map_err(|e| migration_err(step, "creating schema_migrations", &e))?;
        self.tx
            .execute_batch(sql)
            .map_err(|e| migration_err(step, "applying", &e))?;
        self.tx
            .execute(
                "INSERT INTO schema_migrations (version, name, phase, release, requires, applied_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![
                    i64::from(step.version),
                    step.name,
                    step.phase.as_str(),
                    step.release,
                    i64::from(step.requires),
                    Timestamp::now().to_string()
                ],
            )
            .map_err(|e| migration_err(step, "recording", &e))?;
        Ok(())
    }
}

impl SqliteRelationalStore {
    pub fn apply_schema(&self, apply: SchemaApply) -> Result<SchemaReport, CodedError> {
        let mut conn = self.lock_conn()?;
        migrate_connection(&mut conn, SQLITE_MIGRATIONS, apply)
    }

    pub fn schema_status(&self) -> Result<SchemaStatus, CodedError> {
        Ok(self.apply_schema(SchemaApply::Inspect)?.status)
    }

    /// Reads the schema status of a database file without creating or changing it.
    pub fn inspect_file(path: &Path) -> Result<SchemaStatus, CodedError> {
        let inspect_error = |err: &dyn std::fmt::Display| {
            CodedError::new(
                CODE_REL_IO,
                format!(
                    "Failed opening SQLite relational DB {} read-only: {err}",
                    path.display()
                ),
                "Verify the --data-dir path and its permissions.",
            )
        };
        reject_symlink_path(path)?;
        match fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return SchemaStatus::compute(SQLITE_MIGRATIONS, Vec::new());
            }
            Err(err) => return Err(inspect_error(&err)),
        }
        let mut conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|err| inspect_error(&err))?;
        conn.busy_timeout(sqlite_busy_timeout()?)
            .map_err(pragma_err)?;
        Ok(migrate_connection(&mut conn, SQLITE_MIGRATIONS, SchemaApply::Inspect)?.status)
    }
}

pub(crate) fn open_migrated(
    conn: &mut Connection,
    catalogue: &[DialectMigration],
    apply: SchemaApply,
) -> Result<SchemaReport, CodedError> {
    let timing = LockTiming::from_limits()?;
    conn.busy_timeout(timing.wait).map_err(pragma_err)?;
    ensure_wal(conn, &timing)?;
    conn.execute_batch("PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;")
        .map_err(pragma_err)?;
    let report = migrate_connection(conn, catalogue, apply)?;
    conn.busy_timeout(timing.busy_timeout).map_err(pragma_err)?;
    Ok(report)
}

impl LockTiming {
    fn from_limits() -> Result<Self, CodedError> {
        let limits = grdr_schema::limits::load_embedded_limits().map_err(|e| {
            CodedError::new(
                CODE_REL_IO,
                format!("Failed loading contracts/limits.toml: {e}"),
                "Rebuild the program from a release with a valid limits file.",
            )
        })?;
        let relational = limits.server.relational;
        Ok(Self {
            wait: Duration::from_millis(relational.migration_lock_wait_ms),
            poll: Duration::from_millis(relational.migration_lock_poll_ms.max(1)),
            busy_timeout: Duration::from_millis(relational.sqlite_busy_timeout_ms),
        })
    }
}

pub(crate) fn sqlite_busy_timeout() -> Result<Duration, CodedError> {
    Ok(LockTiming::from_limits()?.busy_timeout)
}

pub(crate) fn reject_symlink_path(path: &Path) -> Result<(), CodedError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        match fs::symlink_metadata(parent) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(CodedError::new(
                    CODE_REL_IO,
                    format!(
                        "Refused symlinked directory component {} for SQLite DB.",
                        parent.display()
                    ),
                    "Use a real non-symlink directory in --data-dir.",
                ));
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(CodedError::new(
                    CODE_REL_IO,
                    format!(
                        "Failed inspecting SQLite directory {}: {err}",
                        parent.display()
                    ),
                    "Verify directory permissions in --data-dir.",
                ));
            }
        }
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => Err(CodedError::new(
            CODE_REL_IO,
            format!(
                "Refused symlink or non-regular SQLite DB path {}.",
                path.display()
            ),
            "Replace symlinks or special files with a regular SQLite file.",
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CodedError::new(
            CODE_REL_IO,
            format!("Failed inspecting SQLite DB path {}: {err}", path.display()),
            "Verify SQLite file path and permissions.",
        )),
    }
}

/// Changing journal mode can return SQLITE_BUSY without invoking the busy handler.
fn ensure_wal(conn: &Connection, timing: &LockTiming) -> Result<(), CodedError> {
    let deadline = Instant::now().checked_add(timing.wait);
    loop {
        match switch_to_wal(conn) {
            Ok(()) => return Ok(()),
            Err(err) if is_busy(&err) && deadline.is_some_and(|d| Instant::now() < d) => {
                std::thread::sleep(timing.poll);
            }
            Err(err) => return Err(pragma_err(err)),
        }
    }
}

fn switch_to_wal(conn: &Connection) -> Result<(), rusqlite::Error> {
    let mode: String = conn.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    if mode.eq_ignore_ascii_case("wal") || mode.eq_ignore_ascii_case("memory") {
        return Ok(());
    }
    conn.query_row("PRAGMA journal_mode = WAL", [], |row| {
        row.get::<_, String>(0)
    })?;
    Ok(())
}

fn is_busy(err: &rusqlite::Error) -> bool {
    matches!(
        err.sqlite_error_code(),
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

fn pragma_err(err: rusqlite::Error) -> CodedError {
    CodedError::new(
        CODE_REL_IO,
        format!("Failed applying SQLite WAL pragmas: {err}"),
        "Check SQLite database file permissions.",
    )
}

fn migrate_connection(
    conn: &mut Connection,
    catalogue: &[DialectMigration],
    apply: SchemaApply,
) -> Result<SchemaReport, CodedError> {
    let behavior = if apply == SchemaApply::Inspect {
        TransactionBehavior::Deferred
    } else {
        TransactionBehavior::Exclusive
    };
    let tx = conn.transaction_with_behavior(behavior).map_err(|e| {
        CodedError::new(
            CODE_REL_MIGRATION,
            format!("Failed locking the relational database for migration: {e}"),
            "Verify no other process holds the database open for writing.",
        )
    })?;
    if apply != SchemaApply::Inspect && ledger_column_count(&tx)? == 3 {
        let applied = read_ledger(&tx)?;
        SchemaStatus::compute(catalogue, applied)?.ensure_runnable()?;
        tx.execute_batch(
            "ALTER TABLE schema_migrations ADD COLUMN phase TEXT;
             ALTER TABLE schema_migrations ADD COLUMN release TEXT;
             ALTER TABLE schema_migrations ADD COLUMN requires INTEGER;",
        )
        .map_err(ledger_err)?;
        tx.execute(
            "UPDATE schema_migrations SET name = ?1, phase = ?2, release = ?3, requires = ?4
             WHERE version = ?5 AND name = ?6",
            rusqlite::params![
                STEP_CORE_TABLES.name,
                STEP_CORE_TABLES.phase.as_str(),
                STEP_CORE_TABLES.release,
                STEP_CORE_TABLES.requires,
                STEP_CORE_TABLES.version,
                LEGACY_CORE_NAME,
            ],
        )
        .map_err(ledger_err)?;
    }
    let report = run_schema(&mut SqliteLedger { tx: &tx }, catalogue, apply)?;
    tx.commit().map_err(|e| {
        CodedError::new(
            CODE_REL_MIGRATION,
            format!("Failed committing schema migrations: {e}"),
            "Check disk space and permissions.",
        )
    })?;
    Ok(report)
}

pub(crate) fn read_ledger(conn: &Connection) -> Result<Vec<MigrationRecord>, CodedError> {
    let columns = ledger_column_count(conn)?;
    let sql = match columns {
        0 => return Ok(Vec::new()),
        3 => {
            "SELECT version, name, '', '', NULL, applied_at
              FROM schema_migrations ORDER BY version ASC"
        }
        _ => LEDGER_SELECT_SQL,
    };
    let mut stmt = conn.prepare(sql).map_err(ledger_err)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<i64>>(4)?,
                row.get::<_, String>(5)?,
            ))
        })
        .map_err(ledger_err)?;
    let mut out = Vec::new();
    for item in rows {
        let (version, name, phase, release, requires, applied_at) = item.map_err(ledger_err)?;
        let version = u32::try_from(version).map_err(|_| {
            CodedError::new(
                CODE_REL_MIGRATION,
                format!("schema_migrations holds an out-of-range version {version}."),
                "Restore the relational database from a backup.",
            )
        })?;
        if columns == 3 && version == STEP_CORE_TABLES.version && name == LEGACY_CORE_NAME {
            out.push(MigrationRecord {
                version,
                name: STEP_CORE_TABLES.name.into(),
                phase: STEP_CORE_TABLES.phase,
                release: STEP_CORE_TABLES.release.into(),
                requires: STEP_CORE_TABLES.requires,
                applied_at,
            });
            continue;
        }
        out.push(MigrationRecord::from_stored(
            version,
            name,
            phase.as_deref().unwrap_or_default(),
            release.unwrap_or_default(),
            requires.and_then(|r| u32::try_from(r).ok()),
            applied_at,
        ));
    }
    Ok(out)
}

fn ledger_column_count(conn: &Connection) -> Result<i64, CodedError> {
    conn.query_row(
        "SELECT COUNT(*) FROM pragma_table_info('schema_migrations')",
        [],
        |row| row.get(0),
    )
    .map_err(ledger_err)
}

fn ledger_err(err: rusqlite::Error) -> CodedError {
    CodedError::new(
        CODE_REL_MIGRATION,
        format!("Failed reading schema_migrations: {err}"),
        "Restore the relational database from a backup taken by this release.",
    )
}

fn migration_err(step: &MigrationStep, action: &str, err: &rusqlite::Error) -> CodedError {
    CodedError::new(
        CODE_REL_MIGRATION,
        format!(
            "Failed {action} migration {} `{}`: {err}",
            step.version, step.name
        ),
        "Check SQLite FTS5 availability, disk space and database permissions.",
    )
}
