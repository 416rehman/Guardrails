// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Deletes one organisation's rows from every table that carries an `organisation_id` column, so
//! a table added later is purged without a list to keep in step.

use std::path::Path;

use grdr_model::CodedError;
use grdr_ports::OrgId;
use rusqlite::Connection;

use crate::store::sql_io_err;

const ORGANISATION_TABLES_SQL: &str = "SELECT name FROM sqlite_master
     WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name <> 'organisation'
       AND EXISTS (SELECT 1 FROM pragma_table_info(sqlite_master.name) WHERE name = 'organisation_id')
     ORDER BY name";

/// Deletes the organisation's rows inside the caller's transaction and returns how many went.
pub fn purge_organisation_rows(conn: &Connection, org: &OrgId) -> Result<usize, CodedError> {
    conn.execute_batch("PRAGMA defer_foreign_keys = ON;")
        .map_err(sql_io_err)?;
    let tables = organisation_tables(conn)?;
    let mut deleted = 0usize;
    for table in tables {
        let sql = format!("DELETE FROM {} WHERE organisation_id = ?1", quoted(&table));
        let count = conn
            .execute(&sql, rusqlite::params![org.as_str()])
            .map_err(sql_io_err)?;
        deleted = deleted.saturating_add(count);
    }
    Ok(deleted)
}

/// Opens a SQLite file and purges the organisation's rows in one transaction. A missing file
/// holds no rows.
pub fn purge_organisation_file(path: &Path, org: &OrgId) -> Result<usize, CodedError> {
    if !path.is_file() {
        return Ok(0);
    }
    let mut conn = Connection::open(path).map_err(sql_io_err)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(sql_io_err)?;
    purge_connection(&mut conn, org)
}

/// Deletes every row belonging to `org` with `secure_delete` enabled, then checkpoints and
/// compacts the file so deleted tenant payloads cannot remain in free pages or the `-wal` file.
pub(crate) fn purge_connection(conn: &mut Connection, org: &OrgId) -> Result<usize, CodedError> {
    conn.execute_batch("PRAGMA secure_delete = ON;")
        .map_err(sql_io_err)?;
    let tx = conn.transaction().map_err(sql_io_err)?;
    let deleted = purge_organisation_rows(&tx, org)?;
    tx.commit().map_err(sql_io_err)?;
    if deleted > 0 {
        conn.execute_batch(
            "PRAGMA wal_checkpoint(TRUNCATE); VACUUM; PRAGMA wal_checkpoint(TRUNCATE);",
        )
        .map_err(sql_io_err)?;
    }
    Ok(deleted)
}

/// Counts the organisation's rows across every organisation-keyed table.
pub fn count_organisation_rows(conn: &Connection, org: &OrgId) -> Result<usize, CodedError> {
    let mut total = 0usize;
    for table in organisation_tables(conn)? {
        let sql = format!(
            "SELECT COUNT(*) FROM {} WHERE organisation_id = ?1",
            quoted(&table)
        );
        let count: i64 = conn
            .query_row(&sql, rusqlite::params![org.as_str()], |row| row.get(0))
            .map_err(sql_io_err)?;
        total = total.saturating_add(usize::try_from(count).unwrap_or(usize::MAX));
    }
    Ok(total)
}

fn quoted(table: &str) -> String {
    format!("\"{}\"", table.replace('"', "\"\""))
}

fn organisation_tables(conn: &Connection) -> Result<Vec<String>, CodedError> {
    let mut stmt = conn.prepare(ORGANISATION_TABLES_SQL).map_err(sql_io_err)?;
    stmt.query_map([], |row| row.get::<_, String>(0))
        .map_err(sql_io_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql_io_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wal_purge_zeroes_deleted_rows_from_db_and_wal_files() {
        let dir = std::env::temp_dir().join(format!(
            "grdr-sqlite-shred-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("relational.sqlite3");
        let canary = "GRDR_CANARY_PURGE_ROW_869";
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 CREATE TABLE events (organisation_id TEXT, payload TEXT);
                 INSERT INTO events VALUES ('org_shred', 'GRDR_CANARY_PURGE_ROW_869');
                 INSERT INTO events VALUES ('org_keep', 'KEPT_TENANT_ROW');",
            )
            .unwrap();
        }
        let org_shred = OrgId::new("org_shred").unwrap();
        assert_eq!(purge_organisation_file(&db_path, &org_shred).unwrap(), 1);
        let db_bytes = std::fs::read(&db_path).unwrap();
        assert!(
            !db_bytes
                .windows(canary.len())
                .any(|w| w == canary.as_bytes()),
            "deleted row canary remained in SQLite database pages"
        );
        let wal_path = dir.join("relational.sqlite3-wal");
        if wal_path.exists() {
            let wal_bytes = std::fs::read(&wal_path).unwrap();
            assert!(wal_bytes.is_empty(), "WAL should be truncated after purge");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn purges_every_organisation_keyed_table_and_keeps_other_organisations() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE parent (organisation_id TEXT, id TEXT, PRIMARY KEY (organisation_id, id));
             CREATE TABLE child (organisation_id TEXT, parent_id TEXT,
                 FOREIGN KEY (organisation_id, parent_id) REFERENCES parent (organisation_id, id));
             CREATE TABLE added_later (organisation_id TEXT, payload TEXT);
             CREATE TABLE unkeyed (name TEXT);
             INSERT INTO parent VALUES ('org_a', 'p1'), ('org_b', 'p1');
             INSERT INTO child VALUES ('org_a', 'p1'), ('org_b', 'p1');
             INSERT INTO added_later VALUES ('org_a', 'secret'), ('org_b', 'kept');
             INSERT INTO unkeyed VALUES ('lease');",
        )
        .unwrap();
        let org_a = OrgId::new("org_a").unwrap();
        let org_b = OrgId::new("org_b").unwrap();
        assert_eq!(count_organisation_rows(&conn, &org_a).unwrap(), 3);
        let tx = conn.unchecked_transaction().unwrap();
        assert_eq!(purge_organisation_rows(&tx, &org_a).unwrap(), 3);
        tx.commit().unwrap();
        assert_eq!(count_organisation_rows(&conn, &org_a).unwrap(), 0);
        assert_eq!(count_organisation_rows(&conn, &org_b).unwrap(), 3);
        let unkeyed: i64 = conn
            .query_row("SELECT COUNT(*) FROM unkeyed", [], |row| row.get(0))
            .unwrap();
        assert_eq!(unkeyed, 1);
    }
}
