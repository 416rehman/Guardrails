// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! SQLite WAL cold tier for lineage edges and ended sessions that leave the session hot caches
//! (`docs/design/06`, `docs/design/11` section 4). It is swap, not history: every start empties
//! it, because the hot caches it backs do not survive a restart either.

use std::path::Path;
use std::sync::{Arc, Mutex};

use grdr_schema::cold_store::{ColdRow, ColdStore, ColdStoreError, ColdTable};
use grdr_schema::limits::EndpointSessionLimits;
use rusqlite::{Connection, TransactionBehavior, params};

use crate::recorder::RecorderError;
use crate::recorder_retention::enforce_sqlite_sidecars_private;
use crate::sqlite_open::open_private_connection;

const EDGES_TABLE: &str = "cold_edges";
const SESSIONS_TABLE: &str = "cold_sessions";

/// A handle to one spill database; clones share it, so the lineage graph and the session
/// registry each hold one.
#[derive(Debug, Clone)]
pub struct SessionSpillDb {
    shared: Arc<Mutex<SpillTables>>,
}

#[derive(Debug)]
struct SpillTables {
    conn: Connection,
    cold_edges_max: usize,
    cold_sessions_max: usize,
}

impl SessionSpillDb {
    /// Opens `session-spill.db` at `path`, creating it and discarding rows an earlier run left.
    pub fn open_fresh(
        path: impl AsRef<Path>,
        limits: &EndpointSessionLimits,
    ) -> Result<Self, RecorderError> {
        let target = path.as_ref();
        let conn = open_private_connection(target)?;
        conn.execute_batch(&format!(
            "PRAGMA journal_mode = WAL;\
             PRAGMA synchronous = NORMAL;\
             PRAGMA secure_delete = ON;\
             CREATE TABLE IF NOT EXISTS {EDGES_TABLE} (\
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,\
                 key TEXT NOT NULL,\
                 link TEXT NOT NULL,\
                 payload BLOB NOT NULL\
             );\
             CREATE INDEX IF NOT EXISTS idx_{EDGES_TABLE}_key ON {EDGES_TABLE} (key);\
             CREATE INDEX IF NOT EXISTS idx_{EDGES_TABLE}_link ON {EDGES_TABLE} (link);\
             CREATE TABLE IF NOT EXISTS {SESSIONS_TABLE} (\
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,\
                 key TEXT NOT NULL UNIQUE,\
                 link TEXT NOT NULL,\
                 payload BLOB NOT NULL\
             );\
             DELETE FROM {EDGES_TABLE};\
             DELETE FROM {SESSIONS_TABLE};"
        ))
        .map_err(|err| RecorderError::Sqlite {
            detail: err.to_string(),
        })?;
        enforce_sqlite_sidecars_private(target)?;
        Ok(Self {
            shared: Arc::new(Mutex::new(SpillTables {
                conn,
                cold_edges_max: limits.cold_lineage_edges_max,
                cold_sessions_max: limits.cold_sessions_max,
            })),
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, SpillTables>, ColdStoreError> {
        self.shared.lock().map_err(|_| ColdStoreError {
            detail: "GRDR-LSTORE-0020: session spill store lock poisoned".to_owned(),
        })
    }
}

impl SpillTables {
    fn table(&self, table: ColdTable) -> (&'static str, usize) {
        match table {
            ColdTable::LineageEdges => (EDGES_TABLE, self.cold_edges_max),
            ColdTable::Sessions => (SESSIONS_TABLE, self.cold_sessions_max),
        }
    }

    fn select(
        &self,
        table: ColdTable,
        column: &str,
        value: &str,
    ) -> Result<Vec<Vec<u8>>, rusqlite::Error> {
        let (name, _) = self.table(table);
        let mut stmt = self.conn.prepare(&format!(
            "SELECT payload FROM {name} WHERE {column} = ?1 ORDER BY seq"
        ))?;
        stmt.query_map(params![value], |row| row.get(0))?.collect()
    }
}

impl ColdStore for SessionSpillDb {
    fn append(&mut self, table: ColdTable, rows: &[ColdRow]) -> Result<(), ColdStoreError> {
        let mut tables = self.lock()?;
        let (name, cold_max) = tables.table(table);
        let keep = i64::try_from(cold_max).unwrap_or(i64::MAX);
        let tx = tables
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_error)?;
        {
            let mut insert = tx
                .prepare(&format!(
                    "INSERT INTO {name} (key, link, payload) VALUES (?1, ?2, ?3)"
                ))
                .map_err(sql_error)?;
            for row in rows {
                insert
                    .execute(params![row.key, row.link, row.payload])
                    .map_err(sql_error)?;
            }
        }
        tx.execute(
            &format!(
                "DELETE FROM {name} WHERE seq IN \
                 (SELECT seq FROM {name} ORDER BY seq DESC LIMIT -1 OFFSET ?1)"
            ),
            params![keep],
        )
        .map_err(sql_error)?;
        tx.commit().map_err(sql_error)
    }

    fn by_key(&self, table: ColdTable, key: &str) -> Result<Vec<Vec<u8>>, ColdStoreError> {
        self.lock()?.select(table, "key", key).map_err(sql_error)
    }

    fn by_link(&self, table: ColdTable, link: &str) -> Result<Vec<Vec<u8>>, ColdStoreError> {
        self.lock()?.select(table, "link", link).map_err(sql_error)
    }

    fn take_by_key(&mut self, table: ColdTable, key: &str) -> Result<Vec<Vec<u8>>, ColdStoreError> {
        let mut tables = self.lock()?;
        let (name, _) = tables.table(table);
        let tx = tables
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_error)?;
        let payloads = {
            let mut stmt = tx
                .prepare(&format!(
                    "SELECT payload FROM {name} WHERE key = ?1 ORDER BY seq"
                ))
                .map_err(sql_error)?;
            stmt.query_map(params![key], |row| row.get(0))
                .map_err(sql_error)?
                .collect::<Result<Vec<Vec<u8>>, _>>()
                .map_err(sql_error)?
        };
        tx.execute(&format!("DELETE FROM {name} WHERE key = ?1"), params![key])
            .map_err(sql_error)?;
        tx.commit().map_err(sql_error)?;
        Ok(payloads)
    }
}

fn sql_error(err: rusqlite::Error) -> ColdStoreError {
    ColdStoreError {
        detail: format!("GRDR-LSTORE-0020: session spill store query failed: {err}"),
    }
}
