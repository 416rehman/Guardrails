// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::{Mutex, MutexGuard};

use rusqlite::Connection;
use rusqlite::types::Value;
use serde::Serialize;
use serde::de::DeserializeOwned;

use grdr_model::CodedError;
use grdr_ports::{EntityKind, SchemaApply, SingleCtx, TenantCtx};

use crate::config::{CODE_PG_CODEC, CODE_PG_IO, PostgresConfig, PostgresTransport};
use crate::dialect::{rls_session_statements, rls_write_statements};
use crate::migrations::OFFLINE_MIGRATIONS;
use crate::pool::{PgConnectionPool, PgPoolStats};
use crate::schema_pg::migrate_offline;
use crate::wire::WireStatement;

/// Organisation-keyed tables in the current schema (the directory excluded), quoted, ordered so a
/// table referencing another comes first.
const ORGANISATION_TABLES_SQL: &str = "
WITH RECURSIVE tenant_table AS (
    SELECT relation.oid FROM pg_catalog.pg_class AS relation
    WHERE relation.relkind IN ('r', 'p')
      AND relation.relnamespace = to_regnamespace(current_schema())
      AND relation.relname <> 'organisation'
      AND EXISTS (
          SELECT FROM pg_catalog.pg_attribute AS column_info
          WHERE column_info.attrelid = relation.oid
            AND column_info.attname = 'organisation_id'
            AND NOT column_info.attisdropped
      )
), edge AS (
    SELECT DISTINCT conrelid AS child, confrelid AS parent FROM pg_catalog.pg_constraint
    WHERE contype = 'f' AND conrelid <> confrelid
      AND conrelid IN (SELECT oid FROM tenant_table)
      AND confrelid IN (SELECT oid FROM tenant_table)
), level (oid, depth) AS (
    SELECT oid, 0 FROM tenant_table
    UNION ALL
    SELECT edge.parent, level.depth + 1 FROM level JOIN edge ON edge.child = level.oid
    WHERE level.depth < 32
)
SELECT format('%I.%I', namespace.nspname, relation.relname)
FROM level
JOIN pg_catalog.pg_class AS relation ON relation.oid = level.oid
JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = relation.relnamespace
GROUP BY namespace.nspname, relation.relname
ORDER BY max(level.depth), relation.relname";

const OFFLINE_ORGANISATION_TABLES_SQL: &str = "SELECT name FROM sqlite_master
     WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name <> 'organisation'
       AND EXISTS (SELECT 1 FROM pragma_table_info(sqlite_master.name) WHERE name = 'organisation_id')
     ORDER BY name";

#[derive(Debug)]
pub(crate) enum StoreBackend {
    OfflineSqlite(Mutex<Connection>),
    WireTcp,
}

#[derive(Debug)]
pub struct PostgresRelationalStore {
    pub(crate) config: Box<PostgresConfig>,
    pub(crate) backend: StoreBackend,
    pub(crate) pool: Option<Box<PgConnectionPool>>,
}

impl PostgresRelationalStore {
    pub fn open_offline() -> Result<Self, CodedError> {
        let mut conn = Connection::open_in_memory().map_err(pg_sql_err)?;
        migrate_offline(&mut conn, OFFLINE_MIGRATIONS, SchemaApply::Additive)?;
        Ok(Self {
            config: Box::new(PostgresConfig::offline()),
            backend: StoreBackend::OfflineSqlite(Mutex::new(conn)),
            pool: None,
        })
    }

    pub fn connect(config: PostgresConfig) -> Result<Self, CodedError> {
        config.validate()?;
        match &config.transport {
            PostgresTransport::OfflineEmbedded => Self::open_offline(),
            PostgresTransport::TcpWire { .. } => {
                let pool = PgConnectionPool::new(&config)?;
                let _ = pool.execute_simple("SELECT 1", config.connect_timeout_ms)?;
                Ok(Self {
                    config: Box::new(config),
                    backend: StoreBackend::WireTcp,
                    pool: Some(Box::new(pool)),
                })
            }
        }
    }

    pub fn pool_stats(&self) -> Result<Option<PgPoolStats>, CodedError> {
        match &self.pool {
            Some(pool) => Ok(Some(pool.stats()?)),
            None => Ok(None),
        }
    }

    pub fn config(&self) -> &PostgresConfig {
        &self.config
    }

    pub fn rls_guard_sql_for_read(&self, ctx: &TenantCtx) -> Result<Vec<String>, CodedError> {
        rls_session_statements(ctx)
    }

    pub fn rls_guard_sql_for_write(&self, ctx: &SingleCtx) -> Result<Vec<String>, CodedError> {
        rls_write_statements(ctx)
    }

    /// Deletes all tenant rows for `ctx` under the database session RLS guard, from every table
    /// in the schema that carries an `organisation_id` column, children before parents.
    pub fn purge_organisation(&self, ctx: &SingleCtx) -> Result<(), CodedError> {
        let rls = self.rls_guard_sql_for_write(ctx)?;
        let org = ctx.organisation_id().as_str().to_string();
        if !matches!(self.backend, StoreBackend::WireTcp) {
            let mut conn = self.lock_offline()?;
            let tx = conn.transaction().map_err(pg_sql_err)?;
            tx.execute_batch("PRAGMA defer_foreign_keys = ON;")
                .map_err(pg_sql_err)?;
            let tables: Vec<String> = {
                let mut stmt = tx
                    .prepare(OFFLINE_ORGANISATION_TABLES_SQL)
                    .map_err(pg_sql_err)?;
                stmt.query_map([], |row| row.get::<_, String>(0))
                    .map_err(pg_sql_err)?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(pg_sql_err)?
            };
            for table in tables {
                tx.execute(
                    &format!(
                        "DELETE FROM \"{}\" WHERE organisation_id = ?1",
                        table.replace('"', "\"\"")
                    ),
                    rusqlite::params![&org],
                )
                .map_err(pg_sql_err)?;
            }
            tx.commit().map_err(pg_sql_err)?;
            return Ok(());
        }
        let listed = self.execute_wire_statements(
            &[],
            &[WireStatement {
                sql: ORGANISATION_TABLES_SQL,
                params: vec![],
            }],
        )?;
        let deletes: Vec<String> = listed
            .first()
            .into_iter()
            .flatten()
            .filter_map(|row| row.first().cloned().flatten())
            .map(|table| format!("DELETE FROM {table} WHERE organisation_id = $1"))
            .collect();
        if deletes.is_empty() {
            return Ok(());
        }
        let statements: Vec<WireStatement<'_>> = deletes
            .iter()
            .map(|sql| WireStatement {
                sql,
                params: vec![Some(org.clone())],
            })
            .collect();
        self.execute_wire_statements(&rls, &statements)?;
        Ok(())
    }

    pub(crate) fn lock_offline(&self) -> Result<MutexGuard<'_, Connection>, CodedError> {
        match &self.backend {
            StoreBackend::OfflineSqlite(m) => m.lock().map_err(|_| {
                CodedError::new(
                    CODE_PG_IO,
                    "PostgreSQL offline store mutex poisoned.",
                    "Recreate PostgresRelationalStore.",
                )
            }),
            StoreBackend::WireTcp => Err(CodedError::new(
                CODE_PG_IO,
                "Offline SQLite connection requested on TcpWire store.",
                "Use wire execution helper for TcpWire mode.",
            )),
        }
    }

    pub(crate) fn execute_wire_statements(
        &self,
        rls_stmts: &[String],
        statements: &[WireStatement<'_>],
    ) -> Result<Vec<Vec<Vec<Option<String>>>>, CodedError> {
        let Some(pool) = &self.pool else {
            return Err(CodedError::new(
                CODE_PG_IO,
                "Wire execution requested on OfflineEmbedded store.",
                "Connect with a postgres:// DSN.",
            ));
        };
        pool.execute_tx(rls_stmts, statements)
    }
}

pub(crate) fn pg_sql_err(err: rusqlite::Error) -> CodedError {
    CodedError::new(
        CODE_PG_IO,
        format!("PostgreSQL adapter query failed: {err}"),
        "Inspect relational store state.",
    )
}

pub(crate) fn encode_json<T: Serialize>(value: &T) -> Result<String, CodedError> {
    serde_json::to_string(value).map_err(|e| {
        CodedError::new(
            CODE_PG_CODEC,
            format!("Failed encoding PostgreSQL JSON entity: {e}"),
            "Check entity payload fields.",
        )
    })
}

pub(crate) fn decode_json<T: DeserializeOwned>(raw: &str) -> Result<T, CodedError> {
    serde_json::from_str(raw).map_err(|e| {
        CodedError::new(
            CODE_PG_CODEC,
            format!("Failed decoding PostgreSQL JSON entity: {e}"),
            "Inspect stored JSON payload integrity.",
        )
    })
}

pub(crate) fn in_placeholders(count: usize, start_idx: usize) -> String {
    (0..count)
        .map(|offset| format!("?{}", start_idx.saturating_add(offset)))
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn append_org_params(ctx: &TenantCtx, params: &mut Vec<Value>) {
    for org in ctx.organisation_ids() {
        params.push(Value::from(org.as_str().to_string()));
    }
}

pub(crate) fn query_json_rows<T: DeserializeOwned>(
    conn: &Connection,
    sql: &str,
    params: Vec<Value>,
) -> Result<Vec<T>, CodedError> {
    let mut stmt = conn.prepare(sql).map_err(pg_sql_err)?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(params), |row| {
            row.get::<_, String>(0)
        })
        .map_err(pg_sql_err)?;
    let mut out = Vec::new();
    for item in rows {
        let raw = item.map_err(pg_sql_err)?;
        out.push(decode_json(&raw)?);
    }
    Ok(out)
}

pub(crate) fn delete_search_parent(
    tx: &rusqlite::Transaction<'_>,
    org: &str,
    parent_key: &str,
) -> Result<(), CodedError> {
    tx.execute(
        "DELETE FROM entity_search_index WHERE organisation_id = ?1 AND parent_key = ?2",
        rusqlite::params![org, parent_key],
    )
    .map_err(pg_sql_err)?;
    Ok(())
}

pub(crate) fn insert_search_row(
    tx: &rusqlite::Transaction<'_>,
    org: &str,
    kind: EntityKind,
    entity_id: &str,
    parent_key: &str,
    title: &str,
    subtitle: &str,
) -> Result<(), CodedError> {
    tx.execute(
        "INSERT OR REPLACE INTO entity_search_index (
            organisation_id, entity_kind, entity_id, parent_key, title, subtitle
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![org, kind.as_str(), entity_id, parent_key, title, subtitle],
    )
    .map_err(pg_sql_err)?;
    Ok(())
}
