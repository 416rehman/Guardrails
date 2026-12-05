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

    /// Deletes all tenant rows for `ctx` under the database session RLS guard.
    pub fn purge_organisation(&self, ctx: &SingleCtx) -> Result<(), CodedError> {
        const WIRE_PURGE_SQL: &[&str] = &[
            "DELETE FROM grdr_job_step WHERE organisation_id = $1",
            "DELETE FROM outbox_job_record WHERE organisation_id = $1",
            "DELETE FROM outbox_job_stream WHERE organisation_id = $1",
            "DELETE FROM grdr_job WHERE organisation_id = $1",
            "DELETE FROM outbox_destination WHERE organisation_id = $1",
            "DELETE FROM outbox_org_egress WHERE organisation_id = $1",
            "DELETE FROM outbox_dlq WHERE organisation_id = $1",
            "DELETE FROM outbox_delivery_stats WHERE organisation_id = $1",
            "DELETE FROM outbox_circuit WHERE organisation_id = $1",
            "DELETE FROM outbox_dedup WHERE organisation_id = $1",
            "DELETE FROM outbox_stream_cursor WHERE organisation_id = $1",
            "DELETE FROM outbox_record_revision WHERE organisation_id = $1",
            "DELETE FROM outbox_stream_ack WHERE organisation_id = $1",
            "DELETE FROM outbox_schedule WHERE organisation_id = $1",
            "DELETE FROM delegation_snapshot WHERE organisation_id = $1",
            "DELETE FROM entity_search_index WHERE organisation_id = $1",
            "DELETE FROM device WHERE organisation_id = $1",
            "DELETE FROM session_summary WHERE organisation_id = $1",
            "DELETE FROM finding WHERE organisation_id = $1",
            "DELETE FROM policy_pack WHERE organisation_id = $1",
            "DELETE FROM user_profile WHERE organisation_id = $1",
            "DELETE FROM tenant_kv WHERE organisation_id = $1",
        ];
        const OFFLINE_TABLES: &[&str] = &[
            "entity_search_index",
            "device",
            "session_summary",
            "finding",
            "policy_pack",
            "user_profile",
            "tenant_kv",
        ];

        let rls = self.rls_guard_sql_for_write(ctx)?;
        let org = ctx.organisation_id().as_str().to_string();
        if matches!(self.backend, StoreBackend::WireTcp) {
            let statements: Vec<WireStatement<'_>> = WIRE_PURGE_SQL
                .iter()
                .map(|sql| WireStatement {
                    sql,
                    params: vec![Some(org.clone())],
                })
                .collect();
            self.execute_wire_statements(&rls, &statements)?;
            let bus_exists = self.execute_wire_statements(
                &[],
                &[WireStatement {
                    sql: "SELECT to_regclass('bus_message')::text",
                    params: vec![],
                }],
            )?;
            let has_bus_table = bus_exists
                .first()
                .and_then(|rows| rows.first())
                .and_then(|cols| cols.first())
                .is_some_and(Option::is_some);
            if has_bus_table {
                self.execute_wire_statements(
                    &rls,
                    &[WireStatement {
                        sql: "DELETE FROM bus_message WHERE organisation_id = $1",
                        params: vec![Some(org)],
                    }],
                )?;
            }
            return Ok(());
        }

        let mut conn = self.lock_offline()?;
        let tx = conn.transaction().map_err(pg_sql_err)?;
        for table in OFFLINE_TABLES {
            tx.execute(
                &format!("DELETE FROM {table} WHERE organisation_id = ?1"),
                rusqlite::params![&org],
            )
            .map_err(pg_sql_err)?;
        }
        tx.commit().map_err(pg_sql_err)?;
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
