// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Tenant key-value snapshots, including the conditional write replicas rely on.

use jiff::Timestamp;
use rusqlite::OptionalExtension;
use rusqlite::types::Value;

use grdr_model::CodedError;
use grdr_ports::{KvSnapshotRepo, OperatorKvRepo, SingleCtx, TenantCtx};

use crate::dialect::{PostgresSqlRegistry, PostgresStatementId, operator_realm_statements};
use crate::store::{
    PostgresRelationalStore, StoreBackend, append_org_params, in_placeholders, pg_sql_err,
};
use crate::wire::WireStatement;
use crate::wire_repos::{org_array_param, wire_list_kv, wire_list_operator_kv};

pub(crate) fn wire_put_kv(
    org: &str,
    namespace: &str,
    key: &str,
    value_json: &str,
) -> WireStatement<'static> {
    WireStatement {
        sql: PostgresSqlRegistry::sql_for(PostgresStatementId::PutKv),
        params: vec![
            Some(org.to_string()),
            Some(namespace.to_string()),
            Some(key.to_string()),
            Some(value_json.to_string()),
        ],
    }
}

pub(crate) fn write_kv(
    conn: &rusqlite::Connection,
    org: &str,
    namespace: &str,
    key: &str,
    value_json: &str,
) -> Result<(), CodedError> {
    let now_str = Timestamp::now().to_string();
    conn.execute(
        "INSERT INTO tenant_kv (organisation_id, namespace, entry_key, value_json, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(organisation_id, namespace, entry_key) DO UPDATE SET
           value_json = excluded.value_json,
           updated_at = excluded.updated_at",
        rusqlite::params![org, namespace, key, value_json, now_str],
    )
    .map_err(pg_sql_err)?;
    Ok(())
}

impl KvSnapshotRepo for PostgresRelationalStore {
    fn put_kv(
        &self,
        ctx: &SingleCtx,
        namespace: &str,
        key: &str,
        value_json: &str,
    ) -> Result<(), CodedError> {
        let rls = self.rls_guard_sql_for_write(ctx)?;
        if matches!(self.backend, StoreBackend::WireTcp) {
            let stmts = [wire_put_kv(
                ctx.organisation_id().as_str(),
                namespace,
                key,
                value_json,
            )];
            let _ = self.execute_wire_statements(&rls, &stmts)?;
            return Ok(());
        }

        let conn = self.lock_offline()?;
        write_kv(
            &conn,
            ctx.organisation_id().as_str(),
            namespace,
            key,
            value_json,
        )
    }

    fn put_kv_if_unchanged(
        &self,
        ctx: &SingleCtx,
        namespace: &str,
        key: &str,
        expected: Option<&str>,
        value_json: &str,
    ) -> Result<bool, CodedError> {
        let rls = self.rls_guard_sql_for_write(ctx)?;
        let org = ctx.organisation_id().as_str();
        if matches!(self.backend, StoreBackend::WireTcp) {
            let mut params = vec![
                Some(org.to_string()),
                Some(namespace.to_string()),
                Some(key.to_string()),
                Some(value_json.to_string()),
            ];
            let statement = match expected {
                None => PostgresStatementId::PutKvIfAbsent,
                Some(previous) => {
                    params.push(Some(previous.to_string()));
                    PostgresStatementId::PutKvIfUnchanged
                }
            };
            let stmts = [WireStatement {
                sql: PostgresSqlRegistry::sql_for(statement),
                params,
            }];
            let res = self.execute_wire_statements(&rls, &stmts)?;
            return Ok(res.first().is_some_and(|rows| !rows.is_empty()));
        }

        let conn = self.lock_offline()?;
        let now_str = Timestamp::now().to_string();
        let changed = match expected {
            None => conn.execute(
                "INSERT INTO tenant_kv (organisation_id, namespace, entry_key, value_json, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(organisation_id, namespace, entry_key) DO NOTHING",
                rusqlite::params![org, namespace, key, value_json, now_str],
            ),
            Some(previous) => conn.execute(
                "UPDATE tenant_kv SET value_json = ?4, updated_at = ?5
                 WHERE organisation_id = ?1 AND namespace = ?2 AND entry_key = ?3 AND value_json = ?6",
                rusqlite::params![org, namespace, key, value_json, now_str, previous],
            ),
        }
        .map_err(pg_sql_err)?;
        Ok(changed == 1)
    }

    fn get_kv(
        &self,
        ctx: &TenantCtx,
        namespace: &str,
        key: &str,
    ) -> Result<Option<String>, CodedError> {
        let rls = self.rls_guard_sql_for_read(ctx)?;
        if matches!(self.backend, StoreBackend::WireTcp) {
            let stmts = [WireStatement {
                sql: PostgresSqlRegistry::sql_for(PostgresStatementId::GetKv),
                params: vec![
                    Some(namespace.to_string()),
                    Some(key.to_string()),
                    Some(org_array_param(ctx)),
                ],
            }];
            let res = self.execute_wire_statements(&rls, &stmts)?;
            return Ok(res
                .first()
                .and_then(|rows| rows.first())
                .and_then(|cols| cols.first())
                .and_then(|val| val.clone()));
        }

        let conn = self.lock_offline()?;
        let placeholders = in_placeholders(ctx.organisation_ids().len(), 3);
        let sql = format!(
            "SELECT value_json FROM tenant_kv WHERE namespace = ?1 AND entry_key = ?2 AND organisation_id IN ({placeholders}) LIMIT 1"
        );
        let mut params = vec![
            Value::from(namespace.to_string()),
            Value::from(key.to_string()),
        ];
        append_org_params(ctx, &mut params);
        conn.query_row(&sql, rusqlite::params_from_iter(params), |r| r.get(0))
            .optional()
            .map_err(pg_sql_err)
    }

    fn list_kv(
        &self,
        ctx: &TenantCtx,
        namespace: &str,
    ) -> Result<Vec<(String, String)>, CodedError> {
        let rls = self.rls_guard_sql_for_read(ctx)?;
        if matches!(self.backend, StoreBackend::WireTcp) {
            return wire_list_kv(self, &rls, ctx, namespace);
        }

        let conn = self.lock_offline()?;
        let placeholders = in_placeholders(ctx.organisation_ids().len(), 2);
        let sql = format!(
            "SELECT entry_key, value_json FROM tenant_kv WHERE namespace = ?1 AND organisation_id IN ({placeholders}) ORDER BY entry_key ASC"
        );
        let mut params = vec![Value::from(namespace.to_string())];
        append_org_params(ctx, &mut params);
        let mut stmt = conn.prepare(&sql).map_err(pg_sql_err)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(params), |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(pg_sql_err)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(pg_sql_err)?);
        }
        Ok(out)
    }

    fn delete_kv(&self, ctx: &SingleCtx, namespace: &str, key: &str) -> Result<(), CodedError> {
        let rls = self.rls_guard_sql_for_write(ctx)?;
        if matches!(self.backend, StoreBackend::WireTcp) {
            let stmts = [WireStatement {
                sql: PostgresSqlRegistry::sql_for(PostgresStatementId::DeleteKv),
                params: vec![
                    Some(ctx.organisation_id().as_str().to_string()),
                    Some(namespace.to_string()),
                    Some(key.to_string()),
                ],
            }];
            let _ = self.execute_wire_statements(&rls, &stmts)?;
            return Ok(());
        }

        let conn = self.lock_offline()?;
        conn.execute(
            "DELETE FROM tenant_kv WHERE organisation_id = ?1 AND namespace = ?2 AND entry_key = ?3",
            rusqlite::params![ctx.organisation_id().as_str(), namespace, key],
        )
        .map_err(pg_sql_err)?;
        Ok(())
    }
}

impl OperatorKvRepo for PostgresRelationalStore {
    fn put_operator_kv(
        &self,
        namespace: &str,
        key: &str,
        value_json: &str,
    ) -> Result<(), CodedError> {
        if matches!(self.backend, StoreBackend::WireTcp) {
            let stmts = [WireStatement {
                sql: PostgresSqlRegistry::sql_for(PostgresStatementId::PutOperatorKv),
                params: vec![
                    Some(namespace.to_string()),
                    Some(key.to_string()),
                    Some(value_json.to_string()),
                ],
            }];
            let _ = self.execute_wire_statements(&operator_realm_statements(), &stmts)?;
            return Ok(());
        }

        let conn = self.lock_offline()?;
        let now_str = Timestamp::now().to_string();
        conn.execute(
            "INSERT INTO operator_kv (namespace, entry_key, value_json, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(namespace, entry_key) DO UPDATE SET
               value_json = excluded.value_json,
               updated_at = excluded.updated_at",
            rusqlite::params![namespace, key, value_json, now_str],
        )
        .map_err(pg_sql_err)?;
        Ok(())
    }

    fn put_operator_kv_if_unchanged(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&str>,
        value_json: &str,
    ) -> Result<bool, CodedError> {
        if matches!(self.backend, StoreBackend::WireTcp) {
            let mut params = vec![
                Some(namespace.to_string()),
                Some(key.to_string()),
                Some(value_json.to_string()),
            ];
            let statement = match expected {
                None => PostgresStatementId::PutOperatorKvIfAbsent,
                Some(previous) => {
                    params.push(Some(previous.to_string()));
                    PostgresStatementId::PutOperatorKvIfUnchanged
                }
            };
            let stmts = [WireStatement {
                sql: PostgresSqlRegistry::sql_for(statement),
                params,
            }];
            let res = self.execute_wire_statements(&operator_realm_statements(), &stmts)?;
            return Ok(res.first().is_some_and(|rows| !rows.is_empty()));
        }

        let conn = self.lock_offline()?;
        let now_str = Timestamp::now().to_string();
        let changed = match expected {
            None => conn.execute(
                "INSERT INTO operator_kv (namespace, entry_key, value_json, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(namespace, entry_key) DO NOTHING",
                rusqlite::params![namespace, key, value_json, now_str],
            ),
            Some(previous) => conn.execute(
                "UPDATE operator_kv SET value_json = ?3, updated_at = ?4
                 WHERE namespace = ?1 AND entry_key = ?2 AND value_json = ?5",
                rusqlite::params![namespace, key, value_json, now_str, previous],
            ),
        }
        .map_err(pg_sql_err)?;
        Ok(changed == 1)
    }

    fn get_operator_kv(&self, namespace: &str, key: &str) -> Result<Option<String>, CodedError> {
        if matches!(self.backend, StoreBackend::WireTcp) {
            let stmts = [WireStatement {
                sql: PostgresSqlRegistry::sql_for(PostgresStatementId::GetOperatorKv),
                params: vec![Some(namespace.to_string()), Some(key.to_string())],
            }];
            let res = self.execute_wire_statements(&operator_realm_statements(), &stmts)?;
            return Ok(res
                .first()
                .and_then(|rows| rows.first())
                .and_then(|cols| cols.first())
                .and_then(|val| val.clone()));
        }

        let conn = self.lock_offline()?;
        conn.query_row(
            "SELECT value_json FROM operator_kv WHERE namespace = ?1 AND entry_key = ?2 LIMIT 1",
            rusqlite::params![namespace, key],
            |r| r.get(0),
        )
        .optional()
        .map_err(pg_sql_err)
    }

    fn list_operator_kv(&self, namespace: &str) -> Result<Vec<(String, String)>, CodedError> {
        if matches!(self.backend, StoreBackend::WireTcp) {
            return wire_list_operator_kv(self, namespace);
        }

        let conn = self.lock_offline()?;
        let mut stmt = conn
            .prepare(
                "SELECT entry_key, value_json FROM operator_kv WHERE namespace = ?1 ORDER BY entry_key ASC",
            )
            .map_err(pg_sql_err)?;
        let rows = stmt
            .query_map(rusqlite::params![namespace], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(pg_sql_err)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(pg_sql_err)?);
        }
        Ok(out)
    }

    fn delete_operator_kv(&self, namespace: &str, key: &str) -> Result<(), CodedError> {
        if matches!(self.backend, StoreBackend::WireTcp) {
            let stmts = [WireStatement {
                sql: PostgresSqlRegistry::sql_for(PostgresStatementId::DeleteOperatorKv),
                params: vec![Some(namespace.to_string()), Some(key.to_string())],
            }];
            let _ = self.execute_wire_statements(&operator_realm_statements(), &stmts)?;
            return Ok(());
        }

        let conn = self.lock_offline()?;
        conn.execute(
            "DELETE FROM operator_kv WHERE namespace = ?1 AND entry_key = ?2",
            rusqlite::params![namespace, key],
        )
        .map_err(pg_sql_err)?;
        Ok(())
    }

    fn delete_operator_kv_if_unchanged(
        &self,
        namespace: &str,
        key: &str,
        expected: &str,
    ) -> Result<bool, CodedError> {
        if matches!(self.backend, StoreBackend::WireTcp) {
            let stmts = [WireStatement {
                sql: PostgresSqlRegistry::sql_for(PostgresStatementId::DeleteOperatorKvIfUnchanged),
                params: vec![
                    Some(namespace.to_string()),
                    Some(key.to_string()),
                    Some(expected.to_string()),
                ],
            }];
            let res = self.execute_wire_statements(&operator_realm_statements(), &stmts)?;
            return Ok(res.first().is_some_and(|rows| !rows.is_empty()));
        }

        let conn = self.lock_offline()?;
        let deleted = conn
            .execute(
                "DELETE FROM operator_kv WHERE namespace = ?1 AND entry_key = ?2 AND value_json = ?3",
                rusqlite::params![namespace, key, expected],
            )
            .map_err(pg_sql_err)?;
        Ok(deleted == 1)
    }
}
