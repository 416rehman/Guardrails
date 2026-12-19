// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::SchemaStatus;

use crate::config::CODE_PG_RLS;
use crate::schema_pg::inspect_postgres_schema;

const PG_RUNTIME_ROLE_SQL: &str = "SELECT (
    NOT EXISTS (
        SELECT FROM pg_roles AS reachable
        WHERE pg_has_role(reachable.oid, 'MEMBER')
          AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolreplication
               OR EXISTS (
                   SELECT FROM pg_database AS db
                   WHERE db.datname = current_database()
                     AND (reachable.oid = db.datdba
                          OR has_database_privilege(reachable.oid, db.oid, 'CREATE'))
               )
               OR EXISTS (
                   SELECT FROM pg_namespace AS ns
                   WHERE (ns.nspname = ANY(current_schemas(false))
                          OR ns.oid = to_regnamespace(current_schema()))
                     AND (reachable.oid = ns.nspowner
                          OR has_schema_privilege(reachable.oid, ns.oid, 'CREATE'))
               )
               OR EXISTS (
                   SELECT FROM pg_class AS ledger
                   WHERE ledger.relnamespace = to_regnamespace(current_schema())
                     AND ledger.relkind = 'r'
                     AND ledger.relname = 'schema_migrations'
                     AND pg_table_is_visible(ledger.oid)
                     AND (has_table_privilege(reachable.oid, ledger.oid, 'INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, REFERENCES')
                          OR has_any_column_privilege(reachable.oid, ledger.oid, 'INSERT, UPDATE'))
               )
               OR EXISTS (
                   SELECT FROM pg_class AS key_tbl
                   WHERE key_tbl.relnamespace = to_regnamespace(current_schema())
                     AND key_tbl.relkind = 'r'
                     AND key_tbl.relname = 'grdr_delivery_key'
                     AND pg_table_is_visible(key_tbl.oid)
                     AND (has_table_privilege(reachable.oid, key_tbl.oid, 'UPDATE, DELETE, TRUNCATE, TRIGGER, REFERENCES')
                          OR has_any_column_privilege(reachable.oid, key_tbl.oid, 'UPDATE'))
               )
               OR EXISTS (
                   SELECT FROM pg_class AS fence_seq
                   WHERE fence_seq.relnamespace = to_regnamespace(current_schema())
                     AND fence_seq.relkind = 'S'
                     AND fence_seq.relname = 'grdr_job_fence'
                     AND pg_table_is_visible(fence_seq.oid)
                     AND has_sequence_privilege(reachable.oid, fence_seq.oid, 'UPDATE')
               )
               OR EXISTS (
                   SELECT FROM pg_class AS directory
                   WHERE (directory.relnamespace = to_regnamespace(current_schema())
                          OR pg_table_is_visible(directory.oid))
                     AND directory.relkind = 'r'
                     AND directory.relname = 'organisation'
                     AND (has_table_privilege(
                              reachable.oid,
                              directory.oid,
                              'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER'
                          )
                          OR has_any_column_privilege(
                              reachable.oid,
                              directory.oid,
                              'SELECT, INSERT, UPDATE'
                          ))
               )
               OR EXISTS (
                   SELECT FROM pg_class AS tbl
                   WHERE (tbl.relnamespace = to_regnamespace(current_schema())
                          OR pg_table_is_visible(tbl.oid))
                     AND tbl.relkind IN ('r', 'p')
                     AND tbl.relnamespace IS DISTINCT FROM to_regnamespace('pg_catalog')
                     AND tbl.relnamespace IS DISTINCT FROM to_regnamespace('information_schema')
                     AND has_table_privilege(reachable.oid, tbl.oid, 'TRUNCATE, TRIGGER, REFERENCES')
               ))
    )
    AND EXISTS (
        SELECT FROM pg_class
        WHERE relnamespace = to_regnamespace(current_schema())
          AND relkind = 'r'
          AND pg_table_is_visible(oid)
          AND relname = 'grdr_delivery_key'
    )
    AND EXISTS (
        SELECT FROM pg_class
        WHERE relnamespace = to_regnamespace(current_schema())
          AND relkind = 'r'
          AND pg_table_is_visible(oid)
          AND relname = 'outbox_circuit'
    )
    AND EXISTS (
        SELECT FROM pg_class
        WHERE relnamespace = to_regnamespace(current_schema())
          AND relkind = 'r'
          AND pg_table_is_visible(oid)
          AND relname = 'outbox_destination'
    )
    AND EXISTS (
        SELECT FROM pg_class
        WHERE relnamespace = to_regnamespace(current_schema())
          AND relkind = 'S'
          AND pg_table_is_visible(oid)
          AND relname = 'grdr_job_fence'
    )
    AND EXISTS (
        SELECT FROM pg_class AS op_tbl
        JOIN pg_policy AS op_pol ON op_pol.polrelid = op_tbl.oid
        WHERE op_tbl.relnamespace = to_regnamespace(current_schema())
          AND op_tbl.relkind = 'r'
          AND pg_table_is_visible(op_tbl.oid)
          AND op_tbl.relname = 'operator_kv'
          AND op_tbl.relrowsecurity
          AND op_tbl.relforcerowsecurity
          AND op_pol.polname = 'operator_kv_realm_rls'
          AND op_pol.polcmd = '*'
          AND op_pol.polpermissive
          AND pg_get_expr(op_pol.polqual, op_tbl.oid) = '(current_setting(''grdr.realm''::text, true) = ''operator''::text)'
          AND pg_get_expr(op_pol.polwithcheck, op_tbl.oid) = '(current_setting(''grdr.realm''::text, true) = ''operator''::text)'
          AND NOT EXISTS (
              SELECT FROM pg_policy AS extra_pol
              WHERE extra_pol.polrelid = op_tbl.oid
                AND extra_pol.polname <> 'operator_kv_realm_rls'
          )
    )
    AND NOT EXISTS (
        SELECT FROM pg_class
        WHERE (relnamespace = to_regnamespace(current_schema()) OR pg_table_is_visible(oid))
          AND relkind IN ('r', 'p', 'S', 'v', 'm', 'f')
          AND pg_has_role(relowner, 'MEMBER')
    )
    AND NOT EXISTS (
        SELECT FROM pg_class AS tenant
        JOIN pg_attribute AS attr ON attr.attrelid = tenant.oid
        WHERE (tenant.relnamespace = to_regnamespace(current_schema())
               OR pg_table_is_visible(tenant.oid))
          AND tenant.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND attr.attname = 'organisation_id' AND NOT attr.attisdropped
          AND NOT (
              tenant.relname IN (
                  'delegation_snapshot',
                  'organisation',
                  'token_use_schedule'
              )
              AND tenant.relnamespace = to_regnamespace(current_schema())
              AND tenant.relkind = 'r'
              AND pg_table_is_visible(tenant.oid)
          )
          AND (NOT tenant.relrowsecurity OR NOT tenant.relforcerowsecurity
               OR NOT pg_table_is_visible(tenant.oid))
    )
)::text";

/// Checks schema readiness and runtime role least-privilege invariants without acquiring locks.
pub fn inspect_postgres_runtime_schema(
    mut query: impl FnMut(&str) -> Result<Vec<Vec<Option<String>>>, CodedError>,
) -> Result<SchemaStatus, CodedError> {
    let status = inspect_postgres_schema(&mut query)?;
    if status.ensure_ready().is_ok() {
        verify_runtime_role(&mut query)?;
    }
    Ok(status)
}

fn verify_runtime_role(
    mut query: impl FnMut(&str) -> Result<Vec<Vec<Option<String>>>, CodedError>,
) -> Result<(), CodedError> {
    if first_cell(&query(PG_RUNTIME_ROLE_SQL)?) == Some("true") {
        return Ok(());
    }
    Err(CodedError::new(
        CODE_PG_RLS,
        "The PostgreSQL runtime role or schema does not meet the storage isolation requirements.",
        "Use a separate migration owner, grant the runtime role least-privilege access, and verify that tenant tables have forced row security.",
    ))
}

pub(crate) fn first_cell(rows: &[Vec<Option<String>>]) -> Option<&str> {
    rows.first()
        .and_then(|row| row.first())
        .and_then(|cell| cell.as_deref())
}

#[cfg(test)]
pub(crate) fn runtime_role_sql_for_test() -> &'static str {
    PG_RUNTIME_ROLE_SQL
}
