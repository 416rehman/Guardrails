// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Least-privilege checks of the two database roles: the runtime role that serves customer data
//! and the operator role that alone reaches `operator_kv` (`D-70`).

use grdr_model::CodedError;

use crate::config::CODE_PG_RLS;
use crate::schema_pg::first_cell;

type Rows = Vec<Vec<Option<String>>>;

const PG_OPERATOR_ROLE_NAME: &str = "grdr_operator";

const PG_RUNTIME_ROLE_SQL: &str = "SELECT (
    NOT EXISTS (
        SELECT FROM pg_roles AS reachable
        WHERE pg_has_role(reachable.oid, 'MEMBER')
          AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication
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
                              'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER, MAINTAIN'
                          )
                          OR has_any_column_privilege(
                              reachable.oid,
                              directory.oid,
                              'SELECT, INSERT, UPDATE, REFERENCES'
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
        SELECT FROM pg_roles AS reachable
        JOIN pg_class AS op_priv ON op_priv.relnamespace = to_regnamespace(current_schema())
            AND op_priv.relkind = 'r'
            AND op_priv.relname = 'operator_kv'
        WHERE pg_has_role(reachable.oid, 'MEMBER')
          AND (has_table_privilege(reachable.oid, op_priv.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, REFERENCES, MAINTAIN')
               OR has_any_column_privilege(reachable.oid, op_priv.oid, 'SELECT, INSERT, UPDATE, REFERENCES'))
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
              tenant.relname IN ('delegation_snapshot', 'organisation', 'token_use_schedule')
              AND tenant.relnamespace = to_regnamespace(current_schema())
              AND tenant.relkind = 'r'
              AND pg_table_is_visible(tenant.oid)
          )
          AND (NOT tenant.relrowsecurity OR NOT tenant.relforcerowsecurity
               OR NOT pg_table_is_visible(tenant.oid))
    )
)::text";

#[derive(Clone, Copy)]
enum OperatorRoleSubject {
    CurrentUser,
    ProvisionedRole,
}

// The operator role holds `operator_kv` and `organisation` and nothing else, so a flaw in the
// operator realm cannot read tenant content.
fn operator_role_sql(subject: OperatorRoleSubject) -> String {
    let role_expr = match subject {
        OperatorRoleSubject::CurrentUser => "current_user",
        OperatorRoleSubject::ProvisionedRole => "'grdr_operator'",
    };
    format!(
        "SELECT (
    EXISTS (
        SELECT FROM pg_roles AS target_role
        WHERE target_role.rolname = {role_expr}
          AND EXISTS (
              SELECT FROM pg_class AS op_tbl
              WHERE op_tbl.relnamespace = to_regnamespace(current_schema())
                AND op_tbl.relkind = 'r'
                AND pg_table_is_visible(op_tbl.oid)
                AND op_tbl.relname = 'operator_kv'
                AND op_tbl.relrowsecurity
                AND op_tbl.relforcerowsecurity
                AND NOT pg_has_role(target_role.oid, op_tbl.relowner, 'MEMBER')
                AND has_schema_privilege(target_role.oid, op_tbl.relnamespace, 'USAGE')
                AND has_table_privilege(target_role.oid, op_tbl.oid, 'SELECT')
                AND has_table_privilege(target_role.oid, op_tbl.oid, 'INSERT')
                AND has_table_privilege(target_role.oid, op_tbl.oid, 'UPDATE')
                AND has_table_privilege(target_role.oid, op_tbl.oid, 'DELETE')
          )
          AND EXISTS (
              SELECT FROM pg_class AS dir_tbl
              WHERE dir_tbl.relnamespace = to_regnamespace(current_schema())
                AND dir_tbl.relkind = 'r'
                AND pg_table_is_visible(dir_tbl.oid)
                AND dir_tbl.relname = 'organisation'
                AND NOT pg_has_role(target_role.oid, dir_tbl.relowner, 'MEMBER')
                AND has_schema_privilege(target_role.oid, dir_tbl.relnamespace, 'USAGE')
                AND has_table_privilege(target_role.oid, dir_tbl.oid, 'SELECT')
                AND has_table_privilege(target_role.oid, dir_tbl.oid, 'INSERT')
                AND has_table_privilege(target_role.oid, dir_tbl.oid, 'UPDATE')
                AND has_table_privilege(target_role.oid, dir_tbl.oid, 'DELETE')
          )
          AND NOT EXISTS (
              SELECT FROM pg_roles AS reachable
              WHERE pg_has_role(target_role.oid, reachable.oid, 'MEMBER')
                AND (reachable.rolsuper
                     OR reachable.rolbypassrls
                     OR reachable.rolcreaterole
                     OR reachable.rolcreatedb
                     OR reachable.rolreplication
                     OR EXISTS (
                         SELECT FROM pg_database AS db
                         WHERE db.datname = current_database()
                           AND (reachable.oid = db.datdba
                                OR has_database_privilege(reachable.oid, db.oid, 'CREATE'))
                     )
                     OR EXISTS (
                         SELECT FROM pg_namespace AS ns
                         WHERE ns.nspname NOT IN ('pg_catalog', 'information_schema')
                           AND ns.nspname NOT LIKE 'pg\\_toast%' ESCAPE '\\'
                           AND ns.nspname NOT LIKE 'pg\\_temp%' ESCAPE '\\'
                           AND (reachable.oid = ns.nspowner
                                OR has_schema_privilege(reachable.oid, ns.oid, 'CREATE'))
                     )
                     OR EXISTS (
                         SELECT FROM pg_class AS op_tbl
                         WHERE op_tbl.relnamespace = to_regnamespace(current_schema())
                           AND op_tbl.relkind = 'r'
                           AND op_tbl.relname IN ('operator_kv', 'organisation')
                           AND (has_table_privilege(reachable.oid, op_tbl.oid, 'TRUNCATE, TRIGGER, REFERENCES, MAINTAIN')
                                OR has_any_column_privilege(reachable.oid, op_tbl.oid, 'REFERENCES'))
                     )
                     OR EXISTS (
                         SELECT FROM pg_class AS owned
                         JOIN pg_namespace AS ns ON ns.oid = owned.relnamespace
                         WHERE ns.nspname NOT IN ('pg_catalog', 'information_schema')
                           AND ns.nspname NOT LIKE 'pg\\_toast%' ESCAPE '\\'
                           AND ns.nspname NOT LIKE 'pg\\_temp%' ESCAPE '\\'
                           AND owned.relkind IN ('r', 'p', 'S', 'v', 'm', 'f')
                           AND owned.relowner = reachable.oid
                     )
                     OR EXISTS (
                         SELECT FROM pg_class AS other
                         JOIN pg_namespace AS ns ON ns.oid = other.relnamespace
                         WHERE ns.nspname NOT IN ('pg_catalog', 'information_schema')
                           AND ns.nspname NOT LIKE 'pg\\_toast%' ESCAPE '\\'
                           AND ns.nspname NOT LIKE 'pg\\_temp%' ESCAPE '\\'
                           AND other.relkind IN ('r', 'p', 'S', 'v', 'm', 'f')
                           AND NOT (other.relname IN ('operator_kv', 'organisation')
                                    AND other.relnamespace = to_regnamespace(current_schema()))
                           AND (CASE WHEN other.relkind = 'S'
                                     THEN has_sequence_privilege(reachable.oid, other.oid, 'USAGE, SELECT, UPDATE')
                                     ELSE has_table_privilege(reachable.oid, other.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, REFERENCES, MAINTAIN')
                                          OR has_any_column_privilege(reachable.oid, other.oid, 'SELECT, INSERT, UPDATE, REFERENCES')
                                END)
                     ))
          )
    )
)::text"
    )
}

pub(crate) fn verify_runtime_role(
    mut query: impl FnMut(&str) -> Result<Rows, CodedError>,
) -> Result<(), CodedError> {
    if first_cell(&query(PG_RUNTIME_ROLE_SQL)?) == Some("true") {
        return Ok(());
    }
    Err(CodedError::new(
        CODE_PG_RLS,
        "The PostgreSQL runtime role or schema does not meet the storage isolation requirements.",
        "Use a separate migration owner, grant the runtime role least-privilege access, and verify that tenant tables have forced row security. The runtime role must hold no privilege on operator_kv or organisation; run `grdr server migrate --schema` to revoke it.",
    ))
}

pub(crate) fn verify_operator_role(
    query: impl FnMut(&str) -> Result<Rows, CodedError>,
) -> Result<(), CodedError> {
    verify_operator_subject(OperatorRoleSubject::CurrentUser, query)
}

pub(crate) fn verify_provisioned_operator_role(
    query: impl FnMut(&str) -> Result<Rows, CodedError>,
) -> Result<(), CodedError> {
    verify_operator_subject(OperatorRoleSubject::ProvisionedRole, query)
}

fn verify_operator_subject(
    subject: OperatorRoleSubject,
    mut query: impl FnMut(&str) -> Result<Rows, CodedError>,
) -> Result<(), CodedError> {
    let sql = operator_role_sql(subject);
    if first_cell(&query(&sql)?) == Some("true") {
        return Ok(());
    }
    Err(CodedError::new(
        CODE_PG_RLS,
        "The PostgreSQL operator role does not meet the operator realm isolation requirements.",
        format!(
            "Connect as the role that `grdr server migrate --schema` grants operator_kv and organisation to ({PG_OPERATOR_ROLE_NAME}). It must hold only SELECT, INSERT, UPDATE and DELETE on operator_kv (with forced row security) and organisation, and must not be a superuser, own objects, create databases or schemas, bypass row security, or belong to roles with extra privileges."
        ),
    ))
}

#[cfg(test)]
pub(crate) fn runtime_role_sql_for_test() -> &'static str {
    PG_RUNTIME_ROLE_SQL
}

#[cfg(test)]
pub(crate) fn operator_role_sql_for_test() -> String {
    operator_role_sql(OperatorRoleSubject::CurrentUser)
}

#[cfg(test)]
pub(crate) fn provisioned_operator_role_sql_for_test() -> String {
    operator_role_sql(OperatorRoleSubject::ProvisionedRole)
}
