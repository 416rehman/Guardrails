// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The operator realm's own database role (`D-70`). `operator_kv` is granted to this one login
//! role and revoked from the application role, so the realm boundary is a database privilege and
//! not a session setting the application role could make for itself.

use grdr_model::CodedError;

use crate::config::{CODE_PG_CONFIG, CODE_PG_RLS, PostgresConfig, PostgresTransport};
use crate::pool::PgConnectionPool;
use crate::store::PostgresRelationalStore;
use crate::wire::WireStatement;

/// The login role the Operator Plane connects as. Created by the deployment, granted
/// `operator_kv` by the migration (`operator_role.sql`) and nothing else.
pub const OPERATOR_DATABASE_ROLE: &str = "grdr_operator";

pub(crate) const OPERATOR_ROLE_SQL: &str = include_str!("operator_role.sql");

/// True when the connected operator role holds exactly `SELECT`, `INSERT`, `UPDATE` and `DELETE`
/// on `operator_kv`, nothing on any other relation, and none of the powers that would let it
/// grant itself more, through any role it can assume.
const PG_OPERATOR_ROLE_SQL: &str = "SELECT (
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
               ))
    )
    AND EXISTS (
        SELECT FROM pg_class AS kv
        WHERE kv.relnamespace = to_regnamespace(current_schema())
          AND kv.relkind = 'r'
          AND pg_table_is_visible(kv.oid)
          AND kv.relname = 'operator_kv'
          AND has_table_privilege(kv.oid, 'SELECT')
          AND has_table_privilege(kv.oid, 'INSERT')
          AND has_table_privilege(kv.oid, 'UPDATE')
          AND has_table_privilege(kv.oid, 'DELETE')
    )
    AND NOT EXISTS (
        SELECT FROM pg_class AS rel
        WHERE (rel.relnamespace = to_regnamespace(current_schema()) OR pg_table_is_visible(rel.oid))
          AND rel.relnamespace IS DISTINCT FROM to_regnamespace('pg_catalog')
          AND rel.relnamespace IS DISTINCT FROM to_regnamespace('information_schema')
          AND (
              (rel.relkind IN ('r', 'p', 'v', 'm', 'f')
               AND CASE
                   WHEN rel.relname = 'operator_kv'
                        AND rel.relnamespace = to_regnamespace(current_schema())
                   THEN has_table_privilege(rel.oid, 'TRUNCATE, REFERENCES, TRIGGER')
                   ELSE has_table_privilege(rel.oid,
                            'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
                        OR has_any_column_privilege(rel.oid, 'SELECT, INSERT, UPDATE, REFERENCES')
                   END)
              OR (rel.relkind = 'S' AND has_sequence_privilege(rel.oid, 'USAGE, SELECT, UPDATE'))
              OR (rel.relkind IN ('r', 'p', 'S', 'v', 'm', 'f') AND pg_has_role(rel.relowner, 'MEMBER'))
          )
    )
)::text";

/// The operator connection must reach the application's database and schema as the operator
/// role, and be a different login from the application role, so neither can stand in for the
/// other.
pub fn check_operator_connection(
    runtime: &PostgresConfig,
    operator: &PostgresConfig,
) -> Result<(), CodedError> {
    match (&runtime.transport, &operator.transport) {
        (
            PostgresTransport::TcpWire {
                endpoint,
                database,
                user,
                ..
            },
            PostgresTransport::TcpWire {
                endpoint: operator_endpoint,
                database: operator_database,
                user: operator_user,
                ..
            },
        ) if endpoint == operator_endpoint
            && database == operator_database
            && operator_user == OPERATOR_DATABASE_ROLE
            && user != operator_user =>
        {
            Ok(())
        }
        _ => Err(CodedError::new(
            CODE_PG_CONFIG,
            format!(
                "The operator PostgreSQL connection must use the application database, as the `{OPERATOR_DATABASE_ROLE}` login, apart from the application role."
            ),
            format!(
                "Point the operator DSN at the same host, port and database as the application DSN, with user `{OPERATOR_DATABASE_ROLE}`."
            ),
        )),
    }
}

impl PostgresRelationalStore {
    /// Opens the application connection and, beside it, the operator realm's own connection.
    /// Every `operator_kv` statement goes over the second one.
    pub fn connect_with_operator(
        config: PostgresConfig,
        operator: PostgresConfig,
    ) -> Result<Self, CodedError> {
        check_operator_connection(&config, &operator)?;
        let mut store = Self::connect(config)?;
        let pool = PgConnectionPool::new(&operator)?;
        pool.execute_simple("SELECT 1", operator.connect_timeout_ms)?;
        store.operator_pool = Some(Box::new(pool));
        Ok(store)
    }

    pub(crate) fn execute_operator_statements(
        &self,
        statements: &[WireStatement<'_>],
    ) -> Result<Vec<Vec<Vec<Option<String>>>>, CodedError> {
        let Some(pool) = &self.operator_pool else {
            return Err(CodedError::new(
                CODE_PG_CONFIG,
                "The operator realm has no PostgreSQL connection of its own.",
                format!(
                    "Configure the operator DSN (user `{OPERATOR_DATABASE_ROLE}`) for the ha and distributed profiles."
                ),
            ));
        };
        pool.execute_tx(&crate::dialect::operator_realm_statements(), statements)
    }

    /// Fails unless the operator connection's role is least-privilege. A store without an
    /// operator connection has nothing to check.
    pub(crate) fn check_operator_role(&self) -> Result<(), CodedError> {
        let Some(pool) = &self.operator_pool else {
            return Ok(());
        };
        verify_operator_role(|sql| pool.execute_simple(sql, self.config.statement_timeout_ms))
    }
}

/// Runs the operator role check through `query`, a connection logged in as the operator role.
pub fn verify_operator_role(
    mut query: impl FnMut(&str) -> Result<Vec<Vec<Option<String>>>, CodedError>,
) -> Result<(), CodedError> {
    let rows = query(PG_OPERATOR_ROLE_SQL)?;
    let granted = rows
        .first()
        .and_then(|row| row.first())
        .and_then(|cell| cell.as_deref());
    if granted == Some("true") {
        return Ok(());
    }
    Err(CodedError::new(
        CODE_PG_RLS,
        format!(
            "The `{OPERATOR_DATABASE_ROLE}` PostgreSQL role does not hold exactly the privileges the operator realm needs."
        ),
        format!(
            "Grant `{OPERATOR_DATABASE_ROLE}` only SELECT, INSERT, UPDATE and DELETE on operator_kv, and no administrative power, by migrating the schema as the owner role."
        ),
    ))
}

#[cfg(test)]
pub(crate) fn operator_role_sql_for_test() -> &'static str {
    PG_OPERATOR_ROLE_SQL
}

#[cfg(test)]
mod tests {
    use grdr_ports::transport::BackendTransportPolicy;

    use super::*;

    fn config(dsn: &str) -> PostgresConfig {
        PostgresConfig::parse_dsn(dsn)
            .unwrap()
            .with_transport_policy(BackendTransportPolicy::AdapterDefault)
    }

    #[test]
    fn the_migration_grants_the_role_the_connection_must_log_in_as() {
        assert!(OPERATOR_ROLE_SQL.contains(&format!("rolname = '{OPERATOR_DATABASE_ROLE}'")));
        assert!(OPERATOR_ROLE_SQL.contains(&format!("TO {OPERATOR_DATABASE_ROLE};")));
    }

    #[test]
    fn the_operator_connection_must_be_the_operator_role_on_the_application_database() {
        let runtime = config("postgres://grdr_runtime@db:5432/grdr?sslmode=disable");
        let operator_dsn = |user: &str, host: &str, db: &str| {
            format!("postgres://{user}@{host}:5432/{db}?sslmode=disable")
        };
        assert!(
            check_operator_connection(
                &runtime,
                &config(&operator_dsn(OPERATOR_DATABASE_ROLE, "db", "grdr"))
            )
            .is_ok()
        );
        for bad in [
            operator_dsn("grdr_runtime", "db", "grdr"),
            operator_dsn("someone_else", "db", "grdr"),
            operator_dsn(OPERATOR_DATABASE_ROLE, "other", "grdr"),
            operator_dsn(OPERATOR_DATABASE_ROLE, "db", "other"),
        ] {
            let err = check_operator_connection(&runtime, &config(&bad)).unwrap_err();
            assert_eq!(err.code, CODE_PG_CONFIG, "{bad}");
        }
        let same_login = config(&operator_dsn(OPERATOR_DATABASE_ROLE, "db", "grdr"));
        assert_eq!(
            check_operator_connection(&same_login, &same_login)
                .unwrap_err()
                .code,
            CODE_PG_CONFIG
        );
    }

    #[test]
    fn an_offline_store_cannot_take_an_operator_connection() {
        let store = PostgresRelationalStore::connect_with_operator(
            PostgresConfig::offline(),
            PostgresConfig::offline(),
        );
        assert_eq!(store.err().map(|e| e.code).as_deref(), Some(CODE_PG_CONFIG));
    }
}
