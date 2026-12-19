// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The operator realm's own database connection (`D-70`): its role alone holds `operator_kv`, so
//! the database, not only the server, keeps customer-facing code away from operator records.

use grdr_model::CodedError;
use grdr_ports::OperatorKvRepo;
use grdr_ports::transport::BackendTransportPolicy;

use crate::config::{CODE_PG_CONFIG, PostgresConfig};
use crate::role_checks::verify_operator_role;
use crate::schema_credentials::same_database_separate_role;
use crate::store::PostgresRelationalStore;

/// A pool that logs in as the operator role and reaches `operator_kv` only.
#[derive(Debug)]
pub struct PostgresOperatorStore {
    store: PostgresRelationalStore,
}

impl PostgresOperatorStore {
    /// Parses the operator DSN under the profile transport rule and requires it to name the
    /// runtime database with a different role, so the split is real.
    pub fn config_for(
        runtime_dsn: &str,
        operator_dsn: &str,
        policy: BackendTransportPolicy,
        ca_pem: Option<&str>,
    ) -> Result<PostgresConfig, CodedError> {
        let runtime = PostgresConfig::parse_dsn_for_policy(runtime_dsn, policy, ca_pem)?;
        let operator = PostgresConfig::parse_dsn_for_policy(operator_dsn, policy, ca_pem)?;
        if !same_database_separate_role(&runtime.transport, &operator.transport) {
            return Err(CodedError::new(
                CODE_PG_CONFIG,
                "The PostgreSQL operator and runtime connections must use the same database with separate roles.",
                "Set the operator DSN to the same host, port and database as the runtime DSN, logging in as grdr_operator.",
            ));
        }
        Ok(operator)
    }

    /// Connects and refuses a role that holds more than `operator_kv`.
    pub fn connect(config: PostgresConfig) -> Result<Self, CodedError> {
        let store = PostgresRelationalStore::connect(config)?;
        let operator = Self { store };
        operator.check_role()?;
        Ok(operator)
    }

    /// Verifies the connected role holds `operator_kv` and nothing else.
    pub fn check_role(&self) -> Result<(), CodedError> {
        let Some(pool) = self.store.pool.as_ref() else {
            return Err(CodedError::new(
                CODE_PG_CONFIG,
                "The operator realm connection needs a PostgreSQL database.",
                "Provide the operator postgres:// DSN.",
            ));
        };
        let timeout = self.store.config.statement_timeout_ms;
        verify_operator_role(|sql| pool.execute_simple(sql, timeout))
    }
}

impl OperatorKvRepo for PostgresOperatorStore {
    fn put_operator_kv(
        &self,
        namespace: &str,
        key: &str,
        value_json: &str,
    ) -> Result<(), CodedError> {
        self.store.put_operator_kv(namespace, key, value_json)
    }

    fn put_operator_kv_if_unchanged(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&str>,
        value_json: &str,
    ) -> Result<bool, CodedError> {
        self.store
            .put_operator_kv_if_unchanged(namespace, key, expected, value_json)
    }

    fn get_operator_kv(&self, namespace: &str, key: &str) -> Result<Option<String>, CodedError> {
        self.store.get_operator_kv(namespace, key)
    }

    fn list_operator_kv(&self, namespace: &str) -> Result<Vec<(String, String)>, CodedError> {
        self.store.list_operator_kv(namespace)
    }

    fn delete_operator_kv(&self, namespace: &str, key: &str) -> Result<(), CodedError> {
        self.store.delete_operator_kv(namespace, key)
    }

    fn delete_operator_kv_if_unchanged(
        &self,
        namespace: &str,
        key: &str,
        expected: &str,
    ) -> Result<bool, CodedError> {
        self.store
            .delete_operator_kv_if_unchanged(namespace, key, expected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: BackendTransportPolicy = BackendTransportPolicy::AdapterDefault;

    #[test]
    fn operator_dsn_must_name_the_runtime_database_with_another_role() {
        let runtime = "postgres://grdr_runtime@db:5432/grdr?sslmode=require";
        for operator in [
            runtime,
            "postgres://grdr_operator@db:5432/other?sslmode=require",
            "postgres://grdr_operator@elsewhere:5432/grdr?sslmode=require",
        ] {
            let err =
                PostgresOperatorStore::config_for(runtime, operator, POLICY, None).unwrap_err();
            assert_eq!(err.code, CODE_PG_CONFIG);
            assert!(err.message.contains("separate roles"));
        }
        let config = PostgresOperatorStore::config_for(
            runtime,
            "postgres://grdr_operator@db:5432/grdr?sslmode=require",
            POLICY,
            None,
        )
        .unwrap();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn operator_dsn_follows_the_transport_policy() {
        let err = PostgresOperatorStore::config_for(
            "postgres://grdr_runtime@db:5432/grdr?sslmode=verify-full",
            "postgres://grdr_operator@db:5432/grdr?sslmode=require",
            BackendTransportPolicy::RequireVerifiedTls,
            None,
        )
        .unwrap_err();
        assert_eq!(err.code, grdr_ports::transport::CODE_BACKEND_TLS);
    }

    #[test]
    fn operator_role_check_names_every_privilege_it_requires_and_forbids() {
        let sql = crate::role_checks::operator_role_sql_for_test();
        for privilege in ["SELECT", "INSERT", "UPDATE", "DELETE"] {
            assert!(sql.contains(&format!("has_table_privilege(op_tbl.oid, '{privilege}')")));
        }
        assert!(sql.contains("rolsuper OR rolbypassrls OR rolcreaterole OR rolreplication"));
        assert!(sql.contains("NOT (other.relname = 'operator_kv'"));
        assert!(sql.contains("has_any_column_privilege(other.oid"));
        assert!(sql.contains("has_sequence_privilege(other.oid, 'USAGE, SELECT, UPDATE')"));
    }

    #[test]
    fn runtime_role_check_refuses_any_grant_on_operator_kv() {
        let sql = crate::role_checks::runtime_role_sql_for_test();
        assert!(sql.contains("op_priv.relname = 'operator_kv'"));
        assert!(sql.contains(
            "has_table_privilege(reachable.oid, op_priv.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, REFERENCES')"
        ));
        assert!(sql.contains(
            "has_any_column_privilege(reachable.oid, op_priv.oid, 'SELECT, INSERT, UPDATE, REFERENCES')"
        ));
    }

    #[test]
    fn a_role_check_that_returns_false_is_refused() {
        let refused =
            verify_operator_role(|_| Ok(vec![vec![Some("false".to_owned())]])).unwrap_err();
        assert_eq!(refused.code, crate::config::CODE_PG_RLS);
        assert!(verify_operator_role(|_| Ok(vec![vec![Some("true".to_owned())]])).is_ok());
    }
}
