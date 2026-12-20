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

const PG_PAIRING_IDENTITY_SQL: &str = "SELECT current_database()::text, \
    current_schema()::text, \
    CASE WHEN current_schema() IS NULL THEN NULL \
         ELSE to_regclass(format('%I.%I', current_schema(), 'operator_kv'))::oid::text END, \
    current_user::text, \
    session_user::text";

/// Identity of a connected PostgreSQL session used to confirm the runtime and operator pools
/// share one database, schema, and `operator_kv` table under distinct database roles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingIdentity {
    database: String,
    schema: String,
    operator_kv_oid: String,
    current_user: String,
    session_user: String,
}

/// A pool that logs in as the operator role and reaches `operator_kv` only.
#[derive(Debug)]
pub struct PostgresOperatorStore {
    store: PostgresRelationalStore,
}

impl PairingIdentity {
    /// Reads the current session's database, schema, `operator_kv` OID, and role names.
    pub fn query(
        mut exec: impl FnMut(&str) -> Result<Vec<Vec<Option<String>>>, CodedError>,
    ) -> Result<Self, CodedError> {
        parse_pairing_identity(&exec(PG_PAIRING_IDENTITY_SQL)?)
    }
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

    /// Verifies that this operator connection and the runtime connection land on the same
    /// database, schema, and `operator_kv` relation with distinct `current_user` and
    /// `session_user` roles.
    pub fn verify_paired_with(&self, runtime: &PostgresRelationalStore) -> Result<(), CodedError> {
        let runtime_id = query_store_pairing(runtime)?;
        self.verify_paired_with_identity(&runtime_id)
    }

    /// Verifies pairing against a runtime session identity already collected during preflight.
    pub fn verify_paired_with_identity(&self, runtime: &PairingIdentity) -> Result<(), CodedError> {
        let operator_id = query_store_pairing(&self.store)?;
        verify_pairing_identities(runtime, &operator_id)
    }
}

fn query_store_pairing(store: &PostgresRelationalStore) -> Result<PairingIdentity, CodedError> {
    let Some(pool) = store.pool.as_ref() else {
        return Err(CodedError::new(
            CODE_PG_CONFIG,
            "Verifying PostgreSQL role pairing requires live connections.",
            "Provide both the runtime and operator postgres:// DSNs.",
        ));
    };
    let timeout = store.config.statement_timeout_ms;
    PairingIdentity::query(|sql| pool.execute_simple(sql, timeout))
}

fn parse_pairing_identity(rows: &[Vec<Option<String>>]) -> Result<PairingIdentity, CodedError> {
    let invalid = || {
        CodedError::new(
            CODE_PG_CONFIG,
            "PostgreSQL did not return complete session pairing identity (database, schema, operator_kv OID, and users).",
            "Confirm both roles connect to a migrated database with operator_kv in their default schema.",
        )
    };
    let row = rows.first().ok_or_else(invalid)?;
    let cell = |idx: usize| -> Result<String, CodedError> {
        row.get(idx)
            .and_then(Option::as_deref)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .ok_or_else(invalid)
    };
    Ok(PairingIdentity {
        database: cell(0)?,
        schema: cell(1)?,
        operator_kv_oid: cell(2)?,
        current_user: cell(3)?,
        session_user: cell(4)?,
    })
}

fn verify_pairing_identities(
    runtime: &PairingIdentity,
    operator: &PairingIdentity,
) -> Result<(), CodedError> {
    if runtime.database != operator.database {
        return Err(pairing_mismatch(
            "The PostgreSQL operator and runtime sessions are connected to different databases.",
        ));
    }
    if runtime.schema != operator.schema || runtime.operator_kv_oid != operator.operator_kv_oid {
        return Err(pairing_mismatch(
            "The PostgreSQL operator and runtime sessions do not resolve the same schema and operator_kv table.",
        ));
    }
    let users_distinct = runtime.current_user != operator.current_user
        && runtime.session_user != operator.session_user
        && runtime.current_user != operator.session_user
        && runtime.session_user != operator.current_user;
    if !users_distinct {
        return Err(pairing_mismatch(
            "The PostgreSQL operator and runtime sessions must use distinct current_user and session_user roles.",
        ));
    }
    Ok(())
}

fn pairing_mismatch(message: &'static str) -> CodedError {
    CodedError::new(
        CODE_PG_CONFIG,
        message,
        "Point both DSNs at the same database and default schema using separate grdr_runtime and grdr_operator logins.",
    )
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
        let provisioned = crate::role_checks::provisioned_operator_role_sql_for_test();
        for check_sql in [&sql, &provisioned] {
            for privilege in ["SELECT", "INSERT", "UPDATE", "DELETE"] {
                assert!(check_sql.contains(&format!(
                    "has_table_privilege(target_role.oid, op_tbl.oid, '{privilege}')"
                )));
            }
            assert!(check_sql.contains("op_tbl.relrowsecurity"));
            assert!(check_sql.contains("op_tbl.relforcerowsecurity"));
            assert!(
                check_sql.contains(
                    "has_schema_privilege(target_role.oid, op_tbl.relnamespace, 'USAGE')"
                )
            );
            assert!(check_sql.contains("pg_has_role(target_role.oid, reachable.oid, 'MEMBER')"));
            assert!(check_sql.contains("reachable.rolcreatedb"));
            assert!(check_sql.contains("reachable.rolsuper"));
            assert!(check_sql.contains("reachable.rolbypassrls"));
            assert!(check_sql.contains("reachable.rolcreaterole"));
            assert!(check_sql.contains("reachable.rolreplication"));
            assert!(check_sql.contains("has_database_privilege(reachable.oid, db.oid, 'CREATE')"));
            assert!(check_sql.contains("has_schema_privilege(reachable.oid, ns.oid, 'CREATE')"));
            assert!(check_sql.contains("owned.relowner = reachable.oid"));
            assert!(check_sql.contains(
                "has_table_privilege(reachable.oid, op_tbl.oid, 'TRUNCATE, TRIGGER, REFERENCES, MAINTAIN')"
            ));
            assert!(check_sql.contains("NOT LIKE 'pg\\_toast%' ESCAPE '\\'"));
            assert!(check_sql.contains("NOT LIKE 'pg\\_temp%' ESCAPE '\\'"));
            assert!(!check_sql.contains("pg_table_is_visible(other.oid)"));
            assert!(check_sql.contains("NOT (other.relname IN ('operator_kv', 'organisation')"));
            assert!(check_sql.contains("has_any_column_privilege(reachable.oid, other.oid"));
            assert!(check_sql.contains(
                "has_sequence_privilege(reachable.oid, other.oid, 'USAGE, SELECT, UPDATE')"
            ));
        }
        assert!(sql.contains("target_role.rolname = current_user"));
        assert!(provisioned.contains("target_role.rolname = 'grdr_operator'"));
    }

    #[test]
    fn runtime_role_check_refuses_any_grant_on_operator_kv() {
        let sql = crate::role_checks::runtime_role_sql_for_test();
        assert!(sql.contains("rolcreatedb"));
        assert!(sql.contains("op_priv.relname = 'operator_kv'"));
        assert!(sql.contains(
            "has_table_privilege(reachable.oid, op_priv.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, REFERENCES, MAINTAIN')"
        ));
        assert!(sql.contains(
            "has_any_column_privilege(reachable.oid, op_priv.oid, 'SELECT, INSERT, UPDATE, REFERENCES')"
        ));
    }

    #[test]
    fn pairing_identity_requires_matching_db_schema_oid_and_distinct_users() {
        let runtime = PairingIdentity {
            database: "grdr".into(),
            schema: "public".into(),
            operator_kv_oid: "16384".into(),
            current_user: "grdr_runtime".into(),
            session_user: "grdr_runtime".into(),
        };
        let operator = PairingIdentity {
            database: "grdr".into(),
            schema: "public".into(),
            operator_kv_oid: "16384".into(),
            current_user: "grdr_operator".into(),
            session_user: "grdr_operator".into(),
        };
        assert!(verify_pairing_identities(&runtime, &operator).is_ok());

        let mut bad_db = operator.clone();
        bad_db.database = "other".into();
        assert_eq!(
            verify_pairing_identities(&runtime, &bad_db)
                .unwrap_err()
                .code,
            CODE_PG_CONFIG
        );

        let mut bad_schema = operator.clone();
        bad_schema.schema = "tenant".into();
        assert_eq!(
            verify_pairing_identities(&runtime, &bad_schema)
                .unwrap_err()
                .code,
            CODE_PG_CONFIG
        );

        let mut bad_oid = operator.clone();
        bad_oid.operator_kv_oid = "99999".into();
        assert_eq!(
            verify_pairing_identities(&runtime, &bad_oid)
                .unwrap_err()
                .code,
            CODE_PG_CONFIG
        );

        let mut same_current = operator.clone();
        same_current.current_user = "grdr_runtime".into();
        assert_eq!(
            verify_pairing_identities(&runtime, &same_current)
                .unwrap_err()
                .code,
            CODE_PG_CONFIG
        );

        let mut same_session = operator.clone();
        same_session.session_user = "grdr_runtime".into();
        assert_eq!(
            verify_pairing_identities(&runtime, &same_session)
                .unwrap_err()
                .code,
            CODE_PG_CONFIG
        );

        let mut swapped_user = operator;
        swapped_user.session_user = "grdr_runtime".into();
        swapped_user.current_user = "grdr_operator".into();
        assert_eq!(
            verify_pairing_identities(&runtime, &swapped_user)
                .unwrap_err()
                .code,
            CODE_PG_CONFIG
        );

        assert_eq!(
            parse_pairing_identity(&[]).unwrap_err().code,
            CODE_PG_CONFIG
        );
        assert_eq!(
            parse_pairing_identity(&[vec![
                Some("grdr".into()),
                Some("public".into()),
                None,
                Some("grdr_runtime".into()),
                Some("grdr_runtime".into()),
            ]])
            .unwrap_err()
            .code,
            CODE_PG_CONFIG
        );
    }

    #[test]
    fn a_role_check_that_returns_false_is_refused() {
        let refused =
            verify_operator_role(|_| Ok(vec![vec![Some("false".to_owned())]])).unwrap_err();
        assert_eq!(refused.code, crate::config::CODE_PG_RLS);
        assert!(verify_operator_role(|_| Ok(vec![vec![Some("true".to_owned())]])).is_ok());
    }
}
