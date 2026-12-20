// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::transport::BackendTransportPolicy;
use grdr_ports::{SchemaApply, SchemaReport};

use crate::{CODE_PG_CONFIG, PostgresConfig, PostgresRelationalStore, PostgresTransport};

impl PostgresRelationalStore {
    /// Validates the migration and runtime DSNs before opening a migration session.
    pub fn apply_schema_for_runtime(
        runtime_dsn: &str,
        migration_dsn: &str,
        policy: BackendTransportPolicy,
        apply: SchemaApply,
    ) -> Result<SchemaReport, CodedError> {
        Self::apply_schema_for_runtime_with_ca(runtime_dsn, migration_dsn, policy, None, apply)
    }

    /// Validates both DSNs, applies default deployment CA trust when unset, and applies schema steps.
    pub fn apply_schema_for_runtime_with_ca(
        runtime_dsn: &str,
        migration_dsn: &str,
        policy: BackendTransportPolicy,
        ca_pem: Option<&str>,
        apply: SchemaApply,
    ) -> Result<SchemaReport, CodedError> {
        let (runtime, migration) =
            parse_runtime_and_migration_configs(runtime_dsn, migration_dsn, policy, ca_pem)?;
        let runtime = Self::connect(runtime)?;
        let migration = Self::connect(migration)?;
        if runtime.migration_schema_name()? != migration.migration_schema_name()? {
            return Err(invalid_migration_target());
        }
        let report = migration.apply_schema(apply)?;
        if apply != SchemaApply::Inspect {
            runtime.check_runtime_schema()?;
            migration.check_provisioned_operator_role()?;
        }
        Ok(report)
    }

    pub(crate) fn check_provisioned_operator_role(&self) -> Result<(), CodedError> {
        let pool = self.pool.as_ref().ok_or_else(|| {
            CodedError::new(
                CODE_PG_CONFIG,
                "Validating the PostgreSQL operator role requires a migration database connection.",
                "Provide the migration owner postgres:// DSN.",
            )
        })?;
        let timeout = self.config.statement_timeout_ms;
        crate::role_checks::verify_provisioned_operator_role(|sql| {
            pool.execute_simple(sql, timeout)
        })
    }
}

fn parse_runtime_and_migration_configs(
    runtime_dsn: &str,
    migration_dsn: &str,
    policy: BackendTransportPolicy,
    ca_pem: Option<&str>,
) -> Result<(PostgresConfig, PostgresConfig), CodedError> {
    let runtime = PostgresConfig::parse_dsn_for_policy(runtime_dsn, policy, ca_pem)?;
    let migration = PostgresConfig::parse_dsn_for_policy(migration_dsn, policy, ca_pem)?;
    if !same_database_separate_role(&runtime.transport, &migration.transport) {
        return Err(invalid_migration_target());
    }
    Ok((runtime, migration))
}

fn invalid_migration_target() -> CodedError {
    CodedError::new(
        CODE_PG_CONFIG,
        "The PostgreSQL migration and runtime connections must use the same database and default schema with separate roles.",
        "Configure both DSNs with the same host, port and database, and check each role's search_path.",
    )
}

pub(crate) fn same_database_separate_role(
    runtime: &PostgresTransport,
    migration: &PostgresTransport,
) -> bool {
    matches!(
        (runtime, migration),
        (
            PostgresTransport::TcpWire { endpoint, database, user, .. },
            PostgresTransport::TcpWire {
                endpoint: migration_endpoint,
                database: migration_database,
                user: migration_user,
                ..
            },
        ) if endpoint == migration_endpoint && database == migration_database && user != migration_user
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_credentials_must_target_the_runtime_database_with_a_separate_role() {
        let runtime = "postgres://runtime@db/grdr";
        for migration in [
            runtime,
            "postgres://owner@db/other",
            "postgres://owner@other/grdr",
        ] {
            let err = PostgresRelationalStore::apply_schema_for_runtime(
                runtime,
                migration,
                BackendTransportPolicy::RequireVerifiedTls,
                SchemaApply::Additive,
            )
            .unwrap_err();
            assert_eq!(err.code, CODE_PG_CONFIG);
            assert!(err.message.contains("separate roles"));
        }
    }

    const DEPLOYMENT_CA: &str = "-----BEGIN CERTIFICATE-----
MA==
-----END CERTIFICATE-----
";

    #[test]
    fn runtime_and_migration_configs_apply_default_ca_when_dsn_omits_it() {
        let (runtime, migration) = parse_runtime_and_migration_configs(
            "postgres://runtime@db/grdr?sslmode=verify-full",
            "postgres://owner@db/grdr?sslmode=verify-full",
            BackendTransportPolicy::RequireVerifiedTls,
            Some(DEPLOYMENT_CA),
        )
        .unwrap();
        assert_eq!(runtime.ca_cert_pem.as_deref(), Some(DEPLOYMENT_CA));
        assert_eq!(migration.ca_cert_pem.as_deref(), Some(DEPLOYMENT_CA));

        let (explicit, _) = parse_runtime_and_migration_configs(
            "postgres://runtime@db/grdr?sslmode=verify-full",
            "postgres://owner@db/grdr?sslmode=verify-full",
            BackendTransportPolicy::RequireVerifiedTls,
            None,
        )
        .unwrap();
        assert!(explicit.ca_cert_pem.is_none());
    }

    #[test]
    fn runtime_and_migration_configs_follow_policy_and_adapter_validation() {
        let required = BackendTransportPolicy::RequireVerifiedTls;
        for (runtime, migration) in [
            (
                "postgres://runtime@db/grdr?sslmode=require",
                "postgres://owner@db/grdr?sslmode=verify-full",
            ),
            (
                "postgres://runtime@db/grdr?sslmode=verify-full",
                "postgres://owner@db/grdr?sslmode=verify-ca",
            ),
        ] {
            let err = parse_runtime_and_migration_configs(
                runtime,
                migration,
                required,
                Some(DEPLOYMENT_CA),
            )
            .unwrap_err();
            assert_eq!(err.code, grdr_ports::transport::CODE_BACKEND_TLS);
        }
        assert!(
            parse_runtime_and_migration_configs(
                "postgres://runtime@db/grdr?sslmode=require",
                "postgres://owner@db/grdr?sslmode=require",
                BackendTransportPolicy::AdapterDefault,
                None,
            )
            .is_ok()
        );
        let err = parse_runtime_and_migration_configs(
            "postgres://runtime@db/grdr?sslmode=verify-full",
            "postgres://owner@db/grdr?sslmode=verify-full",
            required,
            Some("not a PEM bundle"),
        )
        .unwrap_err();
        assert_eq!(err.code, CODE_PG_CONFIG);
    }
}
