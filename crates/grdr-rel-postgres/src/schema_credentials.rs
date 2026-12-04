// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::{SchemaApply, SchemaReport};

use crate::{CODE_PG_CONFIG, PostgresConfig, PostgresRelationalStore, PostgresTransport};

impl PostgresRelationalStore {
    /// Validates the migration and runtime DSNs before opening a migration session.
    pub fn apply_schema_for_runtime(
        runtime_dsn: &str,
        migration_dsn: &str,
        apply: SchemaApply,
    ) -> Result<SchemaReport, CodedError> {
        Self::apply_schema_for_runtime_with_ca(runtime_dsn, migration_dsn, None, apply)
    }

    /// Validates both DSNs, applies default deployment CA trust when unset, and applies schema steps.
    pub fn apply_schema_for_runtime_with_ca(
        runtime_dsn: &str,
        migration_dsn: &str,
        ca_pem: Option<&str>,
        apply: SchemaApply,
    ) -> Result<SchemaReport, CodedError> {
        let (runtime, migration) =
            parse_runtime_and_migration_configs(runtime_dsn, migration_dsn, ca_pem)?;
        let runtime = Self::connect(runtime)?;
        let migration = Self::connect(migration)?;
        if runtime.migration_schema_name()? != migration.migration_schema_name()? {
            return Err(invalid_migration_target());
        }
        let report = migration.apply_schema(apply)?;
        if apply != SchemaApply::Inspect {
            runtime.check_runtime_schema()?;
        }
        Ok(report)
    }
}

fn parse_runtime_and_migration_configs(
    runtime_dsn: &str,
    migration_dsn: &str,
    ca_pem: Option<&str>,
) -> Result<(PostgresConfig, PostgresConfig), CodedError> {
    let runtime = PostgresConfig::parse_verified_dsn(runtime_dsn)?.with_default_ca_cert_pem(ca_pem);
    let migration =
        PostgresConfig::parse_verified_dsn(migration_dsn)?.with_default_ca_cert_pem(ca_pem);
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

fn same_database_separate_role(runtime: &PostgresTransport, migration: &PostgresTransport) -> bool {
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
                SchemaApply::Additive,
            )
            .unwrap_err();
            assert_eq!(err.code, CODE_PG_CONFIG);
            assert!(err.message.contains("separate roles"));
        }
    }

    #[test]
    fn runtime_and_migration_configs_apply_default_ca_when_dsn_omits_it() {
        let (runtime, migration) = parse_runtime_and_migration_configs(
            "postgres://runtime@db/grdr?sslmode=verify-full",
            "postgres://owner@db/grdr?sslmode=verify-full",
            Some("deployment CA bundle"),
        )
        .unwrap();
        assert_eq!(runtime.ca_cert_pem.as_deref(), Some("deployment CA bundle"));
        assert_eq!(
            migration.ca_cert_pem.as_deref(),
            Some("deployment CA bundle")
        );

        let (explicit, _) = parse_runtime_and_migration_configs(
            "postgres://runtime@db/grdr?sslmode=verify-full",
            "postgres://owner@db/grdr?sslmode=verify-full",
            None,
        )
        .unwrap();
        assert!(explicit.ca_cert_pem.is_none());
    }
}
