// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use clap::Parser;

use grdr_ports::RELATIONAL_SCHEMA_STEPS;

use super::*;
use crate::server_cmd::ServerCommand;
use crate::server_preflight::{CheckOutcome, PreflightOptions, build_preflight_report_with_probes};

#[derive(Parser)]
struct ServerCli {
    #[command(subcommand)]
    cmd: ServerCommand,
}

fn temp_dir(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("grdr-cli-schema-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn schema_dry_run_lists_pending_then_apply_records_them() {
    let dir = temp_dir("dry-run");
    let dry = migrate_schema(&SchemaMigrateOptions {
        postgres_dsn: None,
        migration_dsn: None,
        data_dir: Some(&dir),
        mode: SchemaMode::from_flags(true, false),
    })
    .unwrap();
    assert_eq!(dry.target, SchemaTarget::Sqlite);
    assert_eq!(dry.will_apply.len(), RELATIONAL_SCHEMA_STEPS.len());
    assert!(dry.runnable);
    assert!(!dir.join("relational.sqlite3").exists());
    let json = serde_json::to_value(&dry).unwrap();
    assert_eq!(
        json["status"]["pending"].as_array().unwrap().len(),
        RELATIONAL_SCHEMA_STEPS.len()
    );
    assert_eq!(json["will_apply"][0]["phase"], "expand");

    let applied = migrate_schema(&SchemaMigrateOptions {
        postgres_dsn: None,
        migration_dsn: None,
        data_dir: Some(&dir),
        mode: SchemaMode::from_flags(false, false),
    })
    .unwrap();
    assert_eq!(applied.applied_now.len(), RELATIONAL_SCHEMA_STEPS.len());
    assert_eq!(applied.status.database_version, 4);

    let again = migrate_schema(&SchemaMigrateOptions {
        postgres_dsn: None,
        migration_dsn: None,
        data_dir: Some(&dir),
        mode: SchemaMode::from_flags(true, true),
    })
    .unwrap();
    assert!(again.will_apply.is_empty());
    assert_eq!(again.status.applied.len(), RELATIONAL_SCHEMA_STEPS.len());

    let mut opts = PreflightOptions::for_profile("embedded");
    opts.data_dir = Some(&dir);
    let report = build_preflight_report_with_probes(&opts, false);
    let check = report
        .checks
        .iter()
        .find(|c| c.name == "relational_schema")
        .unwrap();
    assert_eq!(check.outcome, CheckOutcome::Pass);
    assert!(check.detail.contains("Applied: 0001_expand_core_tables"));
    assert!(check.detail.contains("Pending: none"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn schema_command_needs_a_database() {
    let err = migrate_schema(&SchemaMigrateOptions {
        postgres_dsn: None,
        migration_dsn: None,
        data_dir: None,
        mode: SchemaMode::Additive,
    })
    .unwrap_err();
    assert_eq!(err.code, CODE_MIGRATE_SOURCE_INVALID);
}

#[test]
fn schema_command_requires_a_verified_postgres_endpoint() {
    for mode in [SchemaMode::Additive, SchemaMode::Contract] {
        let err = migrate_schema(&SchemaMigrateOptions {
            postgres_dsn: Some("postgres://owner@localhost/grdr?sslmode=require"),
            migration_dsn: None,
            data_dir: None,
            mode,
        })
        .unwrap_err();
        assert_eq!(err.code, grdr_rel_postgres::CODE_PG_CONFIG);
        assert!(err.message.contains("sslmode=verify-full"));
    }
}

#[test]
fn schema_command_validates_both_deployment_credentials() {
    let err = migrate_schema(&SchemaMigrateOptions {
        postgres_dsn: Some("postgres://runtime@localhost/grdr"),
        migration_dsn: Some("postgres://owner@localhost/other"),
        data_dir: None,
        mode: SchemaMode::Additive,
    })
    .unwrap_err();
    assert_eq!(err.code, grdr_rel_postgres::CODE_PG_CONFIG);
    assert!(err.message.contains("same database"));
}

#[test]
fn preflight_fails_on_an_unreadable_schema_ledger() {
    let dir = temp_dir("unreadable");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("relational.sqlite3"), "invalid database").unwrap();
    let mut opts = PreflightOptions::for_profile("embedded");
    opts.data_dir = Some(&dir);
    let report = build_preflight_report_with_probes(&opts, false);
    let check = report
        .checks
        .iter()
        .find(|c| c.name == "relational_schema")
        .unwrap();
    assert_eq!(check.outcome, CheckOutcome::Fail);
    assert_eq!(report.overall, CheckOutcome::Fail);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn migrate_flags_parse_for_schema_and_copy() {
    let parsed = ServerCli::try_parse_from([
        "server",
        "migrate",
        "--schema",
        "--dry-run",
        "--json",
        "--data-dir",
        "x",
    ]);
    assert!(parsed.is_ok());
    assert!(ServerCli::try_parse_from(["server", "migrate", "--contract"]).is_err());
    assert!(ServerCli::try_parse_from(["server", "migrate"]).is_err());
    assert!(
        ServerCli::try_parse_from([
            "server",
            "migrate",
            "--from-data-dir",
            "a",
            "--target-bucket-dir",
            "b"
        ])
        .is_ok()
    );
}
