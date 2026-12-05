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
    let dir = crate::fs_safe::private_test_base_dir()
        .join(format!("grdr-cli-schema-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn create_private_dir(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    #[cfg(not(unix))]
    grdr_peer_os::fs_open::create_private_dir_all(dir).unwrap();
}

fn write_private_file(path: &Path, body: &str) {
    grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(path, body.as_bytes()).unwrap();
}

#[test]
fn schema_dry_run_lists_pending_then_apply_records_them() {
    let dir = temp_dir("dry-run");
    let dry = migrate_schema(&SchemaMigrateOptions {
        postgres_dsn: None,
        migration_dsn: None,
        ca_pem: None,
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
        ca_pem: None,
        data_dir: Some(&dir),
        mode: SchemaMode::from_flags(false, false),
    })
    .unwrap();
    assert_eq!(applied.applied_now.len(), RELATIONAL_SCHEMA_STEPS.len());
    assert_eq!(applied.status.database_version, 5);

    let again = migrate_schema(&SchemaMigrateOptions {
        postgres_dsn: None,
        migration_dsn: None,
        ca_pem: None,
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
        ca_pem: None,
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
            ca_pem: None,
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
        ca_pem: None,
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
    assert!(
        ServerCli::try_parse_from([
            "server",
            "migrate",
            "--schema",
            "--migration-dsn",
            "postgres://owner@localhost/grdr",
        ])
        .is_ok()
    );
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

#[test]
fn resolve_cli_schema_inputs_reads_boot_config_without_falling_back_to_sqlite_in_ha() {
    let dir = temp_dir("boot-cfg");
    create_private_dir(&dir);

    let embedded_cfg = dir.join("embedded.toml");
    let data_dir = dir.join("sqlite-state");
    write_private_file(
        &embedded_cfg,
        &format!(
            "[server]\nprofile = \"embedded\"\ndata_dir = {:?}\n",
            data_dir.to_str().unwrap()
        ),
    );
    let embedded = resolve_cli_schema_inputs(
        &SchemaCliOptions {
            config: Some(&embedded_cfg),
            postgres_dsn: None,
            migration_dsn: None,
            data_dir: None,
            mode: SchemaMode::Additive,
        },
        &|_| None,
    )
    .unwrap();
    assert_eq!(embedded.data_dir.as_deref(), Some(data_dir.as_path()));
    assert!(embedded.postgres_dsn.is_none());

    let dsn_file = dir.join("pg.dsn");
    let ca_file = dir.join("ca.crt");
    let ha_cfg = dir.join("ha.toml");
    write_private_file(
        &dsn_file,
        "postgres://runtime@db/grdr?sslmode=verify-full\n",
    );
    write_private_file(
        &ca_file,
        "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
    );
    write_private_file(
        &ha_cfg,
        &format!(
            "[server]\nprofile = \"ha\"\npublic_url = \"https://grdr.example.invalid\"\ndata_dir = {:?}\n\n[storage.database]\ndsn_file = {:?}\n\n[tls]\nca_file = {:?}\n",
            data_dir.to_str().unwrap(),
            dsn_file.to_str().unwrap(),
            ca_file.to_str().unwrap()
        ),
    );
    let ha = resolve_cli_schema_inputs(
        &SchemaCliOptions {
            config: Some(&ha_cfg),
            postgres_dsn: None,
            migration_dsn: Some("postgres://owner@db/grdr?sslmode=verify-full"),
            data_dir: None,
            mode: SchemaMode::Additive,
        },
        &|_| None,
    )
    .unwrap();
    assert!(ha.data_dir.is_none());
    assert_eq!(
        ha.postgres_dsn.as_deref().map(String::as_str),
        Some("postgres://runtime@db/grdr?sslmode=verify-full")
    );
    assert_eq!(
        ha.migration_dsn.as_deref().map(String::as_str),
        Some("postgres://owner@db/grdr?sslmode=verify-full")
    );
    assert!(ha.ca_pem.is_some());

    let ha_no_dsn_cfg = dir.join("ha-missing.toml");
    write_private_file(
        &ha_no_dsn_cfg,
        &format!(
            "[server]\nprofile = \"ha\"\npublic_url = \"https://grdr.example.invalid\"\ndata_dir = {:?}\n",
            data_dir.to_str().unwrap()
        ),
    );
    let err = resolve_cli_schema_inputs(
        &SchemaCliOptions {
            config: Some(&ha_no_dsn_cfg),
            postgres_dsn: None,
            migration_dsn: None,
            data_dir: None,
            mode: SchemaMode::Additive,
        },
        &|_| None,
    )
    .unwrap_err();
    assert_eq!(err.code, CODE_MIGRATE_SOURCE_INVALID);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn discover_and_copy_org_kv_exclude_operator_kv_and_legacy_operator_namespaces() {
    use grdr_ports::{KvSnapshotRepo as _, OperatorKvRepo as _, OrgId, SingleCtx, TenantCtx};
    use grdr_rel_sqlite::SqliteRelationalStore;

    use crate::server_migrate::{MigrationReport, copy_org_kv, discover_organisations};

    let dir = temp_dir("operator-isolation");
    create_private_dir(&dir);
    let rel_path = dir.join("relational.sqlite3");

    let store = SqliteRelationalStore::open(&rel_path).unwrap();
    store
        .put_operator_kv("operator.governance", "state", r#"{"rev":1}"#)
        .unwrap();
    store
        .put_operator_kv("operator.audit", "ledger", r#"{"entries":[]}"#)
        .unwrap();
    store
        .put_operator_kv("bff.operator.v1", "sess-1", r#"{"principal":"op"}"#)
        .unwrap();
    store
        .put_operator_kv("gitops.binding", "binding", r#"{"source":"none"}"#)
        .unwrap();

    // Operator-only SQLite DB discovers zero customer organisations.
    assert!(discover_organisations(&rel_path).unwrap().is_empty());

    let org = OrgId::new("org-embedded").unwrap();
    let single = SingleCtx::new(org.clone());
    let read_ctx = TenantCtx::Single(single.clone());
    store
        .put_kv(&single, "config", "privacy", r#"{"mode":"named"}"#)
        .unwrap();
    for legacy_ns in [
        "operator.governance",
        "operator.audit",
        "bff.operator.v1",
        "gitops.binding",
        "gitops.operations",
    ] {
        store
            .put_kv(&single, legacy_ns, "legacy-key", r#"{"stale":true}"#)
            .unwrap();
    }

    assert_eq!(discover_organisations(&rel_path).unwrap(), vec![org]);

    let mut report = MigrationReport {
        target_profile: "ha".into(),
        dry_run: true,
        organisations_migrated: 1,
        devices_copied: 0,
        sessions_copied: 0,
        findings_copied: 0,
        packs_copied: 0,
        users_copied: 0,
        kv_entries_copied: 0,
        operator_kv_entries_copied: 0,
        blobs_copied: 0,
        bus_messages_replayed: 0,
        lake_catalogue_rows_copied: 0,
    };
    copy_org_kv(
        &rel_path,
        &store,
        None,
        &single,
        &read_ctx,
        true,
        &mut report,
    )
    .unwrap();
    assert_eq!(report.kv_entries_copied, 1);

    // The operator realm travels on its own path: every operator_kv row reaches the
    // destination's operator_kv and reads back, and none lands in a tenant namespace.
    use crate::server_migrate::operator::copy_operator_kv;
    copy_operator_kv(
        &rel_path,
        &store,
        None::<&SqliteRelationalStore>,
        &mut report,
    )
    .unwrap();
    assert_eq!(
        report.operator_kv_entries_copied, 4,
        "a dry run counts every operator row"
    );

    let target = SqliteRelationalStore::open(&dir.join("target.sqlite3")).unwrap();
    report.operator_kv_entries_copied = 0;
    copy_operator_kv(&rel_path, &store, Some(&target), &mut report).unwrap();
    assert_eq!(report.operator_kv_entries_copied, 4);
    for (ns, key) in [
        ("operator.governance", "state"),
        ("operator.audit", "ledger"),
        ("bff.operator.v1", "sess-1"),
        ("gitops.binding", "binding"),
    ] {
        assert_eq!(
            target.get_operator_kv(ns, key).unwrap(),
            store.get_operator_kv(ns, key).unwrap(),
            "{ns}/{key} survives the migration"
        );
        assert!(target.list_kv(&read_ctx, ns).unwrap().is_empty());
    }

    let _ = std::fs::remove_dir_all(&dir);
}
