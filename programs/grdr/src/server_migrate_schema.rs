// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::Path;
use std::process::ExitCode;

use serde::Serialize;

use grdr_model::CodedError;
use grdr_ports::{MigrationPhase, PendingMigration, SchemaApply, SchemaReport, SchemaStatus};
use grdr_rel_postgres::{PostgresConfig, PostgresRelationalStore};
use grdr_rel_sqlite::{SQLITE_MIGRATIONS, SqliteRelationalStore};

use super::CODE_MIGRATE_SOURCE_INVALID;

pub const CODE_MIGRATE_SCHEMA_REPORT: &str = "GRDR-MIGRATE-0005";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SchemaMode {
    DryRun { contract: bool },
    Additive,
    Contract,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SchemaTarget {
    Postgres,
    Sqlite,
}

pub struct SchemaMigrateOptions<'a> {
    pub postgres_dsn: Option<&'a str>,
    pub migration_dsn: Option<&'a str>,
    pub data_dir: Option<&'a Path>,
    pub mode: SchemaMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SchemaMigrateReport {
    pub target: SchemaTarget,
    pub mode: SchemaMode,
    pub runnable: bool,
    pub will_apply: Vec<PendingMigration>,
    pub applied_now: Vec<PendingMigration>,
    pub status: SchemaStatus,
}

impl SchemaMode {
    pub fn from_flags(dry_run: bool, contract: bool) -> Self {
        match (dry_run, contract) {
            (true, contract) => Self::DryRun { contract },
            (false, true) => Self::Contract,
            (false, false) => Self::Additive,
        }
    }

    fn apply(self) -> SchemaApply {
        match self {
            Self::DryRun { .. } => SchemaApply::Inspect,
            Self::Additive => SchemaApply::Additive,
            Self::Contract => SchemaApply::Contract,
        }
    }
}

pub fn run_schema_command(opts: &SchemaMigrateOptions<'_>, json: bool) -> ExitCode {
    let report = match migrate_schema(opts) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("{} (next: {})", err, err.next_step);
            return ExitCode::FAILURE;
        }
    };
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(out) => println!("{out}"),
            Err(err) => {
                eprintln!("{CODE_MIGRATE_SCHEMA_REPORT}: failed encoding schema report: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        print_human(&report);
    }
    if report.runnable {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

pub fn migrate_schema(opts: &SchemaMigrateOptions<'_>) -> Result<SchemaMigrateReport, CodedError> {
    let apply = opts.mode.apply();
    let (target, report) = match (opts.postgres_dsn, opts.migration_dsn, opts.data_dir) {
        (Some(runtime), Some(migration), None) => (
            SchemaTarget::Postgres,
            PostgresRelationalStore::apply_schema_for_runtime(runtime, migration, apply)?,
        ),
        (Some(dsn), None, None) => {
            let store = PostgresRelationalStore::connect(PostgresConfig::parse_verified_dsn(dsn)?)?;
            (SchemaTarget::Postgres, store.apply_schema(apply)?)
        }
        (None, None, Some(dir)) => {
            let path = dir.join("relational.sqlite3");
            let report = match opts.mode {
                SchemaMode::DryRun { .. } => SchemaReport {
                    applied_now: Vec::new(),
                    status: SqliteRelationalStore::inspect_file(&path)?,
                },
                _ => SqliteRelationalStore::open_with(&path, SQLITE_MIGRATIONS, apply)?.1,
            };
            (SchemaTarget::Sqlite, report)
        }
        _ => {
            return Err(CodedError::new(
                CODE_MIGRATE_SOURCE_INVALID,
                "`grdr server migrate --schema` needs --postgres-dsn or --data-dir.",
                "Pass GRDR_POSTGRES_DSN for ha and distributed, or the embedded --data-dir. A separate migration DSN requires a runtime PostgreSQL DSN.",
            ));
        }
    };
    let runnable = report.status.is_runnable();
    let will_apply = match opts.mode {
        SchemaMode::DryRun { contract } if runnable => report
            .status
            .pending
            .iter()
            .filter(|m| contract || m.phase != MigrationPhase::Contract)
            .cloned()
            .collect(),
        _ => Vec::new(),
    };
    Ok(SchemaMigrateReport {
        target,
        mode: opts.mode,
        runnable,
        will_apply,
        applied_now: report.applied_now,
        status: report.status,
    })
}

fn print_human(report: &SchemaMigrateReport) {
    let status = &report.status;
    println!(
        "Schema version {} (this release knows {}, the database needs {}).",
        status.database_version, status.known_version, status.required_version
    );
    if let Err(err) = status.ensure_runnable() {
        println!("{} (next: {})", err, err.next_step);
    }
    let unknown: Vec<String> = status
        .unknown
        .iter()
        .map(|m| format!("{} {} ({})", m.version, m.name, m.phase.as_str()))
        .collect();
    for (label, items) in [
        ("Applied now", names(&report.applied_now)),
        ("Would apply", names(&report.will_apply)),
        ("Pending", names(&status.pending)),
        ("Unknown to this release", unknown),
    ] {
        if !items.is_empty() {
            println!("{label}: {}", items.join(", "));
        }
    }
}

fn names(items: &[PendingMigration]) -> Vec<String> {
    items
        .iter()
        .map(|m| format!("{} {} ({})", m.version, m.name, m.phase.as_str()))
        .collect()
}

#[cfg(test)]
#[path = "server_migrate_schema_tests.rs"]
mod tests;
