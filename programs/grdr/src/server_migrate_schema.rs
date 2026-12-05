// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::Serialize;
use zeroize::Zeroizing;

use grdr_model::CodedError;
use grdr_ports::transport::BackendTransportPolicy;
use grdr_ports::{
    MigrationPhase, PendingMigration, ProfileKind, SchemaApply, SchemaReport, SchemaStatus,
};
use grdr_rel_postgres::{PostgresConfig, PostgresRelationalStore};
use grdr_rel_sqlite::{SQLITE_MIGRATIONS, SqliteRelationalStore};
use grdr_server_config::{BOOT_CONFIG_PATH_ENV, BootSettings};

use super::CODE_MIGRATE_SOURCE_INVALID;
use crate::server_preflight::boot::verify_boot_file_trust;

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
    pub ca_pem: Option<&'a str>,
    pub data_dir: Option<&'a Path>,
    pub mode: SchemaMode,
    pub transport_policy: BackendTransportPolicy,
}

pub struct SchemaCliOptions<'a> {
    pub config: Option<&'a Path>,
    pub postgres_dsn: Option<&'a str>,
    pub migration_dsn: Option<&'a str>,
    pub data_dir: Option<&'a Path>,
    pub mode: SchemaMode,
}

#[derive(Debug)]
struct ResolvedSchemaInputs {
    profile: ProfileKind,
    postgres_dsn: Option<Zeroizing<String>>,
    migration_dsn: Option<Zeroizing<String>>,
    ca_pem: Option<String>,
    data_dir: Option<PathBuf>,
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

pub fn run_cli_schema_command(cli: &SchemaCliOptions<'_>, json: bool) -> ExitCode {
    let env = |name: &str| std::env::var(name).ok();
    let resolved = resolve_cli_schema_inputs(cli, &env).and_then(|inputs| {
        BackendTransportPolicy::for_profile(inputs.profile).map(|policy| (inputs, policy))
    });
    let (resolved, transport_policy) = match resolved {
        Ok(resolved) => resolved,
        Err(err) => {
            eprintln!("{} (next: {})", err, err.next_step);
            return ExitCode::FAILURE;
        }
    };
    run_schema_command(
        &SchemaMigrateOptions {
            postgres_dsn: resolved.postgres_dsn.as_deref().map(String::as_str),
            migration_dsn: resolved.migration_dsn.as_deref().map(String::as_str),
            ca_pem: resolved.ca_pem.as_deref(),
            data_dir: resolved.data_dir.as_deref(),
            mode: cli.mode,
            transport_policy,
        },
        json,
    )
}

fn resolve_cli_schema_inputs(
    cli: &SchemaCliOptions<'_>,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<ResolvedSchemaInputs, CodedError> {
    let has_env_cfg = env(BOOT_CONFIG_PATH_ENV).is_some_and(|v| !v.trim().is_empty());
    if let Some(dir) = cli.data_dir
        && cli.config.is_none()
        && !has_env_cfg
    {
        return Ok(ResolvedSchemaInputs {
            profile: ProfileKind::Embedded,
            postgres_dsn: cli.postgres_dsn.map(|s| Zeroizing::new(s.to_owned())),
            migration_dsn: cli.migration_dsn.map(|s| Zeroizing::new(s.to_owned())),
            ca_pem: None,
            data_dir: Some(dir.to_path_buf()),
        });
    }

    let settings = BootSettings::load_installed(cli.config, env, &verify_boot_file_trust)?;
    let boot = settings.resolve()?;
    let (database_dsn, ca_pem) = boot.resolve_database_and_ca(
        cli.postgres_dsn.map(|s| Zeroizing::new(s.to_owned())),
        &verify_boot_file_trust,
    )?;
    let migration_dsn = cli.migration_dsn.map(|s| Zeroizing::new(s.to_owned()));

    if let Some(dir) = cli.data_dir {
        return Ok(ResolvedSchemaInputs {
            profile: boot.profile,
            postgres_dsn: None,
            migration_dsn: None,
            ca_pem,
            data_dir: Some(dir.to_path_buf()),
        });
    }
    if database_dsn.is_some() || migration_dsn.is_some() {
        return Ok(ResolvedSchemaInputs {
            profile: boot.profile,
            postgres_dsn: database_dsn,
            migration_dsn,
            ca_pem,
            data_dir: None,
        });
    }
    if boot.profile == ProfileKind::Embedded {
        return Ok(ResolvedSchemaInputs {
            profile: boot.profile,
            postgres_dsn: None,
            migration_dsn: None,
            ca_pem: None,
            data_dir: boot.data_dir,
        });
    }
    Err(CodedError::new(
        CODE_MIGRATE_SOURCE_INVALID,
        "`grdr server migrate --schema` needs a PostgreSQL DSN for this profile.",
        "Set GRDR_POSTGRES_DSN, --postgres-dsn, or storage.database.dsn_file in the boot configuration file.",
    ))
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
            PostgresRelationalStore::apply_schema_for_runtime_with_ca(
                runtime,
                migration,
                opts.transport_policy,
                opts.ca_pem,
                apply,
            )?,
        ),
        (Some(dsn), None, None) => {
            let cfg =
                PostgresConfig::parse_dsn_for_policy(dsn, opts.transport_policy, opts.ca_pem)?;
            let store = PostgresRelationalStore::connect(cfg)?;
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
