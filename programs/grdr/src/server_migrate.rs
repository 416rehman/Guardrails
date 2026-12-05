// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[path = "server_migrate_lake.rs"]
mod lake;
#[path = "server_migrate_operator.rs"]
mod operator;
#[path = "server_migrate_schema.rs"]
pub(crate) mod schema;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use serde::Serialize;

use crate::fs_safe;

use grdr_blob::FilesystemBlobStore;
use grdr_bus_log::SqliteLogBus;
use grdr_model::CodedError;
use grdr_ports::operator_namespaces::is_operator_only_namespace;
use grdr_ports::{
    BlobPort, BusPort, DeviceRepo, FindingRepo, KvSnapshotRepo, OrgId, PolicyRepo,
    SessionSummaryRepo, SingleCtx, TenantCtx, TenantRelPath, UserRepo,
};
use grdr_rel_postgres::{PostgresConfig, PostgresRelationalStore};
use grdr_rel_sqlite::SqliteRelationalStore;

const BUS_REPLAY_BATCH_LIMIT: usize = 1_024;

pub const CODE_MIGRATE_BUCKET_NOT_EMPTY: &str = "GRDR-MIGRATE-0001";
pub const CODE_MIGRATE_INVALID_TARGET: &str = "GRDR-MIGRATE-0002";
pub const CODE_MIGRATE_SOURCE_INVALID: &str = "GRDR-MIGRATE-0003";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MigrationReport {
    pub target_profile: String,
    pub dry_run: bool,
    pub organisations_migrated: usize,
    pub devices_copied: usize,
    pub sessions_copied: usize,
    pub findings_copied: usize,
    pub packs_copied: usize,
    pub users_copied: usize,
    pub kv_entries_copied: usize,
    pub operator_kv_entries_copied: usize,
    pub blobs_copied: usize,
    pub bus_messages_replayed: usize,
    pub lake_catalogue_rows_copied: usize,
}

pub struct MigrateHaOptions<'a> {
    pub to_profile: &'a str,
    pub from_data_dir: &'a Path,
    pub target_bucket_dir: &'a Path,
    pub postgres_dsn: Option<&'a str>,
    pub dry_run: bool,
}

pub fn run_migrate_command(opts: &MigrateHaOptions<'_>, json: bool) -> ExitCode {
    match migrate_embedded_to_ha(opts) {
        Ok(report) => {
            if json {
                match serde_json::to_string_pretty(&report) {
                    Ok(out) => println!("{out}"),
                    Err(err) => {
                        eprintln!("GRDR-MIGRATE-0004: failed encoding migration report: {err}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                println!(
                    "Migrated embedded store to {} (dry_run={}): orgs={}, devices={}, sessions={}, findings={}, packs={}, users={}, kv={}, operator_kv={}, blobs={}, bus_tail={}, lake_rows={}",
                    report.target_profile,
                    report.dry_run,
                    report.organisations_migrated,
                    report.devices_copied,
                    report.sessions_copied,
                    report.findings_copied,
                    report.packs_copied,
                    report.users_copied,
                    report.kv_entries_copied,
                    report.operator_kv_entries_copied,
                    report.blobs_copied,
                    report.bus_messages_replayed,
                    report.lake_catalogue_rows_copied
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{} (next: {})", err, err.next_step);
            ExitCode::FAILURE
        }
    }
}

pub fn migrate_embedded_to_ha(opts: &MigrateHaOptions<'_>) -> Result<MigrationReport, CodedError> {
    migrate_with_postgres(opts, || {
        let dsn = opts.postgres_dsn.ok_or_else(|| {
            CodedError::new(
                CODE_MIGRATE_SOURCE_INVALID,
                "The HA destination needs a PostgreSQL connection.",
                "Pass --postgres-dsn or set GRDR_POSTGRES_DSN.",
            )
        })?;
        let store = PostgresRelationalStore::connect(PostgresConfig::parse_verified_dsn(dsn)?)?;
        store.apply_schema(grdr_ports::SchemaApply::Additive)?;
        Ok(store)
    })
}

pub(super) fn migrate_with_postgres(
    opts: &MigrateHaOptions<'_>,
    connect: impl FnOnce() -> Result<PostgresRelationalStore, CodedError>,
) -> Result<MigrationReport, CodedError> {
    if !opts.to_profile.trim().eq_ignore_ascii_case("ha") {
        return Err(CodedError::new(
            CODE_MIGRATE_INVALID_TARGET,
            format!(
                "Unsupported migration target `{}`; only `ha` is supported.",
                opts.to_profile
            ),
            "Run `grdr server migrate --to ha`.",
        ));
    }
    let rel_path = opts.from_data_dir.join("relational.sqlite3");
    let bus_path = opts.from_data_dir.join("bus.sqlite3");
    let blobs_dir = opts.from_data_dir.join("blobs");
    let rel_ok = lake::verify_regular_source_file(&rel_path, "relational.sqlite3")?;
    let bus_ok = lake::verify_regular_source_file(&bus_path, "bus.sqlite3")?;
    if !rel_ok || !bus_ok {
        return Err(CodedError::new(
            CODE_MIGRATE_SOURCE_INVALID,
            format!(
                "Source embedded directory `{}` is missing relational.sqlite3 or bus.sqlite3.",
                opts.from_data_dir.display()
            ),
            "Point --from-data-dir at an initialized embedded server directory.",
        ));
    }
    fs_safe::reject_symlinks_on_existing_prefixes(&blobs_dir).map_err(|e| {
        CodedError::new(
            CODE_MIGRATE_SOURCE_INVALID,
            format!("Refused symlinked blobs dir `{}`: {e}", blobs_dir.display()),
            "Ensure embedded blobs directory contains no symlinks.",
        )
    })?;
    let has_blobs = match fs::symlink_metadata(&blobs_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(CodedError::new(
                    CODE_MIGRATE_SOURCE_INVALID,
                    format!(
                        "Source blobs path `{}` is not a regular directory.",
                        blobs_dir.display()
                    ),
                    "Ensure embedded blobs directory is a real directory.",
                ));
            }
            true
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => {
            return Err(CodedError::new(
                CODE_MIGRATE_SOURCE_INVALID,
                format!(
                    "Failed inspecting blobs dir `{}`: {err}",
                    blobs_dir.display()
                ),
                "Verify permissions on source data directory.",
            ));
        }
    };

    ensure_bucket_empty(opts.target_bucket_dir)?;

    let src_rel = SqliteRelationalStore::open(&rel_path)?;
    let src_bus = SqliteLogBus::open(&bus_path)?;
    let src_blobs = if has_blobs {
        Some(FilesystemBlobStore::open(&blobs_dir)?)
    } else {
        None
    };

    let dst_rel = if opts.dry_run {
        if let Some(dsn) = opts.postgres_dsn {
            PostgresConfig::parse_dsn(dsn)?.validate()?;
        }
        None
    } else {
        Some(connect()?)
    };
    let dst_blobs = if opts.dry_run {
        None
    } else {
        Some(FilesystemBlobStore::open(opts.target_bucket_dir)?)
    };

    let org_ids = discover_organisations(&rel_path)?;
    let mut report = MigrationReport {
        target_profile: "ha".into(),
        dry_run: opts.dry_run,
        organisations_migrated: org_ids.len(),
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

    for org in org_ids {
        let single_ctx = SingleCtx::new(org);
        let read_ctx = TenantCtx::Single(single_ctx.clone());
        copy_org_relational(
            &src_rel,
            dst_rel.as_ref(),
            &single_ctx,
            &read_ctx,
            opts.dry_run,
            &mut report,
        )?;
        copy_org_kv(
            &rel_path,
            &src_rel,
            dst_rel.as_ref(),
            &single_ctx,
            &read_ctx,
            opts.dry_run,
            &mut report,
        )?;
        if let Some(ref sb) = src_blobs {
            copy_org_blobs(
                sb,
                dst_blobs.as_ref(),
                &single_ctx,
                &read_ctx,
                opts.dry_run,
                &mut report,
            )?;
        }
        replay_org_bus_tail(
            &bus_path,
            &src_bus,
            dst_rel.as_ref(),
            &single_ctx,
            &read_ctx,
            opts.dry_run,
            &mut report,
        )?;
    }

    operator::copy_operator_kv(&rel_path, &src_rel, dst_rel.as_ref(), &mut report)?;

    let lake_cat_src = opts.from_data_dir.join("lake-catalogue.sqlite3");
    if lake::verify_regular_source_file(&lake_cat_src, "lake-catalogue.sqlite3")? {
        report.lake_catalogue_rows_copied = lake::copy_lake_catalogue(
            &lake_cat_src,
            opts.from_data_dir,
            opts.target_bucket_dir,
            opts.dry_run,
        )?;
    }

    Ok(report)
}

fn ensure_bucket_empty(dir: &Path) -> Result<(), CodedError> {
    fs_safe::reject_symlinks_on_existing_prefixes(dir).map_err(|e| {
        CodedError::new(
            CODE_MIGRATE_BUCKET_NOT_EMPTY,
            format!("Refused symlinked target bucket `{}`: {e}", dir.display()),
            "Point --target-bucket-dir at a real non-symlink empty directory.",
        )
    })?;
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(CodedError::new(
                    CODE_MIGRATE_BUCKET_NOT_EMPTY,
                    format!(
                        "Target HA bucket `{}` is a symlink or non-directory; refusing migration.",
                        dir.display()
                    ),
                    "Point --target-bucket-dir at a real empty directory.",
                ));
            }
            let mut entries = fs::read_dir(dir).map_err(|e| {
                CodedError::new(
                    CODE_MIGRATE_BUCKET_NOT_EMPTY,
                    format!("Failed inspecting target bucket `{}`: {e}", dir.display()),
                    "Verify target bucket path permissions.",
                )
            })?;
            let first = entries.next().transpose().map_err(|e| {
                CodedError::new(
                    CODE_MIGRATE_BUCKET_NOT_EMPTY,
                    format!("Failed reading target bucket `{}`: {e}", dir.display()),
                    "Verify target bucket directory entries are readable.",
                )
            })?;
            if first.is_some() {
                return Err(CodedError::new(
                    CODE_MIGRATE_BUCKET_NOT_EMPTY,
                    format!(
                        "Target HA bucket `{}` is not empty; refusing migration.",
                        dir.display()
                    ),
                    "Point --target-bucket-dir at an empty bucket before migrating.",
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(CodedError::new(
                CODE_MIGRATE_BUCKET_NOT_EMPTY,
                format!("Failed inspecting target bucket `{}`: {err}", dir.display()),
                "Verify target bucket path permissions.",
            ));
        }
    }
    lake::ensure_target_state_dir_clean(dir)
}

fn discover_organisations(rel_path: &Path) -> Result<Vec<OrgId>, CodedError> {
    let conn = lake::open_sqlite_readonly(rel_path)?;
    let mut orgs = BTreeSet::new();
    for table in [
        "device",
        "session_summary",
        "finding",
        "policy_pack",
        "user_profile",
        "tenant_kv",
    ] {
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                rusqlite::params![table],
                |r| r.get(0),
            )
            .map_err(lake::migrate_sql_err)?;
        if exists == 0 {
            continue;
        }
        let sql = format!("SELECT DISTINCT organisation_id FROM {table}");
        let mut stmt = conn.prepare(&sql).map_err(lake::migrate_sql_err)?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(lake::migrate_sql_err)?;
        for item in rows {
            let raw = item.map_err(lake::migrate_sql_err)?;
            orgs.insert(OrgId::new(raw)?);
        }
    }
    Ok(orgs.into_iter().collect())
}

fn copy_org_relational(
    src: &SqliteRelationalStore,
    dst: Option<&PostgresRelationalStore>,
    single_ctx: &SingleCtx,
    read_ctx: &TenantCtx,
    dry_run: bool,
    report: &mut MigrationReport,
) -> Result<(), CodedError> {
    for dev in src.list_devices(read_ctx)? {
        if !dry_run && let Some(target) = dst {
            target.upsert_device(single_ctx, &dev)?;
        }
        report.devices_copied = report.devices_copied.saturating_add(1);
    }
    for sess in src.list_session_summaries(read_ctx)? {
        if !dry_run && let Some(target) = dst {
            target.upsert_session_summary(single_ctx, &sess)?;
        }
        report.sessions_copied = report.sessions_copied.saturating_add(1);
    }
    for fnd in src.list_findings(read_ctx)? {
        if !dry_run && let Some(target) = dst {
            target.upsert_finding(single_ctx, &fnd)?;
        }
        report.findings_copied = report.findings_copied.saturating_add(1);
    }
    for pack in src.list_packs(read_ctx)? {
        if !dry_run && let Some(target) = dst {
            target.upsert_pack(single_ctx, &pack)?;
        }
        report.packs_copied = report.packs_copied.saturating_add(1);
    }
    for user in src.list_users(read_ctx)? {
        if !dry_run && let Some(target) = dst {
            target.upsert_user(single_ctx, &user)?;
        }
        report.users_copied = report.users_copied.saturating_add(1);
    }
    Ok(())
}

fn copy_org_kv(
    rel_path: &Path,
    src: &SqliteRelationalStore,
    dst: Option<&PostgresRelationalStore>,
    single_ctx: &SingleCtx,
    read_ctx: &TenantCtx,
    dry_run: bool,
    report: &mut MigrationReport,
) -> Result<(), CodedError> {
    let conn = lake::open_sqlite_readonly(rel_path)?;
    let mut stmt = conn
        .prepare("SELECT DISTINCT namespace FROM tenant_kv WHERE organisation_id = ?1")
        .map_err(lake::migrate_sql_err)?;
    let namespaces = stmt
        .query_map(
            rusqlite::params![single_ctx.organisation_id().as_str()],
            |r| r.get::<_, String>(0),
        )
        .map_err(lake::migrate_sql_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(lake::migrate_sql_err)?;

    for ns in namespaces {
        if is_operator_only_namespace(&ns) {
            continue;
        }
        for (key, val) in src.list_kv(read_ctx, &ns)? {
            if !dry_run && let Some(target) = dst {
                target.put_kv(single_ctx, &ns, &key, &val)?;
            }
            report.kv_entries_copied = report.kv_entries_copied.saturating_add(1);
        }
    }
    Ok(())
}

fn copy_org_blobs(
    src_blobs: &FilesystemBlobStore,
    dst_blobs: Option<&FilesystemBlobStore>,
    single_ctx: &SingleCtx,
    read_ctx: &TenantCtx,
    dry_run: bool,
    report: &mut MigrationReport,
) -> Result<(), CodedError> {
    let prefix = TenantRelPath::parse_prefix("")?;
    for meta in src_blobs.list(read_ctx, &prefix)? {
        if !dry_run
            && let Some(dst) = dst_blobs
            && let Some(obj) = src_blobs.get(read_ctx, &meta.path)?
        {
            dst.put(single_ctx, &meta.path, &obj.bytes)?;
        }
        report.blobs_copied = report.blobs_copied.saturating_add(1);
    }
    Ok(())
}

fn replay_org_bus_tail(
    bus_path: &Path,
    src_bus: &SqliteLogBus,
    dst: Option<&PostgresRelationalStore>,
    single_ctx: &SingleCtx,
    read_ctx: &TenantCtx,
    dry_run: bool,
    report: &mut MigrationReport,
) -> Result<(), CodedError> {
    let org_id = single_ctx.organisation_id().as_str();
    for stream in ["events", "decision"] {
        for partition in lake::list_org_bus_partitions(bus_path, org_id, stream)? {
            let mut after_offset = None;
            loop {
                let msgs = src_bus.fetch(
                    read_ctx,
                    stream,
                    partition,
                    after_offset,
                    BUS_REPLAY_BATCH_LIMIT,
                )?;
                let batch_len = msgs.len();
                if batch_len == 0 {
                    break;
                }
                after_offset = msgs.last().map(|m| m.offset);
                for msg in msgs {
                    if !dry_run && let Some(target) = dst {
                        let encoded = serde_json::to_string(&msg).map_err(|e| {
                            CodedError::new(
                                CODE_MIGRATE_SOURCE_INVALID,
                                format!("Failed encoding bus message for replay: {e}"),
                                "Inspect source bus records.",
                            )
                        })?;
                        target.put_kv(
                            single_ctx,
                            "bus_replay",
                            &format!("{stream}/p{}/{}", msg.partition, msg.offset),
                            &encoded,
                        )?;
                    }
                    report.bus_messages_replayed = report.bus_messages_replayed.saturating_add(1);
                }
                if batch_len < BUS_REPLAY_BATCH_LIMIT {
                    break;
                }
            }
        }
    }
    Ok(())
}
