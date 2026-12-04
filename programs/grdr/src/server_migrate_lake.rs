// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::path::{Path, PathBuf};

use grdr_crypto::{encode_lower_hex, fill_random};
use grdr_model::CodedError;
use rusqlite::{Connection, OpenFlags};
use zeroize::Zeroizing;

use crate::fs_safe;
use crate::server_migrate::CODE_MIGRATE_SOURCE_INVALID;

pub(super) fn target_state_dir(target_bucket_dir: &Path) -> Result<PathBuf, CodedError> {
    let raw_name = target_bucket_dir.file_name().ok_or_else(|| {
        CodedError::new(
            CODE_MIGRATE_SOURCE_INVALID,
            format!(
                "Target bucket `{}` has no terminal directory name.",
                target_bucket_dir.display()
            ),
            "Provide a named target bucket directory path.",
        )
    })?;
    let name = raw_name.to_str().filter(|s| !s.is_empty()).ok_or_else(|| {
        CodedError::new(
            CODE_MIGRATE_SOURCE_INVALID,
            "Target bucket directory name must be valid non-empty UTF-8.",
            "Use a UTF-8 target bucket directory name.",
        )
    })?;
    Ok(target_bucket_dir.with_file_name(format!("{name}-state")))
}

pub(super) fn verify_regular_source_file(path: &Path, label: &str) -> Result<bool, CodedError> {
    fs_safe::reject_symlinks_on_existing_prefixes(path).map_err(|e| {
        CodedError::new(
            CODE_MIGRATE_SOURCE_INVALID,
            format!("Refused symlinked source {label}: {e}"),
            "Ensure source directory and files contain no symlinks.",
        )
    })?;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(CodedError::new(
                    CODE_MIGRATE_SOURCE_INVALID,
                    format!("Source {label} `{}` is not a regular file.", path.display()),
                    "Ensure source artifacts are regular non-symlink files.",
                ));
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(CodedError::new(
            CODE_MIGRATE_SOURCE_INVALID,
            format!(
                "Failed inspecting source {label} `{}`: {err}",
                path.display()
            ),
            "Verify permissions on source data directory.",
        )),
    }
}

pub(super) fn open_sqlite_readonly(path: &Path) -> Result<Connection, CodedError> {
    Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(migrate_sql_err)
}

pub(super) fn ensure_target_state_dir_clean(target_bucket_dir: &Path) -> Result<(), CodedError> {
    let state_dir = target_state_dir(target_bucket_dir)?;
    fs_safe::reject_symlinks_on_existing_prefixes(&state_dir).map_err(|e| {
        CodedError::new(
            crate::server_migrate::CODE_MIGRATE_BUCKET_NOT_EMPTY,
            format!(
                "Refused symlinked HA state dir `{}`: {e}",
                state_dir.display()
            ),
            "Use a clean non-symlink target state directory before migrating.",
        )
    })?;
    match fs::symlink_metadata(&state_dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return Err(CodedError::new(
                crate::server_migrate::CODE_MIGRATE_BUCKET_NOT_EMPTY,
                format!(
                    "Target HA state path `{}` is a symlink or non-directory; refusing migration.",
                    state_dir.display()
                ),
                "Remove symlink or file at target HA state path before migrating.",
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(CodedError::new(
                crate::server_migrate::CODE_MIGRATE_BUCKET_NOT_EMPTY,
                format!(
                    "Failed inspecting target HA state dir `{}`: {err}",
                    state_dir.display()
                ),
                "Verify permissions on target HA state directory.",
            ));
        }
    }
    for existing in [
        state_dir.join("lake-catalogue.sqlite3"),
        state_dir.join("lake.kek"),
    ] {
        match fs::symlink_metadata(&existing) {
            Ok(_) => {
                return Err(CodedError::new(
                    crate::server_migrate::CODE_MIGRATE_BUCKET_NOT_EMPTY,
                    format!(
                        "Target HA state artifact `{}` already exists; refusing migration.",
                        existing.display()
                    ),
                    "Use a clean target bucket/state pair before migrating.",
                ));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(CodedError::new(
                    crate::server_migrate::CODE_MIGRATE_BUCKET_NOT_EMPTY,
                    format!(
                        "Failed inspecting target HA state `{}`: {err}",
                        existing.display()
                    ),
                    "Verify permissions on target HA state directory.",
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn list_org_bus_partitions(
    bus_path: &Path,
    org_id: &str,
    stream: &str,
) -> Result<Vec<u32>, CodedError> {
    let conn = open_sqlite_readonly(bus_path)?;
    let exists: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'bus_message'",
            [],
            |r| r.get(0),
        )
        .map_err(migrate_sql_err)?;
    if exists == 0 {
        return Ok(Vec::new());
    }
    let mut stmt = conn
        .prepare(
            "SELECT DISTINCT partition FROM bus_message WHERE organisation_id = ?1 AND stream = ?2 ORDER BY partition ASC",
        )
        .map_err(migrate_sql_err)?;
    let rows = stmt
        .query_map(rusqlite::params![org_id, stream], |r| r.get::<_, i64>(0))
        .map_err(migrate_sql_err)?;
    let mut parts = Vec::new();
    for item in rows {
        let raw = item.map_err(migrate_sql_err)?;
        let part = u32::try_from(raw).map_err(|_| {
            CodedError::new(
                CODE_MIGRATE_SOURCE_INVALID,
                format!("Invalid bus partition id {raw} for org `{org_id}`."),
                "Repair bus_message partition values in bus.sqlite3.",
            )
        })?;
        parts.push(part);
    }
    Ok(parts)
}

pub(super) fn copy_lake_catalogue(
    src_cat: &Path,
    from_data_dir: &Path,
    target_bucket_dir: &Path,
    dry_run: bool,
) -> Result<usize, CodedError> {
    if !verify_regular_source_file(src_cat, "lake-catalogue.sqlite3")? {
        return Ok(0);
    }
    let conn = open_sqlite_readonly(src_cat)?;
    let mut row_count = 0usize;
    for table in [
        "lake_fencing",
        "lake_segments",
        "lake_archive_segments",
        "lake_holds",
        "lake_content_keys",
        "lake_manifests",
        "lake_observables",
    ] {
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                rusqlite::params![table],
                |r| r.get(0),
            )
            .map_err(migrate_sql_err)?;
        if exists == 0 {
            continue;
        }
        let sql = format!("SELECT COUNT(*) FROM {table}");
        let count: i64 = conn
            .query_row(&sql, [], |r| r.get(0))
            .map_err(migrate_sql_err)?;
        row_count = row_count.saturating_add(usize::try_from(count).unwrap_or(0));
    }

    if !dry_run {
        let state_dir = target_state_dir(target_bucket_dir)?;
        fs_safe::ensure_safe_dir_all(&state_dir, true).map_err(|e| {
            CodedError::new(
                CODE_MIGRATE_SOURCE_INVALID,
                format!("Failed creating target HA state dir: {e}"),
                "Verify write permissions and ensure no symlink components exist.",
            )
        })?;
        let dst_cat = state_dir.join("lake-catalogue.sqlite3");
        fs_safe::reject_symlinks_on_existing_prefixes(&dst_cat).map_err(|e| {
            CodedError::new(
                CODE_MIGRATE_SOURCE_INVALID,
                format!("Refused symlinked HA catalogue destination: {e}"),
                "Remove symlink components on target HA state directory.",
            )
        })?;
        atomic_vacuum_into(&conn, &state_dir, &dst_cat)?;
        copy_lake_kek(from_data_dir, &state_dir)?;
    }
    Ok(row_count)
}

fn atomic_vacuum_into(
    conn: &Connection,
    state_dir: &Path,
    dst_cat: &Path,
) -> Result<(), CodedError> {
    let mut rand_suffix = [0u8; 8];
    fill_random(&mut rand_suffix).map_err(|e| {
        CodedError::new(
            CODE_MIGRATE_SOURCE_INVALID,
            format!("Failed generating CSPRNG suffix for HA catalogue staging: {e}"),
            "Ensure host entropy is available.",
        )
    })?;
    let staging = state_dir.join(format!(
        ".lake-catalogue.{}.tmp",
        encode_lower_hex(&rand_suffix)
    ));
    let staging_str = staging.to_str().ok_or_else(|| {
        CodedError::new(
            CODE_MIGRATE_SOURCE_INVALID,
            "Target HA state directory path must be valid UTF-8.",
            "Use a UTF-8 target path.",
        )
    })?;
    if let Err(err) = conn.execute("VACUUM INTO ?1", rusqlite::params![staging_str]) {
        return Err(cleanup_staging(&staging, migrate_sql_err(err)));
    }
    if let Err(err) = finalize_private_file(&staging, dst_cat) {
        return Err(cleanup_staging(&staging, err));
    }
    Ok(())
}

fn cleanup_staging(staging: &Path, err: CodedError) -> CodedError {
    if let Err(rm_err) = fs::remove_file(staging)
        && rm_err.kind() != std::io::ErrorKind::NotFound
    {
        return CodedError::new(
            err.code,
            format!("{}; staging cleanup failed: {rm_err}", err.message),
            err.next_step,
        );
    }
    err
}

fn finalize_private_file(staging: &Path, dst_cat: &Path) -> Result<(), CodedError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(staging, fs::Permissions::from_mode(0o600)).map_err(|e| {
            CodedError::new(
                CODE_MIGRATE_SOURCE_INVALID,
                format!("Failed setting 0600 permissions on HA catalogue: {e}"),
                "Verify permissions on target HA state dir.",
            )
        })?;
    }
    let handle = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(staging)
        .map_err(|e| {
            CodedError::new(
                CODE_MIGRATE_SOURCE_INVALID,
                format!("Failed opening staged HA catalogue for sync: {e}"),
                "Verify filesystem state on target HA state dir.",
            )
        })?;
    handle.sync_all().map_err(|e| {
        CodedError::new(
            CODE_MIGRATE_SOURCE_INVALID,
            format!("Failed fsync on staged HA catalogue: {e}"),
            "Verify disk durability on target HA state dir.",
        )
    })?;
    drop(handle);
    fs::rename(staging, dst_cat).map_err(|e| {
        CodedError::new(
            CODE_MIGRATE_SOURCE_INVALID,
            format!("Failed moving staged HA catalogue into place: {e}"),
            "Verify permissions on target HA state dir.",
        )
    })
}

fn copy_lake_kek(from_data_dir: &Path, state_dir: &Path) -> Result<(), CodedError> {
    let src_kek = from_data_dir.join("lake.kek");
    if !verify_regular_source_file(&src_kek, "lake.kek")? {
        return Ok(());
    }
    let max_bytes = grdr_schema::limits::load_embedded_limits()
        .map_err(|e| {
            CodedError::new(
                CODE_MIGRATE_SOURCE_INVALID,
                format!("Failed loading embedded limits for lake.kek bound: {e}"),
                "Restore valid contracts/limits.toml.",
            )
        })?
        .server
        .preflight
        .max_drill_marker_bytes;
    let max_u64 = u64::try_from(max_bytes).map_err(|_| {
        CodedError::new(
            CODE_MIGRATE_SOURCE_INVALID,
            "max_drill_marker_bytes limit exceeds u64 range.",
            "Fix contracts/limits.toml bounds.",
        )
    })?;
    let kek = Zeroizing::new(
        fs_safe::read_bounded_regular(&src_kek, max_u64).map_err(|e| {
            CodedError::new(
                CODE_MIGRATE_SOURCE_INVALID,
                format!(
                    "Failed reading source lake.kek `{}`: {e}",
                    src_kek.display()
                ),
                "Verify permissions and size of lake.kek.",
            )
        })?,
    );
    let dst_kek = state_dir.join("lake.kek");
    grdr_crypto::write_private_key_bytes(&dst_kek, &kek, grdr_crypto::KeyFileScope::User, true)
        .map_err(|e| {
            CodedError::new(
                CODE_MIGRATE_SOURCE_INVALID,
                format!(
                    "Failed writing target lake.kek `{}`: {e}",
                    dst_kek.display()
                ),
                "Verify permissions on target HA state dir.",
            )
        })
}

pub(super) fn migrate_sql_err(err: rusqlite::Error) -> CodedError {
    CodedError::new(
        CODE_MIGRATE_SOURCE_INVALID,
        format!("Migration SQLite query failed: {err}"),
        "Verify source SQLite databases are readable and valid.",
    )
}
