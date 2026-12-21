// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;

use grdr_ports::{
    CODE_MIGRATION_SCHEMA_TOO_NEW, DialectMigration, MigrationPhase, MigrationStep,
    RELATIONAL_SCHEMA_STEPS, RelationalStorePort, STEP_CORE_TABLES, STEP_DEVICE_LAST_SEEN_INDEX,
    STEP_ENTITY_SEARCH, STEP_JOBS_AND_OUTBOX, STEP_JUDGE_VERDICT_CACHE, STEP_OPERATOR_KV,
    STEP_OPERATOR_KV_REALM, STEP_OPERATOR_KV_ROLE, STEP_TOKEN_USE_LEDGER, SchemaApply,
};

use crate::{SQLITE_MIGRATIONS, SqliteRelationalStore};

const NEXT_EXPAND: MigrationStep = MigrationStep {
    version: 10,
    name: "0010_expand_device_tag",
    phase: MigrationPhase::Expand,
    release: "0.2.0",
    requires: 0,
};
const NEXT_CONTRACT: MigrationStep = MigrationStep {
    version: 11,
    name: "0011_contract_device_tag",
    phase: MigrationPhase::Contract,
    release: "0.3.0",
    requires: 10,
};

const NEXT_RELEASE: &[DialectMigration] = &[
    SQLITE_MIGRATIONS[0],
    SQLITE_MIGRATIONS[1],
    SQLITE_MIGRATIONS[2],
    SQLITE_MIGRATIONS[3],
    SQLITE_MIGRATIONS[4],
    SQLITE_MIGRATIONS[5],
    SQLITE_MIGRATIONS[6],
    SQLITE_MIGRATIONS[7],
    SQLITE_MIGRATIONS[8],
    DialectMigration {
        step: &NEXT_EXPAND,
        sql: "ALTER TABLE device ADD COLUMN tag TEXT;",
    },
    DialectMigration {
        step: &NEXT_CONTRACT,
        sql: "ALTER TABLE device DROP COLUMN hostname;",
    },
];

fn temp_db(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "grdr-rel-sqlite-schema-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir.join("relational.sqlite3")
}

#[test]
fn sqlite_catalogue_matches_relational_schema_steps() {
    let steps: Vec<MigrationStep> = SQLITE_MIGRATIONS.iter().map(|m| *m.step).collect();
    assert_eq!(steps, RELATIONAL_SCHEMA_STEPS);
    assert_eq!(
        [
            STEP_CORE_TABLES.version,
            STEP_ENTITY_SEARCH.version,
            STEP_DEVICE_LAST_SEEN_INDEX.version,
            STEP_JOBS_AND_OUTBOX.version,
            STEP_OPERATOR_KV.version,
            STEP_TOKEN_USE_LEDGER.version,
            STEP_OPERATOR_KV_REALM.version,
            STEP_OPERATOR_KV_ROLE.version,
            STEP_JUDGE_VERDICT_CACHE.version,
        ],
        [1, 2, 3, 4, 5, 6, 7, 8, 9]
    );
}

#[test]
fn concurrent_opens_record_each_migration_once() {
    let path = temp_db("concurrent");
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let p = path.clone();
            std::thread::spawn(move || SqliteRelationalStore::open(&p).map(|_| ()))
        })
        .collect();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    let store = SqliteRelationalStore::open(&path).unwrap();
    let versions: Vec<u32> = store
        .applied_migrations()
        .unwrap()
        .iter()
        .map(|r| r.version)
        .collect();
    assert_eq!(versions, [1, 2, 3, 4, 5, 6, 7, 8, 9]);
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn older_release_runs_on_expand_and_refuses_after_contract() {
    let path = temp_db("rollback");
    let (_, report) =
        SqliteRelationalStore::open_with(&path, NEXT_RELEASE, SchemaApply::Additive).unwrap();
    assert_eq!(report.status.database_version, 10);
    assert_eq!(report.status.pending.len(), 1);

    let old = SqliteRelationalStore::open(&path).unwrap();
    let status = old.schema_status().unwrap();
    assert_eq!(status.unknown.len(), 1);
    assert!(status.is_runnable());
    drop(old);

    SqliteRelationalStore::open_with(&path, NEXT_RELEASE, SchemaApply::Contract).unwrap();
    let err = SqliteRelationalStore::open(&path).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATION_SCHEMA_TOO_NEW);
    assert!(err.message.contains("knows up to 9"));
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn failed_migration_rolls_back_schema_and_ledger() {
    let path = temp_db("failed-step");
    let original = SqliteRelationalStore::open(&path).unwrap();
    let mut broken = SQLITE_MIGRATIONS.to_vec();
    broken.push(DialectMigration {
        step: &NEXT_EXPAND,
        sql: "ALTER TABLE device ADD COLUMN tag TEXT;
              ALTER TABLE device ADD COLUMN tag TEXT;",
    });

    let err = SqliteRelationalStore::open_with(&path, &broken, SchemaApply::Additive).unwrap_err();
    assert_eq!(err.code, crate::schema::CODE_REL_MIGRATION);
    assert_eq!(original.schema_status().unwrap().database_version, 9);

    let (_, retry) =
        SqliteRelationalStore::open_with(&path, NEXT_RELEASE, SchemaApply::Additive).unwrap();
    assert_eq!(retry.applied_now.len(), 1);
    assert_eq!(retry.status.database_version, NEXT_EXPAND.version);
    drop(original);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn inspect_file_leaves_a_missing_database_absent() {
    let path = temp_db("inspect");
    let status = SqliteRelationalStore::inspect_file(&path).unwrap();
    assert_eq!(status.pending.len(), RELATIONAL_SCHEMA_STEPS.len());
    assert!(!path.exists());
    SqliteRelationalStore::open(&path).unwrap();
    let status = SqliteRelationalStore::inspect_file(&path).unwrap();
    assert!(status.pending.is_empty());
    assert_eq!(status.database_version, 9);
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn a_ledger_written_by_earlier_migration_sql_is_refused() {
    let path = temp_db("legacy");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let legacy = rusqlite::Connection::open(&path).unwrap();
    legacy.execute_batch(SQLITE_MIGRATIONS[1].sql).unwrap();
    legacy
        .execute_batch(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT, applied_at TEXT);
             INSERT INTO schema_migrations VALUES (1, '0001_initial_embedded_schema', '2026-01-01');",
        )
        .unwrap();
    drop(legacy);
    let diverged = grdr_ports::CODE_MIGRATION_DIVERGED;
    assert_eq!(
        SqliteRelationalStore::inspect_file(&path).unwrap_err().code,
        diverged
    );
    assert_eq!(
        SqliteRelationalStore::open(&path).unwrap_err().code,
        diverged
    );

    let earlier = temp_db("earlier-names");
    std::fs::create_dir_all(earlier.parent().unwrap()).unwrap();
    let conn = rusqlite::Connection::open(&earlier).unwrap();
    conn.execute_batch(
        "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL,
             phase TEXT NOT NULL, release TEXT NOT NULL, requires INTEGER NOT NULL,
             applied_at TEXT NOT NULL);
         INSERT INTO schema_migrations VALUES
             (1, '0001_expand_core_tables', 'expand', '0.1.0', 0, '2026-01-01');",
    )
    .unwrap();
    drop(conn);
    assert_eq!(
        SqliteRelationalStore::open(&earlier).unwrap_err().code,
        diverged
    );
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    std::fs::remove_dir_all(earlier.parent().unwrap()).unwrap();
}

#[test]
fn inspect_and_open_reject_symlinks_non_regular_files_and_corrupt_ledgers() {
    let dir = temp_db("symlink-corrupt").parent().unwrap().to_path_buf();
    std::fs::create_dir_all(&dir).unwrap();

    let non_regular = dir.join("dir_as_db.sqlite3");
    std::fs::create_dir_all(&non_regular).unwrap();
    assert_eq!(
        SqliteRelationalStore::inspect_file(&non_regular)
            .unwrap_err()
            .code,
        crate::CODE_REL_IO
    );
    assert_eq!(
        SqliteRelationalStore::open(&non_regular).unwrap_err().code,
        crate::CODE_REL_IO
    );

    let target = dir.join("real.sqlite3");
    SqliteRelationalStore::open(&target).unwrap();
    let link = dir.join("link.sqlite3");
    // Windows may disallow unprivileged symlink creation without Developer Mode.
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(&target, &link).is_ok();
    #[cfg(windows)]
    let linked = std::os::windows::fs::symlink_file(&target, &link).is_ok();
    if linked {
        assert_eq!(
            SqliteRelationalStore::inspect_file(&link).unwrap_err().code,
            crate::CODE_REL_IO
        );
        assert_eq!(
            SqliteRelationalStore::open(&link).unwrap_err().code,
            crate::CODE_REL_IO
        );
    }

    let corrupt_row_db = dir.join("corrupt-row.sqlite3");
    let raw = rusqlite::Connection::open(&corrupt_row_db).unwrap();
    raw.execute_batch(
        "CREATE TABLE schema_migrations (
             version INTEGER PRIMARY KEY,
             name TEXT NOT NULL,
             phase TEXT NOT NULL,
             release TEXT NOT NULL,
             requires INTEGER NOT NULL,
             applied_at TEXT NOT NULL
         );
         INSERT INTO schema_migrations VALUES (-1, 'corrupt_row', 'expand', '0.1.0', 0, '2026-01-01');",
    )
    .unwrap();
    drop(raw);
    assert_eq!(
        SqliteRelationalStore::inspect_file(&corrupt_row_db)
            .unwrap_err()
            .code,
        crate::CODE_REL_MIGRATION
    );
    assert_eq!(
        SqliteRelationalStore::open(&corrupt_row_db)
            .unwrap_err()
            .code,
        crate::CODE_REL_MIGRATION
    );

    let bad_bytes_db = dir.join("corrupt-bytes.sqlite3");
    std::fs::write(&bad_bytes_db, b"not a sqlite file").unwrap();
    assert_eq!(
        SqliteRelationalStore::inspect_file(&bad_bytes_db)
            .unwrap_err()
            .code,
        crate::CODE_REL_MIGRATION
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn inspect_file_respects_busy_timeout_during_transient_lock() {
    let path = temp_db("busy-inspect");
    SqliteRelationalStore::open(&path).unwrap();

    let locker = rusqlite::Connection::open(&path).unwrap();
    locker.execute_batch("BEGIN EXCLUSIVE;").unwrap();
    let locker_handle = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(60));
        locker.execute_batch("COMMIT;").unwrap();
    });

    let status = SqliteRelationalStore::inspect_file(&path).unwrap();
    assert_eq!(status.database_version, 9);
    assert!(status.pending.is_empty());
    locker_handle.join().unwrap();
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}
