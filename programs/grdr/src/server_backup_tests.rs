// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::path::{Path, PathBuf};

use clap::Parser;
use grdr_crypto::{KeyFileScope, load_or_create_keypair, read_existing_keypair_with_scope};
use grdr_model::CodedError;
use grdr_ports::{EventsPort, OrgId, SingleCtx};
use grdr_server_config::backup::{
    BackupSecret, CODE_BACKUP_TAMPERED, CreateRequest, RestoreRequest, StateLogReplay, VerifyDepth,
    backup_limits, create_backup, restore_backup, verify_backup,
};
use grdr_server_config::state_layout::{
    BLOBS_DIR, LAKE_CATALOGUE_FILE, LAKE_KEK_FILE, RELATIONAL_FILE, SIGNING_KEY_FILE,
};
use rusqlite::Connection;

use super::*;
use crate::server_lake::open_lake;

const PASSPHRASE: &str = "correct horse battery staple";
const ORG: &str = "org-1";
const SESSION: &str = "sess-1";
const NOW_MS: i64 = 1_800_000_000_000;

#[derive(Parser)]
struct BackupCli {
    #[command(flatten)]
    args: BackupArgs,
}

#[derive(Parser)]
struct RestoreCli {
    #[command(flatten)]
    args: RestoreArgs,
}

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let mut raw = [0u8; 8];
        grdr_crypto::fill_random(&mut raw).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "grdr-server-backup-{label}-{}",
            grdr_crypto::encode_lower_hex(&raw)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn secret() -> BackupSecret {
    BackupSecret::from_passphrase(PASSPHRASE, &backup_limits().unwrap()).unwrap()
}

fn seed_server_with_one_session(dir: &Path) {
    let relational = Connection::open(dir.join(RELATIONAL_FILE)).unwrap();
    relational
        .execute_batch(
            "CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT); INSERT INTO kv VALUES ('a', 'b');",
        )
        .unwrap();
    load_or_create_keypair(&dir.join(SIGNING_KEY_FILE)).unwrap();
    load_or_create_keypair(&dir.join(LAKE_KEK_FILE)).unwrap();
    drop(open_lake(dir).unwrap());
    Connection::open(dir.join(LAKE_CATALOGUE_FILE))
        .unwrap()
        .execute(
            "INSERT INTO lake_content_keys
             (organisation_id, root_session_id, key_id, wrapped_key, created_at_ms, destroy_after_ms, state)
             VALUES (?1, ?2, 'key-1', 'wrapped', ?3, ?4, 'active')",
            rusqlite::params![ORG, SESSION, NOW_MS, NOW_MS + 1],
        )
        .unwrap();
}

fn content_key_state(dir: &Path) -> String {
    Connection::open(dir.join(LAKE_CATALOGUE_FILE))
        .unwrap()
        .query_row(
            "SELECT state FROM lake_content_keys WHERE organisation_id = ?1 AND root_session_id = ?2",
            rusqlite::params![ORG, SESSION],
            |row| row.get(0),
        )
        .unwrap()
}

fn backup_of(data: &Path, out: &Path) {
    create_backup(&CreateRequest {
        data_dir: data,
        out_dir: out,
        secret: &secret(),
        now_ms: NOW_MS,
    })
    .unwrap();
}

fn restore_from(backup: &Path, target: &Path, state_log: Option<&Path>) -> Result<(), CodedError> {
    let applier = LakeErasureReplay;
    restore_backup(&RestoreRequest {
        from_dir: backup,
        data_dir: target,
        secret: &secret(),
        now_ms: NOW_MS,
        replay: state_log.map(|source| StateLogReplay {
            source,
            applier: &applier,
        }),
    })
    .map(|_| ())
}

#[test]
fn a_record_erased_after_the_backup_stays_erased_when_the_state_log_is_replayed() {
    let live = TestDir::new("live");
    seed_server_with_one_session(&live.0);
    let backups = TestDir::new("backups");
    backup_of(&live.0, &backups.join("set"));

    let erased = open_lake(&live.0)
        .unwrap()
        .erase_session(
            &SingleCtx::new(OrgId::new(ORG).unwrap()),
            SESSION,
            "subject erasure",
            NOW_MS + 1_000,
        )
        .unwrap();
    assert_eq!(erased.keys_destroyed, 1);
    assert_eq!(content_key_state(&live.0), "destroyed");

    let bare = TestDir::new("bare");
    restore_from(&backups.join("set"), &bare.join("data"), None).unwrap();
    assert_eq!(
        content_key_state(&bare.join("data")),
        "active",
        "without the state-log a restore brings the erased key back"
    );

    let replayed = TestDir::new("replayed");
    restore_from(
        &backups.join("set"),
        &replayed.join("data"),
        Some(&live.join(BLOBS_DIR)),
    )
    .unwrap();
    assert_eq!(content_key_state(&replayed.join("data")), "destroyed");
}

#[test]
fn the_restored_key_still_verifies_a_receipt_signed_before_the_backup() {
    let live = TestDir::new("live");
    seed_server_with_one_session(&live.0);
    let signature =
        read_existing_keypair_with_scope(&live.join(SIGNING_KEY_FILE), KeyFileScope::User)
            .unwrap()
            .unwrap()
            .sign_bytes("grdr.receipt.v1", b"receipt");
    let backups = TestDir::new("backups");
    backup_of(&live.0, &backups.join("set"));
    let restored = TestDir::new("restored");
    restore_from(&backups.join("set"), &restored.join("data"), None).unwrap();

    let key = read_existing_keypair_with_scope(
        &restored.join("data").join(SIGNING_KEY_FILE),
        KeyFileScope::User,
    )
    .unwrap()
    .unwrap();
    grdr_crypto::verify_bytes(
        &key.public_key_b64(),
        "grdr.receipt.v1",
        b"receipt",
        &signature,
    )
    .unwrap();
}

#[test]
fn a_tampered_backup_fails_verify_and_restore_with_the_same_code() {
    let live = TestDir::new("live");
    seed_server_with_one_session(&live.0);
    let backups = TestDir::new("backups");
    backup_of(&live.0, &backups.join("set"));
    let part = fs::read_dir(backups.join("set").join("parts"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut bytes = fs::read(&part).unwrap();
    let last = bytes.len() - 2;
    bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
    fs::write(&part, bytes).unwrap();

    assert_eq!(
        verify_backup(&backups.join("set"), VerifyDepth::Structure)
            .unwrap_err()
            .code,
        CODE_BACKUP_TAMPERED
    );
    let target = TestDir::new("target");
    assert_eq!(
        restore_from(&backups.join("set"), &target.join("data"), None)
            .unwrap_err()
            .code,
        CODE_BACKUP_TAMPERED
    );
}

#[test]
fn the_commands_read_the_passphrase_from_a_file_and_refuse_to_run_without_one() {
    let live = TestDir::new("live");
    seed_server_with_one_session(&live.0);
    let backups = TestDir::new("backups");
    let pass_file = backups.join("pass.txt");
    fs::write(&pass_file, format!("{PASSPHRASE}\n")).unwrap();

    let with_file = BackupCli::try_parse_from([
        "grdr",
        "--data-dir",
        live.0.to_str().unwrap(),
        "--out",
        backups.join("set").to_str().unwrap(),
        "--passphrase-file",
        pass_file.to_str().unwrap(),
    ])
    .unwrap();
    assert_eq!(
        format!("{:?}", run_backup(&with_file.args)),
        format!("{:?}", ExitCode::SUCCESS)
    );
    assert!(
        verify_backup(&backups.join("set"), VerifyDepth::Contents(&secret())).is_ok(),
        "the file's passphrase, without its line break, opens the backup"
    );

    let without = RestoreCli::try_parse_from([
        "grdr",
        "--from",
        backups.join("set").to_str().unwrap(),
        "--data-dir",
        backups.join("restored").to_str().unwrap(),
    ])
    .unwrap();
    if std::env::var(PASSPHRASE_ENV).is_err() {
        assert_eq!(
            format!("{:?}", run_restore(&without.args)),
            format!("{:?}", ExitCode::FAILURE)
        );
        assert!(!backups.join("restored").join(RELATIONAL_FILE).exists());
    }
}
