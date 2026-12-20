// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `grdr server migrate` copies every `operator_kv` row verbatim and carries the server's
//! `signing.key` over unchanged (`state_layout`: `Migration::Keys`; a cluster holds it in its Keys
//! back end). The operator audit ledger is signed with a key derived from that server key, so it
//! verifies on the target only with the same key, and fails closed with a remedy that names the
//! key otherwise.

use std::path::{Path, PathBuf};

use grdr_ports::OperatorKvRepo;
use grdr_ports::operator_namespaces::OPERATOR_ONLY_NAMESPACES;
use grdr_rel_sqlite::SqliteRelationalStore;
use grdr_server_config::state_layout::{RELATIONAL_FILE, SIGNING_KEY_FILE};

use crate::store::{AppState, StorageBackend};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "grdr-operator-migrate-{label}-{}",
        uuid::Uuid::now_v7().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// What the migration does with the operator realm: every operator row, byte for byte, and the
/// server key when `with_key`.
fn copy_operator_realm(src: &Path, dst: &Path, with_key: bool) {
    let from = SqliteRelationalStore::open(&src.join(RELATIONAL_FILE)).unwrap();
    let to = SqliteRelationalStore::open(&dst.join(RELATIONAL_FILE)).unwrap();
    for ns in OPERATOR_ONLY_NAMESPACES {
        for (key, value) in from.list_operator_kv(ns).unwrap() {
            to.put_operator_kv(ns, &key, &value).unwrap();
        }
    }
    if with_key {
        let key = std::fs::read(src.join(SIGNING_KEY_FILE)).unwrap();
        grdr_crypto::write_private_key_bytes(
            &dst.join(SIGNING_KEY_FILE),
            &key,
            grdr_crypto::KeyFileScope::User,
            false,
        )
        .unwrap();
    }
}

#[tokio::test]
async fn the_operator_ledger_verifies_after_migration_only_with_the_migrated_key() {
    let src = temp_dir("src");
    let source = AppState::init(StorageBackend::Disk(src.clone()), false).unwrap();
    for i in 0..3 {
        source
            .record_operator_audit("op-admin", "operator.test", &format!("event {i}"), "t")
            .await
            .unwrap();
    }
    let recorded: Vec<String> = source
        .operator_audit_entries()
        .unwrap()
        .iter()
        .map(|e| e.id.clone())
        .collect();
    drop(source);

    let migrated = temp_dir("dst");
    copy_operator_realm(&src, &migrated, true);
    let target = AppState::init(StorageBackend::Disk(migrated.clone()), false).unwrap();
    let verified: Vec<String> = target
        .operator_audit_entries()
        .unwrap()
        .iter()
        .map(|e| e.id.clone())
        .collect();
    assert_eq!(
        verified, recorded,
        "the migrated ledger verifies on the target"
    );
    target
        .record_operator_audit("op-admin", "operator.test", "after migration", "t")
        .await
        .unwrap();
    drop(target);

    let keyless = temp_dir("keyless");
    copy_operator_realm(&src, &keyless, false);
    let fresh_key = AppState::init(StorageBackend::Disk(keyless.clone()), false).unwrap();
    let err = fresh_key.operator_audit_entries().unwrap_err();
    assert_eq!(err.code, "GRDR-OPERATOR-0001");
    assert!(err.next_step.contains("signing.key"), "{}", err.next_step);
    drop(fresh_key);

    for dir in [src, migrated, keyless] {
        let _ = std::fs::remove_dir_all(dir);
    }
}
