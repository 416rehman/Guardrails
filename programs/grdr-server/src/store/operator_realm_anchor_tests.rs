// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;

use grdr_model::error::CODE_STORE_IO;

use super::super::ledger_ops::CODE_OPERATOR_AUDIT_TAMPERED;
use super::*;

fn state_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("grdr-anchor-{label}-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn key(seed: u8) -> SigningKeypair {
    SigningKeypair::from_seed([seed; 32])
}

#[test]
fn nothing_is_anchored_until_an_entry_count_is_raised() {
    let dir = state_dir("empty");
    let anchor = AuditAnchor::in_state_dir(Some(&dir));
    assert_eq!(anchor.entry_count(&key(1).public_key_b64()).unwrap(), 0);
    assert!(!dir.join(OPERATOR_AUDIT_ANCHOR_FILE).exists());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_raised_mark_survives_a_restart_and_never_goes_down() {
    let dir = state_dir("raise");
    let key = key(2);
    let pk = key.public_key_b64();
    let anchor = AuditAnchor::in_state_dir(Some(&dir));
    anchor.raise(&key, 5).unwrap();
    anchor.raise(&key, 3).unwrap();
    assert_eq!(anchor.entry_count(&pk).unwrap(), 5);
    anchor.raise(&key, 8).unwrap();

    let restarted = AuditAnchor::in_state_dir(Some(&dir));
    assert_eq!(restarted.entry_count(&pk).unwrap(), 8);
    let leftovers: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(leftovers, [OPERATOR_AUDIT_ANCHOR_FILE]);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_process_only_anchor_holds_its_mark_for_the_life_of_the_process() {
    let key = key(3);
    let anchor = AuditAnchor::in_state_dir(None);
    anchor.raise(&key, 4).unwrap();
    anchor.raise(&key, 2).unwrap();
    assert_eq!(anchor.entry_count(&key.public_key_b64()).unwrap(), 4);
}

#[test]
fn an_altered_foreign_or_unreadable_mark_fails_as_tampering() {
    let dir = state_dir("tamper");
    let key = key(4);
    let pk = key.public_key_b64();
    let anchor = AuditAnchor::in_state_dir(Some(&dir));
    anchor.raise(&key, 6).unwrap();
    let path = dir.join(OPERATOR_AUDIT_ANCHOR_FILE);
    let stored = fs::read_to_string(&path).unwrap();

    let lowered = stored.replace("\"entry_count\":6", "\"entry_count\":1");
    assert_ne!(lowered, stored);
    fs::write(&path, lowered).unwrap();
    assert_eq!(
        anchor.entry_count(&pk).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    assert_eq!(
        anchor.raise(&key, 9).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED,
        "a damaged mark is never replaced by a higher one"
    );

    fs::write(&path, &stored).unwrap();
    assert_eq!(
        anchor
            .entry_count(&self::key(5).public_key_b64())
            .unwrap_err()
            .code,
        CODE_OPERATOR_AUDIT_TAMPERED,
        "a mark signed by another key does not verify"
    );

    fs::write(&path, b"not json").unwrap();
    assert_eq!(
        anchor.entry_count(&pk).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_state_directory_that_cannot_be_written_fails_the_raise() {
    let missing = std::env::temp_dir().join(format!("grdr-anchor-missing-{}", Uuid::now_v7()));
    let anchor = AuditAnchor::in_state_dir(Some(&missing));
    let key = key(6);
    assert_eq!(anchor.entry_count(&key.public_key_b64()).unwrap(), 0);
    assert_eq!(anchor.raise(&key, 1).unwrap_err().code, CODE_STORE_IO);
}
