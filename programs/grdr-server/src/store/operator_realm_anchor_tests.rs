// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::path::PathBuf;

use grdr_model::error::CODE_STORE_IO;

use super::super::ledger_ops::CODE_OPERATOR_AUDIT_TAMPERED;
use super::*;

const H1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const H2: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const H3: &str = "3333333333333333333333333333333333333333333333333333333333333333";

fn state_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("grdr-anchor-{label}-{}", uuid::Uuid::now_v7()));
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
    assert_eq!(
        anchor.read_verified(&key(1).public_key_b64()).unwrap(),
        None
    );
    anchor.raise(&key(1), 0, H1).unwrap();
    assert!(!dir.join(OPERATOR_AUDIT_ANCHOR_FILE).exists());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_raised_mark_survives_a_restart_and_never_goes_down() {
    let dir = state_dir("raise");
    let key = key(2);
    let pk = key.public_key_b64();
    let anchor = AuditAnchor::in_state_dir(Some(&dir));
    anchor.raise(&key, 5, H1).unwrap();
    anchor.raise(&key, 3, H2).unwrap();
    assert_eq!(
        anchor.read_verified(&pk).unwrap(),
        Some(VerifiedAnchor {
            entry_count: 5,
            head_digest: H1.to_owned(),
        })
    );
    assert_eq!(
        anchor.raise(&key, 5, H2).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED,
        "a conflicting digest at the same count fails closed"
    );
    anchor.raise(&key, 8, H3).unwrap();

    let restarted = AuditAnchor::in_state_dir(Some(&dir));
    assert_eq!(
        restarted.read_verified(&pk).unwrap(),
        Some(VerifiedAnchor {
            entry_count: 8,
            head_digest: H3.to_owned(),
        })
    );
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
    anchor.raise(&key, 4, H1).unwrap();
    anchor.raise(&key, 2, H2).unwrap();
    assert_eq!(
        anchor.read_verified(&key.public_key_b64()).unwrap(),
        Some(VerifiedAnchor {
            entry_count: 4,
            head_digest: H1.to_owned(),
        })
    );
}

#[test]
fn an_altered_foreign_or_unreadable_mark_fails_as_tampering() {
    let dir = state_dir("tamper");
    let key = key(4);
    let pk = key.public_key_b64();
    let anchor = AuditAnchor::in_state_dir(Some(&dir));
    anchor.raise(&key, 6, H1).unwrap();
    let path = dir.join(OPERATOR_AUDIT_ANCHOR_FILE);
    let stored = fs::read_to_string(&path).unwrap();

    let lowered = stored.replace("\"entry_count\":6", "\"entry_count\":1");
    assert_ne!(lowered, stored);
    fs::write(&path, lowered).unwrap();
    assert_eq!(
        anchor.read_verified(&pk).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    assert_eq!(
        anchor.raise(&key, 9, H2).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED,
        "a damaged mark is never replaced by a higher one"
    );

    let forked = stored.replace(H1, H2);
    assert_ne!(forked, stored);
    fs::write(&path, forked).unwrap();
    assert_eq!(
        anchor.read_verified(&pk).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );

    fs::write(&path, &stored).unwrap();
    let other_err = anchor
        .read_verified(&self::key(5).public_key_b64())
        .unwrap_err();
    assert_eq!(other_err.code, CODE_OPERATOR_AUDIT_TAMPERED);
    assert!(
        other_err.message.contains("different key"),
        "expected key_id mismatch diagnostic, got: {}",
        other_err.message
    );

    fs::write(&path, b"not json").unwrap();
    assert_eq!(
        anchor.read_verified(&pk).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );

    fs::write(&path, vec![b'x'; MAX_ANCHOR_BYTES.saturating_add(1)]).unwrap();
    assert_eq!(anchor.read_verified(&pk).unwrap_err().code, CODE_STORE_IO);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_state_directory_that_cannot_be_written_fails_the_raise() {
    let missing =
        std::env::temp_dir().join(format!("grdr-anchor-missing-{}", uuid::Uuid::now_v7()));
    let anchor = AuditAnchor::in_state_dir(Some(&missing));
    let key = key(6);
    assert_eq!(anchor.read_verified(&key.public_key_b64()).unwrap(), None);
    assert_eq!(anchor.raise(&key, 1, H1).unwrap_err().code, CODE_STORE_IO);
    assert!(
        !missing.exists(),
        "raising the anchor must never create a missing state directory"
    );
}

#[test]
fn an_anchor_copied_as_a_private_key_file_reads_back() {
    let src_dir = state_dir("copy-src");
    let dst_dir = state_dir("copy-dst");
    let key = key(7);
    let pk = key.public_key_b64();
    let source = AuditAnchor::in_state_dir(Some(&src_dir));
    source.raise(&key, 4, H2).unwrap();

    let copied = grdr_crypto::read_verified_key_bytes(
        &src_dir.join(OPERATOR_AUDIT_ANCHOR_FILE),
        MAX_ANCHOR_BYTES,
        KeyFileScope::User,
    )
    .unwrap()
    .unwrap();
    assert!(
        grdr_crypto::write_private_key_bytes_no_clobber(
            &dst_dir.join(OPERATOR_AUDIT_ANCHOR_FILE),
            &copied,
            KeyFileScope::User,
        )
        .unwrap()
    );
    let migrated = AuditAnchor::in_state_dir(Some(&dst_dir));
    assert_eq!(
        migrated.read_verified(&pk).unwrap(),
        Some(VerifiedAnchor {
            entry_count: 4,
            head_digest: H2.to_owned(),
        })
    );
    let _ = fs::remove_dir_all(src_dir);
    let _ = fs::remove_dir_all(dst_dir);
}
