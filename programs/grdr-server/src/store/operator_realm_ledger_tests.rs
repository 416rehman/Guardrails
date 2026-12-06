// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_ports::operator_namespaces::OPERATOR_AUDIT_ARCHIVE;

use super::*;

fn verified_history(
    kv: &DurableKv,
    public_key_b64: &str,
) -> Result<super::super::AuditHistory, CodedError> {
    super::super::history::VerifiedArchive::default().history(kv, public_key_b64)
}

fn spec(summary: &str) -> OperatorAuditSpec {
    OperatorAuditSpec {
        actor: "op-admin".into(),
        kind: "operator.test".into(),
        summary: summary.into(),
        target: "cfg-rev-1".into(),
    }
}

fn policy(max_entries: usize, segment_entries: usize) -> LedgerPolicy {
    LedgerPolicy {
        max_entries,
        segment_entries,
        retention: None,
    }
}

fn ledger_with(n: usize, key: &SigningKeypair) -> OperatorAuditLedger {
    let mut ledger = OperatorAuditLedger::default();
    for i in 0..n {
        ledger.push(&spec(&format!("event {i}")));
    }
    ledger.seal(key);
    ledger
}

fn append_n(kv: &DurableKv, key: &SigningKeypair, policy: &LedgerPolicy, n: usize) {
    for i in 0..n {
        append_entry(kv, key, policy, &spec(&format!("event {i}"))).unwrap();
    }
}

fn archive_keys(kv: &DurableKv) -> Vec<String> {
    kv.list::<serde_json::Value>(OPERATOR_AUDIT_ARCHIVE, "")
        .unwrap()
        .into_iter()
        .map(|(key, _)| key)
        .collect()
}

#[test]
fn moving_entries_to_a_segment_keeps_a_verifiable_signed_head() {
    let key = SigningKeypair::from_seed([7_u8; 32]);
    let mut ledger = ledger_with(5, &key);
    let segment = ledger
        .take_segment(&policy(3, 2))
        .expect("row is over its bound");
    ledger.seal(&key);
    assert_eq!(ledger.entries.len(), 3);
    assert_eq!(ledger.rotated_count, 2);
    assert_eq!(ledger.entry_count(), 5);
    assert_eq!((segment.first_seq, segment.last_seq()), (1, 2));
    assert_eq!(segment.prev_digest, GENESIS_DIGEST);
    assert_eq!(ledger.checkpoint_digest, segment.last_digest());
    assert!(ledger.verify(&key.public_key_b64()).is_ok());
}

#[test]
fn edits_truncation_and_recomputed_chains_fail_verification() {
    let key = SigningKeypair::from_seed([7_u8; 32]);
    let pk = key.public_key_b64();
    let ledger = ledger_with(4, &key);

    let mut edited = ledger.clone();
    edited.entries[0].summary = "forged".into();
    assert!(edited.verify(&pk).is_err());

    let mut truncated = ledger.clone();
    truncated.entries.remove(0);
    assert!(truncated.verify(&pk).is_err());

    let attacker = SigningKeypair::from_seed([9_u8; 32]);
    let mut recomputed = ledger.clone();
    recomputed.entries.remove(0);
    recomputed.head_signature_b64 =
        attacker.sign_bytes(CHECKPOINT_DOMAIN, &recomputed.head_payload());
    assert!(recomputed.verify(&pk).is_err());

    let mut recounted = ledger.clone();
    recounted.rotated_count = 1;
    assert!(recounted.verify(&pk).is_err());

    let mut unpruned = ledger;
    unpruned.pruned_count = 1;
    assert!(unpruned.verify(&pk).is_err());
}

#[test]
fn delimiter_characters_in_fields_cannot_collide() {
    let record = |actor: &str, summary: &str| OperatorAuditRecord {
        id: "id".into(),
        seq: 1,
        recorded_at: Timestamp::UNIX_EPOCH,
        kind: "k".into(),
        actor: actor.into(),
        summary: summary.into(),
        target: "t".into(),
        chain_digest: String::new(),
    };
    assert_ne!(
        record("a|b", "s").expected_digest("p"),
        record("a", "b|s").expected_digest("p")
    );
}

#[test]
fn stored_ledger_rollback_and_deletion_are_detected_by_the_high_water_mark() {
    let key = SigningKeypair::from_seed([3_u8; 32]);
    let pk = key.public_key_b64();
    let kv = DurableKv::new_operator(None).unwrap();
    let policy = policy(10, 5);
    append_entry(&kv, &key, &policy, &spec("one")).unwrap();
    let older = load_ledger(&kv).unwrap().unwrap();
    append_entry(&kv, &key, &policy, &spec("two")).unwrap();
    assert!(verify_stored(&kv, &pk).is_ok());

    let current = load_ledger(&kv).unwrap().unwrap();
    kv.put(
        OPERATOR_AUDIT,
        KEY_LEDGER,
        Expect::Version(current.version),
        &older.value,
    )
    .unwrap();
    assert!(verify_stored(&kv, &pk).is_err());
    assert!(append_entry(&kv, &key, &policy, &spec("three")).is_err());

    kv.delete(OPERATOR_AUDIT, KEY_LEDGER).unwrap();
    assert!(verify_stored(&kv, &pk).is_err());
}

#[test]
fn an_audit_flood_archives_every_entry_instead_of_evicting_it() {
    let key = SigningKeypair::from_seed([4_u8; 32]);
    let pk = key.public_key_b64();
    let kv = DurableKv::new_operator(None).unwrap();
    let mut keep_all = policy(4, 2);
    keep_all.retention = Some(SignedDuration::from_hours(24 * 365));
    append_n(&kv, &key, &keep_all, 25);

    let row = verify_stored(&kv, &pk).unwrap();
    assert!(row.entries.len() <= 4, "the ledger row stays bounded");
    let history = verified_history(&kv, &pk).unwrap();
    let seqs: Vec<u64> = history.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, (1..=25).rev().collect::<Vec<_>>(), "no entry is lost");
    assert!(!archive_keys(&kv).is_empty());
}

#[test]
fn a_deleted_or_altered_archive_segment_fails_verification() {
    let key = SigningKeypair::from_seed([5_u8; 32]);
    let pk = key.public_key_b64();
    let kv = DurableKv::new_operator(None).unwrap();
    append_n(&kv, &key, &policy(4, 2), 12);
    let keys = archive_keys(&kv);
    let first = keys.first().expect("archived segment").clone();

    let stored = kv
        .get::<ArchiveSegment>(OPERATOR_AUDIT_ARCHIVE, &first)
        .unwrap()
        .unwrap();
    let mut altered = stored.value.clone();
    altered.entries[0].summary = "rewritten".into();
    kv.put(
        OPERATOR_AUDIT_ARCHIVE,
        &first,
        Expect::Version(stored.version),
        &altered,
    )
    .unwrap();
    assert!(verified_history(&kv, &pk).is_err());

    kv.delete(OPERATOR_AUDIT_ARCHIVE, &first).unwrap();
    let err = verified_history(&kv, &pk).unwrap_err();
    assert_eq!(err.code, CODE_OPERATOR_AUDIT_TAMPERED);
}

#[test]
fn an_append_refuses_a_ledger_whose_newest_archive_segment_is_gone_or_altered() {
    let key = SigningKeypair::from_seed([8_u8; 32]);
    let pk = key.public_key_b64();
    let kv = DurableKv::new_operator(None).unwrap();
    let policy = policy(4, 2);
    append_n(&kv, &key, &policy, 12);
    let newest = archive_keys(&kv).last().expect("archived segment").clone();
    let stored = kv
        .get::<ArchiveSegment>(OPERATOR_AUDIT_ARCHIVE, &newest)
        .unwrap()
        .unwrap();

    let mut altered = stored.value.clone();
    altered.entries.pop();
    kv.put(
        OPERATOR_AUDIT_ARCHIVE,
        &newest,
        Expect::Version(stored.version),
        &altered,
    )
    .unwrap();
    let refused = append_entry(&kv, &key, &policy, &spec("after")).unwrap_err();
    assert_eq!(refused.error.code, CODE_OPERATOR_AUDIT_TAMPERED);
    assert!(refused.committed.is_none());

    kv.delete(OPERATOR_AUDIT_ARCHIVE, &newest).unwrap();
    assert_eq!(
        verify_stored(&kv, &pk).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    assert!(append_entry(&kv, &key, &policy, &spec("after")).is_err());
}

#[test]
fn a_committed_segment_is_never_replaced_and_a_leftover_one_is() {
    let key = SigningKeypair::from_seed([10_u8; 32]);
    let pk = key.public_key_b64();
    let kv = DurableKv::new_operator(None).unwrap();
    let policy = policy(4, 2);
    append_n(&kv, &key, &policy, 6);
    let committed_key = archive_keys(&kv).first().expect("archived segment").clone();
    let committed = kv
        .get::<ArchiveSegment>(OPERATOR_AUDIT_ARCHIVE, &committed_key)
        .unwrap()
        .unwrap()
        .value;
    let mut rewritten = committed.clone();
    rewritten.entries.truncate(1);
    assert_eq!(
        archive::store_segment(&kv, &rewritten).unwrap(),
        SegmentWrite::Conflict
    );
    let kept = kv
        .get::<ArchiveSegment>(OPERATOR_AUDIT_ARCHIVE, &committed_key)
        .unwrap()
        .unwrap()
        .value;
    assert_eq!(kept, committed, "committed evidence is untouched");

    let row = verify_stored(&kv, &pk).unwrap();
    let leftover = ArchiveSegment {
        first_seq: row.rotated_count().saturating_add(1),
        prev_digest: "left by a failed write".into(),
        entries: Vec::new(),
    };
    archive::store_segment(&kv, &leftover).unwrap();
    append_n(&kv, &key, &policy, 6);
    let history = verified_history(&kv, &pk).unwrap();
    assert_eq!(
        history.iter().map(|e| e.seq).collect::<Vec<_>>(),
        (1..=12).rev().collect::<Vec<_>>(),
        "the leftover segment was replaced by the real one"
    );
}

#[test]
fn retention_is_measured_from_the_ledger_and_moves_one_segment_per_append() {
    let key = SigningKeypair::from_seed([11_u8; 32]);
    let pk = key.public_key_b64();
    let kv = DurableKv::new_operator(None).unwrap();
    append_n(&kv, &key, &policy(4, 2), 12);
    let row = verify_stored(&kv, &pk).unwrap();
    let retention = SignedDuration::from_hours(1);
    let oldest_at = verified_history(&kv, &pk)
        .unwrap()
        .iter()
        .last()
        .map(|e| e.recorded_at)
        .unwrap();
    assert_eq!(
        archive::aged_out(&kv, &row, retention, oldest_at).unwrap(),
        None,
        "nothing is older than an hour before the newest recorded entry"
    );
    let later = oldest_at
        .checked_add(SignedDuration::from_hours(2))
        .unwrap();
    let (pruned, _) = archive::aged_out(&kv, &row, retention, later)
        .unwrap()
        .expect("the oldest segment aged out");
    assert_eq!(pruned, 2, "only the oldest segment moves");

    let mut aged = policy(4, 2);
    aged.retention = Some(SignedDuration::from_nanos(1));
    let before = verify_stored(&kv, &pk).unwrap().pruned_count();
    append_entry(&kv, &key, &aged, &spec("one more")).unwrap();
    let after = verify_stored(&kv, &pk).unwrap().pruned_count();
    assert!(after.saturating_sub(before) <= 2, "one segment per append");
}

#[test]
fn only_archived_entries_older_than_retention_are_pruned() {
    let key = SigningKeypair::from_seed([6_u8; 32]);
    let pk = key.public_key_b64();
    let kv = DurableKv::new_operator(None).unwrap();
    let mut aged = policy(4, 2);
    aged.retention = Some(SignedDuration::from_nanos(1));
    append_n(&kv, &key, &aged, 20);

    let row = verify_stored(&kv, &pk).unwrap();
    assert!(
        row.pruned_count() > 0,
        "segments past retention were pruned"
    );
    assert!(row.pruned_count() <= row.rotated_count());
    let history = verified_history(&kv, &pk).unwrap();
    let oldest = history.iter().last().expect("retained entries").seq;
    assert_eq!(oldest, row.pruned_count().saturating_add(1));
    assert_eq!(history.first().map(|e| e.seq), Some(20));
    let archived: Vec<ArchiveSegment> = kv
        .list::<ArchiveSegment>(OPERATOR_AUDIT_ARCHIVE, "")
        .unwrap()
        .into_iter()
        .map(|(_, v)| v.value)
        .collect();
    assert!(
        archived.iter().all(|s| s.last_seq() > row.pruned_count()),
        "pruned segments are deleted"
    );
}

#[test]
fn derived_audit_key_differs_from_the_server_key() {
    let server = SigningKeypair::from_seed([1_u8; 32]);
    assert_ne!(
        derive_audit_key(&server).public_key_b64(),
        server.public_key_b64()
    );
}

#[test]
fn kv_io_error_strips_internal_debug_details() {
    let err = kv_io_error(KvError::Storage(CodedError::new(
        CODE_STORE_IO,
        "secret internal db err",
        "none",
    )));
    assert!(!err.message.contains("secret internal"));
}

#[test]
fn a_standby_refusal_keeps_its_code() {
    let standby = CodedError::new(CODE_STORE_WRITER_STANDBY, "standby", "retry");
    assert_eq!(
        kv_io_error(KvError::Storage(standby)).code,
        CODE_STORE_WRITER_STANDBY
    );
}
