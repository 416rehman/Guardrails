// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::ops::Deref;

use grdr_ports::operator_namespaces::OPERATOR_AUDIT_ARCHIVE;
use uuid::Uuid;

use super::super::anchor::{AuditAnchor, VerifiedAnchor};
use super::super::archive::{ArchiveSegment, SegmentWrite, VerifiedArchive};
use super::super::ledger::*;
use super::*;

/// An operator-realm handle and the anchor kept outside it, as a running server holds them.
struct Rig {
    kv: DurableKv,
    anchor: AuditAnchor,
}

impl Rig {
    fn new() -> Self {
        Self {
            kv: DurableKv::new_operator(None).unwrap(),
            anchor: AuditAnchor::in_state_dir(None),
        }
    }
}

impl Deref for Rig {
    type Target = DurableKv;

    fn deref(&self) -> &DurableKv {
        &self.kv
    }
}

/// The anchor of a server that last saw `(entry_count, head_digest)`.
fn anchor_at(key: &SigningKeypair, entry_count: u64, head_digest: &str) -> AuditAnchor {
    let anchor = AuditAnchor::in_state_dir(None);
    anchor.raise(key, entry_count, head_digest).unwrap();
    anchor
}

fn verified_history(
    rig: &Rig,
    key: &SigningKeypair,
) -> Result<super::super::AuditHistory, CodedError> {
    VerifiedArchive::default().history(&rig.kv, &rig.anchor, key, 4)
}

fn verified(rig: &Rig, key: &SigningKeypair) -> Result<OperatorAuditLedger, CodedError> {
    verify_stored(&rig.kv, &VerifiedArchive::default(), &rig.anchor, key, 4).map(|v| v.row)
}

fn append(
    rig: &Rig,
    key: &SigningKeypair,
    policy: &LedgerPolicy,
    spec: &OperatorAuditSpec,
) -> Result<OperatorAuditRecord, AppendError> {
    append_entry(
        &rig.kv,
        &VerifiedArchive::default(),
        &rig.anchor,
        key,
        policy,
        spec,
    )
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
        cas_attempts: 4,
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

fn append_n(rig: &Rig, key: &SigningKeypair, policy: &LedgerPolicy, n: usize) {
    for i in 0..n {
        append(rig, key, policy, &spec(&format!("event {i}"))).unwrap();
    }
}

/// Stores a ledger of `n` entries recorded one second apart from the Unix epoch, archived the way
/// appends archive them, so retention tests never depend on the host clock's resolution.
fn store_dated_ledger(rig: &Rig, key: &SigningKeypair, policy: &LedgerPolicy, n: i64) {
    let kv = &rig.kv;
    let mut ledger = OperatorAuditLedger::default();
    for second in 0..n {
        let prev = ledger.head_digest().to_owned();
        ledger.push(&spec(&format!("event {second}")));
        let entry = &mut ledger.entries[0];
        entry.recorded_at = Timestamp::UNIX_EPOCH
            .checked_add(SignedDuration::from_secs(second))
            .unwrap();
        entry.chain_digest = entry.expected_digest(&prev);
        if let Some(segment) = ledger.take_segment(policy) {
            assert_eq!(
                archive::store_segment(kv, &segment).unwrap(),
                SegmentWrite::Stored
            );
        }
    }
    ledger.seal(key);
    kv.put(OPERATOR_AUDIT, KEY_LEDGER, Expect::Absent, &ledger)
        .unwrap();
    rig.anchor
        .raise(key, ledger.entry_count(), ledger.head_digest())
        .unwrap();
}

fn archive_segments(kv: &DurableKv) -> Vec<(String, ArchiveSegment)> {
    kv.list::<ArchiveSegment>(OPERATOR_AUDIT_ARCHIVE, "")
        .unwrap()
        .into_iter()
        .map(|(key, stored)| (key, stored.value))
        .collect()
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
fn stored_ledger_rollback_and_deletion_are_detected_by_the_anchor() {
    let key = SigningKeypair::from_seed([3_u8; 32]);
    let kv = Rig::new();
    let policy = policy(10, 5);
    append(&kv, &key, &policy, &spec("one")).unwrap();
    let older = load_ledger(&kv).unwrap().unwrap();
    append(&kv, &key, &policy, &spec("two")).unwrap();
    assert!(verified(&kv, &key).is_ok());

    let current = load_ledger(&kv).unwrap().unwrap();
    kv.put(
        OPERATOR_AUDIT,
        KEY_LEDGER,
        Expect::Version(current.version),
        &older.value,
    )
    .unwrap();
    assert!(verified(&kv, &key).is_err());
    assert!(append(&kv, &key, &policy, &spec("three")).is_err());

    kv.delete(OPERATOR_AUDIT, KEY_LEDGER).unwrap();
    assert!(verified(&kv, &key).is_err());
}

#[test]
fn an_audit_flood_archives_every_entry_instead_of_evicting_it() {
    let key = SigningKeypair::from_seed([4_u8; 32]);
    let kv = Rig::new();
    let mut keep_all = policy(4, 2);
    keep_all.retention = Some(SignedDuration::from_hours(24 * 365));
    append_n(&kv, &key, &keep_all, 25);

    let row = verified(&kv, &key).unwrap();
    assert!(row.entries.len() <= 4, "the ledger row stays bounded");
    let history = verified_history(&kv, &key).unwrap();
    let seqs: Vec<u64> = history.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, (1..=25).rev().collect::<Vec<_>>(), "no entry is lost");
    assert!(!archive_keys(&kv).is_empty());
}

#[test]
fn a_deleted_or_altered_archive_segment_fails_verification() {
    let key = SigningKeypair::from_seed([5_u8; 32]);
    let kv = Rig::new();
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
    assert!(verified_history(&kv, &key).is_err());

    kv.delete(OPERATOR_AUDIT_ARCHIVE, &first).unwrap();
    let err = verified_history(&kv, &key).unwrap_err();
    assert_eq!(err.code, CODE_OPERATOR_AUDIT_TAMPERED);
}

#[test]
fn an_append_refuses_a_ledger_whose_archive_lost_or_changed_any_segment() {
    let key = SigningKeypair::from_seed([8_u8; 32]);
    let kv = Rig::new();
    let policy = policy(4, 2);
    let archive = VerifiedArchive::default();
    append_n(&kv, &key, &policy, 14);
    let keys = archive_keys(&kv);
    assert!(keys.len() >= 4, "several archived segments");
    archive
        .history(&kv, &kv.anchor, &key, policy.cas_attempts)
        .expect("the archive verifies and is held");

    for target in [keys[1].clone(), keys[keys.len() - 1].clone()] {
        let stored = kv
            .get::<ArchiveSegment>(OPERATOR_AUDIT_ARCHIVE, &target)
            .unwrap()
            .unwrap();
        let mut altered = stored.value.clone();
        altered.entries[0].summary = "rewritten, chain digest kept".into();
        let version = kv
            .put(
                OPERATOR_AUDIT_ARCHIVE,
                &target,
                Expect::Version(stored.version),
                &altered,
            )
            .unwrap();
        let refused =
            append_entry(&kv, &archive, &kv.anchor, &key, &policy, &spec("after")).unwrap_err();
        assert_eq!(refused.error.code, CODE_OPERATOR_AUDIT_TAMPERED);
        assert!(refused.committed.is_none());
        assert_eq!(
            archive
                .history(&kv, &kv.anchor, &key, policy.cas_attempts)
                .unwrap_err()
                .code,
            CODE_OPERATOR_AUDIT_TAMPERED,
            "a held copy is never served once the stored segment changed"
        );
        kv.put(
            OPERATOR_AUDIT_ARCHIVE,
            &target,
            Expect::Version(version),
            &stored.value,
        )
        .unwrap();
        append_entry(&kv, &archive, &kv.anchor, &key, &policy, &spec("restored")).unwrap();
    }

    let middle = archive_keys(&kv)[1].clone();
    kv.delete(OPERATOR_AUDIT_ARCHIVE, &middle).unwrap();
    let refused =
        append_entry(&kv, &archive, &kv.anchor, &key, &policy, &spec("after")).unwrap_err();
    assert_eq!(refused.error.code, CODE_OPERATOR_AUDIT_TAMPERED);
    assert_eq!(
        archive
            .history(&kv, &kv.anchor, &key, policy.cas_attempts)
            .unwrap_err()
            .code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
}

#[test]
fn a_forged_or_backdated_oldest_segment_is_refused_and_prunes_nothing() {
    let key = SigningKeypair::from_seed([12_u8; 32]);
    let kv = Rig::new();
    append_n(&kv, &key, &policy(4, 2), 12);
    let mut aged = policy(4, 2);
    aged.retention = Some(SignedDuration::from_hours(24));
    let keys = archive_keys(&kv);
    let oldest_key = keys[0].clone();
    let segment_at = |key: &str| {
        kv.get::<ArchiveSegment>(OPERATOR_AUDIT_ARCHIVE, key)
            .unwrap()
            .unwrap()
    };
    let years_ago = |at: Timestamp| {
        at.checked_sub(SignedDuration::from_hours(24 * 900))
            .unwrap()
    };

    let mut forged_entry = segment_at(&keys[keys.len() - 1])
        .value
        .entries
        .last()
        .cloned()
        .unwrap();
    forged_entry.recorded_at = years_ago(forged_entry.recorded_at);
    let forged = ArchiveSegment {
        first_seq: 1,
        prev_digest: GENESIS_DIGEST.into(),
        entries: vec![forged_entry],
    };
    let mut backdated = segment_at(&oldest_key).value;
    for entry in &mut backdated.entries {
        entry.recorded_at = years_ago(entry.recorded_at);
    }

    for tampered_segment in [forged, backdated] {
        let current = segment_at(&oldest_key);
        kv.put(
            OPERATOR_AUDIT_ARCHIVE,
            &oldest_key,
            Expect::Version(current.version),
            &tampered_segment,
        )
        .unwrap();
        let refused = append(&kv, &key, &aged, &spec("prune")).unwrap_err();
        assert_eq!(refused.error.code, CODE_OPERATOR_AUDIT_TAMPERED);
        let row = load_ledger(&kv).unwrap().unwrap().value;
        assert_eq!(row.pruned_count(), 0, "nothing was pruned");
        assert_eq!(archive_keys(&kv), keys, "no segment was deleted");
    }
}

#[test]
fn a_committed_segment_is_never_replaced_and_only_a_leftover_from_the_checkpoint_is() {
    let key = SigningKeypair::from_seed([10_u8; 32]);
    let kv = Rig::new();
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

    let mut unfinished = verified(&kv, &key).unwrap();
    let leftover = loop {
        unfinished.push(&spec("never committed"));
        if let Some(segment) = unfinished.take_segment(&policy) {
            break segment;
        }
    };
    assert_eq!(
        archive::store_segment(&kv, &leftover).unwrap(),
        SegmentWrite::Stored
    );
    assert!(
        verified_history(&kv, &key).is_ok(),
        "a leftover is not tampering"
    );
    append_n(&kv, &key, &policy, 6);
    let history = verified_history(&kv, &key).unwrap();
    assert_eq!(
        history.iter().map(|e| e.seq).collect::<Vec<_>>(),
        (1..=12).rev().collect::<Vec<_>>(),
        "the leftover segment was replaced by the real one"
    );

    let row = verified(&kv, &key).unwrap();
    let mut foreign = leftover;
    foreign.first_seq = row.rotated_count().saturating_add(1);
    foreign.prev_digest = "left by something else".into();
    kv.put(
        OPERATOR_AUDIT_ARCHIVE,
        &format!("{:020}", foreign.first_seq),
        Expect::Any,
        &foreign,
    )
    .unwrap();
    assert_eq!(
        verified_history(&kv, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    assert_eq!(
        archive::store_segment(&kv, &foreign).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED,
        "a segment that does not start at the checkpoint is never replaced"
    );
}

#[test]
fn a_ledger_row_and_anchor_restored_behind_the_archive_fail_and_replace_nothing() {
    let key = SigningKeypair::from_seed([14_u8; 32]);
    let kv = Rig::new();
    let policy = policy(4, 2);
    while archive_keys(&kv).is_empty() {
        append(&kv, &key, &policy, &spec("before the backup")).unwrap();
    }
    let older_row = load_ledger(&kv).unwrap().unwrap().value;
    let older_anchor = anchor_at(&key, older_row.entry_count(), older_row.head_digest());
    while archive_keys(&kv).len() < 4 {
        append(&kv, &key, &policy, &spec("after the backup")).unwrap();
    }
    let archived = archive_segments(&kv);

    let row = load_ledger(&kv).unwrap().unwrap();
    kv.put(
        OPERATOR_AUDIT,
        KEY_LEDGER,
        Expect::Version(row.version),
        &older_row,
    )
    .unwrap();
    let kv = Rig {
        anchor: older_anchor,
        ..kv
    };

    assert_eq!(
        verified_history(&kv, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED,
        "the newer archived segments are reported"
    );
    let refused = append(&kv, &key, &policy, &spec("after the restore")).unwrap_err();
    assert_eq!(refused.error.code, CODE_OPERATOR_AUDIT_TAMPERED);
    assert!(refused.committed.is_none());
    assert_eq!(
        archive_segments(&kv),
        archived,
        "no archived segment was replaced"
    );
}

#[test]
fn a_ledger_row_and_anchor_restored_behind_one_full_segment_fail_and_replace_nothing() {
    let key = SigningKeypair::from_seed([15_u8; 32]);
    let kv = Rig::new();
    let policy = policy(4, 4);
    append_n(&kv, &key, &policy, 6);
    assert_eq!(archive_keys(&kv).len(), 1);
    let older_row = load_ledger(&kv).unwrap().unwrap().value;
    let older_anchor = anchor_at(&key, older_row.entry_count(), older_row.head_digest());

    append_n(&kv, &key, &policy, 3);
    assert_eq!(
        archive_keys(&kv).len(),
        2,
        "exactly one newer segment was archived after the backup"
    );
    let archived = archive_segments(&kv);

    let row = load_ledger(&kv).unwrap().unwrap();
    kv.put(
        OPERATOR_AUDIT,
        KEY_LEDGER,
        Expect::Version(row.version),
        &older_row,
    )
    .unwrap();
    let kv = Rig {
        anchor: older_anchor,
        ..kv
    };

    assert_eq!(
        verified_history(&kv, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    let refused = append(&kv, &key, &policy, &spec("after the restore")).unwrap_err();
    assert_eq!(refused.error.code, CODE_OPERATOR_AUDIT_TAMPERED);
    assert!(refused.committed.is_none());

    let mut replacement = older_row.clone();
    while replacement.entries.len() <= policy.max_entries {
        replacement.push(&spec("diverged after restore"));
    }
    let next_segment = replacement.take_segment(&policy).unwrap();
    assert_eq!(
        archive::store_segment(&kv, &next_segment).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    assert_eq!(
        archive_segments(&kv),
        archived,
        "the newer archived segment was never overwritten"
    );
}

#[test]
fn a_leftover_whose_entries_differ_from_the_stored_row_fails_verification() {
    let key = SigningKeypair::from_seed([16_u8; 32]);
    let kv = Rig::new();
    let policy = policy(4, 2);
    append_n(&kv, &key, &policy, 6);

    let row = verified(&kv, &key).unwrap();
    let mut diverged = row.clone();
    diverged.entries.clear();
    for label in ["different 3", "different 4"] {
        diverged.push(&spec(label));
    }
    let mut entries = diverged.entries.clone();
    entries.reverse();
    let fake_leftover = ArchiveSegment {
        first_seq: row.rotated_count().saturating_add(1),
        prev_digest: row.checkpoint_digest().to_owned(),
        entries,
    };
    kv.put(
        OPERATOR_AUDIT_ARCHIVE,
        &format!("{:020}", fake_leftover.first_seq),
        Expect::Absent,
        &fake_leftover,
    )
    .unwrap();

    assert_eq!(
        verified_history(&kv, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    let mut real_next = row;
    real_next.push(&spec("five"));
    let real_segment = real_next.take_segment(&policy).unwrap();
    assert_eq!(
        archive::store_segment(&kv, &real_segment).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
}

#[test]
fn retention_is_measured_from_the_ledger_and_moves_one_segment_per_append() {
    let key = SigningKeypair::from_seed([11_u8; 32]);
    let kv = Rig::new();
    store_dated_ledger(&kv, &key, &policy(4, 2), 12);
    let stored = verify_stored(&kv, &VerifiedArchive::default(), &kv.anchor, &key, 4).unwrap();
    let oldest = stored.archive.first().expect("archived segment");
    let retention = SignedDuration::from_hours(1);
    let oldest_at = oldest.entries.iter().map(|e| e.recorded_at).max().unwrap();
    assert_eq!(
        archive::aged_out(oldest, retention, oldest_at),
        None,
        "nothing is older than an hour before the newest recorded entry"
    );
    let later = oldest_at
        .checked_add(SignedDuration::from_hours(2))
        .unwrap();
    let (pruned, _) =
        archive::aged_out(oldest, retention, later).expect("the oldest segment aged out");
    assert_eq!(pruned, 2, "only the oldest segment moves");

    let mut aged = policy(4, 2);
    aged.retention = Some(SignedDuration::from_nanos(1));
    append(&kv, &key, &aged, &spec("one more")).unwrap();
    assert_eq!(
        verified(&kv, &key).unwrap().pruned_count(),
        2,
        "one segment per append"
    );
    let history = verified_history(&kv, &key).unwrap();
    let recorded = history
        .iter()
        .find(|e| e.kind == PRUNED_KIND)
        .expect("the prune is recorded in the ledger");
    assert_eq!(
        (recorded.actor.as_str(), recorded.target.as_str()),
        (SERVER_ACTOR, "1-2")
    );
}

#[test]
fn the_retention_reference_is_the_latest_time_in_the_row() {
    let key = SigningKeypair::from_seed([13_u8; 32]);
    let mut ledger = ledger_with(3, &key);
    let ahead = Timestamp::now()
        .checked_add(SignedDuration::from_hours(48))
        .unwrap();
    ledger.entries[1].recorded_at = ahead;
    assert_eq!(ledger.latest_recorded_at(), Some(ahead));
}

#[test]
fn only_archived_entries_older_than_retention_are_pruned() {
    let key = SigningKeypair::from_seed([6_u8; 32]);
    let kv = Rig::new();
    store_dated_ledger(&kv, &key, &policy(4, 2), 20);
    let mut aged = policy(4, 2);
    aged.retention = Some(SignedDuration::from_nanos(1));
    append_n(&kv, &key, &aged, 4);

    let row = verified(&kv, &key).unwrap();
    assert!(
        row.pruned_count() > 0,
        "segments past retention were pruned"
    );
    assert!(row.pruned_count() <= row.rotated_count());
    let history = verified_history(&kv, &key).unwrap();
    let oldest = history.iter().last().expect("retained entries").seq;
    assert_eq!(oldest, row.pruned_count().saturating_add(1));
    assert_eq!(history.first().map(|e| e.seq), Some(row.entry_count()));
    assert!(
        archive_segments(&kv)
            .iter()
            .all(|(_, s)| s.last_seq() > row.pruned_count()),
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

#[test]
fn a_skewed_writer_behind_a_trusted_relational_clock_never_prunes_recent_segments() {
    let key = SigningKeypair::from_seed([17_u8; 32]);
    let kv = Rig::new();
    let pol = policy(4, 2);
    store_dated_ledger(&kv, &key, &pol, 12);

    // Host clock (Timestamp::now()) is decades ahead of 1970; the relational clock stays at +20s.
    let trusted_t0 = Timestamp::UNIX_EPOCH
        .checked_add(SignedDuration::from_secs(20))
        .unwrap();
    kv.set_trusted_clock_for_test(Some(trusted_t0));

    let mut aged = pol;
    aged.retention = Some(SignedDuration::from_hours(1));
    for i in 0..4 {
        let entry = append(&kv, &key, &aged, &spec(&format!("bounded {i}"))).unwrap();
        assert_eq!(entry.recorded_at, trusted_t0);
    }
    assert_eq!(
        verified(&kv, &key).unwrap().pruned_count(),
        0,
        "host clock skew cannot push retention past the relational clock"
    );

    let after_retention = trusted_t0
        .checked_add(SignedDuration::from_hours(2))
        .unwrap();
    kv.set_trusted_clock_for_test(Some(after_retention));
    append(&kv, &key, &aged, &spec("now aged")).unwrap();
    assert_eq!(
        verified(&kv, &key).unwrap().pruned_count(),
        2,
        "once the relational clock passes retention, one segment prunes"
    );

    // Even if a row entry already holds a future timestamp, a relational clock behind it stops pruning.
    let current = load_ledger(&kv).unwrap().unwrap();
    let mut future_row = current.value.clone();
    let far_future = after_retention
        .checked_add(SignedDuration::from_hours(48))
        .unwrap();
    future_row.push_at(&spec("prior future entry"), far_future);
    future_row.seal(&key);
    kv.put(
        OPERATOR_AUDIT,
        KEY_LEDGER,
        Expect::Version(current.version),
        &future_row,
    )
    .unwrap();
    kv.anchor
        .raise(&key, future_row.entry_count(), future_row.head_digest())
        .unwrap();

    append(&kv, &key, &aged, &spec("still behind future entry")).unwrap();
    assert_eq!(
        verified(&kv, &key).unwrap().pruned_count(),
        2,
        "nothing prunes while the relational clock is behind the ledger"
    );
}

#[test]
fn corrupt_json_in_ledger_and_archive_fails_closed_as_tampered() {
    assert_eq!(
        audit_kv_error(KvError::Storage(CodedError::new(
            CODE_STORE_CORRUPT,
            "raw decode failure",
            "none",
        )))
        .code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    let preserve_corrupt = kv_io_error(KvError::Storage(CodedError::new(
        CODE_STORE_CORRUPT,
        "secret internal corrupt detail",
        "none",
    )));
    assert_eq!(preserve_corrupt.code, CODE_STORE_CORRUPT);
    assert!(!preserve_corrupt.message.contains("secret internal"));

    let key = SigningKeypair::from_seed([21_u8; 32]);
    let pol = policy(4, 2);

    let kv_ledger = Rig::new();
    append_n(&kv_ledger, &key, &pol, 2);
    kv_ledger
        .put(
            OPERATOR_AUDIT,
            KEY_LEDGER,
            Expect::Any,
            &serde_json::json!({"tampered": "ledger"}),
        )
        .unwrap();
    assert_eq!(
        load_ledger(&kv_ledger).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    assert_eq!(
        verified(&kv_ledger, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    assert_eq!(
        verified_history(&kv_ledger, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    assert_eq!(
        append(&kv_ledger, &key, &pol, &spec("after"))
            .unwrap_err()
            .error
            .code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );

    let kv_seg = Rig::new();
    append_n(&kv_seg, &key, &pol, 5);
    let sample_seg = kv_seg
        .get::<ArchiveSegment>(OPERATOR_AUDIT_ARCHIVE, "00000000000000000001")
        .unwrap()
        .unwrap()
        .value;
    kv_seg
        .put(
            OPERATOR_AUDIT_ARCHIVE,
            "00000000000000000001",
            Expect::Any,
            &serde_json::json!({"tampered": "segment"}),
        )
        .unwrap();
    assert_eq!(
        verified(&kv_seg, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    assert_eq!(
        verified_history(&kv_seg, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    assert_eq!(
        append(&kv_seg, &key, &pol, &spec("after"))
            .unwrap_err()
            .error
            .code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );

    let kv_leftover = Rig::new();
    append_n(&kv_leftover, &key, &pol, 2);
    kv_leftover
        .put(
            OPERATOR_AUDIT_ARCHIVE,
            "00000000000000000001",
            Expect::Any,
            &serde_json::json!({"tampered": "leftover"}),
        )
        .unwrap();
    assert_eq!(
        verified(&kv_leftover, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    assert_eq!(
        archive::store_segment(&kv_leftover, &sample_seg)
            .unwrap_err()
            .code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    assert_eq!(
        append(&kv_leftover, &key, &pol, &spec("after"))
            .unwrap_err()
            .error
            .code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
}

#[test]
fn delete_pruned_skips_corrupt_and_non_segment_records_and_prunes_aged_segments() {
    let key = SigningKeypair::from_seed([22_u8; 32]);
    let pol = policy(4, 2);
    let kv = Rig::new();
    append_n(&kv, &key, &pol, 9);

    kv.put(
        OPERATOR_AUDIT_ARCHIVE,
        "rogue",
        Expect::Absent,
        &"not a segment",
    )
    .unwrap();
    kv.put(
        OPERATOR_AUDIT_ARCHIVE,
        "00000000000000000002",
        Expect::Absent,
        &serde_json::json!({"unexpected": "record"}),
    )
    .unwrap();

    archive::delete_pruned(&kv, 4);

    assert!(
        kv.get::<ArchiveSegment>(OPERATOR_AUDIT_ARCHIVE, "00000000000000000001")
            .unwrap()
            .is_none()
    );
    assert!(
        kv.get::<ArchiveSegment>(OPERATOR_AUDIT_ARCHIVE, "00000000000000000003")
            .unwrap()
            .is_none()
    );
    assert!(
        kv.get::<ArchiveSegment>(OPERATOR_AUDIT_ARCHIVE, "00000000000000000005")
            .unwrap()
            .is_some()
    );
}

#[test]
fn archive_rejects_non_numeric_non_canonical_and_stray_interior_keys() {
    let key = SigningKeypair::from_seed([23_u8; 32]);
    let pol = policy(4, 2);
    let kv = Rig::new();
    append_n(&kv, &key, &pol, 7);

    let seg1 = kv
        .get::<ArchiveSegment>(OPERATOR_AUDIT_ARCHIVE, "00000000000000000001")
        .unwrap()
        .unwrap()
        .value;

    // Non-numeric key is rejected rather than silently skipped.
    kv.put(OPERATOR_AUDIT_ARCHIVE, "rogue", Expect::Absent, &seg1)
        .unwrap();
    assert_eq!(
        verified(&kv, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    assert_eq!(
        verified_history(&kv, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    assert_eq!(
        append(&kv, &key, &pol, &spec("blocked"))
            .unwrap_err()
            .error
            .code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    kv.delete(OPERATOR_AUDIT_ARCHIVE, "rogue").unwrap();
    assert!(verified(&kv, &key).is_ok());

    // Non-canonical key alias alongside the canonical key is rejected.
    kv.put(OPERATOR_AUDIT_ARCHIVE, "1", Expect::Absent, &seg1)
        .unwrap();
    assert_eq!(
        verified(&kv, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    assert_eq!(
        verified_history(&kv, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    kv.delete(OPERATOR_AUDIT_ARCHIVE, "1").unwrap();

    // Non-canonical key alias alone cannot stand in for the canonical key.
    kv.delete(OPERATOR_AUDIT_ARCHIVE, "00000000000000000001")
        .unwrap();
    kv.put(OPERATOR_AUDIT_ARCHIVE, "1", Expect::Absent, &seg1)
        .unwrap();
    assert_eq!(
        verified(&kv, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    kv.delete(OPERATOR_AUDIT_ARCHIVE, "1").unwrap();
    kv.put(
        OPERATOR_AUDIT_ARCHIVE,
        "00000000000000000001",
        Expect::Absent,
        &seg1,
    )
    .unwrap();
    assert!(verified(&kv, &key).is_ok());

    // Zero sequence key is invalid even when padded to 20 digits.
    kv.put(
        OPERATOR_AUDIT_ARCHIVE,
        "00000000000000000000",
        Expect::Absent,
        &seg1,
    )
    .unwrap();
    assert_eq!(
        verified(&kv, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    kv.delete(OPERATOR_AUDIT_ARCHIVE, "00000000000000000000")
        .unwrap();

    // Extra interior key between pruned_count + 1 and rotated_count fails closed.
    let mut stray = seg1;
    stray.first_seq = 2;
    kv.put(
        OPERATOR_AUDIT_ARCHIVE,
        "00000000000000000002",
        Expect::Absent,
        &stray,
    )
    .unwrap();
    assert_eq!(
        verified(&kv, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    assert_eq!(
        verified_history(&kv, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    assert_eq!(
        append(&kv, &key, &pol, &spec("blocked"))
            .unwrap_err()
            .error
            .code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
}

/// Every operator audit row, as a backup of `operator_kv` would hold them.
fn audit_rows(kv: &DurableKv) -> Vec<(&'static str, String, serde_json::Value)> {
    [OPERATOR_AUDIT, OPERATOR_AUDIT_ARCHIVE]
        .into_iter()
        .flat_map(|namespace| {
            kv.list::<serde_json::Value>(namespace, "")
                .unwrap()
                .into_iter()
                .map(move |(key, stored)| (namespace, key, stored.value))
        })
        .collect()
}

/// Puts `operator_kv` back as the backup held it: rows written since are gone.
fn restore_audit_rows(kv: &DurableKv, backup: &[(&'static str, String, serde_json::Value)]) {
    for namespace in [OPERATOR_AUDIT, OPERATOR_AUDIT_ARCHIVE] {
        for (key, _) in kv.list::<serde_json::Value>(namespace, "").unwrap() {
            kv.delete(namespace, &key).unwrap();
        }
    }
    for (namespace, key, value) in backup {
        kv.put(namespace, key, Expect::Any, value).unwrap();
    }
}

#[test]
fn a_database_restored_wholesale_fails_against_the_anchor_kept_outside_it() {
    let key = SigningKeypair::from_seed([30_u8; 32]);
    let rig = Rig::new();
    let policy = policy(4, 2);
    while archive_keys(&rig).len() < 2 {
        append(&rig, &key, &policy, &spec("before the backup")).unwrap();
    }
    let backup = audit_rows(&rig);
    append_n(&rig, &key, &policy, 6);
    restore_audit_rows(&rig, &backup);
    assert_eq!(audit_rows(&rig), backup);

    let unanchored = Rig {
        kv: rig.kv.clone(),
        anchor: AuditAnchor::in_state_dir(None),
    };
    assert!(
        verified(&unanchored, &key).is_ok(),
        "the restored rows are consistent with each other, so only the anchor can tell"
    );

    assert_eq!(
        verified(&rig, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    assert_eq!(
        verified_history(&rig, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    let refused = append(&rig, &key, &policy, &spec("after the restore")).unwrap_err();
    assert_eq!(refused.error.code, CODE_OPERATOR_AUDIT_TAMPERED);
    assert!(refused.committed.is_none());
    assert_eq!(audit_rows(&rig), backup, "a refused append wrote nothing");
}

#[test]
fn every_append_and_every_verification_raises_the_anchor() {
    let key = SigningKeypair::from_seed([31_u8; 32]);
    let pk = key.public_key_b64();
    let rig = Rig::new();
    let policy = policy(10, 5);
    append_n(&rig, &key, &policy, 3);
    let head = verified(&rig, &key).unwrap().head_digest().to_owned();
    assert_eq!(
        rig.anchor.read_verified(&pk).unwrap(),
        Some(VerifiedAnchor {
            entry_count: 3,
            head_digest: head.clone(),
        })
    );

    let observer = Rig {
        kv: rig.kv.clone(),
        anchor: AuditAnchor::in_state_dir(None),
    };
    assert_eq!(observer.anchor.read_verified(&pk).unwrap(), None);
    verified(&observer, &key).unwrap();
    assert_eq!(
        observer.anchor.read_verified(&pk).unwrap(),
        Some(VerifiedAnchor {
            entry_count: 3,
            head_digest: head,
        }),
        "a server that only reads anchors what it saw"
    );
}

#[test]
fn a_same_count_fork_and_a_divergent_continuation_fail_against_the_anchor() {
    let key = SigningKeypair::from_seed([33_u8; 32]);
    let rig = Rig::new();
    let policy = policy(10, 5);
    append_n(&rig, &key, &policy, 2);
    let prefix = audit_rows(&rig);
    append(&rig, &key, &policy, &spec("original entry 3")).unwrap();
    let original_head = verified(&rig, &key).unwrap().head_digest().to_owned();

    restore_audit_rows(&rig, &prefix);
    let forked_rig = Rig {
        kv: rig.kv.clone(),
        anchor: AuditAnchor::in_state_dir(None),
    };
    append(&forked_rig, &key, &policy, &spec("divergent entry 3")).unwrap();
    let forked_head = verified(&forked_rig, &key)
        .unwrap()
        .head_digest()
        .to_owned();
    assert_ne!(forked_head, original_head);

    assert_eq!(
        verified(&rig, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    assert_eq!(
        verified_history(&rig, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
    let refused = append(&rig, &key, &policy, &spec("after fork")).unwrap_err();
    assert_eq!(refused.error.code, CODE_OPERATOR_AUDIT_TAMPERED);
    assert!(refused.committed.is_none());

    append(&forked_rig, &key, &policy, &spec("divergent entry 4")).unwrap();
    assert_eq!(
        verified(&rig, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED,
        "extending the fork past the anchored count still fails continuity"
    );
}

#[test]
fn retention_pruning_past_the_anchor_fails_closed() {
    let key = SigningKeypair::from_seed([34_u8; 32]);
    let rig = Rig::new();
    let policy = policy(4, 2);
    let stale_anchor = AuditAnchor::in_state_dir(None);
    append(&rig, &key, &policy, &spec("entry 1")).unwrap();
    let entry_1_head = verified(&rig, &key).unwrap().head_digest().to_owned();
    stale_anchor.raise(&key, 1, &entry_1_head).unwrap();

    let mut row = load_ledger(&rig).unwrap().unwrap().value;
    while row.entry_count() < 5 {
        row.push(&spec("newer"));
        if let Some(seg) = row.take_segment(&policy) {
            assert_eq!(
                archive::store_segment(&rig, &seg).unwrap(),
                SegmentWrite::Stored
            );
        }
    }
    let seg1 = archive_segments(&rig).into_iter().next().unwrap().1;
    row.advance_floor(seg1.last_seq(), seg1.last_digest().to_owned());
    row.seal(&key);
    let stored = load_ledger(&rig).unwrap().unwrap();
    rig.put(
        OPERATOR_AUDIT,
        KEY_LEDGER,
        Expect::Version(stored.version),
        &row,
    )
    .unwrap();
    archive::delete_pruned(&rig, row.pruned_count());

    let lagging = Rig {
        kv: rig.kv.clone(),
        anchor: stale_anchor,
    };
    assert_eq!(
        verified(&lagging, &key).unwrap_err().code,
        CODE_OPERATOR_AUDIT_TAMPERED
    );
}

#[test]
fn an_append_the_anchor_could_not_record_reports_the_entry_it_committed() {
    let key = SigningKeypair::from_seed([32_u8; 32]);
    let missing = std::env::temp_dir().join(format!("grdr-anchor-gone-{}", Uuid::now_v7()));
    let rig = Rig {
        kv: DurableKv::new_operator(None).unwrap(),
        anchor: AuditAnchor::in_state_dir(Some(&missing)),
    };
    let failed = append(&rig, &key, &policy(10, 5), &spec("unanchored")).unwrap_err();
    assert_eq!(failed.error.code, CODE_STORE_IO);
    assert_eq!(failed.committed.map(|entry| entry.seq), Some(1));
}
