// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use uuid::Uuid;

use grdr_ports::{
    EventsPort, LakeQueryIr, LegalHoldRequest, LegalHoldScope, RetentionClass, TenantCtx,
};

use super::EmbeddedStorage;
use crate::store::lake_task::StoreCycleOutcome;

const MS_PER_DAY: i64 = 86_400_000;
const BASE_MS: i64 = 1_767_225_600_000;

fn scratch_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("grdr-lake-{tag}-{}", Uuid::now_v7().simple()))
}

fn payload(receipt_id: &str, session_id: &str) -> Vec<u8> {
    format!(
        r#"{{"receipt_id":"{receipt_id}","session_id":"{session_id}","target":"cargo test","verdict":"allow"}}"#
    )
    .into_bytes()
}

fn append_range(storage: &EmbeddedStorage, session: &str, ids: std::ops::Range<u32>, at_ms: i64) {
    for i in ids {
        storage
            .append_event("dev-1", &payload(&format!("rcp-{i}"), session), at_ms)
            .unwrap();
    }
}

fn timeline_ids(storage: &EmbeddedStorage, session: &str) -> Vec<String> {
    storage
        .query_lake(&LakeQueryIr::Timeline {
            root_session_id: session.into(),
            time_window: None,
            include_content: false,
            limit: 10_000,
        })
        .unwrap()
        .rows
        .into_iter()
        .filter_map(|r| r.event_id)
        .collect()
}

fn assert_exactly_once(ids: &[String], expected: usize) {
    let unique: BTreeSet<&String> = ids.iter().collect();
    assert_eq!(ids.len(), expected, "duplicate or missing rows: {ids:?}");
    assert_eq!(unique.len(), expected);
}

fn bus_committed(storage: &EmbeddedStorage) -> Option<u64> {
    let ctx = TenantCtx::Single(storage.org_ctx.clone());
    storage
        .bus
        .lag(&ctx, "store", "events", 0)
        .unwrap()
        .committed_offset
}

fn lake_checkpoint(storage: &EmbeddedStorage) -> Option<u64> {
    storage
        .lake
        .committed_bus_offset(&storage.org_ctx, 0)
        .unwrap()
}

fn cleanup(dir: &Path) {
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn bus_offset_never_passes_the_committed_lake_snapshot() {
    let dir = scratch_dir("order");
    let storage = EmbeddedStorage::open(&dir).unwrap();
    append_range(&storage, "sess-order", 0..25, BASE_MS);

    storage.run_store_cycle(BASE_MS.saturating_add(1_000));
    assert_eq!(
        storage
            .lake
            .memtable_stats(&storage.org_ctx)
            .unwrap()
            .batches,
        25
    );
    assert_eq!(bus_committed(&storage), None);
    assert_eq!(lake_checkpoint(&storage), None);

    let age_due = BASE_MS.saturating_add(storage.schedule().flush_max_age_ms);
    storage.run_store_cycle(age_due);
    assert_eq!(lake_checkpoint(&storage), Some(24));
    assert_eq!(bus_committed(&storage), Some(24));
    assert_eq!(
        storage
            .lake
            .memtable_stats(&storage.org_ctx)
            .unwrap()
            .batches,
        0
    );

    append_range(&storage, "sess-order", 25..30, age_due);
    storage.run_store_cycle(age_due.saturating_add(1_000));
    assert!(bus_committed(&storage) <= lake_checkpoint(&storage));
    assert_exactly_once(&timeline_ids(&storage, "sess-order"), 30);
    drop(storage);
    cleanup(&dir);
}

#[test]
fn restart_before_flush_replays_the_bus_tail_exactly_once() {
    let dir = scratch_dir("replay");
    let storage = EmbeddedStorage::open(&dir).unwrap();
    append_range(&storage, "sess-replay", 0..40, BASE_MS);
    storage.run_store_cycle(BASE_MS.saturating_add(1_000));
    drop(storage);

    let reopened = EmbeddedStorage::open(&dir).unwrap();
    append_range(
        &reopened,
        "sess-replay",
        40..45,
        BASE_MS.saturating_add(2_000),
    );
    let flushed = reopened.flush_lake(BASE_MS.saturating_add(3_000)).unwrap();
    assert_eq!(flushed.rows_flushed, 45);
    assert_eq!(bus_committed(&reopened), Some(44));
    assert_exactly_once(&timeline_ids(&reopened, "sess-replay"), 45);
    drop(reopened);
    cleanup(&dir);
}

#[test]
fn restart_after_lake_commit_before_bus_commit_adds_no_duplicates() {
    let dir = scratch_dir("crash");
    let storage = EmbeddedStorage::open(&dir).unwrap();
    append_range(&storage, "sess-crash", 0..20, BASE_MS);
    storage.run_store_cycle(BASE_MS.saturating_add(1_000));
    let fence = storage.claim_store_writer().unwrap();
    let flush_ms = BASE_MS.saturating_add(2_000);
    storage
        .lake
        .flush(&storage.org_ctx, fence, flush_ms, flush_ms)
        .unwrap();
    assert_eq!(bus_committed(&storage), None);
    drop(storage);

    let reopened = EmbeddedStorage::open(&dir).unwrap();
    append_range(
        &reopened,
        "sess-crash",
        20..23,
        BASE_MS.saturating_add(3_000),
    );
    reopened.flush_lake(BASE_MS.saturating_add(4_000)).unwrap();
    assert_eq!(bus_committed(&reopened), Some(22));
    assert_exactly_once(&timeline_ids(&reopened, "sess-crash"), 23);
    drop(reopened);
    cleanup(&dir);
}

#[test]
fn memtable_stays_under_the_flush_trigger_and_segments_land_in_blobs() {
    let dir = scratch_dir("bounded");
    let mut storage = EmbeddedStorage::open(&dir).unwrap();
    storage.schedule.flush_trigger_bytes = 16 * 1024;
    storage.schedule.fetch_max_messages = 8;
    append_range(&storage, "sess-bounded", 0..400, BASE_MS);

    let mut peak = 0u64;
    for step in 0..20 {
        storage.run_store_cycle(BASE_MS.saturating_add(step));
        peak = peak.max(storage.lake.memtable_total_bytes().unwrap());
    }
    let one_fetch_bytes = 8 * 1024;
    assert!(
        peak <= storage.schedule.flush_trigger_bytes + one_fetch_bytes,
        "peak {peak}"
    );
    assert!(storage.lake_manifest().unwrap().is_some());
    assert!(dir.join("blobs").join("org=org-embedded").exists());
    assert_eq!(lake_checkpoint(&storage), bus_committed(&storage));
    storage.flush_lake(BASE_MS.saturating_add(100)).unwrap();
    assert_exactly_once(&timeline_ids(&storage, "sess-bounded"), 400);
    drop(storage);
    cleanup(&dir);
}

#[test]
fn scheduled_retention_removes_expired_days_and_keeps_held_data() {
    let dir = scratch_dir("retention");
    let storage = EmbeddedStorage::open(&dir).unwrap();
    let held_day_ms = BASE_MS.saturating_add(MS_PER_DAY);
    append_range(&storage, "sess-expired", 0..3, BASE_MS);
    append_range(&storage, "sess-held", 3..6, held_day_ms);
    storage
        .flush_lake(held_day_ms.saturating_add(1_000))
        .unwrap();

    let held_day = jiff::Timestamp::from_millisecond(held_day_ms)
        .unwrap()
        .strftime("%Y-%m-%d")
        .to_string();
    storage
        .lake
        .place_hold(
            &storage.org_ctx,
            &LegalHoldRequest {
                hold_id: "hold-1".into(),
                scope: LegalHoldScope {
                    tables: vec![RetentionClass::Decision],
                    day_start: Some(held_day.clone()),
                    day_end: Some(held_day),
                    device_ids: Vec::new(),
                    root_session_ids: Vec::new(),
                },
                reason: "litigation".into(),
                incident_ref: None,
                created_by: "tester".into(),
                created_at_ms: held_day_ms,
                expires_at_ms: None,
            },
        )
        .unwrap();

    let past_retention = BASE_MS.saturating_add(MS_PER_DAY.saturating_mul(400));
    let day_start = past_retention - past_retention.rem_euclid(MS_PER_DAY);
    let after_schedule = day_start
        .saturating_add(storage.schedule().compaction_day_end_delay_ms)
        .saturating_add(storage.schedule().compaction_spread_ms);
    storage.run_store_cycle(after_schedule);

    let activity = storage.store_activity.lock().unwrap().clone();
    assert!(matches!(
        activity.last_cycle,
        StoreCycleOutcome::Succeeded { .. }
    ));
    assert_eq!(
        activity.last_compaction_ms.get("org-embedded").copied(),
        Some(after_schedule)
    );
    assert!(timeline_ids(&storage, "sess-expired").is_empty());
    assert_exactly_once(&timeline_ids(&storage, "sess-held"), 3);
    drop(storage);
    cleanup(&dir);
}

#[test]
fn ingest_is_refused_once_the_store_falls_behind() {
    let dir = scratch_dir("backpressure");
    let mut storage = EmbeddedStorage::open(&dir).unwrap();
    storage.schedule.ingest_max_store_lag_messages = 3;
    append_range(&storage, "sess-bp", 0..4, BASE_MS);
    let err = storage.check_ingest_capacity().unwrap_err();
    assert_eq!(err.code, crate::store::CODE_INGEST_BACKPRESSURE);

    storage.flush_lake(BASE_MS.saturating_add(1_000)).unwrap();
    storage.check_ingest_capacity().unwrap();
    drop(storage);
    cleanup(&dir);
}

#[test]
fn a_full_memtable_flushes_early_and_never_grows_past_its_budget() {
    let dir = scratch_dir("budget");
    let mut storage = EmbeddedStorage::open(&dir).unwrap();
    let budget = 24 * 1024;
    storage.lake.set_memtable_budget_bytes(budget);
    storage.schedule.flush_trigger_bytes = u64::MAX;
    storage.schedule.flush_max_age_ms = i64::MAX;
    storage.schedule.fetch_max_messages = 4;
    append_range(&storage, "sess-budget", 0..600, BASE_MS);

    let mut peak = 0u64;
    for step in 0..400 {
        storage.run_store_cycle(BASE_MS.saturating_add(step));
        peak = peak.max(storage.lake.memtable_total_bytes().unwrap());
        if storage
            .pending_messages
            .load(std::sync::atomic::Ordering::Acquire)
            == 0
        {
            break;
        }
    }
    let one_message_bytes = 4 * 1024;
    assert!(
        peak <= budget + one_message_bytes,
        "peak {peak} passed the {budget} byte budget"
    );
    assert!(storage.lake_manifest().unwrap().is_some());
    storage.flush_lake(BASE_MS.saturating_add(1_000)).unwrap();
    assert_exactly_once(&timeline_ids(&storage, "sess-budget"), 600);
    assert_eq!(lake_checkpoint(&storage), bus_committed(&storage));
    drop(storage);
    cleanup(&dir);
}

#[test]
fn erasing_a_session_covers_events_the_lake_had_not_read_yet() {
    let dir = scratch_dir("erase");
    let storage = EmbeddedStorage::open(&dir).unwrap();
    append_range(&storage, "sess-erase", 0..4, BASE_MS);
    append_range(&storage, "sess-keep", 4..6, BASE_MS);

    let erase_ms = BASE_MS.saturating_add(1_000);
    storage
        .erase_lake_session("sess-erase", "subject_request", erase_ms)
        .unwrap();
    storage.flush_lake(erase_ms.saturating_add(1_000)).unwrap();

    let content = |session: &str| -> usize {
        storage
            .query_lake(&LakeQueryIr::Timeline {
                root_session_id: session.into(),
                time_window: None,
                include_content: true,
                limit: 100,
            })
            .unwrap()
            .rows
            .iter()
            .filter(|row| row.columns.contains_key("content.receipt"))
            .count()
    };
    assert_eq!(content("sess-erase"), 0, "erased content must not return");
    assert_eq!(content("sess-keep"), 2);
    drop(storage);
    cleanup(&dir);
}

fn content_count(storage: &EmbeddedStorage, session: &str) -> usize {
    storage
        .query_lake(&LakeQueryIr::Timeline {
            root_session_id: session.into(),
            time_window: None,
            include_content: true,
            limit: 1_000,
        })
        .unwrap()
        .rows
        .iter()
        .filter(|row| {
            row.columns.contains_key("content.receipt")
                || row.columns.contains_key("content.attempt")
        })
        .count()
}

fn sample_receipt_and_attempt(
    device_id: &str,
    receipt_id: &str,
    attempt_id: &str,
    session_id: &str,
    root_session_id: Option<&str>,
    at_ms: i64,
) -> (grdr_model::ActionAttempt, grdr_model::DecisionReceipt) {
    let at = jiff::Timestamp::from_millisecond(at_ms).unwrap();
    let attempt = grdr_model::ActionAttempt {
        id: attempt_id.into(),
        session_id: session_id.into(),
        device_id: device_id.into(),
        timestamp: at,
        target: "cargo test".into(),
        ..Default::default()
    };
    let mut receipt = grdr_core::policy::evaluate(
        &attempt,
        &[],
        &[],
        &grdr_model::KillSwitchState::Inactive,
        at,
    );
    receipt.receipt_id = receipt_id.into();
    receipt.root_session_id = root_session_id.map(str::to_string);
    (attempt, receipt)
}

#[tokio::test]
async fn delegated_child_history_and_erasure_follow_root_session_id() {
    let dir = scratch_dir("delegated");
    let state =
        crate::store::AppState::init(crate::store::StorageBackend::Disk(dir.clone()), false)
            .unwrap();
    let storage = state.storage.clone().unwrap();
    let (attempt, receipt) = sample_receipt_and_attempt(
        "dev-1",
        "rcp-child",
        "att-child",
        "child-1",
        Some("root-1"),
        BASE_MS,
    );
    let mut attempt_json = serde_json::to_value(&attempt).unwrap();
    attempt_json["root_session_id"] = serde_json::Value::String("root-1".into());
    let batch = serde_json::json!({
        "device_id": "dev-1",
        "attempts": [attempt_json],
        "receipts": [serde_json::to_value(&receipt).unwrap()],
    });
    let bytes = serde_json::to_vec(&batch).unwrap();
    storage.append_event("dev-1", &bytes, BASE_MS).unwrap();
    storage.flush_lake(BASE_MS.saturating_add(1_000)).unwrap();

    let before = state.durable_session_history("root-1").await;
    assert_eq!(before.receipt_ids(), vec!["rcp-child"]);
    assert_eq!(before.attempt_ids(), vec!["att-child"]);
    assert_eq!(content_count(&storage, "root-1"), 2);

    let erased = storage
        .erase_lake_session("root-1", "subject_request", BASE_MS.saturating_add(2_000))
        .unwrap();
    assert_eq!(erased.keys_destroyed, 1);
    assert_eq!(erased.archive_segments_reduced, 1);

    let after = state.durable_session_history("root-1").await;
    assert!(after.receipt_ids().is_empty());
    assert!(after.attempt_ids().is_empty());
    assert_eq!(content_count(&storage, "root-1"), 0);

    drop(storage);
    drop(state);
    cleanup(&dir);
}

#[test]
fn erasing_a_session_drains_the_full_bus_tail_past_the_flush_trigger() {
    let dir = scratch_dir("erase-tail");
    let mut storage = EmbeddedStorage::open(&dir).unwrap();
    storage.schedule.flush_trigger_bytes = 2 * 1024;
    storage.schedule.fetch_max_messages = 4;
    let pad = "x".repeat(256);
    for i in 0..40u32 {
        let body = format!(
            r#"{{"receipt_id":"rcp-tail-{i}","session_id":"sess-erase-tail","target":"{pad}","verdict":"allow"}}"#
        );
        storage
            .append_event("dev-1", body.as_bytes(), BASE_MS)
            .unwrap();
    }
    append_range(&storage, "sess-keep-tail", 0..2, BASE_MS);
    let tail_erase = format!(
        r#"{{"receipt_id":"rcp-tail-last","session_id":"sess-erase-tail","target":"{pad}","verdict":"allow"}}"#
    );
    storage
        .append_event("dev-1", tail_erase.as_bytes(), BASE_MS)
        .unwrap();

    let erase_ms = BASE_MS.saturating_add(1_000);
    storage
        .erase_lake_session("sess-erase-tail", "subject_request", erase_ms)
        .unwrap();
    let buffered = storage
        .lake
        .memtable_stats(&storage.org_ctx)
        .unwrap()
        .batches;
    let pending = storage
        .pending_messages
        .load(std::sync::atomic::Ordering::Acquire);
    assert_eq!(pending, u64::try_from(buffered).unwrap());
    assert!(pending < 4, "expected bus tail drained into memtable");
    storage.flush_lake(erase_ms.saturating_add(1_000)).unwrap();
    assert_eq!(content_count(&storage, "sess-erase-tail"), 0);
    assert_eq!(content_count(&storage, "sess-keep-tail"), 2);
    drop(storage);
    cleanup(&dir);
}

#[test]
fn standby_compaction_does_not_record_a_compaction_attempt() {
    let dir = scratch_dir("standby-compact");
    let storage = EmbeddedStorage::open(&dir).unwrap();
    storage.force_standby_for_test();
    assert!(storage.compact_lake(BASE_MS).unwrap().is_none());
    let activity = storage.store_activity.lock().unwrap();
    assert!(!activity.compaction_attempt_ms.contains_key("org-embedded"));
    drop(activity);
    drop(storage);
    cleanup(&dir);
}

#[test]
fn reopen_seeds_pending_messages_from_bus_lag() {
    let dir = scratch_dir("reopen-lag");
    let storage = EmbeddedStorage::open(&dir).unwrap();
    append_range(&storage, "sess-lag", 0..5, BASE_MS);
    drop(storage);

    let reopened = EmbeddedStorage::open(&dir).unwrap();
    assert_eq!(
        reopened
            .pending_messages
            .load(std::sync::atomic::Ordering::Acquire),
        5
    );
    drop(reopened);
    cleanup(&dir);
}

#[test]
fn decision_audit_backpressure_leaves_head_unchanged() {
    let dir = scratch_dir("audit-bp");
    let mut storage = EmbeddedStorage::open(&dir).unwrap();
    let kp = grdr_crypto::SigningKeypair::from_seed([1_u8; 32]);
    let (att1, rcp1) =
        sample_receipt_and_attempt("dev-1", "rcp-aud-1", "att-aud-1", "sess-aud", None, BASE_MS);
    storage.record_decision_audit(&kp, &att1, &rcp1).unwrap();
    let head_before = storage.kv_get("decision_audit", "head").unwrap();
    assert!(head_before.is_some());

    storage.schedule.ingest_max_store_lag_messages = 0;
    storage
        .pending_messages
        .store(1, std::sync::atomic::Ordering::Release);
    let (att2, rcp2) =
        sample_receipt_and_attempt("dev-1", "rcp-aud-2", "att-aud-2", "sess-aud", None, BASE_MS);
    let err = storage
        .record_decision_audit(&kp, &att2, &rcp2)
        .unwrap_err();
    assert_eq!(err.code, crate::store::CODE_INGEST_BACKPRESSURE);
    assert_eq!(
        storage.kv_get("decision_audit", "head").unwrap(),
        head_before
    );
    drop(storage);
    cleanup(&dir);
}
