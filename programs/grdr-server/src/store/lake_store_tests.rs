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
