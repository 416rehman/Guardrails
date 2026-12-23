// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::{
    ActionAttempt, ActionClass, BatchEventsInput, ControlPoint, FindingClass, FindingLifecycle,
    GapReason, TelemetryGapState, TelemetryLane,
};
use grdr_proto::canonical::ingest::LaneAckStatus;
use jiff::Timestamp;

use super::lane_sequence::CODE_INGEST_STREAM_QUOTA;
use super::lane_stream::{ExplicitGap, SeqRange};
use super::push_batch::{PushContent, PushOutcome, SequencedBatch, WindowRecords};
use super::push_test_support::{TEST_EPOCH, TEST_LANE, push_next};
use super::{AppState, StorageBackend};
use crate::device_auth::EndpointRequest;
use crate::device_auth_tests::TestEndpoint;
use crate::routes;

const PATH: &str = grdr_wire::device_request::PUSH_BATCH_PATH;

fn attempt(device_id: &str, id: &str) -> ActionAttempt {
    ActionAttempt {
        id: id.into(),
        session_id: "sess-push".into(),
        device_id: device_id.into(),
        device_name: "push-host".into(),
        agent_name: "local-agent".into(),
        action_class: ActionClass::Exec,
        control_point: ControlPoint::Hook,
        target: format!("echo {id}"),
        timestamp: Timestamp::now(),
        ..Default::default()
    }
}

fn records(device_id: &str, ids: &[&str]) -> BatchEventsInput {
    BatchEventsInput {
        device_id: device_id.into(),
        attempts: ids.iter().map(|id| attempt(device_id, id)).collect(),
        receipts: Vec::new(),
    }
}

async fn enrolled() -> (AppState, TestEndpoint) {
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = routes::build_router(state.clone(), None);
    let endpoint = TestEndpoint::named(&state, "push-device");
    endpoint.enrol(&app, &state, "push-host").await;
    (state, endpoint)
}

fn proof(state: &AppState, endpoint: &TestEndpoint) -> EndpointRequest {
    endpoint.endpoint_request(state, PATH, b"{}")
}

async fn push(state: &AppState, endpoint: &TestEndpoint, first: u64, ids: &[&str]) -> PushOutcome {
    let last = first + u64::try_from(ids.len()).unwrap() - 1;
    state
        .push_batch(
            &proof(state, endpoint),
            SequencedBatch {
                device_id: endpoint.id.clone(),
                epoch: TEST_EPOCH,
                lane: TEST_LANE,
                content: PushContent::Window(WindowRecords {
                    range: SeqRange::new(first, last).unwrap(),
                    gaps: Vec::new(),
                    attempts: records(&endpoint.id, ids).attempts,
                    receipts: Vec::new(),
                }),
            },
        )
        .await
        .unwrap()
}

async fn telemetry(state: &AppState, device_id: &str) -> grdr_model::DeviceTelemetry {
    let guard = state.inner.read().await;
    guard
        .devices
        .iter()
        .find(|d| d.id == device_id)
        .unwrap()
        .telemetry
        .clone()
}

async fn stored_attempts(state: &AppState) -> usize {
    state.inner.read().await.attempts.len()
}

#[tokio::test]
async fn batches_one_two_and_four_leave_an_open_gap_that_three_closes() {
    let (state, endpoint) = enrolled().await;

    let first = push(&state, &endpoint, 1, &["a1"]).await;
    assert_eq!(first.status, LaneAckStatus::Durable);
    let second = push(&state, &endpoint, 2, &["a2"]).await;
    assert_eq!(second.acked_through, 2);

    let fourth = push(&state, &endpoint, 4, &["a4"]).await;
    assert_eq!(fourth.status, LaneAckStatus::GapDetected);
    assert_eq!((fourth.acked_through, fourth.expected_seq), (2, 3));
    let seen = telemetry(&state, &endpoint.id).await;
    assert_eq!(seen.open_gap_count(), 1);
    assert_eq!(seen.complete_through, Some(2));
    let gap = seen.gaps.first().unwrap();
    assert_eq!((gap.start_seq, gap.end_seq), (3, 3));
    assert_eq!(gap.lane, TelemetryLane::Spine);
    assert_eq!(gap.state, TelemetryGapState::Open);

    let before = stored_attempts(&state).await;
    let repeat = push(&state, &endpoint, 2, &["a2"]).await;
    assert_eq!(repeat.status, LaneAckStatus::Duplicate);
    assert_eq!(repeat.acked_through, 2);
    assert_eq!(stored_attempts(&state).await, before);

    let third = push(&state, &endpoint, 3, &["a3"]).await;
    assert_eq!(third.status, LaneAckStatus::Durable);
    assert_eq!(third.acked_through, 4);
    let healed = telemetry(&state, &endpoint.id).await;
    assert_eq!(healed.open_gap_count(), 0);
    assert!(healed.gaps.is_empty());
    assert_eq!(healed.complete_through, Some(4));
    assert_eq!(stored_attempts(&state).await, 4);
}

#[tokio::test]
async fn a_repeated_window_with_other_records_does_not_replace_the_first() {
    let (state, endpoint) = enrolled().await;
    push(&state, &endpoint, 1, &["first"]).await;
    let repeat = push(&state, &endpoint, 1, &["impostor"]).await;
    assert_eq!(repeat.status, LaneAckStatus::Duplicate);
    let guard = state.inner.read().await;
    assert!(guard.attempts.iter().any(|a| a.id == "first"));
    assert!(!guard.attempts.iter().any(|a| a.id == "impostor"));
}

#[tokio::test]
async fn a_spool_full_gap_record_shows_on_the_device_with_its_reason() {
    let (state, endpoint) = enrolled().await;
    push(&state, &endpoint, 1, &["a1"]).await;
    let explained = ExplicitGap {
        org_id: String::new(),
        range: SeqRange::new(2, 4).unwrap(),
        reason: GapReason::SpoolFull,
        detected_at: Timestamp::now(),
    };
    let marker_only = SequencedBatch {
        device_id: endpoint.id.clone(),
        epoch: TEST_EPOCH,
        lane: TEST_LANE,
        content: PushContent::Window(WindowRecords {
            range: SeqRange::new(5, 5).unwrap(),
            gaps: vec![explained],
            attempts: Vec::new(),
            receipts: Vec::new(),
        }),
    };
    let outcome = state
        .push_batch(&proof(&state, &endpoint), marker_only)
        .await
        .unwrap();
    assert_eq!(outcome.status, LaneAckStatus::Durable);
    assert_eq!(outcome.acked_through, 5);

    let seen = telemetry(&state, &endpoint.id).await;
    assert_eq!(seen.open_gap_count(), 0);
    assert_eq!(seen.complete_through, Some(5));
    let gap = seen.gaps.first().unwrap();
    assert_eq!((gap.start_seq, gap.end_seq), (2, 4));
    assert_eq!(
        gap.state,
        TelemetryGapState::Explained(GapReason::SpoolFull)
    );
}

#[tokio::test]
async fn a_gap_record_sent_after_the_fact_explains_an_open_gap() {
    let (state, endpoint) = enrolled().await;
    push(&state, &endpoint, 1, &["a1"]).await;
    push(&state, &endpoint, 4, &["a4"]).await;
    assert_eq!(telemetry(&state, &endpoint.id).await.open_gap_count(), 1);

    let explained = ExplicitGap {
        org_id: String::new(),
        range: SeqRange::new(2, 3).unwrap(),
        reason: GapReason::Reinstall,
        detected_at: Timestamp::now(),
    };
    state
        .push_batch(
            &proof(&state, &endpoint),
            SequencedBatch {
                device_id: endpoint.id.clone(),
                epoch: TEST_EPOCH,
                lane: TEST_LANE,
                content: PushContent::Window(WindowRecords {
                    range: SeqRange::new(5, 5).unwrap(),
                    gaps: vec![explained],
                    attempts: Vec::new(),
                    receipts: Vec::new(),
                }),
            },
        )
        .await
        .unwrap();
    let seen = telemetry(&state, &endpoint.id).await;
    assert_eq!(seen.open_gap_count(), 0);
    assert_eq!(seen.complete_through, Some(5));
    assert!(matches!(
        seen.gaps.first().map(|g| &g.state),
        Some(TelemetryGapState::Explained(GapReason::Reinstall))
    ));
}

#[tokio::test]
async fn an_empty_push_reports_the_lane_watermark_and_changes_nothing() {
    let (state, endpoint) = enrolled().await;
    push(&state, &endpoint, 1, &["a1", "a2"]).await;
    let reply = push_next(
        &state,
        &proof(&state, &endpoint),
        records(&endpoint.id, &[]),
    )
    .await
    .unwrap();
    assert_eq!(reply.status, LaneAckStatus::Durable);
    assert_eq!((reply.acked_through, reply.expected_seq), (2, 3));
    assert_eq!(stored_attempts(&state).await, 2);
}

#[tokio::test]
async fn lanes_and_epochs_keep_separate_sequences() {
    let (state, endpoint) = enrolled().await;
    push(&state, &endpoint, 1, &["a1"]).await;
    for (epoch, lane, id) in [
        (1, TelemetryLane::Decision, "d1"),
        (2, TelemetryLane::Spine, "e1"),
    ] {
        let reply = state
            .push_batch(
                &proof(&state, &endpoint),
                SequencedBatch {
                    device_id: endpoint.id.clone(),
                    epoch,
                    lane,
                    content: PushContent::Window(WindowRecords {
                        range: SeqRange::new(1, 1).unwrap(),
                        gaps: Vec::new(),
                        attempts: records(&endpoint.id, &[id]).attempts,
                        receipts: Vec::new(),
                    }),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            reply.status,
            LaneAckStatus::Durable,
            "{lane:?} epoch {epoch}"
        );
    }
    assert_eq!(stored_attempts(&state).await, 3);
}

#[tokio::test]
async fn a_device_cannot_push_for_another_device() {
    let (state, endpoint) = enrolled().await;
    let err = state
        .push_batch(
            &proof(&state, &endpoint),
            SequencedBatch {
                device_id: "dev-someone-else".into(),
                epoch: TEST_EPOCH,
                lane: TEST_LANE,
                content: PushContent::Window(WindowRecords {
                    range: SeqRange::new(1, 1).unwrap(),
                    gaps: Vec::new(),
                    attempts: records("dev-someone-else", &["x"]).attempts,
                    receipts: Vec::new(),
                }),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        err.code,
        crate::store::device_credentials::CODE_DEVICE_FORBIDDEN
    );
    assert_eq!(stored_attempts(&state).await, 0);
}

#[tokio::test]
async fn too_many_open_gaps_are_refused_and_nothing_is_recorded() {
    let (mut state, endpoint) = enrolled().await;
    let mut limits = (*state.limits).clone();
    limits.server.ingest.max_gaps_per_stream = 1;
    state.limits = std::sync::Arc::new(limits);

    push(&state, &endpoint, 1, &["a1"]).await;
    push(&state, &endpoint, 3, &["a3"]).await;
    let err = state
        .push_batch(
            &proof(&state, &endpoint),
            SequencedBatch {
                device_id: endpoint.id.clone(),
                epoch: TEST_EPOCH,
                lane: TEST_LANE,
                content: PushContent::Window(WindowRecords {
                    range: SeqRange::new(5, 5).unwrap(),
                    gaps: Vec::new(),
                    attempts: records(&endpoint.id, &["a5"]).attempts,
                    receipts: Vec::new(),
                }),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, CODE_INGEST_STREAM_QUOTA);
    assert_eq!(stored_attempts(&state).await, 2);
    assert_eq!(telemetry(&state, &endpoint.id).await.open_gap_count(), 1);
}

#[tokio::test]
async fn a_gap_older_than_the_organisation_setting_raises_one_finding_until_it_closes() {
    let (state, endpoint) = enrolled().await;
    push(&state, &endpoint, 1, &["a1"]).await;
    push(&state, &endpoint, 3, &["a3"]).await;
    let after_s = i64::from(state.defaults.config.telemetry.gap_finding_after_s);

    let findings = |state: &AppState| {
        let state = state.clone();
        async move {
            state
                .inner
                .read()
                .await
                .findings
                .iter()
                .filter(|f| f.class == FindingClass::CoverageGap)
                .cloned()
                .collect::<Vec<_>>()
        }
    };

    let soon = Timestamp::now()
        .checked_add(jiff::SignedDuration::from_secs(after_s - 30))
        .unwrap();
    state.sweep_gap_findings(soon).await;
    assert!(findings(&state).await.is_empty(), "too young for a Finding");

    let due = Timestamp::now()
        .checked_add(jiff::SignedDuration::from_secs(after_s + 30))
        .unwrap();
    state.sweep_gap_findings(due).await;
    state.sweep_gap_findings(due).await;
    let raised = findings(&state).await;
    assert_eq!(raised.len(), 1, "one Finding however often the sweep runs");
    assert_eq!(raised[0].device_id, endpoint.id);
    assert_eq!(raised[0].lifecycle, FindingLifecycle::Open);

    push(&state, &endpoint, 2, &["a2"]).await;
    let resolved = findings(&state).await;
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].lifecycle, FindingLifecycle::Resolved);
    let original_id = resolved[0].id.clone();

    // Opening a new aged gap reopens the existing finding in place with accurate range text.
    push(&state, &endpoint, 5, &["a5"]).await;
    let due_again = due
        .checked_add(jiff::SignedDuration::from_secs(after_s + 30))
        .unwrap();
    state.sweep_gap_findings(due_again).await;
    let reopened = findings(&state).await;
    assert_eq!(reopened.len(), 1);
    assert_eq!(reopened[0].id, original_id);
    assert_eq!(reopened[0].lifecycle, FindingLifecycle::Open);
    assert!(reopened[0].summary.contains("Record 4"));
}

#[tokio::test]
async fn transient_snapshot_or_stream_failure_allows_clean_retry_without_duplicate() {
    use std::sync::atomic::Ordering;

    let (state, endpoint) = enrolled().await;
    let batch = || SequencedBatch {
        device_id: endpoint.id.clone(),
        epoch: TEST_EPOCH,
        lane: TEST_LANE,
        content: PushContent::Window(WindowRecords {
            range: SeqRange::new(1, 1).unwrap(),
            gaps: Vec::new(),
            attempts: records(&endpoint.id, &["retry-1"]).attempts,
            receipts: Vec::new(),
        }),
    };

    state.fail_persist.store(true, Ordering::SeqCst);
    assert!(
        state
            .push_batch(&proof(&state, &endpoint), batch())
            .await
            .is_err()
    );
    state.fail_persist.store(false, Ordering::SeqCst);
    assert_eq!(stored_attempts(&state).await, 0);

    state.kv.fail_writes_in(Some("lane_streams"));
    assert!(
        state
            .push_batch(&proof(&state, &endpoint), batch())
            .await
            .is_err()
    );
    state.kv.fail_writes_in(None);
    assert_eq!(stored_attempts(&state).await, 0);

    let ok = state
        .push_batch(&proof(&state, &endpoint), batch())
        .await
        .unwrap();
    assert_eq!(ok.status, LaneAckStatus::Durable);
    assert_eq!(ok.acked_through, 1);
    assert_eq!(stored_attempts(&state).await, 1);
}

#[tokio::test]
async fn foreign_org_gap_is_refused_and_gap_only_batch_persists_on_disk() {
    let (state, endpoint) = enrolled().await;
    let foreign_gap = ExplicitGap {
        org_id: "org-other".into(),
        range: SeqRange::new(1, 1).unwrap(),
        reason: GapReason::SpoolFull,
        detected_at: Timestamp::now(),
    };
    let err = state
        .push_batch(
            &proof(&state, &endpoint),
            SequencedBatch {
                device_id: endpoint.id.clone(),
                epoch: TEST_EPOCH,
                lane: TEST_LANE,
                content: PushContent::Window(WindowRecords {
                    range: SeqRange::new(2, 2).unwrap(),
                    gaps: vec![foreign_gap],
                    attempts: Vec::new(),
                    receipts: Vec::new(),
                }),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        err.code,
        crate::store::device_credentials::CODE_DEVICE_FORBIDDEN
    );

    let dir = std::env::temp_dir().join(format!("grdr-gap-archive-{}", uuid::Uuid::now_v7()));
    let _ = std::fs::remove_dir_all(&dir);
    let disk_state = AppState::init(StorageBackend::Disk(dir.clone()), false)
        .unwrap()
        .with_placed_fleet_key();
    let app = routes::build_router(disk_state.clone(), None);
    let ep = TestEndpoint::named(&disk_state, "disk-gap");
    ep.enrol(&app, &disk_state, "disk-gap-host").await;
    let outcome = disk_state
        .push_batch(
            &proof(&disk_state, &ep),
            SequencedBatch {
                device_id: ep.id.clone(),
                epoch: TEST_EPOCH,
                lane: TEST_LANE,
                content: PushContent::Window(WindowRecords {
                    range: SeqRange::new(3, 3).unwrap(),
                    gaps: vec![ExplicitGap {
                        org_id: String::new(),
                        range: SeqRange::new(1, 2).unwrap(),
                        reason: GapReason::SpoolFull,
                        detected_at: Timestamp::now(),
                    }],
                    attempts: Vec::new(),
                    receipts: Vec::new(),
                }),
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome.status, LaneAckStatus::Durable);
    assert_eq!(outcome.acked_through, 3);
    assert_eq!(
        disk_state
            .storage
            .as_ref()
            .unwrap()
            .flush_lake(Timestamp::now().as_millisecond())
            .unwrap()
            .rows_flushed,
        1
    );

    // Standby replica skips sweep_gap_findings without mutating findings.
    push(&disk_state, &ep, 5, &["g5"]).await;
    disk_state
        .storage
        .as_ref()
        .unwrap()
        .force_standby_for_test();
    let due = Timestamp::now()
        .checked_add(jiff::SignedDuration::from_secs(
            i64::from(disk_state.defaults.config.telemetry.gap_finding_after_s) + 30,
        ))
        .unwrap();
    disk_state.sweep_gap_findings(due).await;
    assert!(
        disk_state
            .inner
            .read()
            .await
            .findings
            .iter()
            .all(|f| f.class != FindingClass::CoverageGap)
    );
    drop(app);
    drop(disk_state);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn disk_archive_records_only_uncovered_applied_gap_subranges() {
    let dir = std::env::temp_dir().join(format!("grdr-gap-uncovered-{}", uuid::Uuid::now_v7()));
    let _ = std::fs::remove_dir_all(&dir);
    let disk_state = AppState::init(StorageBackend::Disk(dir.clone()), false)
        .unwrap()
        .with_placed_fleet_key();
    let app = routes::build_router(disk_state.clone(), None);
    let ep = TestEndpoint::named(&disk_state, "disk-gap-sub");
    ep.enrol(&app, &disk_state, "disk-gap-sub-host").await;

    push(&disk_state, &ep, 1, &["a1", "a2"]).await;
    disk_state
        .push_batch(
            &proof(&disk_state, &ep),
            SequencedBatch {
                device_id: ep.id.clone(),
                epoch: TEST_EPOCH,
                lane: TEST_LANE,
                content: PushContent::Window(WindowRecords {
                    range: SeqRange::new(5, 6).unwrap(),
                    gaps: vec![ExplicitGap {
                        org_id: String::new(),
                        range: SeqRange::new(1, 5).unwrap(),
                        reason: GapReason::SpoolFull,
                        detected_at: Timestamp::now(),
                    }],
                    attempts: records(&ep.id, &["a5"]).attempts,
                    receipts: Vec::new(),
                }),
            },
        )
        .await
        .unwrap();
    disk_state
        .push_batch(
            &proof(&disk_state, &ep),
            SequencedBatch {
                device_id: ep.id.clone(),
                epoch: TEST_EPOCH,
                lane: TEST_LANE,
                content: PushContent::Window(WindowRecords {
                    range: SeqRange::new(7, 7).unwrap(),
                    gaps: vec![ExplicitGap {
                        org_id: String::new(),
                        range: SeqRange::new(1, 2).unwrap(),
                        reason: GapReason::ClockJump,
                        detected_at: Timestamp::now(),
                    }],
                    attempts: Vec::new(),
                    receipts: Vec::new(),
                }),
            },
        )
        .await
        .unwrap();

    let archived = disk_state.storage.as_ref().unwrap().archived_gap_records();
    assert_eq!(archived.len(), 1);
    assert_eq!(archived[0]["start_seq"], 3);
    assert_eq!(archived[0]["end_seq"], 4);

    drop(app);
    drop(disk_state);
    let _ = std::fs::remove_dir_all(&dir);
}
