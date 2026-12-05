// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The server's snapshot source and the local recorder source answer the same Activity reads
//! with the same rows and Coverage, or the local one says `unavailable`.
#![allow(clippy::expect_used)]

use grdr_model::DecisionReceipt;
use grdr_model::activity::{
    self, ActivityContext, ActivityErrorKind, SnapshotRecords, SnapshotSource,
};
use grdr_proto::api::activity::{
    AggregateBucketing, AggregateEventsRequest, CompareEventsRequest, GetFacetCountsRequest,
    GetSessionSummaryRequest, Lens, LensWindow, ListEventPatternsRequest, ListSessionEventsRequest,
    SearchEventsRequest, SuggestValuesRequest, TimeRange,
};
use grdr_store_local::activity_local::{LocalActivitySource, RECEIPT_KIND};
use grdr_store_local::recorder::FlightRecorderDb;
use serde_json::Value;

const FIXTURE: &str = include_str!("fixtures/activity_parity_receipts.json");
const NOW: &str = "2026-12-01T12:00:00Z";

fn receipts() -> Vec<DecisionReceipt> {
    serde_json::from_str(FIXTURE).expect("parity fixture decodes")
}

fn recorder(receipts: &[DecisionReceipt]) -> (FlightRecorderDb, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "grdr-activity-parity-{}-{}",
        std::process::id(),
        jiff::Timestamp::now().as_nanosecond()
    ));
    let mut db = FlightRecorderDb::open(dir.join("recorder.db")).expect("open recorder");
    for r in receipts {
        db.append_event(
            r.decided_at.as_second(),
            "decision",
            RECEIPT_KIND,
            "hashed-session",
            &serde_json::to_vec(r).expect("encode"),
        )
        .expect("append");
    }
    (db, dir)
}

/// The response as JSON without its revision, which names each source's own data version.
fn comparable<T: serde::Serialize>(resp: T) -> Value {
    let mut value = serde_json::to_value(resp).expect("json");
    if let Some(map) = value.as_object_mut() {
        map.remove("revision");
    }
    value
}

fn lens(filter: &str) -> Lens {
    Lens {
        window: Some(LensWindow::TimeRange(TimeRange {
            start_time: "2026-12-01T08:00:00Z".into(),
            end_time: "2026-12-01T11:00:00Z".into(),
        })),
        filter: filter.into(),
        ..Lens::default()
    }
}

#[test]
fn server_and_local_sources_give_the_same_rows_and_coverage() {
    let receipts = receipts();
    let snapshot = SnapshotSource::new(&SnapshotRecords {
        receipts: &receipts,
        attempts: &[],
        findings: &[],
        sessions: &[],
        revision: 1,
    });
    let (db, dir) = recorder(&receipts);
    let local = LocalActivitySource::new(&db);
    let limits = grdr_schema::limits::load_embedded_limits()
        .expect("limits")
        .activity;
    let now_ms = NOW
        .parse::<jiff::Timestamp>()
        .expect("now")
        .as_millisecond();
    let s = ActivityContext {
        source: &snapshot,
        limits: &limits,
        now_ms,
    };
    let l = ActivityContext {
        source: &local,
        limits: &limits,
        now_ms,
    };

    let search = SearchEventsRequest {
        lens: Some(lens("verdict != allow OR watch_hit = true")),
        page_size: 7,
        ..Default::default()
    };
    let a = activity::search_events(&s, &search).expect("server search");
    assert!(!a.events.is_empty());
    assert_eq!(
        comparable(&a),
        comparable(activity::search_events(&l, &search).expect("local"))
    );

    let aggregate = AggregateEventsRequest {
        lens: Some(lens("")),
        bucketing: Some(AggregateBucketing::IntervalSeconds(900)),
        group_by: vec!["verdict".into(), "action_class".into()],
        ..Default::default()
    };
    assert_eq!(
        comparable(activity::aggregate_events(&s, &aggregate).expect("server")),
        comparable(activity::aggregate_events(&l, &aggregate).expect("local"))
    );

    let facets = GetFacetCountsRequest {
        lens: Some(lens("agent_name = codex")),
        facets: vec![
            "verdict".into(),
            "agent_name".into(),
            "control_point".into(),
        ],
        exclude_own: true,
        ..Default::default()
    };
    assert_eq!(
        comparable(activity::get_facet_counts(&s, &facets).expect("server")),
        comparable(activity::get_facet_counts(&l, &facets).expect("local"))
    );

    let suggest = SuggestValuesRequest {
        lens: Some(lens("")),
        field: "rule_id".into(),
        ..Default::default()
    };
    assert_eq!(
        comparable(activity::suggest_values(&s, &suggest).expect("server")),
        comparable(activity::suggest_values(&l, &suggest).expect("local"))
    );

    let summary = GetSessionSummaryRequest { id: "ses_2".into() };
    assert_eq!(
        comparable(activity::get_session_summary(&s, &summary).expect("server")),
        comparable(activity::get_session_summary(&l, &summary).expect("local"))
    );
    let events = ListSessionEventsRequest {
        id: "ses_2".into(),
        page_size: 3,
        ..Default::default()
    };
    assert_eq!(
        comparable(activity::list_session_events(&s, &events).expect("server")),
        comparable(activity::list_session_events(&l, &events).expect("local"))
    );

    let compare = CompareEventsRequest {
        selection: Some(lens("verdict = deny")),
        baseline: Some(lens("")),
        ..Default::default()
    };
    assert!(activity::compare_events(&s, &compare).is_ok());
    let err = activity::compare_events(&l, &compare).expect_err("local cannot compare");
    assert_eq!(err.kind, ActivityErrorKind::Unavailable);
    let patterns = ListEventPatternsRequest {
        lens: Some(lens("")),
        ..Default::default()
    };
    assert!(activity::list_event_patterns(&s, &patterns).is_ok());
    let err = activity::list_event_patterns(&l, &patterns).expect_err("local has no patterns");
    assert_eq!(err.kind, ActivityErrorKind::Unavailable);

    let body = [
        serde_json::to_string(&activity::aggregate_events(&l, &aggregate).expect("local")),
        serde_json::to_string(&activity::get_facet_counts(&l, &facets).expect("local")),
        serde_json::to_string(&activity::compare_events(&s, &compare).expect("server")),
        serde_json::to_string(&activity::list_event_patterns(&s, &patterns).expect("server")),
        serde_json::to_string(&activity::search_events(&l, &search).expect("local")),
    ]
    .into_iter()
    .map(|r| r.expect("json"))
    .collect::<String>();
    assert!(!body.contains("CANARY"), "captured content leaked: {body}");
    let _ = std::fs::remove_dir_all(dir);
}
