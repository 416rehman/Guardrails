// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The server's snapshot source and the local recorder source answer the same Activity reads
//! with the same rows and Coverage, or the local one says `unavailable`; and the local source
//! only ever reads the calling account's receipts.
#![allow(clippy::expect_used, clippy::indexing_slicing)]

use buffa::Message;
use grdr_model::activity::{
    self, ActivityContext, ActivityErrorKind, ActivitySource, ReadAudience, ReadPrivacy,
    SnapshotRecords, SnapshotSource,
};
use grdr_model::{ActionAttempt, DecisionReceipt, IdentityMode};
use grdr_proto::api::activity::{
    CompareEventsRequest, GetEventRequest, GetEventResponse, GetFacetCountsRequest,
    GetSessionSummaryRequest, Lens, ListEventPatternsRequest, ListSessionEventsRequest,
    SearchEventsRequest, SearchEventsResponse, SuggestValuesRequest, TimeRange,
    aggregate_events_request::Bucketing, lens,
};
use grdr_schema::limits::LimitsConfig;
use grdr_store_local::activity_local::{LocalActivitySource, read_for_account, record_receipt};
use grdr_store_local::recorder::FlightRecorderDb;
use serde_json::{Value, json};

const FIXTURE: &str = include_str!("fixtures/activity_parity_receipts.json");
const NOW: &str = "2026-12-01T12:00:00Z";
const ACCOUNT_A: &str = "uid=1000;sid=";
const ACCOUNT_B: &str = "uid=1001;sid=";
/// Fields only the server can fill, because the daemon's recorder keeps the signed receipt and
/// not the attempt or the Finding: the turn, the person, the Finding link, and the template of
/// the raw target (the local template comes from the receipt's target, which may be a
/// fingerprint). Names are as the JSON encoding spells them.
const SERVER_ONLY_FIELDS: &[&str] = &[
    "turnIndex",
    "userId",
    "userDisplay",
    "findingLinked",
    "targetTemplate",
];

fn receipts() -> Vec<DecisionReceipt> {
    serde_json::from_str(FIXTURE).expect("parity fixture decodes")
}

fn recorder(receipts: &[DecisionReceipt]) -> (FlightRecorderDb, std::path::PathBuf) {
    static NEXT_DB_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let id = NEXT_DB_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "grdr-activity-parity-{}-{}-{id}",
        std::process::id(),
        jiff::Timestamp::now().as_nanosecond()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let mut db = FlightRecorderDb::open(dir.join("recorder.db")).expect("open recorder");
    for r in receipts {
        record_receipt(
            &mut db,
            "hashed-session",
            ACCOUNT_A,
            r,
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
        window: Some(lens::Window::from(TimeRange {
            start_time: "2026-12-01T08:00:00Z".into(),
            end_time: "2026-12-01T11:00:00Z".into(),
            ..Default::default()
        })),
        filter: filter.into(),
        ..Lens::default()
    }
}

fn now_ms() -> i64 {
    NOW.parse::<jiff::Timestamp>()
        .expect("now")
        .as_millisecond()
}

fn limits() -> LimitsConfig {
    grdr_schema::limits::load_embedded_limits().expect("limits")
}

/// Both sides read as the organisation does, so suppression applies alike.
fn ctx<'a>(source: &'a dyn ActivitySource, limits: &'a LimitsConfig) -> ActivityContext<'a> {
    ActivityContext {
        source,
        limits: &limits.activity,
        filter_limits: &limits.filter,
        privacy: ReadPrivacy {
            identity_mode: IdentityMode::Named,
            audience: ReadAudience::Organisation,
        },
        now_ms: now_ms(),
    }
}

fn snapshot(receipts: &[DecisionReceipt], attempts: &[ActionAttempt]) -> SnapshotSource {
    SnapshotSource::new(&SnapshotRecords {
        receipts,
        attempts,
        findings: &[],
        sessions: &[],
        revision: 1,
        dropped_through: None,
    })
}

/// The attempt the server holds beside each receipt: a turn, a person and the raw target.
fn attempts(receipts: &[DecisionReceipt]) -> Vec<ActionAttempt> {
    receipts
        .iter()
        .enumerate()
        .map(|(i, r)| {
            serde_json::from_value(json!({
                "id": r.attempt_id,
                "session_id": r.session_id,
                "device_id": r.device_id,
                "device_name": "dev-local",
                "agent_name": r.agent_name,
                "action_class": r.action_class,
                "control_point": r.control_point,
                "target": format!("/srv/raw/{i}/{}", r.target),
                "summary": "",
                "timestamp": r.decided_at,
                "user_id": "usr_parity",
                "user_display": "Parity Person",
                "turn_index": i % 4 + 1,
            }))
            .expect("attempt")
        })
        .collect()
}

fn without_server_only(mut resp: SearchEventsResponse) -> Value {
    for event in &mut resp.events {
        event.turn_index = 0;
        event.user_id.clear();
        event.user_display.clear();
        event.finding_linked = false;
        event.target_template.clear();
    }
    comparable(&resp)
}

#[test]
fn server_and_local_sources_give_the_same_rows_and_coverage() {
    let receipts = receipts();
    let snapshot = snapshot(&receipts, &[]);
    let (db, dir) = recorder(&receipts);
    let local = LocalActivitySource::for_account(&db, ACCOUNT_A).expect("account");
    let limits = limits();
    let s = ctx(&snapshot, &limits);
    let l = ctx(&local, &limits);

    let search = SearchEventsRequest {
        lens: lens("verdict != allow OR watch_hit = true").into(),
        page_size: 7,
        ..Default::default()
    };
    let a = activity::search_events(&s, &search).expect("server search");
    assert!(!a.events.is_empty());
    assert_eq!(
        comparable(&a),
        comparable(activity::search_events(&l, &search).expect("local"))
    );

    let aggregate = grdr_proto::api::activity::AggregateEventsRequest {
        lens: lens("").into(),
        bucketing: Some(Bucketing::IntervalSeconds(900)),
        group_by: vec!["verdict".into(), "action_class".into()],
        ..Default::default()
    };
    assert_eq!(
        comparable(activity::aggregate_events(&s, &aggregate).expect("server")),
        comparable(activity::aggregate_events(&l, &aggregate).expect("local"))
    );

    let facets = GetFacetCountsRequest {
        lens: lens("agent_name = codex").into(),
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
        lens: lens("").into(),
        field: "rule_id".into(),
        ..Default::default()
    };
    assert_eq!(
        comparable(activity::suggest_values(&s, &suggest).expect("server")),
        comparable(activity::suggest_values(&l, &suggest).expect("local"))
    );

    let summary = GetSessionSummaryRequest {
        id: "ses_2".into(),
        ..Default::default()
    };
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
        selection: lens("verdict = deny").into(),
        baseline: lens("").into(),
        ..Default::default()
    };
    assert!(activity::compare_events(&s, &compare).is_ok());
    let err = activity::compare_events(&l, &compare).expect_err("local cannot compare");
    assert_eq!(err.kind, ActivityErrorKind::Unavailable);
    let patterns = ListEventPatternsRequest {
        lens: lens("").into(),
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

#[test]
fn server_rows_differ_from_local_rows_only_in_the_fields_the_recorder_cannot_hold() {
    let receipts = receipts();
    let attempts = attempts(&receipts);
    let server = snapshot(&receipts, &attempts);
    let (db, dir) = recorder(&receipts);
    let local = LocalActivitySource::for_account(&db, ACCOUNT_A).expect("account");
    let limits = limits();
    let search = SearchEventsRequest {
        lens: lens("").into(),
        page_size: 50,
        ..Default::default()
    };
    let s = activity::search_events(&ctx(&server, &limits), &search).expect("server");
    let l = activity::search_events(&ctx(&local, &limits), &search).expect("local");
    assert_eq!(s.coverage, l.coverage);
    assert_eq!(s.events.len(), l.events.len());
    let differing: std::collections::BTreeSet<&str> = s
        .events
        .iter()
        .zip(&l.events)
        .flat_map(|(a, b)| {
            let (a, b) = (
                serde_json::to_value(a).expect("json"),
                serde_json::to_value(b).expect("json"),
            );
            SERVER_ONLY_FIELDS
                .iter()
                .copied()
                .filter(move |f| a.get(f) != b.get(f))
                .collect::<Vec<_>>()
        })
        .collect();
    eprintln!(
        "{:?}
{:?}",
        serde_json::to_value(&s.events[0]),
        serde_json::to_value(&l.events[0])
    );
    assert!(differing.contains("turnIndex") && differing.contains("userId"));
    assert_eq!(without_server_only(s), without_server_only(l));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn one_account_never_reads_another_accounts_receipts() {
    let receipts = receipts();
    let (db, dir) = recorder(&receipts);
    let limits = limits();
    let other = LocalActivitySource::for_account(&db, ACCOUNT_B).expect("account");
    let search = SearchEventsRequest {
        lens: lens("").into(),
        ..Default::default()
    };
    let seen = activity::search_events(&ctx(&other, &limits), &search).expect("search");
    assert!(
        seen.events.is_empty(),
        "account B sees none of account A's events"
    );
    assert_eq!(seen.total_size_estimate, 0);
    assert_eq!(
        other.revision(),
        0,
        "account B's revision does not count account A's receipts"
    );
    let own = LocalActivitySource::for_account(&db, ACCOUNT_A).expect("account");
    assert!(own.revision() > 0);

    let get = GetEventRequest {
        id: receipts[0].attempt_id.clone(),
        ..Default::default()
    };
    let own = read_for_account(&db, ACCOUNT_A, "GetEvent", &get.encode_to_vec(), now_ms())
        .expect("owner reads its event");
    assert!(
        GetEventResponse::decode_from_slice(own.as_slice())
            .expect("decode")
            .event
            .is_set()
    );
    let err = read_for_account(&db, ACCOUNT_B, "GetEvent", &get.encode_to_vec(), now_ms())
        .expect_err("another account cannot read it");
    assert_eq!(err.kind, ActivityErrorKind::NotFound);
    assert!(
        read_for_account(&db, "", "SearchEvents", &search.encode_to_vec(), now_ms()).is_err(),
        "an unidentified caller owns nothing"
    );
    let _ = std::fs::remove_dir_all(dir);
}
