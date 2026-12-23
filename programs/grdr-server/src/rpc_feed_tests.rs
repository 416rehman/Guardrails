// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The event feed through the console router on both surfaces: a credential reads its own
//! organisation's records, a role without `audit.read` reads nothing, and a position carries a
//! reader from one call to the next.

use grdr_export::redaction::RedactionPolicy;
use grdr_integrations::outbox::ExportStream;
use grdr_model::{Finding, FindingClass, FindingLifecycle, FindingSeverity};
use jiff::Timestamp;

use super::*;
use crate::feed::{FeedEvent, FeedRecord};
use crate::store::outbox::OutboxWorker;

const READ: &str = "/grdr.api.feed.v1alpha1.FeedService/Read";
const FOLLOW: &str = "/grdr.api.feed.v1alpha1.FeedService/Follow";

fn feed_app() -> (AppState, Router) {
    let mut state = AppState::init(StorageBackend::Memory, false).unwrap();
    state.ephemeral_outbox = true;
    (state.clone(), app_with(state, 1024 * 1024))
}

fn finding(id: &str) -> Finding {
    Finding {
        id: id.to_owned(),
        session_id: "sess-1".to_owned(),
        device_id: "dev-1".to_owned(),
        device_name: "laptop".to_owned(),
        agent_name: "agent".to_owned(),
        class: FindingClass::Threat,
        finding_class_other: None,
        severity: FindingSeverity::High,
        lifecycle: FindingLifecycle::Open,
        rule_id: Some("rule.test".to_owned()),
        title: "Credential read".to_owned(),
        summary: "Read a credential store".to_owned(),
        target: "~/.aws/credentials".to_owned(),
        detected_at: Timestamp::now(),
    }
}

fn seed(state: &AppState, organisation: &str, ids: &[&str]) {
    let rows: Vec<_> = ids
        .iter()
        .map(|id| {
            FeedEvent {
                stream: ExportStream::Finding,
                record_id: (*id).to_owned(),
                revision: 1,
                occurred_at: Timestamp::now(),
                redaction: RedactionPolicy::StrictP8,
                record: FeedRecord::Finding(finding(id)),
            }
            .to_row()
            .unwrap()
        })
        .collect();
    OutboxWorker::for_app_state(state)
        .unwrap()
        .store
        .append_feed_rows(&OrgId::new(organisation).unwrap(), &rows)
        .unwrap();
}

fn record_ids(reply: &Reply) -> Vec<&str> {
    reply.body["records"]
        .as_array()
        .map(|records| {
            records
                .iter()
                .filter_map(|r| r["recordId"].as_str())
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test]
async fn a_credential_reads_only_its_own_organisations_feed_over_connect() {
    let (state, app) = feed_app();
    seed(&state, ALPHA_TENANT, &["a1", "a2"]);
    seed(&state, "org-beta", &["b1"]);

    let alpha = call(&app, ALPHA_TOK, READ, json!({}), &[]).await;
    assert_eq!(alpha.status, StatusCode::OK, "{}", alpha.body);
    assert_eq!(record_ids(&alpha), ["a1", "a2"]);
    let envelope: Value =
        serde_json::from_str(alpha.body["records"][0]["envelope"].as_str().unwrap()).unwrap();
    assert_eq!(envelope["stream"], "finding");
    assert_eq!(envelope["organisation"], ALPHA_TENANT);
    assert_eq!(envelope["dedup_key"], "finding:a1:1");

    let beta = call(&app, BETA_TOK, READ, json!({}), &[]).await;
    assert_eq!(record_ids(&beta), ["b1"]);

    let resumed = call(
        &app,
        ALPHA_TOK,
        READ,
        json!({"cursor": alpha.body["records"][0]["cursor"], "limit": 1}),
        &[],
    )
    .await;
    assert_eq!(record_ids(&resumed), ["a2"]);

    let stolen = call(
        &app,
        BETA_TOK,
        READ,
        json!({"cursor": alpha.body["nextCursor"]}),
        &[],
    )
    .await;
    assert_eq!(stolen.status, StatusCode::BAD_REQUEST, "{}", stolen.body);
    assert_eq!(reason(&stolen), "INVALID_FEED_CURSOR");
}

#[tokio::test]
async fn a_role_without_feed_read_cannot_read_the_feed() {
    let (state, app) = feed_app();
    seed(&state, ALPHA_TENANT, &["a1"]);
    for path in [READ, FOLLOW] {
        let refused = call(&app, ALPHA_RESPONDER_TOK, path, json!({}), &[]).await;
        assert_eq!(
            refused.status,
            StatusCode::FORBIDDEN,
            "{path}: {}",
            refused.body
        );
    }
}

#[tokio::test]
async fn follow_hands_back_the_records_after_a_position_and_the_next_one() {
    let (state, app) = feed_app();
    seed(&state, ALPHA_TENANT, &["a1"]);
    let first = call(&app, ALPHA_TOK, FOLLOW, json!({"timeoutMs": 100}), &[]).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    assert_eq!(record_ids(&first), ["a1"]);
    let idle = call(
        &app,
        ALPHA_TOK,
        FOLLOW,
        json!({"cursor": first.body["nextCursor"], "timeoutMs": 100}),
        &[],
    )
    .await;
    assert!(record_ids(&idle).is_empty());
    assert_eq!(idle.body["nextCursor"], first.body["nextCursor"]);
}

#[tokio::test]
async fn the_rest_feed_serves_the_same_records_and_refuses_bad_input() {
    let (state, app) = feed_app();
    seed(&state, ALPHA_TENANT, &["a1", "a2", "a3"]);

    let page = call_rest(
        &app,
        axum::http::Method::GET,
        ALPHA_TOK,
        "/v1/feed?limit=2",
        None,
    )
    .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert_eq!(record_ids(&page), ["a1", "a2"]);
    assert_eq!(page.body["hasMore"], true);

    let uri = format!(
        "/v1/feed?cursor={}&streams=finding,audit",
        page.body["nextCursor"].as_str().unwrap()
    );
    let rest = call_rest(&app, axum::http::Method::GET, ALPHA_TOK, &uri, None).await;
    assert_eq!(record_ids(&rest), ["a3"]);

    let waited = call_rest(
        &app,
        axum::http::Method::GET,
        ALPHA_TOK,
        &format!(
            "/v1/feed?cursor={}&wait_ms=100",
            rest.body["nextCursor"].as_str().unwrap()
        ),
        None,
    )
    .await;
    assert_eq!(waited.status, StatusCode::OK, "{}", waited.body);
    assert!(record_ids(&waited).is_empty());

    let bad = call_rest(
        &app,
        axum::http::Method::GET,
        ALPHA_TOK,
        "/v1/feed?streams=nonsense",
        None,
    )
    .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST, "{}", bad.body);
    let denied = call_rest(
        &app,
        axum::http::Method::GET,
        ALPHA_RESPONDER_TOK,
        "/v1/feed",
        None,
    )
    .await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN, "{}", denied.body);
}
