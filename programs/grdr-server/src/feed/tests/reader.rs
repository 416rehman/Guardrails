// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::time::Duration;

use grdr_model::FindingSeverity;
use grdr_proto::api::feed::FeedGapReason;
use jiff::Timestamp;

use super::super::cursor;
use super::super::record::{FeedEvent, FeedRecord};
use super::super::{FeedPage, FeedRequest};
use super::support::*;
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, DEFAULT_TENANT, PrincipalKind};
use crate::connect_error::ApiError;
use crate::store::outbox::feed_log::NewFeedRow;
use crate::store::{AppState, StorageBackend};
use grdr_export::redaction::RedactionPolicy;
use grdr_integrations::outbox::ExportStream;
use grdr_ports::OrgId;

fn caller(org: &str) -> AuthContext {
    AuthContext {
        principal_id: format!("partner@{org}"),
        tenant_id: org.to_owned(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::ServiceAccount,
        roles: Vec::new(),
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::None,
    }
}

fn request(cursor: &str, limit: u32) -> FeedRequest {
    FeedRequest {
        cursor: cursor.to_owned(),
        limit,
        streams: Vec::new(),
        occurred_from_ms: 0,
        occurred_until_ms: 0,
    }
}

fn ids(page: &FeedPage) -> Vec<&str> {
    page.records.iter().map(|r| r.record_id.as_str()).collect()
}

fn receipt_id(n: usize) -> String {
    format!("rcpt_{n:04}")
}

/// Records `count` denied decisions, one second apart from `start`, in one write.
async fn decide(state: &AppState, from: usize, count: usize, start: Timestamp) {
    let mut guard = state.inner.write().await;
    for n in from..from.saturating_add(count) {
        let mut receipt = denied_receipt(&receipt_id(n));
        receipt.decided_at = start
            .checked_add(jiff::SignedDuration::from_millis(
                i64::try_from(n).expect("n"),
            ))
            .expect("time");
        guard.receipts.push(receipt);
    }
    state.persist_store(&guard).expect("persist");
}

fn feed_error(result: Result<FeedPage, ApiError>) -> String {
    result
        .err()
        .map(|e| e.reason().to_owned())
        .unwrap_or_default()
}

#[tokio::test]
async fn a_reader_that_took_100_records_resumes_with_the_101st_and_misses_nothing() {
    let (state, _, _) = started_state().await;
    let auth = caller(DEFAULT_TENANT);
    decide(&state, 0, 250, Timestamp::now()).await;

    let first = state
        .read_feed(&auth, request("", 100))
        .await
        .expect("read");
    assert_eq!(first.records.len(), 100);
    assert!(first.has_more);
    assert!(first.gaps.is_empty());
    assert_eq!(first.records[0].record_id, receipt_id(0));

    let second = state
        .read_feed(&auth, request(&first.next_cursor, 100))
        .await
        .expect("read after restart");
    assert_eq!(
        second.records[0].record_id,
        receipt_id(100),
        "the 101st record comes next"
    );
    let third = state
        .read_feed(&auth, request(&second.next_cursor, 100))
        .await
        .expect("read");
    let mut seen: Vec<String> = [&first, &second, &third]
        .iter()
        .flat_map(|page| ids(page).into_iter().map(str::to_owned))
        .collect();
    assert_eq!(seen.len(), 250);
    assert!(!third.has_more);
    let expected: Vec<String> = (0..250).map(receipt_id).collect();
    assert_eq!(seen, expected, "in order, with no duplicate and no gap");
    seen.dedup();
    assert_eq!(seen.len(), 250);

    let idle = state
        .read_feed(&auth, request(&third.next_cursor, 100))
        .await
        .expect("read");
    assert!(idle.records.is_empty());
    decide(&state, 250, 1, Timestamp::now()).await;
    let fresh = state
        .read_feed(&auth, request(&idle.next_cursor, 100))
        .await
        .expect("read");
    assert_eq!(ids(&fresh), [receipt_id(250)]);
}

#[tokio::test]
async fn a_cursor_older_than_retention_returns_a_gap_and_the_earliest_cursor() {
    let (state, worker, org) = started_state().await;
    let auth = caller(DEFAULT_TENANT);
    decide(&state, 0, 100, Timestamp::now()).await;
    let page = state
        .read_feed(&auth, request("", 100))
        .await
        .expect("read");
    let slow_reader = page.records[9].cursor.clone();
    let removed_through = cursor::decode(&org, &page.records[59].cursor).expect("seq");

    worker
        .store
        .prune_feed_log(&org, removed_through)
        .expect("retention");

    let behind = state
        .read_feed(&auth, request(&slow_reader, 100))
        .await
        .expect("read");
    assert_eq!(behind.gaps.len(), 1);
    let gap = &behind.gaps[0];
    assert_eq!(gap.reason, FeedGapReason::RetentionExpired as i32);
    assert_eq!(gap.earliest_cursor, page.records[59].cursor);
    assert_eq!(behind.records[0].record_id, receipt_id(60));
    assert_eq!(behind.records.len(), 40);

    let from_earliest = state
        .read_feed(&auth, request(&gap.earliest_cursor, 100))
        .await
        .expect("read");
    assert!(from_earliest.gaps.is_empty());
    assert_eq!(ids(&from_earliest), ids(&behind));

    let new_reader = state
        .read_feed(&auth, request("", 100))
        .await
        .expect("read");
    assert!(
        new_reader.gaps.is_empty(),
        "a reader that never held a position missed nothing"
    );
    assert_eq!(ids(&new_reader), ids(&behind));

    let at_the_floor = state
        .read_feed(&auth, request(&page.records[59].cursor, 100))
        .await
        .expect("read");
    assert!(
        at_the_floor.gaps.is_empty(),
        "a position at the floor is still valid"
    );
}

#[tokio::test]
async fn a_read_that_starts_before_retention_names_the_gap_first() {
    let (state, worker, org) = started_state().await;
    let auth = caller(DEFAULT_TENANT);
    let start = Timestamp::now();
    decide(&state, 0, 10, start).await;
    let page = state
        .read_feed(&auth, request("", 100))
        .await
        .expect("read");
    worker
        .store
        .prune_feed_log(
            &org,
            cursor::decode(&org, &page.records[4].cursor).expect("seq"),
        )
        .expect("retention");

    let mut asked = request("", 100);
    asked.occurred_from_ms = start.as_millisecond();
    let read = state.read_feed(&auth, asked).await.expect("read");
    assert_eq!(read.gaps.len(), 1);
    assert_eq!(read.gaps[0].reason, FeedGapReason::RetentionExpired as i32);
    assert_eq!(ids(&read)[0], receipt_id(5));

    let mut later = request("", 100);
    later.occurred_from_ms = start.as_millisecond().saturating_add(1_000);
    assert!(
        state
            .read_feed(&auth, later)
            .await
            .expect("read")
            .gaps
            .is_empty()
    );
}

#[tokio::test]
async fn a_time_range_returns_every_decision_across_pages_without_duplicates() {
    let (state, _, _) = started_state().await;
    let auth = caller(DEFAULT_TENANT);
    let start = Timestamp::now();
    decide(&state, 0, 2_000, start).await;
    let from = start.as_millisecond();

    let mut seen = Vec::new();
    let mut position = String::new();
    let mut pages = 0;
    loop {
        let mut asked = request(&position, 700);
        asked.occurred_from_ms = from;
        asked.occurred_until_ms = from.saturating_add(2_000);
        let page = state.read_feed(&auth, asked).await.expect("read");
        pages += 1;
        seen.extend(page.records.iter().map(|r| r.record_id.clone()));
        position = page.next_cursor;
        if !page.has_more {
            break;
        }
    }
    assert_eq!(pages, 3);
    assert_eq!(seen, (0..2_000).map(receipt_id).collect::<Vec<_>>());

    let mut narrow = request("", 700);
    narrow.occurred_from_ms = from.saturating_add(500);
    narrow.occurred_until_ms = from.saturating_add(510);
    let page = state.read_feed(&auth, narrow).await.expect("read");
    assert_eq!(page.records.len(), 10);
    assert_eq!(page.records[0].record_id, receipt_id(500));
}

fn finding_row(id: &str) -> NewFeedRow {
    FeedEvent {
        stream: ExportStream::Finding,
        record_id: id.to_owned(),
        revision: 1,
        occurred_at: Timestamp::now(),
        redaction: RedactionPolicy::StrictP8,
        record: FeedRecord::Finding(finding(id, FindingSeverity::High)),
    }
    .to_row()
    .expect("row")
}

fn org(id: &str) -> OrgId {
    OrgId::new(id).expect("org")
}

#[tokio::test]
async fn a_credential_reads_only_its_own_organisations_records() {
    let (state, worker, _) = started_state().await;
    for (org_id, ids) in [("org-alpha", ["a1", "a2"]), ("org-beta", ["b1", "b2"])] {
        worker
            .store
            .append_feed_rows(&org(org_id), &ids.map(finding_row))
            .expect("append");
    }

    let alpha = state
        .read_feed(&caller("org-alpha"), request("", 100))
        .await
        .expect("read");
    assert_eq!(ids(&alpha), ["a1", "a2"]);
    let beta = state
        .read_feed(&caller("org-beta"), request("", 100))
        .await
        .expect("read");
    assert_eq!(ids(&beta), ["b1", "b2"]);
    let neither = state
        .read_feed(&caller("org-gamma"), request("", 100))
        .await
        .expect("read");
    assert!(neither.records.is_empty());

    let alphas_position = alpha.records[0].cursor.clone();
    assert_eq!(
        feed_error(
            state
                .read_feed(&caller("org-beta"), request(&alphas_position, 100))
                .await
        ),
        "INVALID_FEED_CURSOR",
        "a position issued to one organisation opens nothing of another"
    );
}

#[tokio::test]
async fn only_the_console_of_a_server_with_a_local_feed_serves_it() {
    let (state, _, _) = started_state().await;
    let mut operator = caller(DEFAULT_TENANT);
    operator.plane = AuthPlane::Operator;
    assert!(state.read_feed(&operator, request("", 10)).await.is_err());

    let plain = AppState::init(StorageBackend::Memory, false).expect("state");
    assert_eq!(
        feed_error(
            plain
                .read_feed(&caller(DEFAULT_TENANT), request("", 10))
                .await
        ),
        "FEED_UNAVAILABLE"
    );
}

#[tokio::test]
async fn a_request_names_known_streams_and_valid_bounds() {
    let (state, _, _) = started_state().await;
    let auth = caller(DEFAULT_TENANT);
    {
        let mut guard = state.inner.write().await;
        guard.findings.push(finding("fnd_1", FindingSeverity::High));
        guard.audit.push(audit("aud_1"));
        guard.receipts.push(denied_receipt("rcpt_1"));
        state.persist_store(&guard).expect("persist");
    }
    let mut only_audit = request("", 10);
    only_audit.streams = vec!["audit".to_owned()];
    assert_eq!(
        ids(&state.read_feed(&auth, only_audit).await.expect("read")),
        ["aud_1"]
    );

    let mut unknown = request("", 10);
    unknown.streams = vec!["nonsense".to_owned()];
    assert_eq!(
        feed_error(state.read_feed(&auth, unknown).await),
        "UNKNOWN_FEED_STREAM"
    );
    let mut negative = request("", 10);
    negative.occurred_from_ms = -1;
    assert_eq!(
        feed_error(state.read_feed(&auth, negative).await),
        "INVALID_FEED_TIME"
    );
    assert_eq!(
        feed_error(state.read_feed(&auth, request("not-a-cursor", 10)).await),
        "INVALID_FEED_CURSOR"
    );

    let ahead = cursor::encode(&org(DEFAULT_TENANT), 9_999);
    assert_eq!(
        feed_error(state.read_feed(&auth, request(&ahead, 10)).await),
        "INVALID_FEED_CURSOR",
        "a position beyond the end of the feed is not one it issued"
    );
}

#[tokio::test]
async fn a_record_that_cannot_be_read_back_is_skipped_and_named() {
    let (state, worker, _) = started_state().await;
    let auth = caller(DEFAULT_TENANT);
    let org = org(DEFAULT_TENANT);
    let broken = |id: &str| NewFeedRow {
        stream: "finding".to_owned(),
        record_id: id.to_owned(),
        revision: 1,
        occurred_at_ms: Timestamp::now().as_millisecond(),
        record_json: "not a record".to_owned(),
    };
    worker
        .store
        .append_feed_rows(
            &org,
            &[
                broken("bad_1"),
                finding_row("ok_1"),
                broken("bad_2"),
                finding_row("ok_2"),
            ],
        )
        .expect("append");

    let first = state.read_feed(&auth, request("", 10)).await.expect("read");
    assert_eq!(
        ids(&first),
        ["ok_1"],
        "the page stops before a bad record behind a good one"
    );
    assert_eq!(first.gaps.len(), 1);
    assert_eq!(first.gaps[0].reason, FeedGapReason::Unreadable as i32);
    assert!(first.has_more);

    let second = state
        .read_feed(&auth, request(&first.next_cursor, 10))
        .await
        .expect("read");
    assert_eq!(ids(&second), ["ok_2"]);
    assert_eq!(second.gaps.len(), 1);
    assert!(!second.has_more);
}

#[tokio::test]
async fn follow_returns_as_soon_as_a_record_arrives_and_empty_when_none_does() {
    let (state, _, _) = started_state().await;
    let auth = caller(DEFAULT_TENANT);

    let quiet = state
        .follow_feed(&auth, request("", 10), 100)
        .await
        .expect("follow");
    assert!(quiet.records.is_empty());
    assert!(!quiet.next_cursor.is_empty());

    let waiter = {
        let (state, auth, position) = (state.clone(), auth.clone(), quiet.next_cursor.clone());
        tokio::spawn(async move {
            state
                .follow_feed(&auth, request(&position, 10), 10_000)
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    decide(&state, 0, 1, Timestamp::now()).await;
    let woken = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("woken before the timeout")
        .expect("task")
        .expect("follow");
    assert_eq!(ids(&woken), [receipt_id(0)]);
}

#[tokio::test]
async fn a_principal_holds_only_so_many_follows_open() {
    let (state, _, _) = started_state().await;
    let auth = caller(DEFAULT_TENANT);
    let allowed = state.limits.server.integrations.feed_follows_per_principal;
    let mut open = Vec::new();
    for _ in 0..allowed {
        let (state, auth) = (state.clone(), auth.clone());
        open.push(tokio::spawn(async move {
            state.follow_feed(&auth, request("", 10), 3_000).await
        }));
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        feed_error(state.follow_feed(&auth, request("", 10), 100).await),
        "TOO_MANY_FEED_FOLLOWS"
    );
    let other_org = state
        .follow_feed(&caller("org-other"), request("", 10), 100)
        .await;
    assert!(other_org.is_ok(), "another principal is not held back");
    for task in open {
        task.await.expect("task").expect("follow");
    }
    assert!(state.follow_feed(&auth, request("", 10), 100).await.is_ok());
}

#[tokio::test]
async fn the_log_keeps_records_for_a_reader_when_no_destination_exists() {
    let (state, worker, org) = started_state().await;
    decide(&state, 0, 3, Timestamp::now()).await;
    let window = worker
        .store
        .read_feed_rows_after(&org, 0, 10)
        .expect("rows");
    assert_eq!(
        window.len(),
        3,
        "records are kept for a reader, not only for destinations"
    );
}
