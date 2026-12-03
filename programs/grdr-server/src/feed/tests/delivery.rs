// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use grdr_integrations::manifest::SecretRef;
use grdr_integrations::notifications::{NotificationChannelKind, QuietHoursPolicy};
use grdr_integrations::outbox::ExportStream;
use grdr_model::{FindingClass, FindingSeverity};
use jiff::Timestamp;
use serde_json::Value;

use super::support::*;
use crate::auth::CONSOLE_TENANT_ID;
use crate::feed::dispatch::Dispatcher;
use crate::feed::{EventFeed, FeedSubscription};
use crate::store::outbox::OutboxWorker;
use crate::store::outbox::bootstrap::resolve_org_id;
use crate::store::outbox::dispatch::OutboxSinkKind;
use crate::store::{AppState, StorageBackend};

#[tokio::test]
async fn new_records_reach_a_webhook_destination_exactly_once() {
    let (addr, captured) = capture_server().await;
    let (state, worker, org) = started_state().await;
    worker
        .register_destination(
            &org,
            webhook(addr, &[ExportStream::Finding, ExportStream::Audit]),
        )
        .expect("register");
    {
        let mut guard = state.inner.write().await;
        guard
            .findings
            .insert(0, finding("fnd_1", FindingSeverity::High));
        guard.audit.insert(0, audit("aud_1"));
        state.persist_store(&guard).expect("persist");
        state.persist_store(&guard).expect("persist again");
    }
    let summary = worker.drain_once(Some(&state)).await.expect("drain");
    assert_eq!(summary.delivered, 1, "one batch for both streams");

    let bodies = captured.lock().expect("lock").clone();
    let envelopes: Vec<Value> = serde_json::from_str(&bodies[0]).expect("json");
    let keys: BTreeSet<&str> = envelopes
        .iter()
        .filter_map(|e| e["dedup_key"].as_str())
        .collect();
    assert_eq!(keys, BTreeSet::from(["finding:fnd_1:1", "audit:aud_1:1"]));
    assert_eq!(envelopes[0]["organisation"], CONSOLE_TENANT_ID);
    assert_eq!(
        worker
            .drain_once(Some(&state))
            .await
            .expect("drain")
            .processed,
        0
    );
}

#[tokio::test]
async fn history_before_startup_is_not_sent_to_a_new_destination() {
    let (addr, captured) = capture_server().await;
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    state
        .inner
        .write()
        .await
        .findings
        .insert(0, finding("fnd_old", FindingSeverity::Critical));
    state.start_event_feed().await.expect("feed");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    let org = resolve_org_id(CONSOLE_TENANT_ID).expect("org");
    worker
        .register_local_destination(&org, webhook(addr, &[ExportStream::Finding]))
        .expect("register");
    {
        let mut guard = state.inner.write().await;
        guard.audit.insert(0, audit("aud_1"));
        state.persist_store(&guard).expect("persist");
    }
    assert_eq!(
        worker
            .drain_once(Some(&state))
            .await
            .expect("drain")
            .processed,
        0
    );
    assert!(captured.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn a_restarted_feed_neither_resends_nor_loses_records() {
    let (addr, _captured) = capture_server().await;
    let (state, worker, org) = started_state().await;
    worker
        .register_destination(&org, webhook(addr, &[ExportStream::Finding]))
        .expect("register");
    {
        let mut guard = state.inner.write().await;
        guard
            .findings
            .insert(0, finding("fnd_1", FindingSeverity::High));
        state.persist_store(&guard).expect("persist");
    }
    assert_eq!(worker.snapshot_destination(&org, "siem").queued_count, 1);

    let restarted = EventFeed::new();
    let guard = state.inner.read().await;
    restarted.baseline(&guard).expect("baseline");
    restarted.observe(&state, &guard);
    assert_eq!(
        worker.snapshot_destination(&org, "siem").queued_count,
        1,
        "the record is not queued a second time"
    );
}

#[tokio::test]
async fn severity_floor_and_stream_choice_filter_what_a_destination_gets() {
    let (addr, captured) = capture_server().await;
    let (state, worker, org) = started_state().await;
    let mut feed = subscription(&[ExportStream::Finding]);
    feed.min_severity = Some(FindingSeverity::High);
    worker
        .register_destination(
            &org,
            destination("siem", addr, OutboxSinkKind::WebhookEd25519, feed),
        )
        .expect("register");
    {
        let mut guard = state.inner.write().await;
        guard
            .findings
            .insert(0, finding("fnd_low", FindingSeverity::Low));
        guard.audit.insert(0, audit("aud_1"));
        state.persist_store(&guard).expect("persist");
    }
    assert_eq!(
        worker
            .drain_once(Some(&state))
            .await
            .expect("drain")
            .processed,
        0
    );
    assert!(captured.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn findings_and_ask_escalations_become_chat_alerts_with_console_links() {
    let (addr, captured) = capture_server().await;
    let (state, worker, org) = started_state().await;
    worker
        .register_destination(&org, slack_destination(addr, quiet_off()))
        .expect("register");
    {
        let mut guard = state.inner.write().await;
        guard
            .findings
            .insert(0, finding("fnd_1", FindingSeverity::High));
        guard.approvals.insert(0, pending_approval("apr_1"));
        state.persist_store(&guard).expect("persist");
    }
    assert_eq!(
        worker
            .drain_once(Some(&state))
            .await
            .expect("drain")
            .delivered,
        2
    );
    let bodies = captured.lock().expect("lock").join("\n");
    assert!(bodies.contains("Credential read") && bodies.contains("Delete build output"));
    assert!(bodies.contains("https://console.example.test/findings/fnd_1"));
    assert!(bodies.contains("https://console.example.test/approvals/apr_1"));
}

#[tokio::test]
async fn quiet_hours_hold_chat_alerts_without_dropping_them() {
    let (addr, captured) = capture_server().await;
    let (state, worker, org) = started_state().await;
    let hour = u8::try_from(Timestamp::now().as_second().rem_euclid(86_400) / 3_600).unwrap_or(0);
    let quiet = QuietHoursPolicy {
        enabled: true,
        start_hour_utc: hour,
        end_hour_utc: (hour + 1) % 24,
        bypass_for_tamper: false,
    };
    worker
        .register_destination(&org, slack_destination(addr, quiet))
        .expect("register");
    {
        let mut guard = state.inner.write().await;
        guard
            .findings
            .insert(0, finding("fnd_1", FindingSeverity::High));
        state.persist_store(&guard).expect("persist");
    }
    assert_eq!(
        worker
            .drain_once(Some(&state))
            .await
            .expect("drain")
            .deferred,
        1
    );
    assert!(captured.lock().expect("lock").is_empty());
    assert_eq!(worker.snapshot_destination(&org, "chat").queued_count, 1);
}

#[tokio::test]
async fn a_record_the_outbox_refused_stays_unsent_and_goes_out_when_room_returns() {
    let (addr, captured) = capture_server().await;
    let (state, worker, org) = started_state().await;
    worker
        .register_destination(&org, webhook(addr, &[ExportStream::Finding]))
        .expect("register");
    limit_queue_to_one(&worker, &org);
    worker
        .enqueue_dispatch("siem", "filler", org.as_str(), empty_envelopes())
        .expect("fills the queue");
    {
        let mut guard = state.inner.write().await;
        guard
            .findings
            .insert(0, finding("fnd_1", FindingSeverity::High));
        state.persist_store(&guard).expect("persist");
    }
    let cursor = worker.store.feed_cursor(&org, "siem").expect("cursor");
    let waiting = worker
        .store
        .read_feed_rows_after(&org, cursor, 10)
        .expect("rows");
    assert_eq!(waiting.len(), 1, "the refused record is not marked sent");

    worker
        .drain_once(Some(&state))
        .await
        .expect("drain the filler");
    state.feed.flush(&state).await;
    worker
        .drain_once(Some(&state))
        .await
        .expect("drain the record");
    let bodies = captured.lock().expect("lock").join("\n");
    assert!(bodies.contains("finding:fnd_1:1"), "{bodies}");
    let cursor = worker.store.feed_cursor(&org, "siem").expect("cursor");
    assert!(
        worker
            .store
            .read_feed_rows_after(&org, cursor, 10)
            .expect("rows")
            .is_empty()
    );
}

#[tokio::test]
async fn a_destination_too_far_behind_loses_its_oldest_records_and_a_gap_is_raised() {
    let (addr, _captured) = capture_server().await;
    let (state, worker, org) = started_state().await;
    worker
        .register_destination(&org, webhook(addr, &[ExportStream::Finding]))
        .expect("register");
    limit_queue_to_one(&worker, &org);
    worker
        .enqueue_dispatch("siem", "filler", org.as_str(), empty_envelopes())
        .expect("fills the queue");
    for id in ["fnd_1", "fnd_2", "fnd_3"] {
        let mut guard = state.inner.write().await;
        guard.findings.insert(0, finding(id, FindingSeverity::High));
        state.persist_store(&guard).expect("persist");
    }
    let dispatcher = Dispatcher {
        worker: &worker,
        org: &org,
        console_base_url: None,
        batch_max: 10,
        backlog_max: 1,
    };
    let dropped = dispatcher.plan_surplus().expect("plan");
    assert_eq!(dropped.len(), 1);
    assert_eq!(dropped[0].dropped, 2);
    assert_eq!(dropped[0].destination_id, "siem");

    state.record_feed_gaps(&dropped).await.expect("gap stored");
    let guard = state.inner.read().await;
    let gap = guard
        .findings
        .iter()
        .find(|f| f.class == FindingClass::CoverageGap)
        .expect("coverage gap finding");
    assert!(
        gap.title.contains("siem") && gap.title.contains('2'),
        "{}",
        gap.title
    );
    assert!(gap.summary.contains("dropped"));
}

#[test]
fn a_sink_that_cannot_carry_a_stream_is_rejected_at_registration() {
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    let org = resolve_org_id(CONSOLE_TENANT_ID).expect("org");
    let addr: std::net::SocketAddr = "127.0.0.1:9".parse().expect("addr");
    let bulk = destination(
        "bulk",
        addr,
        OutboxSinkKind::ElasticBulk {
            index: "grdr".to_owned(),
        },
        subscription(&[ExportStream::Finding]),
    );
    assert!(worker.register_destination(&org, bulk).is_err());
    let chat_without_notify = destination(
        "chat",
        addr,
        OutboxSinkKind::Notification {
            channel: NotificationChannelKind::Slack,
            routing_key_secret: None,
            signing: None,
        },
        subscription(&[ExportStream::Finding]),
    );
    assert!(
        worker
            .register_destination(&org, chat_without_notify)
            .is_err()
    );
    let hec_with_notify = destination(
        "hec",
        addr,
        OutboxSinkKind::SplunkHec {
            secret_ref: SecretRef {
                key: "tok".to_owned(),
                store: "env".to_owned(),
            },
            index: "main".to_owned(),
        },
        FeedSubscription {
            streams: BTreeSet::from([ExportStream::Decision]),
            min_severity: None,
            notify: Some(notify_preferences(quiet_off())),
            email: None,
        },
    );
    assert!(worker.register_destination(&org, hec_with_notify).is_err());
}
