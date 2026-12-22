// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_integrations::outbox::ExportStream;
use grdr_model::{FindingClass, FindingSeverity};

use super::support::*;
use crate::feed::dispatch::Dispatcher;
use crate::store::AppState;
use crate::store::outbox::OutboxWorker;

async fn three_findings_behind_a_full_queue(
    worker: &OutboxWorker,
    state: &AppState,
    org: &grdr_ports::OrgId,
) {
    limit_queue_to_one(worker, org);
    worker
        .enqueue_dispatch("siem", "filler", org.as_str(), empty_envelopes())
        .expect("fills the queue");
    for id in ["fnd_1", "fnd_2", "fnd_3"] {
        let mut guard = state.inner.write().await;
        guard.findings.insert(0, finding(id, FindingSeverity::High));
        state.persist_store(&mut guard).expect("persist");
    }
}

fn gaps_of(state: &AppState) -> Vec<String> {
    state
        .inner
        .try_read()
        .expect("read")
        .findings
        .iter()
        .filter(|f| f.class == FindingClass::CoverageGap)
        .map(|f| f.id.clone())
        .collect()
}

#[tokio::test]
async fn a_failed_prune_or_a_crash_before_the_cursor_moves_never_loses_the_gap() {
    let (addr, _captured) = capture_server().await;
    let (state, worker, org) = started_state().await;
    worker
        .register_destination(&org, webhook(addr, &[ExportStream::Finding]))
        .expect("register");
    three_findings_behind_a_full_queue(&worker, &state, &org).await;

    state
        .feed
        .fail_prune
        .store(true, std::sync::atomic::Ordering::SeqCst);
    state.feed.flush_bounded(&state, Some(2)).await;
    assert_eq!(
        gaps_of(&state).len(),
        1,
        "the gap is stored although the prune failed"
    );
    let cursor = worker.store.feed_cursor(&org, "siem").expect("cursor");
    assert!(cursor >= 2, "the oldest rows were dropped: {cursor}");

    // A crash after the gap is stored and before the cursor moves leaves the rows in place. The
    // next look finds them again and stores a gap for them, so nothing is lost.
    for id in ["fnd_4", "fnd_5", "fnd_6"] {
        let mut guard = state.inner.write().await;
        guard.findings.insert(0, finding(id, FindingSeverity::High));
        state.persist_store(&mut guard).expect("persist");
    }
    let before = worker.store.feed_cursor(&org, "siem").expect("cursor");
    let dispatcher = Dispatcher {
        worker: &worker,
        org: &org,
        console_base_url: None,
        batch_max: 10,
        backlog_max: 2,
    };
    let planned = dispatcher.plan_surplus().expect("plan");
    assert_eq!(planned.len(), 1);
    state.record_feed_gaps(&planned).await.expect("stored");
    assert_eq!(
        worker.store.feed_cursor(&org, "siem").expect("cursor"),
        before,
        "the cursor has not moved yet"
    );
    let gaps_before = gaps_of(&state).len();
    state.feed.flush_bounded(&state, Some(2)).await;
    assert!(
        gaps_of(&state).len() >= gaps_before,
        "no gap finding is lost"
    );
    let after = worker.store.feed_cursor(&org, "siem").expect("cursor");
    assert!(
        after >= planned[0].through_seq,
        "the rows are dropped once the gap is stored"
    );
}

#[tokio::test]
async fn a_record_that_can_never_be_sent_is_set_aside_and_does_not_stall_the_destination() {
    let (addr, captured) = capture_server().await;
    let (state, worker, org) = started_state().await;
    worker
        .register_destination(&org, webhook(addr, &[ExportStream::Finding]))
        .expect("register");
    worker.store.feed_cursor(&org, "siem").expect("cursor");
    worker
        .store
        .append_feed_rows(
            &org,
            &[crate::store::outbox::feed_log::NewFeedRow {
                stream: "finding".to_owned(),
                record_id: "fnd_bad".to_owned(),
                revision: 1,
                occurred_at_ms: 0,
                record_json: "not a record".to_owned(),
            }],
        )
        .expect("append");
    {
        let mut guard = state.inner.write().await;
        guard
            .findings
            .insert(0, finding("fnd_good", FindingSeverity::High));
        state.persist_store(&mut guard).expect("persist");
    }
    state.feed.flush(&state).await;
    worker.drain_once().await.expect("drain");

    assert!(
        captured
            .lock()
            .expect("lock")
            .join(
                "
"
            )
            .contains("finding:fnd_good:1")
    );
    let dead = worker.list_dead_letters(&org);
    assert_eq!(dead.len(), 1);
    assert!(
        dead[0].reason.contains("could not be turned into a job"),
        "{}",
        dead[0].reason
    );
    let guard = state.inner.read().await;
    assert!(
        guard
            .findings
            .iter()
            .any(|f| f.class == FindingClass::CoverageGap && f.title.contains("skipped"))
    );
}
