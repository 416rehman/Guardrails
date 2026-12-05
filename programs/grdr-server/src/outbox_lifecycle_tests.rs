// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};

use super::OutboxWorker;
use crate::store::AppState;
use crate::store::organisation::LifecycleChange;

/// An organisation of its own: shredding evicts it from every worker in the process, so it must
/// not be the fixture organisation other tests run under.
fn ephemeral_state() -> AppState {
    let mut state = crate::store::organisation_tests::tenant("Outbox Co", "acc_outbox");
    state.ephemeral_outbox = true;
    state
}

async fn loop_running_after_a_wake(worker: &Arc<OutboxWorker>) -> bool {
    for _ in 0..50 {
        worker.wake_notify.notify_one();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    worker.loop_started.load(Ordering::SeqCst)
}

#[tokio::test]
async fn delivery_started_while_suspended_runs_again_after_resume_and_a_cancelled_deletion() {
    let state = ephemeral_state();
    let org = state.org_id().clone();
    let directory = &state.organisation_directory;
    directory
        .change(&org, LifecycleChange::Suspend, "opr")
        .expect("suspend");
    state.start_outbox_delivery().await.expect("start");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    assert!(
        worker.loop_started.load(Ordering::SeqCst),
        "a server booted while suspended starts its delivery loop"
    );
    directory
        .change(&org, LifecycleChange::Resume, "opr")
        .expect("resume");
    assert!(loop_running_after_a_wake(&worker).await);

    let shred_after = Timestamp::now()
        .checked_add(SignedDuration::from_secs(3_600))
        .expect("time");
    directory
        .change(
            &org,
            LifecycleChange::RequestDeletion { shred_after },
            "opr",
        )
        .expect("delete");
    assert!(
        loop_running_after_a_wake(&worker).await,
        "deleting pauses delivery without stopping it"
    );
    directory
        .change(&org, LifecycleChange::CancelDeletion, "opr")
        .expect("cancel");
    assert!(loop_running_after_a_wake(&worker).await);
}

#[tokio::test]
async fn shredding_the_organisation_that_built_a_worker_stops_its_loop() {
    let state = ephemeral_state();
    let org = state.org_id().clone();
    state.start_outbox_delivery().await.expect("start");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    assert!(worker.loop_started.load(Ordering::SeqCst));
    OutboxWorker::shred_organisation_workers(&org)
        .await
        .expect("shred");
    assert!(worker.retired.load(Ordering::SeqCst));
    assert!(
        !loop_running_after_a_wake(&worker).await,
        "a retired worker's loop must stop"
    );
    let rebuilt = OutboxWorker::for_app_state(&state).expect("worker");
    assert!(
        !Arc::ptr_eq(&rebuilt, &worker),
        "the retired worker left the registry"
    );
}
