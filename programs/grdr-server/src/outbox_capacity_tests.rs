// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::http::StatusCode;
use axum::routing::post;
use grdr_integrations::outbox::{ExportEnvelope, ExportStream, OutboxLimits};
use grdr_ports::{JobEnqueueOutcome, JobEnqueueRequest, OrgId, SingleCtx};
use tokio::net::TcpListener;

use super::dispatch::{
    OutboxDestinationSpec, OutboxDispatchPayload, OutboxDrainSummary, StoredJobEnvelope,
    StoredOutboxJob, ensure_dest_queue,
};
use super::sink_spec::SinkSpec;
use super::tuning::tuning;
use super::{OUTBOX_JOB_KIND, OutboxWorker};
use crate::store::{AppState, StorageBackend};

fn scratch_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "grdr-outbox-capacity-{tag}-{}",
        uuid::Uuid::now_v7().simple()
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn webhook(url: String, paused: bool) -> OutboxDestinationSpec {
    OutboxDestinationSpec {
        destination_id: "hook".to_owned(),
        endpoint_url: url,
        host_constraints: Vec::new(),
        sink_kind: SinkSpec::webhook_ed25519(),
        paused,
        feed: Default::default(),
    }
}

fn empty_batch() -> OutboxDispatchPayload {
    OutboxDispatchPayload::ExportEnvelopes {
        envelopes: Vec::new(),
    }
}

fn filler_envelope(org: &OrgId, n: u32, now: jiff::Timestamp) -> ExportEnvelope {
    ExportEnvelope {
        grdr_export: "1".to_owned(),
        stream: ExportStream::Health,
        record_id: format!("filler-{n}"),
        revision: 1,
        dedup_key: format!("filler-{n}"),
        emitted_at: now,
        organisation: org.as_str().to_owned(),
        replay: false,
        record: serde_json::json!({}),
    }
}

fn counting_server_url(hits: &Arc<AtomicUsize>) -> impl std::future::Future<Output = String> {
    let counter = Arc::clone(hits);
    async move {
        let app = Router::new().route(
            "/hook",
            post(move || {
                let counter = Arc::clone(&counter);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}/hook")
    }
}

fn fill_queue(worker: &OutboxWorker, org: &OrgId) {
    let now = jiff::Timestamp::now();
    let mut engine = worker.lock_engine().expect("engine");
    let org_state = engine.orgs.entry(org.clone()).or_default();
    let queue = ensure_dest_queue(&mut org_state.queues, "hook").expect("queue");
    let room = tuning().expect("tuning").outbox.queue_max_items;
    for n in 0..room {
        queue
            .enqueue(filler_envelope(org, n, now))
            .expect("fill the queue");
    }
}

fn journal_only_job(worker: &OutboxWorker, org: &OrgId, dedup_key: &str, route: String) -> String {
    let envelope = StoredJobEnvelope {
        destination_id: "hook".to_owned(),
        dedup_key: dedup_key.to_owned(),
        settled_claims: 0,
        route_fingerprint: route,
        dispatch: empty_batch(),
        attempt_count: 0,
        ack: None,
    };
    let request = JobEnqueueRequest {
        kind: format!("{OUTBOX_JOB_KIND}.hook"),
        idempotency_key: format!("hook:{dedup_key}"),
        payload_json: serde_json::to_string(&envelope).expect("encode"),
        not_before_ms: jiff::Timestamp::now().as_millisecond(),
    };
    match worker
        .journal
        .enqueue(&SingleCtx::new(org.clone()), &request)
        .expect("journal enqueue")
    {
        JobEnqueueOutcome::Enqueued(rec) | JobEnqueueOutcome::AlreadyExists(rec) => rec.id,
    }
}

#[tokio::test]
async fn a_full_destination_queue_refuses_new_work_and_never_stops_other_organisations() {
    let hits = Arc::new(AtomicUsize::new(0));
    let url = counting_server_url(&hits).await;
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    let full = state.org_id().clone();
    let second = crate::store::organisation::Organisation::new(
        "Healthy Co",
        crate::store::organisation::OwnerOfRecord::Customer,
        "operator-admin".to_owned(),
    )
    .expect("organisation");
    state
        .organisation_directory
        .insert_test_organisation(&second)
        .expect("second organisation");
    let healthy = second.id.clone();
    for org in [&full, &healthy] {
        worker
            .register_local_destination(org, webhook(url.clone(), false))
            .expect("register");
    }
    let route = webhook(url, false).route_fingerprint();
    journal_only_job(&worker, &full, "stranded-1", route);
    fill_queue(&worker, &full);

    assert!(
        worker
            .enqueue_dispatch("hook", "blocked-1", full.as_str(), empty_batch())
            .is_err(),
        "a full destination refuses work before anything is committed"
    );
    worker
        .enqueue_dispatch("hook", "alert-1", healthy.as_str(), empty_batch())
        .expect("healthy org enqueue");

    let summary = worker.drain_once().await.expect("drain must not abort");
    assert_eq!(summary.delivered, 1, "{summary:?}");
    assert_eq!(
        summary.deferred, 1,
        "a surplus job waits, it does not fail: {summary:?}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(
        worker
            .snapshot_destination(&full, "hook")
            .last_error
            .is_some_and(|e| e.contains("queue is full"))
    );
}

#[tokio::test]
async fn an_item_that_keeps_failing_locally_is_dead_lettered_after_the_policy_maximum() {
    let hits = Arc::new(AtomicUsize::new(0));
    let url = counting_server_url(&hits).await;
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    let org = OrgId::new("org_local_fail").expect("org");
    worker
        .register_local_destination(&org, webhook(url.clone(), false))
        .expect("register");
    let job_id = journal_only_job(
        &worker,
        &org,
        "stuck-1",
        webhook(url, false).route_fingerprint(),
    );
    let ctx = SingleCtx::new(org.clone());
    let claimed = worker
        .journal
        .claim(
            &ctx,
            &[format!("{OUTBOX_JOB_KIND}.hook").as_str()],
            "test-owner",
            jiff::Timestamp::now().as_millisecond(),
            30_000,
        )
        .expect("claim")
        .expect("job");
    assert_eq!(claimed.id, job_id);

    let max = tuning().expect("tuning").retry.max_attempts;
    let now = jiff::Timestamp::now();
    let mut summary = OutboxDrainSummary::default();
    let mut early = claimed.clone();
    early.attempts = max.saturating_sub(1);
    worker.handle_local_failure(
        &ctx,
        &org,
        "hook",
        &early,
        "TEST-LOCAL-CODE",
        now,
        &mut summary,
    );
    assert_eq!(
        summary.dead_lettered, 0,
        "below the maximum the item is retried"
    );

    let mut last = claimed;
    last.attempts = max;
    worker.handle_local_failure(
        &ctx,
        &org,
        "hook",
        &last,
        "TEST-LOCAL-CODE",
        now,
        &mut summary,
    );
    assert_eq!(summary.dead_lettered, 1);
    assert_eq!(worker.list_dead_letters(&org).len(), 1);
}

#[tokio::test]
async fn a_local_failure_releases_the_half_open_probe() {
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    let org = OrgId::new("org_probe_release").expect("org");
    worker
        .register_local_destination(&org, webhook("http://127.0.0.1:9/hook".to_owned(), false))
        .expect("register");
    let route = webhook("http://127.0.0.1:9/hook".to_owned(), false).route_fingerprint();
    let job_id = journal_only_job(&worker, &org, "probe-a", route.clone());
    let ctx = SingleCtx::new(org.clone());
    let claimed = worker
        .journal
        .claim(
            &ctx,
            &[format!("{OUTBOX_JOB_KIND}.hook").as_str()],
            "test-owner",
            jiff::Timestamp::now().as_millisecond(),
            30_000,
        )
        .expect("claim")
        .expect("job");
    let stored = |id: &str, key: &str| StoredOutboxJob {
        item_id: id.to_owned(),
        destination_id: "hook".to_owned(),
        dedup_key: key.to_owned(),
        route_fingerprint: route.clone(),
        organisation_id: org.as_str().to_owned(),
        dispatch: empty_batch(),
        attempts: 1,
    };
    let (probe_job, other_job) = (stored(&job_id, "probe-a"), stored("job-b", "probe-b"));
    let t0 = jiff::Timestamp::now();
    let threshold = tuning().expect("tuning").outbox.breaker_failure_threshold;
    let mut summary = OutboxDrainSummary::default();
    {
        let mut engine = worker.lock_engine().expect("engine");
        assert_eq!(
            engine
                .poll_or_defer(&org, "hook", &probe_job, t0)
                .expect("poll"),
            None
        );
        for _ in 0..threshold {
            engine
                .record_retry(
                    &org,
                    &probe_job,
                    "hook",
                    "down".to_owned(),
                    t0,
                    &mut summary,
                )
                .expect("failure");
        }
        let later = jiff::Timestamp::from_second(t0.as_second().saturating_add(3_600)).expect("ts");
        assert_eq!(
            engine
                .poll_or_defer(&org, "hook", &probe_job, later)
                .expect("probe"),
            None
        );
        assert!(
            engine
                .poll_or_defer(&org, "hook", &other_job, later)
                .expect("busy")
                .is_some()
        );
    }

    worker.handle_local_failure(
        &ctx,
        &org,
        "hook",
        &claimed,
        "TEST-LOCAL-CODE",
        t0,
        &mut summary,
    );

    let later = jiff::Timestamp::from_second(t0.as_second().saturating_add(3_600)).expect("ts");
    let mut engine = worker.lock_engine().expect("engine");
    assert_eq!(
        engine
            .poll_or_defer(&org, "hook", &other_job, later)
            .expect("next probe"),
        None,
        "the probe was released, so the next item may probe"
    );
}

#[test]
fn loading_a_backlog_larger_than_the_queue_keeps_the_surplus_in_the_journal() {
    use super::bootstrap::open_journal_and_store;
    use super::engine::OutboxEngineState;

    let dir = scratch_dir("backlog");
    let backend = StorageBackend::Disk(dir);
    let (journal, store) = open_journal_and_store(&backend).expect("open");
    let org = OrgId::new("org_backlog").expect("org");
    let ctx = SingleCtx::new(org.clone());
    for n in 0..3 {
        let envelope = StoredJobEnvelope {
            destination_id: "hook".to_owned(),
            dedup_key: format!("backlog-{n}"),
            settled_claims: 0,
            route_fingerprint: String::new(),
            dispatch: empty_batch(),
            attempt_count: 0,
            ack: None,
        };
        journal
            .enqueue(
                &ctx,
                &JobEnqueueRequest {
                    kind: format!("{OUTBOX_JOB_KIND}.hook"),
                    idempotency_key: format!("hook:backlog-{n}"),
                    payload_json: serde_json::to_string(&envelope).expect("encode"),
                    not_before_ms: 0,
                },
            )
            .expect("journal enqueue");
    }
    let limits = OutboxLimits {
        max_items: 2,
        max_cursors: 2,
        dedup_ttl_ms: 60_000,
    };
    let engine = OutboxEngineState::load_with_limits(&store, 0, jiff::Timestamp::now(), limits)
        .expect("a large backlog must not stop startup");
    let pending = engine.orgs.get(&org).map_or(0, |o| o.pending_jobs.len());
    assert_eq!(pending, 2);
}

#[tokio::test]
async fn a_failed_dead_letter_write_neither_loses_the_item_nor_leaks_its_slot() {
    use std::collections::BTreeMap;

    let reject = Router::new().route("/hook", post(|| async { (StatusCode::BAD_REQUEST, "no") }));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, reject).await;
    });
    let spec = webhook(format!("http://{addr}/hook"), false);

    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    let org = OrgId::new("org_store_failure").expect("org");
    worker
        .register_local_destination(&org, spec.clone())
        .expect("register");
    worker
        .enqueue_dispatch("hook", "evidence-1", org.as_str(), empty_batch())
        .expect("enqueue");
    let ctx = SingleCtx::new(org.clone());
    let claimed = worker
        .journal
        .claim(
            &ctx,
            &[format!("{OUTBOX_JOB_KIND}.hook").as_str()],
            "test-owner",
            jiff::Timestamp::now().as_millisecond(),
            30_000,
        )
        .expect("claim")
        .expect("job");
    let now = jiff::Timestamp::now();
    let secrets = BTreeMap::new();
    let mut summary = OutboxDrainSummary::default();

    worker
        .store
        .fail_dead_letter_writes
        .store(true, Ordering::SeqCst);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    assert!(
        worker
            .process_claimed(
                &ctx,
                &org,
                &spec,
                &secrets,
                &claimed,
                now,
                deadline,
                &mut summary
            )
            .await
            .is_err()
    );
    let in_journal = worker
        .journal
        .get_job(&grdr_ports::TenantCtx::Single(ctx.clone()), &claimed.id)
        .expect("get job")
        .expect("job still exists");
    assert!(
        matches!(in_journal.state, grdr_ports::JobState::Running { .. }),
        "the journal must not commit a terminal state before the dead letter is stored"
    );
    assert!(worker.list_dead_letters(&org).is_empty());
    assert_eq!(worker.snapshot_destination(&org, "hook").queued_count, 1);

    worker
        .store
        .fail_dead_letter_writes
        .store(false, Ordering::SeqCst);
    worker
        .process_claimed(
            &ctx,
            &org,
            &spec,
            &secrets,
            &claimed,
            now,
            deadline,
            &mut summary,
        )
        .await
        .expect("retry once the store works");
    assert_eq!(summary.dead_lettered, 1);
    assert_eq!(worker.list_dead_letters(&org).len(), 1);
    assert_eq!(worker.snapshot_destination(&org, "hook").queued_count, 0);
}
