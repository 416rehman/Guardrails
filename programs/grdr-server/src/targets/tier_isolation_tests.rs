// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::routing::post;
use grdr_schema::limits::{
    ScaleProfile, ServerLimits, ServerTierLimits, TierLimits, load_embedded_limits,
};
use tower::ServiceExt as _;

use super::TargetLayers;
use super::declaration::{ListenerRole, Tier};
use super::selection::{Selection, TargetChoice};
use super::tiers::{Refusal, TierRuntimes};

const EVALUATE: &str = "/grdr.api.verdict.v1alpha1.VerdictService/Evaluate";
const SLOW_QUERY: &str = "/grdr.api.activity.v1alpha1.SessionService/ListSessions";
const INGEST: &str = "/grdr.api.verdict.v1alpha1.VerdictService/IngestBatch";
const OVERVIEW: &str = "/grdr.api.overview.v1alpha1.OverviewService/GetOverview";

fn limits() -> ServerLimits {
    load_embedded_limits().expect("embedded limits").server
}

fn thread_name() -> String {
    std::thread::current().name().unwrap_or_default().to_owned()
}

/// A query that holds its worker thread for `hold`, the way a heavy scan does.
fn app(hold: Duration) -> Router {
    Router::new()
        .route(EVALUATE, post(|| async { thread_name() }))
        .route(INGEST, post(|| async { thread_name() }))
        .route(OVERVIEW, post(|| async { thread_name() }))
        .route(
            SLOW_QUERY,
            post(move || async move {
                std::thread::sleep(hold);
                thread_name()
            }),
        )
        .route("/panic", post(|| async { panic_handler() }))
}

fn panic_handler() -> &'static str {
    std::panic::panic_any("the handler failed on purpose")
}

fn all_selection() -> Arc<Selection> {
    Arc::new(Selection::resolve(&TargetChoice::All, &[]).expect("all resolves"))
}

fn request(path: &str) -> Request<Body> {
    Request::post(path).body(Body::empty()).expect("request")
}

async fn read(
    router: &Router,
    request: Request<Body>,
) -> (StatusCode, String, axum::http::HeaderMap) {
    let response = router.clone().oneshot(request).await.expect("response");
    let (parts, body) = response.into_parts();
    let bytes = axum::body::to_bytes(body, 1 << 16).await.expect("body");
    (
        parts.status,
        String::from_utf8_lossy(&bytes).into_owned(),
        parts.headers,
    )
}

fn percentile_99(mut samples: Vec<Duration>) -> Duration {
    samples.sort();
    let index = samples
        .len()
        .saturating_sub(1)
        .saturating_mul(99)
        .div_ceil(100);
    samples.get(index).copied().unwrap_or_default()
}

async fn evaluate_latencies(router: &Router, count: usize) -> Vec<Duration> {
    let mut samples = Vec::with_capacity(count);
    for _ in 0..count {
        let started = Instant::now();
        let (status, _, _) = read(router, request(EVALUATE)).await;
        assert_eq!(status, StatusCode::OK);
        samples.push(started.elapsed());
    }
    samples
}

fn saturate(router: &Router, profile: &ScaleProfile) -> Vec<tokio::task::JoinHandle<()>> {
    (0..profile.saturating_queries)
        .map(|_| {
            let router = router.clone();
            tokio::spawn(async move {
                let _ = read(&router, request(SLOW_QUERY)).await;
            })
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tier_isolation_each_handler_runs_on_its_targets_tier() {
    let limits = limits();
    let tiers = Arc::new(TierRuntimes::start(&limits.tiers).expect("tiers start"));
    let router = TargetLayers::new(all_selection(), Some(tiers))
        .wrap(app(Duration::ZERO), ListenerRole::Api);
    for (path, expected) in [
        (EVALUATE, "grdr-tier0"),
        (INGEST, "grdr-tier1"),
        (SLOW_QUERY, "grdr-tier2"),
        (OVERVIEW, "grdr-tier2"),
    ] {
        let (status, thread, _) = read(&router, request(path)).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert!(thread.starts_with(expected), "{path} ran on {thread}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tier_isolation_holds_tier_zero_latency_while_tier_two_is_saturated() {
    let limits = limits();
    let profile = limits.scale.smoke.clone();
    let hold = Duration::from_millis(profile.slow_query_ms);
    let budget = Duration::from_millis(u64::from(limits.tiers.tier0.p99_ms));
    let tiers = Arc::new(TierRuntimes::start(&limits.tiers).expect("tiers start"));
    let router = TargetLayers::new(all_selection(), Some(tiers)).wrap(app(hold), ListenerRole::Api);

    let saturating = saturate(&router, &profile);
    tokio::time::sleep(hold / 8).await;
    let samples = evaluate_latencies(&router, 200).await;
    let p99 = percentile_99(samples);
    for query in saturating {
        query.await.expect("slow query ends");
    }
    assert!(
        p99 <= budget,
        "tier 0 p99 {p99:?} exceeded the {budget:?} budget while tier 2 was saturated"
    );
}

#[test]
/// The test thread waits with `std::thread::sleep`: a saturated runtime cannot fire its timers.
fn tier_isolation_control_without_tiers_shows_the_stall_the_runtimes_prevent() {
    let limits = limits();
    let profile = limits.scale.smoke.clone();
    let hold = Duration::from_millis(profile.slow_query_ms);
    let budget = Duration::from_millis(u64::from(limits.tiers.tier0.p99_ms));
    let shared = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(limits.tiers.tier2.worker_threads)
        .enable_all()
        .build()
        .expect("runtime");
    let router = app(hold);
    let p99 = shared.block_on(async {
        let queries: Vec<_> = (0..profile.saturating_queries)
            .map(|_| tokio::spawn(read_discarding(router.clone(), SLOW_QUERY)))
            .collect();
        std::thread::sleep(hold / 8);
        let started = Instant::now();
        let evaluate = tokio::spawn(read_discarding(router.clone(), EVALUATE));
        evaluate.await.expect("evaluate ends");
        let waited = started.elapsed();
        for query in queries {
            query.await.expect("slow query ends");
        }
        waited
    });
    shared.shutdown_background();
    assert!(
        p99 > budget,
        "a shared runtime answered in {p99:?}, so the saturation does not prove isolation"
    );
}

async fn read_discarding(router: Router, path: &'static str) {
    let _ = read(&router, request(path)).await;
}

fn one_slot_tiers() -> ServerTierLimits {
    let base = limits().tiers;
    let small = |tier: &TierLimits| TierLimits {
        worker_threads: 1,
        max_blocking_threads: 1,
        max_in_flight: 1,
        memory_budget_bytes: 1_048_576,
        admission_wait_ms: 10,
        ..tier.clone()
    };
    ServerTierLimits {
        tier0: small(&base.tier0),
        tier1: small(&base.tier1),
        tier2: small(&base.tier2),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tier_isolation_refuses_with_a_retry_hint_when_a_tier_is_full() {
    let tiers = Arc::new(TierRuntimes::start(&one_slot_tiers()).expect("tiers start"));
    let router = TargetLayers::new(all_selection(), Some(tiers))
        .wrap(app(Duration::from_millis(300)), ListenerRole::Api);
    let first = {
        let router = router.clone();
        tokio::spawn(async move { read(&router, request(SLOW_QUERY)).await.0 })
    };
    tokio::time::sleep(Duration::from_millis(60)).await;
    let (status, body, headers) = read(&router, request(OVERVIEW)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.contains("GRDR-TIER-0001"), "{body}");
    assert_eq!(
        headers
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    assert_eq!(first.await.expect("first request"), StatusCode::OK);
    let (status, _, _) = read(&router, request(OVERVIEW)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the slot returns when the request ends"
    );
    let (status, _, _) = read(&router, request(EVALUATE)).await;
    assert_eq!(status, StatusCode::OK, "another tier's slot is not taken");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tier_isolation_refuses_a_body_larger_than_the_tier_budget() {
    let tiers = TierRuntimes::start(&one_slot_tiers()).expect("tiers start");
    let admitted = tiers.admit(Tier::Two, 2_097_152).await;
    assert_eq!(admitted.err(), Some(Refusal::ExceedsBudget(Tier::Two)));
    let held = tiers
        .admit(Tier::Two, 1_048_576)
        .await
        .expect("admits exact");
    assert_eq!(
        held.reserve_additional(1).err(),
        Some(Refusal::ExceedsBudget(Tier::Two))
    );
    drop(held);
    let chunked = tiers.admit(Tier::Two, 0).await.expect("chunked starts");
    assert!(chunked.reserve_additional(512_000).is_ok());
    assert_eq!(
        chunked.reserve_additional(600_000).err(),
        Some(Refusal::ExceedsBudget(Tier::Two))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tier_isolation_answers_a_failed_handler_and_keeps_serving() {
    let limits = limits();
    let tiers = Arc::new(TierRuntimes::start(&limits.tiers).expect("tiers start"));
    let selection = all_selection();
    let router =
        TargetLayers::new(selection, Some(tiers)).wrap(app(Duration::ZERO), ListenerRole::Api);
    let (status, body, _) = read(&router, request("/panic")).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(body.contains("GRDR-TIER-0002"), "{body}");
    assert_eq!(read(&router, request(OVERVIEW)).await.0, StatusCode::OK);
}
