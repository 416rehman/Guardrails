// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The metrics listener and the request layer, end to end through real routers.

use std::collections::BTreeSet;
use std::path::PathBuf;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::routing::{get, post};
use tower::ServiceExt;

use super::render::prometheus_text;
use super::*;
use crate::auth::ServerSecurityConfig;
use crate::store::{AppState, BackendTrust, SeedMode, StorageBackend};

const INGEST: &str = "/grdr.api.verdict.v1alpha1.VerdictService/IngestBatch";
const QUERY: &str = "/grdr.api.activity.v1alpha1.SessionService/ListSessions";
const HTML: &str = "<!doctype html><title>console</title>";

fn state() -> AppState {
    AppState::init_with_boot_trust(
        grdr_ports::ProfileKind::Embedded,
        StorageBackend::Memory,
        SeedMode::Empty,
        BackendTrust::default(),
    )
    .unwrap()
}

fn leaked_registry() -> &'static Registry {
    Box::leak(Box::new(Registry::new(&test_limits()).unwrap()))
}

async fn send(router: &Router, method: &str, path: &str) -> (StatusCode, String, Option<String>) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .body(Body::empty())
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        String::from_utf8_lossy(&bytes).into_owned(),
        content_type,
    )
}

fn series(text: &str, name: &str, labels: &[&str]) -> Option<u64> {
    text.lines()
        .filter(|line| line.starts_with(name) && labels.iter().all(|l| line.contains(l)))
        .find_map(|line| line.rsplit(' ').next()?.parse().ok())
}

fn label_names(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once('{')?.1.split_once('}'))
        .flat_map(|(labels, _)| labels.split(','))
        .filter_map(|pair| pair.split_once('=').map(|(name, _)| name.to_owned()))
        .collect()
}

fn class_router(registry: &'static Registry) -> Router {
    let routes = Router::new()
        .route(INGEST, post(|| async { "ok" }))
        .route(QUERY, post(|| async { StatusCode::UNAUTHORIZED }))
        .route(
            "/grdr.api.verdict.v1alpha1.VerdictService/Fails",
            post(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
        );
    instrument(routes, Plane::Console, registry)
}

#[tokio::test]
async fn requests_are_counted_by_the_class_of_the_route_that_served_them() {
    let registry = leaked_registry();
    let router = class_router(registry);
    send(&router, "POST", INGEST).await;
    send(&router, "POST", INGEST).await;
    send(&router, "POST", QUERY).await;
    send(
        &router,
        "POST",
        "/grdr.api.verdict.v1alpha1.VerdictService/Fails",
    )
    .await;
    send(&router, "GET", "/nobody/serves/this/org_acme").await;
    let text = prometheus_text(&registry.snapshot());

    let counted = |class: &str, outcome: &str| {
        series(
            &text,
            "grdr_server_requests_total",
            &[
                "plane=\"console\"",
                &format!("class=\"{class}\""),
                &format!("outcome=\"{outcome}\""),
            ],
        )
    };
    assert_eq!(counted("ingest", "ok"), Some(2));
    assert_eq!(counted("query", "unauthenticated"), Some(1));
    assert_eq!(counted("decide", "server_error"), Some(1));
    assert_eq!(counted("other", "client_error"), Some(1));
    assert_eq!(
        series(
            &text,
            "grdr_server_auth_denials_total",
            &["plane=\"console\"", "reason=\"unauthenticated\""]
        ),
        Some(1)
    );
    assert_eq!(
        series(
            &text,
            "grdr_server_request_duration_seconds_count",
            &["class=\"ingest\""]
        ),
        Some(2)
    );
}

#[tokio::test]
async fn request_text_never_becomes_a_label() {
    let registry = leaked_registry();
    let router = class_router(registry);
    for path in [
        "/org_acme/secret-project/payroll",
        "/grdr.api.verdict.v1alpha1.VerdictService/IngestBatch?org=org_acme",
        "/%00%0a\"{}",
    ] {
        send(&router, "GET", path).await;
    }
    let text = prometheus_text(&registry.snapshot());
    for leaked in ["acme", "secret", "payroll", "%00", "org="] {
        assert!(!text.contains(leaked), "{leaked} leaked into the metrics");
    }
    let allowed: BTreeSet<String> = ["plane", "class", "outcome", "reason", "path", "le"]
        .map(str::to_owned)
        .into();
    assert!(
        label_names(&text).is_subset(&allowed),
        "{:?}",
        label_names(&text)
    );
}

#[tokio::test]
async fn the_scrape_serves_live_series_for_auth_ingest_detect_query_and_storage() {
    let registry = init_for_tests();
    let router = instrument(
        Router::new()
            .route(INGEST, post(|| async { "ok" }))
            .route(QUERY, get(|| async { StatusCode::FORBIDDEN })),
        Plane::Operator,
        registry,
    );
    send(&router, "POST", INGEST).await;
    send(&router, "GET", QUERY).await;
    record_detect(3, 1);

    let scrape = scrape::metrics_router(state());
    let (status, body, content_type) = send(&scrape, "GET", "/metrics").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        content_type.as_deref(),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    assert!(
        series(
            &body,
            "grdr_server_requests_total",
            &["plane=\"operator\"", "class=\"ingest\"", "outcome=\"ok\""]
        ) >= Some(1)
    );
    assert!(
        series(
            &body,
            "grdr_server_requests_total",
            &[
                "plane=\"operator\"",
                "class=\"query\"",
                "outcome=\"forbidden\""
            ]
        ) >= Some(1)
    );
    assert!(
        series(
            &body,
            "grdr_server_auth_denials_total",
            &["plane=\"operator\"", "reason=\"forbidden\""]
        ) >= Some(1)
    );
    assert!(series(&body, "grdr_server_detect_events_total", &[]) >= Some(3));
    assert!(series(&body, "grdr_server_detect_findings_total", &[]) >= Some(1));
    assert!(series(&body, "grdr_server_detect_last_run_timestamp_seconds", &[]) > Some(0));
    assert_eq!(series(&body, "grdr_server_storage_up", &[]), Some(1));
    assert!(body.contains("# TYPE grdr_server_request_duration_seconds histogram"));
    assert!(body.contains("grdr_server_watchdog_alarm{path=\"detect\"} 0"));
}

#[tokio::test]
async fn the_metrics_listener_serves_nothing_but_the_scrape() {
    init_for_tests();
    let scrape = scrape::metrics_router(state());
    for (method, path, expected) in [
        ("GET", "/livez", StatusCode::NOT_FOUND),
        ("GET", "/readyz", StatusCode::NOT_FOUND),
        ("GET", "/", StatusCode::NOT_FOUND),
        (
            "GET",
            "/grdr.api.overview.v1alpha1.OverviewService/GetHealth",
            StatusCode::NOT_FOUND,
        ),
        ("POST", "/metrics", StatusCode::METHOD_NOT_ALLOWED),
    ] {
        let (status, body, _) = send(&scrape, method, path).await;
        assert_eq!(status, expected, "{method} {path}");
        assert!(
            !body.contains("<html") && !body.contains("<!doctype"),
            "{path}"
        );
    }
}

fn web_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("grdr-metrics-web-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("index.html"), HTML).unwrap();
    dir
}

fn security() -> ServerSecurityConfig {
    ServerSecurityConfig {
        api_token: Some("console-token".into()),
        operator_token: Some("operator-token".into()),
        enroll_token: Some("enroll-token".into()),
        ..Default::default()
    }
}

#[tokio::test]
async fn the_console_and_operator_origins_never_serve_metrics_or_fall_back_to_the_page() {
    let state = state();
    let dir = web_dir();
    let console = crate::routes::build_console_router_with_security(
        state.clone(),
        Some(dir.clone()),
        security(),
    );
    let operator = crate::routes::build_operator_router_with_security(state, Some(dir), security());
    for (name, router) in [("console", &console), ("operator", &operator)] {
        for path in ["/metrics", "/metrics/", "/livez", "/readyz"] {
            let (status, body, _) = send(router, "GET", path).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{name} {path}");
            assert!(!body.contains("<title>"), "{name} {path} served the page");
        }
        let (status, body, _) = send(router, "GET", "/some/client/side/route").await;
        assert_eq!(
            status,
            StatusCode::OK,
            "{name} keeps its client-side routes"
        );
        assert_eq!(body, HTML);
    }
}

#[tokio::test]
async fn the_real_console_router_counts_what_it_serves() {
    let registry = init_for_tests();
    let router = instrument(
        crate::routes::build_console_router_with_security(state(), None, security()),
        Plane::Console,
        registry,
    );
    let before = scrape_value(registry, "class=\"query\"", "outcome=\"unauthenticated\"");
    send(
        &router,
        "POST",
        "/grdr.api.overview.v1alpha1.OverviewService/GetOverview",
    )
    .await;
    let after = scrape_value(registry, "class=\"query\"", "outcome=\"unauthenticated\"");
    assert!(after > before, "{before:?} -> {after:?}");
}

fn scrape_value(registry: &Registry, class: &str, outcome: &str) -> Option<u64> {
    series(
        &prometheus_text(&registry.snapshot()),
        "grdr_server_requests_total",
        &["plane=\"console\"", class, outcome],
    )
}
