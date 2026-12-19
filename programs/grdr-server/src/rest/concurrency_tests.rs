// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use super::tests::server_app;

async fn call(
    app: &axum::Router,
    method: Method,
    uri: &str,
    extra: &[(&str, &str)],
    body: Value,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let raw_body = body.to_string();
    let src = crate::confirm::test_support::pair_headers(&[
        ("authorization", "Bearer rest-tok"),
        ("content-type", "application/json"),
    ]);
    let confirm = crate::confirm::test_support::preview_confirm_headers(
        app,
        method.clone(),
        uri,
        &src,
        raw_body.as_bytes(),
    )
    .await;
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, "Bearer rest-tok")
        .header(header::CONTENT_TYPE, "application/json");
    for (k, v) in confirm {
        builder = builder.header(k, v);
    }
    for (name, value) in extra {
        builder = builder.header(*name, *value);
    }
    let resp = app
        .clone()
        .oneshot(builder.body(Body::from(raw_body)).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let raw = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        headers,
        serde_json::from_slice(&raw).unwrap_or_else(|_| json!({})),
    )
}

#[tokio::test]
async fn every_mutating_method_needs_an_idempotency_key() {
    let app = server_app();
    for (method, uri) in [
        (Method::POST, "/v1/containments"),
        (Method::PATCH, "/v1/findings/f-1"),
        (Method::DELETE, "/v1/rules/r-1"),
        (Method::DELETE, "/v1/deployment-keys/k-1"),
        (Method::POST, "/v1/rules"),
    ] {
        let (status, _, body) = call(&app, method.clone(), uri, &[], json!({})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{method} {uri}");
        assert_eq!(body["reason"], "IDEMPOTENCY_KEY_MISSING", "{method} {uri}");
    }
}

#[tokio::test]
async fn if_match_is_honoured_on_collection_backed_resources() {
    let app = server_app();
    let (status, headers, _) = call(&app, Method::GET, "/v1/containments", &[], json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let current = headers
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let (stale, _, body) = call(
        &app,
        Method::POST,
        "/v1/containments",
        &[("idempotency-key", "ks-stale"), ("if-match", "\"stale\"")],
        json!({ "action": "ENGAGE" }),
    )
    .await;
    assert_eq!(stale, StatusCode::CONFLICT);
    assert_eq!(body["details"][0]["debug"]["reason"], "ETAG_MISMATCH");

    let (matching, _, _) = call(
        &app,
        Method::POST,
        "/v1/containments",
        &[("idempotency-key", "ks-current"), ("if-match", &current)],
        json!({ "action": "ENGAGE" }),
    )
    .await;
    assert_ne!(matching, StatusCode::PRECONDITION_FAILED);

    let (rule_stale, _, rule_body) = call(
        &app,
        Method::DELETE,
        "/v1/rules/r-1",
        &[("idempotency-key", "rule-stale"), ("if-match", "\"0\"")],
        json!({}),
    )
    .await;
    assert_eq!(rule_stale, StatusCode::CONFLICT);
    assert_eq!(rule_body["details"][0]["debug"]["reason"], "ETAG_MISMATCH");
}

#[tokio::test]
async fn findings_approvals_and_keys_return_an_etag_and_refuse_a_stale_if_match() {
    let app = server_app();
    for list in ["/v1/findings", "/v1/approvals", "/v1/deployment-keys"] {
        let (status, headers, _) = call(&app, Method::GET, list, &[], json!({})).await;
        assert_eq!(status, StatusCode::OK, "{list}");
        assert!(headers.contains_key(header::ETAG), "{list} carries an ETag");
    }

    for (method, uri, key) in [
        (Method::PATCH, "/v1/findings/f-1", "find-stale"),
        (Method::POST, "/v1/approvals/a-1:decide", "appr-stale"),
        (Method::DELETE, "/v1/deployment-keys/k-1", "key-stale"),
    ] {
        let (stale, _, body) = call(
            &app,
            method.clone(),
            uri,
            &[("idempotency-key", key), ("if-match", "\"stale\"")],
            json!({}),
        )
        .await;
        assert_eq!(stale, StatusCode::CONFLICT, "{method} {uri}");
        assert_eq!(
            body["details"][0]["debug"]["reason"], "ETAG_MISMATCH",
            "{method} {uri}"
        );
    }
}

#[tokio::test]
async fn a_current_etag_lets_a_key_revocation_through_to_the_handler() {
    let app = server_app();
    let (_, headers, _) = call(&app, Method::GET, "/v1/deployment-keys", &[], json!({})).await;
    let current = headers
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let (status, _, body) = call(
        &app,
        Method::DELETE,
        "/v1/deployment-keys/k-missing",
        &[("idempotency-key", "key-current"), ("if-match", &current)],
        json!({}),
    )
    .await;
    assert_ne!(status, StatusCode::CONFLICT, "{body}");
}

#[tokio::test]
async fn a_webhook_endpoint_updates_in_place_under_if_match_and_keeps_its_algorithm() {
    let app = server_app();
    let (status, headers, created) = call(
        &app,
        Method::POST,
        "/v1/webhook-endpoints",
        &[("idempotency-key", "wh-up-create")],
        json!({ "url": "https://hooks.example.com/a", "topics": ["finding.opened"], "signingAlgorithm": "hmac_sha256" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let id = created["endpoint"]["id"].as_str().unwrap().to_owned();
    let etag = headers
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let uri = format!("/v1/webhook-endpoints/{id}");

    let (stale, _, body) = call(
        &app,
        Method::PATCH,
        &uri,
        &[("idempotency-key", "wh-up-stale"), ("if-match", "\"0\"")],
        json!({ "url": "https://hooks.example.com/b" }),
    )
    .await;
    assert_eq!(stale, StatusCode::CONFLICT);
    assert_eq!(body["details"][0]["debug"]["reason"], "ETAG_MISMATCH");

    let (changed_alg, _, body) = call(
        &app,
        Method::PATCH,
        &uri,
        &[("idempotency-key", "wh-up-alg"), ("if-match", &etag)],
        json!({ "signingAlgorithm": "ed25519" }),
    )
    .await;
    assert_eq!(changed_alg, StatusCode::BAD_REQUEST);
    assert_eq!(
        body["details"][0]["debug"]["reason"],
        "WEBHOOK_ALGORITHM_IMMUTABLE"
    );

    let (ok, new_headers, updated) = call(
        &app,
        Method::PATCH,
        &uri,
        &[("idempotency-key", "wh-up-ok"), ("if-match", &etag)],
        json!({ "url": "https://hooks.example.com/b", "topics": ["approval.requested"], "signingAlgorithm": "hmac_sha256" }),
    )
    .await;
    assert_eq!(ok, StatusCode::OK, "{updated}");
    assert_eq!(updated["endpoint"]["url"], "https://hooks.example.com/b");
    assert_eq!(updated["endpoint"]["topics"], json!(["approval.requested"]));
    assert_ne!(
        new_headers.get(header::ETAG).unwrap().to_str().unwrap(),
        etag
    );
}

#[tokio::test]
async fn two_patches_with_the_same_etag_let_exactly_one_win() {
    let app = server_app();
    let (_, headers, created) = call(
        &app,
        Method::POST,
        "/v1/webhook-endpoints",
        &[("idempotency-key", "wh-race-create")],
        json!({ "url": "https://hooks.example.com/a", "signingAlgorithm": "hmac_sha256" }),
    )
    .await;
    let id = created["endpoint"]["id"].as_str().unwrap().to_owned();
    let etag = headers
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let uri = format!("/v1/webhook-endpoints/{id}");

    let patch = |label: &'static str, url: &'static str| {
        let app = app.clone();
        let uri = uri.clone();
        let etag = etag.clone();
        async move {
            call(
                &app,
                Method::PATCH,
                &uri,
                &[("idempotency-key", label), ("if-match", &etag)],
                json!({ "url": url }),
            )
            .await
        }
    };
    let (first, second) = tokio::join!(
        patch("wh-race-a", "https://hooks.example.com/one"),
        patch("wh-race-b", "https://hooks.example.com/two")
    );
    let statuses = [first.0, second.0];
    assert_eq!(
        statuses.iter().filter(|s| **s == StatusCode::OK).count(),
        1,
        "{statuses:?}"
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|s| **s == StatusCode::CONFLICT)
            .count(),
        1,
        "{statuses:?}"
    );
}
