// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `If-Match` on the Operator Plane's REST listener reads, locks and moves write revisions in the
//! operator realm only, and the console's counters stay where the tenant store keeps them (`D-70`).

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::routing::post;
use axum::{Extension, Router, middleware};
use grdr_proto::common::CollectionKind;
use serde_json::Value;
use tower::ServiceExt as _;

use super::if_match_middleware;
use crate::aip::revision::scope_tag;
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, DEFAULT_TENANT, PrincipalKind};
use crate::store::write_revision::NAMESPACE;
use crate::store::{AppState, StorageBackend};

const COLLECTION: CollectionKind = CollectionKind::Containments;
const ETAG_PATH: &str = "/containments";

fn app() -> AppState {
    AppState::init(StorageBackend::Memory, false).unwrap()
}

fn caller(plane: AuthPlane) -> AuthContext {
    AuthContext {
        principal_id: "acc_caller".into(),
        tenant_id: DEFAULT_TENANT.into(),
        plane,
        kind: PrincipalKind::Person,
        roles: Vec::new(),
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::None,
    }
}

/// The listener's `If-Match` layer in front of a handler that always succeeds.
fn listener(state: &AppState, plane: AuthPlane) -> Router {
    Router::new()
        .route(ETAG_PATH, post(|| async { StatusCode::OK }))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            if_match_middleware,
        ))
        .layer(Extension(caller(plane)))
}

fn etag_naming(revision: u64) -> String {
    format!(
        "\"rev-{}\"",
        scope_tag(COLLECTION, DEFAULT_TENANT, revision)
    )
}

async fn post_with(app: &Router, if_match: &str) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::post(ETAG_PATH)
                .header(header::IF_MATCH, if_match)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn revision(state: &AppState, plane: AuthPlane) -> u64 {
    state
        .write_realm(plane)
        .revision(DEFAULT_TENANT, COLLECTION)
        .unwrap()
}

fn advance(state: &AppState, plane: AuthPlane, times: u64) {
    for _ in 0..times {
        state
            .write_realm(plane)
            .advance(DEFAULT_TENANT, COLLECTION)
            .unwrap();
    }
}

fn stored_rows(kv: &crate::store::kv::DurableKv) -> usize {
    kv.list::<u64>(NAMESPACE, "").unwrap().len()
}

#[tokio::test]
async fn an_operator_mutation_moves_only_the_operator_revision() {
    let state = app();
    let operator = listener(&state, AuthPlane::Operator);

    let (status, _) = post_with(&operator, "*").await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(revision(&state, AuthPlane::Operator), 1);
    assert_eq!(stored_rows(&state.operator_kv), 1);
    assert_eq!(revision(&state, AuthPlane::Console), 0);
    assert_eq!(stored_rows(&state.kv), 0);
}

#[tokio::test]
async fn a_console_mutation_leaves_the_operator_revision_alone() {
    let state = app();
    let console = listener(&state, AuthPlane::Console);

    let (status, _) = post_with(&console, "*").await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(revision(&state, AuthPlane::Console), 1);
    assert_eq!(revision(&state, AuthPlane::Operator), 0);
    assert_eq!(stored_rows(&state.operator_kv), 0);
}

#[tokio::test]
async fn operator_if_match_is_checked_against_the_operator_revision_only() {
    let state = app();
    advance(&state, AuthPlane::Console, 3);
    let operator = listener(&state, AuthPlane::Operator);

    let (stale, body) = post_with(&operator, &etag_naming(3)).await;
    assert_eq!(
        stale,
        StatusCode::CONFLICT,
        "the console's revision must not satisfy it"
    );
    assert_eq!(body["details"][0]["debug"]["reason"], "ETAG_MISMATCH");
    assert_eq!(
        revision(&state, AuthPlane::Operator),
        0,
        "a refusal writes nothing"
    );

    let (current, _) = post_with(&operator, &etag_naming(0)).await;
    assert_eq!(current, StatusCode::OK);
    assert_eq!(revision(&state, AuthPlane::Operator), 1);
    assert_eq!(revision(&state, AuthPlane::Console), 3);
}

#[tokio::test]
async fn operator_writes_succeed_while_the_tenant_store_refuses_them() {
    let state = app();
    state.kv.fail_writes_in(Some(NAMESPACE));
    let operator = listener(&state, AuthPlane::Operator);

    let (status, _) = post_with(&operator, "*").await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(revision(&state, AuthPlane::Operator), 1);
    assert_eq!(stored_rows(&state.kv), 0);
}
