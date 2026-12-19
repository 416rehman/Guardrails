// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use tower::ServiceExt as _;

use grdr_model::CodedError;
use grdr_proto::api::operator::GetDeploymentHealthResponse;
use grdr_proto::api::overview::GetHealthResponse;
use grdr_schema::limits::load_embedded_limits;

use crate::auth::ServerSecurityConfig;
use crate::connect_error::{ApiError, WireEncoding, encode_connect_error};
use crate::routes;
use crate::store::{AppState, CODE_INGEST_BACKPRESSURE, StorageBackend};

const HEALTH_PATH: &str = "/grdr.api.overview.v1alpha1.OverviewService/GetHealth?encoding=json";
const DEPLOYMENT_HEALTH_PATH: &str =
    "/grdr.operator.v1alpha1.OperatorService/GetDeploymentHealth?encoding=json";

const OP_TOK: &str = "lake-health-operator-tok";
const CONSOLE_TOK: &str = "lake-health-console-tok";

fn security() -> ServerSecurityConfig {
    ServerSecurityConfig {
        api_token: Some(CONSOLE_TOK.into()),
        operator_token: Some(OP_TOK.into()),
        ..Default::default()
    }
}

async fn get(app: &Router, path: &str, bearer: Option<&str>) -> (StatusCode, Vec<u8>) {
    let mut req = Request::get(path);
    if let Some(tok) = bearer {
        req = req.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, body.to_vec())
}

async fn health(app: &Router, bearer: Option<&str>) -> GetHealthResponse {
    let (st, body) = get(app, HEALTH_PATH, bearer).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!String::from_utf8_lossy(&body).contains("org-embedded"));
    serde_json::from_slice(&body).unwrap()
}

async fn deployment_health(app: &Router, bearer: Option<&str>) -> GetHealthResponse {
    let (st, body) = get(app, DEPLOYMENT_HEALTH_PATH, bearer).await;
    assert_eq!(st, StatusCode::OK);
    let wrapped: GetDeploymentHealthResponse = serde_json::from_slice(&body).unwrap();
    wrapped
        .health
        .expect("the deployment health carries health")
}

#[tokio::test]
async fn the_operator_sees_lake_progress_and_the_public_probe_never_does() {
    let dir = std::env::temp_dir().join(format!(
        "grdr-lake-health-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    let console = routes::build_console_router_with_security(state.clone(), None, security());
    let operator = routes::build_operator_router_with_security(state.clone(), None, security());

    assert!(health(&console, None).await.lake.is_none());
    assert!(health(&console, Some(CONSOLE_TOK)).await.lake.is_none());
    assert!(health(&console, Some(OP_TOK)).await.lake.is_none());

    let (st, _) = get(&operator, DEPLOYMENT_HEALTH_PATH, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = get(&operator, DEPLOYMENT_HEALTH_PATH, Some(CONSOLE_TOK)).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let lake = deployment_health(&operator, Some(OP_TOK))
        .await
        .lake
        .expect("the operator sees lake progress of a disk-backed server");
    assert!(lake.memtable_budget_bytes > 0);
    assert_eq!(lake.organisations_compacted, 0);
    assert!(lake.last_error_code.is_none());

    let (st, _) = get(&operator, "/metrics", None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = get(&operator, "/metrics", Some(CONSOLE_TOK)).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = get(&console, "/metrics", Some(CONSOLE_TOK)).await;
    assert_ne!(st, StatusCode::OK);

    let (st, body) = get(&operator, "/metrics", Some(OP_TOK)).await;
    assert_eq!(st, StatusCode::OK);
    let text = String::from_utf8(body).unwrap();
    assert!(text.contains("grdr_server_lake_memtable_budget_bytes "));
    assert!(text.contains("grdr_server_store_pending_messages 0\n"));
    assert!(!text.contains("org-embedded"));

    drop(state);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn memory_backend_health_has_no_lake_section() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let operator = routes::build_operator_router_with_security(state, None, security());
    assert!(
        deployment_health(&operator, Some(OP_TOK))
            .await
            .lake
            .is_none()
    );
}

#[test]
fn ingest_backpressure_tells_the_sender_when_to_retry() {
    let err = ApiError::from_coded(CodedError::new(
        CODE_INGEST_BACKPRESSURE,
        "The trace store is behind ingest.",
        "Retry the batch later.",
    ));
    let resp = encode_connect_error(WireEncoding::Json, "req-backpressure", &err);
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let expected = load_embedded_limits()
        .unwrap()
        .server
        .lake
        .ingest_retry_after_s
        .to_string();
    assert_eq!(
        resp.headers().get(header::RETRY_AFTER).unwrap(),
        expected.as_str()
    );
}
