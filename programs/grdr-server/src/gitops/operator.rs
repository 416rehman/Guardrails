// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! GitOps binding administration. The binding guards server-wide policy, so these routes are
//! served on the operator plane only.

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::auth::{AuthContext, AuthLayerState};
use crate::routes::rest::authz::{ActorRule, AssuranceRule, PlaneRule, RestPolicy, authorize_rest};
use crate::routes::rest::etag::{expected_version, with_etag};
use crate::routes::rest::json_scan::JsonBounds;
use crate::store::AppState;

use super::types::{
    AttestRequest, BindingChangeRequest, EditAnywayRequest, GitopsOperation,
    ReconcileBundleRequest, UpsertGitopsBindingRequest,
};
use super::{GitopsStore, api_error_json_response};

const OPERATOR_READ: RestPolicy = RestPolicy {
    scope: "operator:read",
    alt_scope: Some("operator:write"),
    assurance: AssuranceRule::None,
    actor: ActorRule::HumanOnly,
    plane: PlaneRule::OperatorOnly,
};

const OPERATOR_WRITE: RestPolicy = RestPolicy {
    scope: "operator:write",
    alt_scope: None,
    assurance: AssuranceRule::Confirmed,
    actor: ActorRule::HumanOnly,
    plane: PlaneRule::OperatorOnly,
};

pub(crate) async fn get_binding(
    State(state): State<AppState>,
    Extension(gitops): Extension<GitopsStore>,
    Extension(auth): Extension<AuthContext>,
) -> Response {
    if let Err(err) = authorize_rest(&auth, OPERATOR_READ) {
        return api_error_json_response(&err);
    }
    match gitops.get_binding(&state).await {
        Ok(binding) => binding_response(binding),
        Err(err) => api_error_json_response(&err),
    }
}

pub(crate) async fn export_bundle(
    State(state): State<AppState>,
    Extension(gitops): Extension<GitopsStore>,
    Extension(auth): Extension<AuthContext>,
) -> Response {
    if let Err(err) = authorize_rest(&auth, OPERATOR_READ) {
        return api_error_json_response(&err);
    }
    match gitops.export_bundle(&state, &auth).await {
        Ok(bundle) => (StatusCode::OK, Json(bundle)).into_response(),
        Err(err) => api_error_json_response(&err),
    }
}

fn binding_response(binding: super::types::GitopsBinding) -> Response {
    let version = binding.version;
    with_etag(
        (StatusCode::OK, Json(json!({ "binding": binding }))).into_response(),
        version,
    )
}

fn operation_response(operation: GitopsOperation) -> Response {
    let version = operation.version;
    with_etag(
        (StatusCode::OK, Json(json!({ "operation": operation }))).into_response(),
        version,
    )
}

pub(crate) async fn upsert_binding(
    State(state): State<AppState>,
    Extension(gitops): Extension<GitopsStore>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
    Json(req): Json<UpsertGitopsBindingRequest>,
) -> Response {
    if let Err(err) = authorize_rest(&auth, OPERATOR_WRITE) {
        return api_error_json_response(&err);
    }
    let expected = match expected_version(&headers) {
        Ok(v) => v,
        Err(err) => return api_error_json_response(&err),
    };
    match gitops.upsert_binding(&state, &auth, req, expected).await {
        Ok(binding) => binding_response(binding),
        Err(err) => api_error_json_response(&err),
    }
}

pub(crate) async fn reconcile_bundle(
    State(state): State<AppState>,
    Extension(gitops): Extension<GitopsStore>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
    Json(req): Json<ReconcileBundleRequest>,
) -> Response {
    if let Err(err) = authorize_rest(&auth, OPERATOR_WRITE) {
        return api_error_json_response(&err);
    }
    let expected = match expected_version(&headers) {
        Ok(v) => v,
        Err(err) => return api_error_json_response(&err),
    };
    match gitops.reconcile_bundle(&state, &auth, req, expected).await {
        Ok(binding) => binding_response(binding),
        Err(err) => api_error_json_response(&err),
    }
}

pub(crate) async fn request_edit_anyway(
    State(state): State<AppState>,
    Extension(gitops): Extension<GitopsStore>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<EditAnywayRequest>,
) -> Response {
    if let Err(err) = authorize_rest(&auth, OPERATOR_WRITE) {
        return api_error_json_response(&err);
    }
    match gitops.request_edit_anyway(&state, &auth, req).await {
        Ok(operation) => operation_response(operation),
        Err(err) => api_error_json_response(&err),
    }
}

pub(crate) async fn request_binding_change(
    State(state): State<AppState>,
    Extension(gitops): Extension<GitopsStore>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<BindingChangeRequest>,
) -> Response {
    if let Err(err) = authorize_rest(&auth, OPERATOR_WRITE) {
        return api_error_json_response(&err);
    }
    match gitops.request_binding_change(&state, &auth, req).await {
        Ok(operation) => operation_response(operation),
        Err(err) => api_error_json_response(&err),
    }
}

/// `{id}:challenge` issues the caller a one-time challenge; `{id}:attest` submits their proof.
pub(crate) async fn gitops_operation_action(
    State(state): State<AppState>,
    Extension(gitops): Extension<GitopsStore>,
    Extension(auth): Extension<AuthContext>,
    Extension(auth_state): Extension<AuthLayerState>,
    headers: HeaderMap,
    Path(action_path): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let Some((operation_id, action)) = action_path.split_once(':') else {
        return not_found();
    };
    if let Err(err) = authorize_rest(&auth, OPERATOR_WRITE) {
        return api_error_json_response(&err);
    }
    let key = auth_state
        .security
        .step_up_public_keys
        .get(&auth.principal_id)
        .map(String::as_str);
    match action {
        "challenge" => match gitops
            .issue_challenge(&auth, key.is_some(), operation_id)
            .await
        {
            Ok(challenge) => {
                (StatusCode::OK, Json(json!({ "challenge": challenge }))).into_response()
            }
            Err(err) => api_error_json_response(&err),
        },
        "attest" => {
            let expected = match expected_version(&headers) {
                Ok(v) => v,
                Err(err) => return api_error_json_response(&err),
            };
            let bounds = JsonBounds::request(&state.limits.server.rest);
            let req: AttestRequest = match super::parse_optional_json_object(&body, bounds)
                .map_err(|m| m.to_string())
                .and_then(|o| {
                    serde_json::from_value(serde_json::Value::Object(o.unwrap_or_default()))
                        .map_err(|e| e.to_string())
                }) {
                Ok(req) => req,
                Err(msg) => return super::bad_request(&msg),
            };
            match gitops
                .attest(&state, &auth, key, operation_id, req, expected)
                .await
            {
                Ok(outcome) => {
                    let version = outcome.operation.version;
                    with_etag(
                        (StatusCode::OK, Json(json!(outcome))).into_response(),
                        version,
                    )
                }
                Err(err) => api_error_json_response(&err),
            }
        }
        _ => not_found(),
    }
}

fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "code": "not_found", "message": "Unknown GitOps operation action" })),
    )
        .into_response()
}
