// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

mod audit;
pub mod binding;
pub mod binding_verify;
pub mod diff;
mod diff_classify;
pub mod lifecycle;
mod lock_apply;
pub mod lock_ops;
pub(crate) mod lock_sweep;
pub mod operations;
pub mod operator;
mod pack_edit;
pub mod simulate;
pub mod store;
pub mod types;

#[cfg(test)]
mod lock_tests;
#[cfg(test)]
mod operations_pg_tests;
#[cfg(test)]
mod rollout_race_tests;
#[cfg(test)]
mod step_up_tests;
#[cfg(test)]
mod tests;

use axum::Json;
use axum::extract::{Extension, Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::auth::AuthContext;
use crate::connect_error::{ApiError, WireEncoding, encode_connect_error};
use crate::routes::rest::authz::{ActorRule, AssuranceRule, PlaneRule, RestPolicy, authorize_rest};
use crate::routes::rest::etag::{check_if_match, with_etag};
use crate::routes::rest::json_scan::{JsonBounds, obj_opt_str, parse_json_bytes};
use crate::store::AppState;

pub use store::GitopsStore;
pub use types::{
    ApproveChangeRequest, CreatePolicyChangeRequest, DenyChangeRequest, PolicyChangeState,
};

const READ_POLICY: RestPolicy = RestPolicy {
    scope: "policy:read",
    alt_scope: Some("mcp:propose"),
    assurance: AssuranceRule::None,
    actor: ActorRule::AnyAuthenticated,
    plane: PlaneRule::ConsoleOnly,
};
pub(crate) const PROPOSAL_SCOPE: &str = "policy:propose";

pub async fn enforce_gitops_lock_middleware(
    Extension(gitops): Extension<GitopsStore>,
    request: Request,
    next: Next,
) -> Response {
    let Some(auth) = request.extensions().get::<AuthContext>().cloned() else {
        let err = ApiError::unauthenticated(
            "Authentication context required before policy mutation.",
            "Provide a valid console bearer token.",
        );
        return encode_connect_error(WireEncoding::Json, "gitops-lock", &err);
    };
    let _policy = match gitops.require_unlocked_for_direct_write(&auth).await {
        Ok(guard) => guard,
        Err(err) => return encode_connect_error(WireEncoding::Json, "gitops-lock", &err),
    };
    next.run(request).await
}

pub fn api_error_json_response(err: &ApiError) -> Response {
    let mut resp = encode_connect_error(WireEncoding::Json, "rest-gitops", err);
    if err.is_pre_execution_abort() {
        resp.extensions_mut()
            .insert(crate::routes::rest::authz::PreExecutionRejection);
    }
    resp
}

fn change_response(change: types::PolicyChangeRecord) -> Response {
    let version = change.version;
    with_etag(
        (StatusCode::OK, Json(json!({ "change": change }))).into_response(),
        version,
    )
}

pub(crate) async fn list_changes(
    Extension(gitops): Extension<GitopsStore>,
    Extension(auth): Extension<AuthContext>,
) -> Response {
    if let Err(err) = authorize_rest(&auth, READ_POLICY) {
        return api_error_json_response(&err);
    }
    match gitops.list_changes(&auth).await {
        Ok(changes) => (StatusCode::OK, Json(json!({ "changes": changes }))).into_response(),
        Err(err) => api_error_json_response(&err),
    }
}

pub(crate) async fn get_change(
    Extension(gitops): Extension<GitopsStore>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> Response {
    if let Err(err) = authorize_rest(&auth, READ_POLICY) {
        return api_error_json_response(&err);
    }
    match gitops.get_change(&auth, &id).await {
        Ok(change) => change_response(change),
        Err(err) => api_error_json_response(&err),
    }
}

pub(crate) async fn create_change(
    Extension(gitops): Extension<GitopsStore>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<CreatePolicyChangeRequest>,
) -> Response {
    let scope = if auth.allows_scope(PROPOSAL_SCOPE) {
        PROPOSAL_SCOPE
    } else {
        "policy:write"
    };
    if let Err(err) = authorize_rest(
        &auth,
        RestPolicy {
            scope,
            assurance: AssuranceRule::Confirmed,
            ..READ_POLICY
        },
    ) {
        return api_error_json_response(&err);
    }
    match gitops.create_change(&auth, req, false).await {
        Ok(change) => change_response(change),
        Err(err) => api_error_json_response(&err),
    }
}

fn action_policy(action: &str) -> Option<RestPolicy> {
    let write = RestPolicy {
        scope: "policy:write",
        ..READ_POLICY
    };
    match action {
        "check" | "simulate" => Some(write),
        "apply" => Some(RestPolicy {
            assurance: AssuranceRule::Confirmed,
            ..write
        }),
        "approve" => Some(RestPolicy::human_write(
            "policy:approve",
            AssuranceRule::Confirmed,
        )),
        "deny" | "cancel" | "resume" => Some(RestPolicy {
            alt_scope: Some("policy:approve"),
            assurance: AssuranceRule::Confirmed,
            actor: ActorRule::HumanOnly,
            ..write
        }),
        _ => None,
    }
}

pub(crate) fn bad_request(message: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "code": "invalid_argument", "message": message })),
    )
        .into_response()
}

pub(crate) async fn dispatch_change_action(
    State(state): State<AppState>,
    Extension(gitops): Extension<GitopsStore>,
    Extension(auth): Extension<AuthContext>,
    Path(action_path): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let Some((id, action)) = action_path.split_once(':') else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "code": "not_found", "message": "Unknown policy-change path" })),
        )
            .into_response();
    };
    let Some(policy) = action_policy(action) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "code": "not_found", "message": "Unsupported action" })),
        )
            .into_response();
    };
    if let Err(err) = authorize_rest(&auth, policy) {
        return api_error_json_response(&err);
    }
    match gitops.get_change(&auth, id).await {
        Ok(current) => {
            if let Err(err) = check_if_match(&headers, current.version) {
                return api_error_json_response(&err);
            }
        }
        Err(err) => return api_error_json_response(&err),
    }
    let bounds = JsonBounds::request(&state.limits.server.rest);
    let result = match action {
        "check" => gitops.check_change(&state, &auth, id).await,
        "simulate" => gitops.simulate_change(&state, &auth, id).await,
        "apply" => gitops.apply_change(&state, &auth, id).await,
        "approve" => match parse_optional_json_object(&body, bounds) {
            Ok(obj) => {
                let note = obj
                    .as_ref()
                    .and_then(|o| obj_opt_str(o, "note", "note"))
                    .unwrap_or_default();
                gitops
                    .approve_change(&state, &auth, id, ApproveChangeRequest { note })
                    .await
            }
            Err(msg) => return bad_request(&msg),
        },
        "deny" => match parse_optional_json_object(&body, bounds) {
            Ok(obj) => {
                let reason = obj
                    .as_ref()
                    .and_then(|o| obj_opt_str(o, "reason", "reason"))
                    .unwrap_or_default();
                gitops
                    .deny_change(&auth, id, DenyChangeRequest { reason })
                    .await
            }
            Err(msg) => return bad_request(&msg),
        },
        "cancel" => gitops.cancel_change(&auth, id).await,
        "resume" => gitops.resume_change(&state, &auth, id).await,
        _ => Err(binding::failed_precondition(
            "UNKNOWN_ACTION",
            "Unsupported policy-change action.",
        )),
    };
    match result {
        Ok(change) => change_response(change),
        Err(err) => api_error_json_response(&err),
    }
}

pub(crate) async fn get_binding(
    State(state): State<AppState>,
    Extension(gitops): Extension<GitopsStore>,
    Extension(auth): Extension<AuthContext>,
) -> Response {
    if let Err(err) = authorize_rest(&auth, RestPolicy::read("policy:read")) {
        return api_error_json_response(&err);
    }
    match gitops.get_binding(&state).await {
        Ok(binding) => {
            let status = types::ConsoleGitopsStatus::from_binding(&binding);
            with_etag(
                (StatusCode::OK, Json(json!({ "binding": status }))).into_response(),
                status.version,
            )
        }
        Err(err) => api_error_json_response(&err),
    }
}

pub(crate) async fn export_bundle(
    State(state): State<AppState>,
    Extension(gitops): Extension<GitopsStore>,
    Extension(auth): Extension<AuthContext>,
) -> Response {
    if let Err(err) = authorize_rest(&auth, RestPolicy::read("policy:read")) {
        return api_error_json_response(&err);
    }
    match gitops.export_bundle(&state, &auth.tenant_id).await {
        Ok(bundle) => (StatusCode::OK, Json(bundle)).into_response(),
        Err(err) => api_error_json_response(&err),
    }
}

pub(crate) fn parse_optional_json_object(
    body: &[u8],
    bounds: JsonBounds,
) -> Result<Option<serde_json::Map<String, Value>>, String> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    match parse_json_bytes(body, bounds) {
        Ok(Value::Object(obj)) => Ok(Some(obj)),
        Ok(_) => Err("expected JSON object".to_string()),
        Err(msg) => Err(msg),
    }
}
