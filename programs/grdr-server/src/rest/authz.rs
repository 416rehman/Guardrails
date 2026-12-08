// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::http::{Method, Request};
use axum::middleware::Next;
use axum::response::Response;
use grdr_model::error::CODE_POLICY_DENIED;
use grdr_proto::common::{ConfirmClass, ErrorClass};
use jiff::Timestamp;

use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion};
use crate::confirm::{
    NONCE_HEADER, is_preview_request, issue_preview_at, verify_and_consume_nonce_at,
};
use crate::confirm_targets::{canonicalize_json_bytes, confirm_requirement, preview_json_response};
use crate::connect_error::{ApiError, ApiErrorInner, CODE_API_BAD_REQUEST, ConnectCode};
use crate::routes::gitops::api_error_json_response;
use crate::routes::rest::endpoints::find_endpoint;
use crate::store::AppState;

use super::super::gitops::GitopsStore;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaneRule {
    ConsoleOnly,
    OperatorOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorRule {
    AnyAuthenticated,
    HumanOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssuranceRule {
    None,
    Confirmed,
    Typed,
    StepUp,
}

#[derive(Debug, Clone, Copy)]
pub struct RestPolicy {
    pub scope: &'static str,
    pub alt_scope: Option<&'static str>,
    pub assurance: AssuranceRule,
    pub actor: ActorRule,
    pub plane: PlaneRule,
}

impl RestPolicy {
    pub const fn read(scope: &'static str) -> Self {
        Self {
            scope,
            alt_scope: None,
            assurance: AssuranceRule::None,
            actor: ActorRule::AnyAuthenticated,
            plane: PlaneRule::ConsoleOnly,
        }
    }

    pub const fn human_write(scope: &'static str, assurance: AssuranceRule) -> Self {
        Self {
            scope,
            alt_scope: None,
            assurance,
            actor: ActorRule::HumanOnly,
            plane: PlaneRule::ConsoleOnly,
        }
    }
}

pub fn authorize_rest(auth: &AuthContext, policy: RestPolicy) -> Result<(), ApiError> {
    if policy.plane == PlaneRule::OperatorOnly && auth.plane != AuthPlane::Operator {
        return Err(permission_err(
            "GRDR-AUTH-0403",
            "PERMISSION_DENIED",
            "Operator endpoints require the dedicated Operator Plane listener and realm (D-70).",
            "Send operator requests to --operator-bind with --operator-token.",
        ));
    }
    if policy.plane == PlaneRule::ConsoleOnly && auth.plane != AuthPlane::Console {
        return Err(permission_err(
            "GRDR-AUTH-0403",
            "PERMISSION_DENIED",
            "Operator Plane credentials cannot access tenant Console REST APIs (D-70).",
            "Administer tenant resources on the tenant Console listener.",
        ));
    }
    if policy.actor == ActorRule::HumanOnly && GitopsStore::is_agent_lineage(auth) {
        return Err(permission_err(
            CODE_POLICY_DENIED,
            "AGENT_SESSION_PROPOSE_ONLY",
            "AgentSession identities may only propose changes; direct mutations are blocked.",
            "Submit a proposal and await human review.",
        ));
    }
    let has_scope = auth.allows_scope(policy.scope)
        || policy.alt_scope.is_some_and(|alt| auth.allows_scope(alt));
    if !has_scope {
        return Err(permission_err(
            "GRDR-AUTH-0403",
            "PERMISSION_DENIED",
            &format!("Missing required scope `{}`.", policy.scope),
            "Authenticate with a principal carrying the required scope.",
        ));
    }
    if policy.assurance == AssuranceRule::StepUp {
        crate::step_up::require_step_up(auth)?;
    }
    if policy.assurance != AssuranceRule::None && !auth.confirmation.is_confirmed() {
        let class = match policy.assurance {
            AssuranceRule::Typed => ConfirmClass::Typed,
            _ => ConfirmClass::Consequence,
        };
        let req = confirm_requirement(class);
        return Err(ApiError::new(ApiErrorInner {
            code: ConnectCode::FailedPrecondition,
            grdr_code: req.grdr_code.into(),
            reason: req.reason.into(),
            class: ErrorClass::Validation,
            message: "Server-issued confirmation required for this action.".into(),
            fix: req.fix.into(),
            metadata: BTreeMap::new(),
        }));
    }
    Ok(())
}

/// Validates and consumes server-issued confirmation nonces for mutating REST `/v1` and
/// federation endpoints without trusting bare confirmation headers.
pub(crate) async fn rest_confirm_middleware(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let method = request.method().clone();
    if !matches!(
        method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        return next.run(request).await;
    }

    let preview = is_preview_request(request.headers());
    let has_nonce = request.headers().contains_key(NONCE_HEADER);
    if !preview && !has_nonce {
        return next.run(request).await;
    }

    let Some(auth) = request.extensions().get::<AuthContext>().cloned() else {
        return api_error_json_response(&ApiError::unauthenticated(
            "Authentication required before confirmation.",
            "Include a valid credential.",
        ));
    };

    let uri_path = request.uri().path().to_owned();
    if !uri_path.starts_with("/grdr.") && find_endpoint(&method, &uri_path).is_none() {
        return next.run(request).await;
    }
    let (mut parts, body) = request.into_parts();
    let max_bytes = state.limits.server.rest.max_body_bytes;
    let raw_bytes = match to_bytes(body, max_bytes).await {
        Ok(b) => b,
        Err(_) => {
            return api_error_json_response(&ApiError::new(ApiErrorInner {
                code: ConnectCode::InvalidArgument,
                grdr_code: CODE_API_BAD_REQUEST.into(),
                reason: "BODY_TOO_LARGE".into(),
                class: ErrorClass::Validation,
                message: "Request body exceeds maximum size.".into(),
                fix: "Send a smaller request payload.".into(),
                metadata: BTreeMap::new(),
            }));
        }
    };
    let canonical = canonicalize_json_bytes(&raw_bytes);
    let (class, expected_typed) = resolve_rest_confirm_spec(&method, &uri_path, &raw_bytes);
    let method_key = format!("REST:{method}:{uri_path}");

    if preview {
        let summary = format!("Confirm {method} {uri_path}");
        return match issue_preview_at(
            &state,
            &auth,
            class,
            &method_key,
            &canonical,
            expected_typed,
            summary,
            Timestamp::now().as_second(),
        ) {
            Ok(out) => preview_json_response(&out),
            Err(err) => api_error_json_response(&err),
        };
    }

    let requirement = confirm_requirement(class);
    match verify_and_consume_nonce_at(
        &state,
        &auth,
        class,
        requirement,
        &method_key,
        &canonical,
        expected_typed,
        Timestamp::now().as_second(),
    ) {
        Ok(evidence) => {
            let mut updated_auth = auth.clone();
            if let Some(nonce) = &evidence.nonce_id {
                let proof = updated_auth.confirmation.proof_ref().map(ToOwned::to_owned);
                updated_auth.confirmation = ConfirmAssertion::ServerConfirmed {
                    nonce: nonce.clone(),
                    typed_name: evidence.typed_name.clone(),
                    step_up_ref: proof,
                    approval_key_registered: false,
                };
            }
            let before_audit_id = if updated_auth.plane == AuthPlane::Console {
                state.latest_tenant_audit_id().await
            } else {
                None
            };
            parts.extensions.insert(updated_auth);
            let resp = next
                .run(Request::from_parts(parts, Body::from(raw_bytes)))
                .await;
            if resp.status().is_success() && auth.plane == AuthPlane::Console {
                let note = evidence.audit_note();
                let _ = state
                    .record_confirmation_audit(
                        &auth.principal_id,
                        &method_key,
                        before_audit_id.as_deref(),
                        &note,
                    )
                    .await;
            }
            resp
        }
        Err(err) => api_error_json_response(&err),
    }
}

fn resolve_rest_confirm_spec(
    method: &Method,
    uri_path: &str,
    raw_bytes: &[u8],
) -> (ConfirmClass, Option<String>) {
    let Some(spec) = find_endpoint(method, uri_path) else {
        return (ConfirmClass::Consequence, None);
    };
    let params = spec.path_param_values(uri_path);
    match spec.operation_id.as_str() {
        "put_kill_switch" => {
            let is_release = serde_json::from_slice::<serde_json::Value>(raw_bytes)
                .ok()
                .and_then(|v| v.get("action").and_then(|a| a.as_str()).map(str::to_owned))
                .is_some_and(|a| {
                    let lower = a.to_ascii_lowercase();
                    lower == "release" || lower == "kill_action_release"
                });
            return (
                ConfirmClass::Typed,
                Some(if is_release { "release" } else { "fleet-kill" }.to_owned()),
            );
        }
        "delete_rule" | "delete_deployment_key" => {
            let target = params
                .get("id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            return (ConfirmClass::Typed, target);
        }
        _ => {}
    }
    let class = spec
        .method_descriptor()
        .map_or(ConfirmClass::Consequence, |d| d.confirm);
    let class = if matches!(class, ConfirmClass::Unspecified | ConfirmClass::None) {
        ConfirmClass::Consequence
    } else {
        class
    };
    if class != ConfirmClass::Typed {
        return (class, None);
    }
    for key in ["id", "device_id", "revision_id"] {
        if let Some(serde_json::Value::String(value)) = params.get(key) {
            return (ConfirmClass::Typed, Some(value.clone()));
        }
    }
    (class, None)
}

pub fn authorize_org_rest(auth: &AuthContext, policy: RestPolicy) -> Result<(), ApiError> {
    authorize_rest(auth, policy)?;
    crate::device_auth::require_tenant_console(auth)?;
    Ok(())
}

pub fn permission_err(grdr_code: &str, reason: &str, message: &str, fix: &str) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::PermissionDenied,
        grdr_code: grdr_code.into(),
        reason: reason.into(),
        class: ErrorClass::Permission,
        message: message.into(),
        fix: fix.into(),
        metadata: BTreeMap::new(),
    })
}
