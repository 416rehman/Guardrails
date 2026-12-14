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

use crate::auth::{AuthContext, AuthPlane};
use crate::confirm::{
    NONCE_HEADER, confirm_required_err, is_preview_request, issue_preview_at,
    verify_and_consume_nonce_at,
};
use crate::confirm_targets::{canonicalize_json_bytes, confirm_requirement, preview_json_response};
use crate::connect_error::{ApiError, ApiErrorInner, CODE_API_BAD_REQUEST, ConnectCode};
use crate::routes::gitops::api_error_json_response;
use crate::routes::rest::endpoints::{
    EndpointPlane, invalid_path_encoding_err, try_find_endpoint, validate_path_encoding,
};
use crate::store::AppState;

use super::super::gitops::GitopsStore;
use super::authz_confirm::{authorize_confirmed_spec, resolve_rest_confirm_spec};

const TRANSFER_SPONSOR_PATH: &str = "/grdr.api.identity.v1alpha1.IdentityService/TransferSponsor";

/// Marker response extension indicating a pre-execution confirmation or `If-Match` refusal.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PreExecutionRejection;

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
    authorize_rest_caller(None, auth, policy, false)?;
    match policy.assurance {
        AssuranceRule::None => {}
        AssuranceRule::Confirmed => {
            if !auth.confirmation.is_server_confirmed() {
                let req = confirm_requirement(ConfirmClass::Consequence);
                return Err(confirm_required_err(req, "REST", ConfirmClass::Consequence));
            }
        }
        AssuranceRule::Typed => {
            if !auth.confirmation.is_typed_confirmed() {
                let req = confirm_requirement(ConfirmClass::Typed);
                return Err(confirm_required_err(req, "REST", ConfirmClass::Typed));
            }
        }
    }
    Ok(())
}

pub(super) fn authorize_rest_caller(
    state: Option<&AppState>,
    auth: &AuthContext,
    policy: RestPolicy,
    org_tenant: bool,
) -> Result<(), ApiError> {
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
    if org_tenant && let Some(app) = state {
        crate::device_auth::require_tenant_console(app, auth)?;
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
    Ok(())
}

pub(crate) fn reject_pre_execution(err: &ApiError) -> Response {
    let mut resp = api_error_json_response(err);
    resp.extensions_mut().insert(PreExecutionRejection);
    resp
}

fn preview_not_required_err(method_key: &str) -> ApiError {
    ApiError::invalid_argument(
        CODE_API_BAD_REQUEST,
        "CONFIRM_PREVIEW_NOT_REQUIRED",
        format!("{method_key} does not require confirmation preview."),
        "Submit the request without X-Grdr-Confirm-Preview.",
    )
}

async fn read_confirm_body(
    request: Request<Body>,
    max_bytes: usize,
) -> Result<(axum::http::request::Parts, axum::body::Bytes), Response> {
    let (parts, body) = request.into_parts();
    match to_bytes(body, max_bytes).await {
        Ok(b) => Ok((parts, b)),
        Err(_) => Err(reject_pre_execution(&ApiError::new(ApiErrorInner {
            code: ConnectCode::InvalidArgument,
            grdr_code: CODE_API_BAD_REQUEST.into(),
            reason: "BODY_TOO_LARGE".into(),
            class: ErrorClass::Validation,
            message: "Request body exceeds maximum size.".into(),
            fix: "Send a smaller request payload.".into(),
            metadata: BTreeMap::new(),
        }))),
    }
}

/// Validates confirmation headers on Console REST `/v1` and federation endpoints.
pub(crate) async fn rest_confirm_middleware(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    enforce_listener_confirm(state, EndpointPlane::Console, request, next).await
}

/// Validates confirmation headers on Operator Plane REST `/v1` endpoints.
pub(crate) async fn operator_confirm_middleware(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    enforce_listener_confirm(state, EndpointPlane::Operator, request, next).await
}

async fn enforce_listener_confirm(
    state: AppState,
    listener_plane: EndpointPlane,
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
    let uri_path = request.uri().path().to_owned();
    let method_key = format!("REST:{method}:{uri_path}");

    let Some(auth) = request.extensions().get::<AuthContext>().cloned() else {
        return reject_pre_execution(&ApiError::unauthenticated(
            "Authentication required before confirmation.",
            "Include a valid credential.",
        ));
    };

    if validate_path_encoding(&uri_path).is_err() {
        return reject_pre_execution(&invalid_path_encoding_err());
    }

    if uri_path.starts_with("/grdr.") {
        return handle_federation_confirm(
            &state,
            &auth,
            &uri_path,
            &method_key,
            preview,
            has_nonce,
            request,
            next,
        )
        .await;
    }

    let spec = match try_find_endpoint(&method, &uri_path) {
        Ok(Some(spec)) => spec,
        Ok(None) => return next.run(request).await,
        Err(_) => return reject_pre_execution(&invalid_path_encoding_err()),
    };
    if !spec.has_plane(listener_plane) {
        return next.run(request).await;
    }
    let configured_class = spec.confirm_class();
    if configured_class == ConfirmClass::None {
        if preview {
            return reject_pre_execution(&preview_not_required_err(&method_key));
        }
        return next.run(request).await;
    }
    if let Err(err) = authorize_confirmed_spec(&state, spec, &auth) {
        return reject_pre_execution(&err);
    }

    let (parts, raw_bytes) =
        match read_confirm_body(request, state.limits.server.rest.max_body_bytes).await {
            Ok(pair) => pair,
            Err(resp) => return resp,
        };
    let (class, expected_typed, summary) = resolve_rest_confirm_spec(spec, &uri_path, &raw_bytes);
    enforce_rest_confirmation(
        &state,
        &auth,
        class,
        expected_typed,
        summary,
        &method_key,
        preview,
        parts,
        raw_bytes,
        next,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_federation_confirm(
    state: &AppState,
    auth: &AuthContext,
    uri_path: &str,
    method_key: &str,
    preview: bool,
    has_nonce: bool,
    request: Request<Body>,
    next: Next,
) -> Response {
    if uri_path != TRANSFER_SPONSOR_PATH {
        if preview {
            return reject_pre_execution(&preview_not_required_err(method_key));
        }
        return next.run(request).await;
    }
    let (parts, raw_bytes) =
        match read_confirm_body(request, state.limits.server.rest.max_body_bytes).await {
            Ok(pair) => pair,
            Err(resp) => return resp,
        };
    let is_accept = serde_json::from_slice::<serde_json::Value>(&raw_bytes)
        .ok()
        .and_then(|v| {
            v.get("action")
                .and_then(|a| a.as_str())
                .map(|s| s == "accept")
        })
        .unwrap_or(false);
    if !is_accept {
        if preview {
            return reject_pre_execution(&preview_not_required_err(method_key));
        }
        return next
            .run(Request::from_parts(parts, Body::from(raw_bytes)))
            .await;
    }
    if !preview && !has_nonce {
        return next
            .run(Request::from_parts(parts, Body::from(raw_bytes)))
            .await;
    }
    enforce_rest_confirmation(
        state,
        auth,
        ConfirmClass::Consequence,
        None,
        "Accept sponsor transfer".to_owned(),
        method_key,
        preview,
        parts,
        raw_bytes,
        next,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn enforce_rest_confirmation(
    state: &AppState,
    auth: &AuthContext,
    class: ConfirmClass,
    expected_typed: Option<String>,
    summary: String,
    method_key: &str,
    preview: bool,
    mut parts: axum::http::request::Parts,
    raw_bytes: axum::body::Bytes,
    next: Next,
) -> Response {
    let canonical = canonicalize_json_bytes(&raw_bytes);
    let now_sec = Timestamp::now().as_second();
    if preview {
        return match issue_preview_at(
            state,
            auth,
            class,
            method_key,
            &canonical,
            expected_typed,
            summary,
            now_sec,
        ) {
            Ok(out) => preview_json_response(&out),
            Err(err) => reject_pre_execution(&err),
        };
    }

    let requirement = confirm_requirement(class);
    match verify_and_consume_nonce_at(
        state,
        auth,
        class,
        requirement,
        method_key,
        &canonical,
        expected_typed,
        now_sec,
    ) {
        Ok(evidence) => {
            let mut updated_auth = auth.clone();
            let note = evidence.audit_note();
            updated_auth.confirmation = updated_auth.confirmation.into_server_confirmed(evidence);
            parts.extensions.insert(updated_auth.clone());
            let resp = next
                .run(Request::from_parts(parts, Body::from(raw_bytes)))
                .await;
            if resp.status().is_success() && !updated_auth.confirmation.was_audit_recorded() {
                let audit_res = match updated_auth.plane {
                    AuthPlane::Console => {
                        state
                            .record_confirmed_action_audit(
                                &updated_auth.tenant_id,
                                &updated_auth.principal_id,
                                method_key,
                                &note,
                            )
                            .await
                    }
                    AuthPlane::Operator => {
                        let summary =
                            format!("Confirmed operator action {method_key} [confirm: {note}]");
                        state
                            .record_operator_audit(
                                &updated_auth.principal_id,
                                "operator.action.confirmed",
                                &summary,
                                method_key,
                            )
                            .await
                            .map(|_| ())
                    }
                    AuthPlane::Device => Ok(()),
                };
                if let Err(err) = audit_res {
                    return api_error_json_response(&err.into());
                }
            }
            resp
        }
        Err(err) => reject_pre_execution(&err),
    }
}

pub fn authorize_org_rest(
    state: &crate::store::AppState,
    auth: &AuthContext,
    policy: RestPolicy,
) -> Result<(), ApiError> {
    authorize_rest(auth, policy)?;
    crate::device_auth::require_tenant_console(state, auth)?;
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
