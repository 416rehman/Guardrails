// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, header};
use axum::middleware::Next;
use axum::response::Response;
use grdr_crypto::{AeadKey, sha256_hex};
use tower_http::cors::CorsLayer;

use crate::connect_codec::extract_request_id;
use crate::connect_error::{ApiError, WireEncoding, encode_connect_error};
use crate::console_launch::LAUNCH_PRINCIPAL_ID;
use crate::store::AppState;

use crate::auth_principals::{
    resolve_console_principal, resolve_operator_principal, with_step_up_proof,
};

#[path = "auth_tenant.rs"]
mod tenant;
pub(crate) use tenant::admit_console_route;

pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;
pub const CONSOLE_ADMIN_ID: &str = "console-admin";
pub const OPERATOR_ADMIN_ID: &str = "operator-admin";
const ENROLL_HEADER: &str = "x-guardrails-enroll-token";
pub(crate) const LIVE_EVENTS: &str = "/grdr.api.overview.v1alpha1.OverviewService/LiveEvents";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthPlane {
    Console,
    Operator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmAssertion {
    None,
    ConfirmedIntent,
    ApprovalKeyRegistered { confirmed: bool },
    StepUpVerified,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalIdentity {
    pub principal_id: String,
    pub tenant_id: String,
    pub plane: AuthPlane,
    pub scopes: Vec<String>,
    pub assurance: ConfirmAssertion,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthContext {
    pub principal_id: String,
    pub tenant_id: String,
    pub plane: AuthPlane,
    pub scopes: Vec<String>,
    pub confirmation: ConfirmAssertion,
}

#[derive(Clone)]
pub struct ServerSecurityConfig {
    pub api_token: Option<String>,
    pub operator_token: Option<String>,
    pub console_launch: Option<Arc<crate::console_launch::ConsoleLaunch>>,
    pub enroll_token: Option<String>,
    pub cors_origins: Vec<String>,
    pub operator_cors_origins: Vec<String>,
    pub max_body_bytes: usize,
    pub principal_tokens: BTreeMap<String, PrincipalIdentity>,
    /// Configured principals keyed by the SHA-256 digest of their bearer token.
    pub principal_token_hashes: BTreeMap<String, PrincipalIdentity>,
    /// Ed25519 public keys principals use to prove GitOps approvals, keyed by principal id.
    pub step_up_public_keys: BTreeMap<String, String>,
}

#[derive(Clone)]
pub struct AuthLayerState {
    pub security: ServerSecurityConfig,
    pub app: AppState,
}

impl ConfirmAssertion {
    pub fn is_confirmed(self) -> bool {
        matches!(
            self,
            Self::ConfirmedIntent
                | Self::ApprovalKeyRegistered { confirmed: true }
                | Self::StepUpVerified
        )
    }

    pub fn is_step_up(self) -> bool {
        matches!(self, Self::StepUpVerified)
    }
}

impl AuthContext {
    pub fn allows_scope(&self, required: &str) -> bool {
        if required.is_empty() {
            return true;
        }
        let service_prefix = required
            .split_once(':')
            .map(|(ns, _)| format!("{ns}:*"))
            .unwrap_or_default();
        self.scopes.iter().any(|s| {
            s == "*" || s == required || (!service_prefix.is_empty() && s == &service_prefix)
        })
    }
}

impl Default for ServerSecurityConfig {
    fn default() -> Self {
        Self {
            api_token: None,
            operator_token: None,
            console_launch: None,
            enroll_token: None,
            cors_origins: Vec::new(),
            operator_cors_origins: Vec::new(),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            principal_tokens: BTreeMap::new(),
            principal_token_hashes: BTreeMap::new(),
            step_up_public_keys: BTreeMap::new(),
        }
    }
}

pub fn random_csprng_hex(domain: &str, context: &[u8]) -> Option<String> {
    let key = AeadKey::generate().ok()?;
    let derived = key.derive_subkey(domain);
    let nonce_id = uuid::Uuid::now_v7();
    let sealed = grdr_crypto::seal_token(&derived, domain, context, nonce_id.as_bytes()).ok()?;
    Some(sha256_hex(sealed.as_bytes()))
}

pub fn build_cors_layer(security: &ServerSecurityConfig) -> CorsLayer {
    build_cors_from_origins(&security.cors_origins)
}

pub fn build_operator_cors_layer(security: &ServerSecurityConfig) -> CorsLayer {
    build_cors_from_origins(&security.operator_cors_origins)
}

fn build_cors_from_origins(configured: &[String]) -> CorsLayer {
    let origins: Vec<HeaderValue> = configured
        .iter()
        .map(|s| s.trim())
        .filter(|s| {
            url::Url::parse(s).is_ok_and(|url| {
                matches!(url.scheme(), "http" | "https") && url.origin().ascii_serialization() == *s
            })
        })
        .filter_map(|s| HeaderValue::from_str(s).ok())
        .collect();

    CorsLayer::new()
        .allow_methods([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::OPTIONS,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::IF_NONE_MATCH,
            header::HeaderName::from_static(ENROLL_HEADER),
            header::HeaderName::from_static("connect-protocol-version"),
            header::HeaderName::from_static("connect-timeout-ms"),
            header::HeaderName::from_static("grdr-request-id"),
            header::HeaderName::from_static("x-grdr-confirm"),
            header::HeaderName::from_static(crate::step_up::CHALLENGE_HEADER),
            header::HeaderName::from_static(crate::step_up::PROOF_HEADER),
        ])
        .expose_headers([
            header::ETAG,
            header::HeaderName::from_static("grdr-request-id"),
        ])
        .allow_origin(origins)
}

pub async fn require_console_auth(
    State(auth_state): State<AuthLayerState>,
    mut request: Request,
    next: Next,
) -> Response {
    let security = &auth_state.security;
    if let Some(ticket) = live_ticket(&request)
        && let Some(ctx) = auth_state.app.consume_live_ticket(&ticket)
        && ctx.plane == AuthPlane::Console
    {
        if ctx.principal_id == LAUNCH_PRINCIPAL_ID {
            let Some(deadline) = security
                .console_launch
                .as_deref()
                .and_then(|launch| launch.live_deadline(&request))
            else {
                return unauthorized_response(
                    &extract_request_id(request.headers()),
                    "The local Console session is expired or the request is from another origin.",
                    "Open the Console on the origin shown by the server.",
                );
            };
            request.extensions_mut().insert(deadline);
        }
        return run_console_request(&auth_state.app, ctx, request, next).await;
    }

    let Some(token) = bearer_token(request.headers()) else {
        let req_id = extract_request_id(request.headers());
        return unauthorized_response(
            &req_id,
            "Console sign-in required.",
            "Open the launch link from server startup or provide your configured console bearer token.",
        );
    };

    if let Some(launch) = security.console_launch.as_deref()
        && let Some(ctx) = launch.authenticate(&request, token)
        && let Some(deadline) = launch.live_deadline(&request)
    {
        request.extensions_mut().insert(deadline);
        let mut response = run_console_request(&auth_state.app, ctx, request, next).await;
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return response;
    }

    if is_operator_credential(security, token) {
        let req_id = extract_request_id(request.headers());
        return unauthorized_response(
            &req_id,
            "Operator plane credentials are isolated and rejected on Console origin (D-70).",
            "Authenticate with the tenant console token instead.",
        );
    }

    if let Some(ctx) =
        resolve_console_principal(security, token, request.headers(), auth_state.app.org_id())
    {
        let (ctx, request) = match with_step_up_proof(&auth_state, ctx, request).await {
            Ok(proved) => proved,
            Err(refusal) => return *refusal,
        };
        return run_console_request(&auth_state.app, ctx, request, next).await;
    }

    let req_id = extract_request_id(request.headers());
    unauthorized_response(
        &req_id,
        "Invalid or missing console bearer token.",
        "Provide Authorization: Bearer <token> matching --api-token.",
    )
}

pub async fn require_dedicated_operator_auth(
    State(auth_state): State<AuthLayerState>,
    request: Request,
    next: Next,
) -> Response {
    let ctx = match operator_context(&auth_state.security, &request) {
        Ok(ctx) => ctx,
        Err(response) => return *response,
    };
    let (ctx, mut request) = match with_step_up_proof(&auth_state, ctx, request).await {
        Ok(proved) => proved,
        Err(refusal) => return *refusal,
    };
    request.extensions_mut().insert(ctx);
    next.run(request).await
}

pub async fn require_organisation_operator_auth(
    State(security): State<ServerSecurityConfig>,
    mut request: Request,
    next: Next,
) -> Response {
    let ctx = match operator_context(&security, &request) {
        Ok(ctx) => ctx,
        Err(response) => return *response,
    };
    request.extensions_mut().insert(ctx);
    next.run(request).await
}

fn operator_context(
    security: &ServerSecurityConfig,
    request: &Request,
) -> Result<AuthContext, Box<Response>> {
    let Some(token) = bearer_token(request.headers()) else {
        let req_id = extract_request_id(request.headers());
        return Err(Box::new(unauthorized_response(
            &req_id,
            "Operator plane bearer token required (D-70).",
            "Provide Authorization: Bearer <operator-token> on the dedicated operator origin.",
        )));
    };

    if [
        security.api_token.as_deref(),
        security.enroll_token.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|console| constant_time_eq(token, console))
        || security
            .principal_for_token(token, AuthPlane::Console)
            .is_some()
    {
        let req_id = extract_request_id(request.headers());
        return Err(Box::new(unauthorized_response(
            &req_id,
            "Console tokens cannot access the isolated Operator Plane (D-70).",
            "Authenticate with a dedicated --operator-token credential.",
        )));
    }

    resolve_operator_principal(security, token, request.headers()).ok_or_else(|| {
        Box::new(unauthorized_response(
            &extract_request_id(request.headers()),
            "Invalid or missing operator plane bearer token.",
            "Provide Authorization: Bearer <operator-token> matching --operator-token.",
        ))
    })
}

pub async fn require_device_or_console_auth(
    State(auth_state): State<AuthLayerState>,
    request: Request,
    next: Next,
) -> Response {
    let security = &auth_state.security;
    let is_checkin =
        request.uri().path() == "/grdr.api.inventory.v1alpha1.InventoryService/DeviceCheckin";
    let enroll_token = security.enroll_token.as_deref();

    if let Some(expected) = enroll_token
        && matches_enroll_or_bearer(request.headers(), expected)
        && !is_operator_credential(security, expected)
    {
        let scopes = if is_checkin {
            vec!["device:checkin".into(), "ingest:write".into()]
        } else {
            vec!["ingest:write".into()]
        };
        let ctx = AuthContext {
            principal_id: "device-enroller".into(),
            tenant_id: auth_state.app.org_id().as_str().into(),
            plane: AuthPlane::Console,
            scopes,
            confirmation: ConfirmAssertion::None,
        };
        return run_console_request(&auth_state.app, ctx, request, next).await;
    }

    if let Some(token) = bearer_token(request.headers()) {
        if is_operator_credential(security, token) {
            let req_id = extract_request_id(request.headers());
            return unauthorized_response(
                &req_id,
                "Operator plane credentials are isolated and rejected on Console origin (D-70).",
                "Authenticate with an enrollment or console bearer token instead.",
            );
        }
        if let Some(ctx) =
            resolve_console_principal(security, token, request.headers(), auth_state.app.org_id())
        {
            return run_console_request(&auth_state.app, ctx, request, next).await;
        }
    }

    let (message, next_step) = if is_checkin {
        (
            "Device enrollment token required.",
            "Provide X-Guardrails-Enroll-Token or Authorization: Bearer matching --enroll-token.",
        )
    } else {
        (
            "Telemetry ingest token required.",
            "Provide an enrollment or console bearer token.",
        )
    };
    let req_id = extract_request_id(request.headers());
    unauthorized_response(&req_id, message, next_step)
}

fn is_operator_credential(security: &ServerSecurityConfig, token: &str) -> bool {
    security
        .operator_token
        .as_deref()
        .is_some_and(|expected| constant_time_eq(token, expected))
        || security
            .principal_for_token(token, AuthPlane::Operator)
            .is_some()
}

async fn run_console_request(
    app: &AppState,
    ctx: AuthContext,
    mut request: Request,
    next: Next,
) -> Response {
    use grdr_schema::cedar::{TenantAction, TenantCaller, tenant_allows};

    let caller =
        if ctx.principal_id.starts_with("agent:") || ctx.principal_id.starts_with("session:") {
            TenantCaller::AgentSession
        } else {
            TenantCaller::Account
        };
    let path = request.uri().path();
    let read = grdr_proto::common::find_method(path).map_or_else(
        || request.method() == Method::GET,
        |desc| {
            matches!(
                desc.audit,
                grdr_proto::common::AuditClass::Read
                    | grdr_proto::common::AuditClass::SensitiveRead
            )
        },
    );
    let action = if read {
        TenantAction::Read
    } else if tenant::is_policy_proposal(&request) {
        TenantAction::Propose
    } else {
        TenantAction::Change
    };
    if ctx.plane != AuthPlane::Console
        || !tenant_allows(caller, action, &ctx.tenant_id, app.org_id().as_str())
        || (path == LIVE_EVENTS && !ctx.allows_scope("overview:read"))
    {
        return encode_connect_error(
            WireEncoding::Json,
            &extract_request_id(request.headers()),
            &crate::rpc::permission_denied_err(
                "This credential cannot perform the requested organisation operation.",
                "Use an authorised credential from the organisation.",
            ),
        );
    }
    request
        .extensions_mut()
        .insert(grdr_ports::TenantCtx::single(app.org_id().clone()));
    request.extensions_mut().insert(ctx);
    next.run(request).await
}

pub(crate) fn live_ticket(request: &Request) -> Option<String> {
    if request.uri().path() != LIVE_EVENTS {
        return None;
    }
    extract_query_param(request.uri().query()?, "ticket")
}

fn unauthorized_response(request_id: &str, message: &str, next_step: &str) -> Response {
    let err = ApiError::unauthenticated(message, next_step);
    encode_connect_error(WireEncoding::Json, request_id, &err)
}

pub(crate) fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let (scheme, token) =
        single_header(headers, header::AUTHORIZATION.as_str())?.split_once(' ')?;
    let token = token.trim_start_matches(' ');
    (scheme.eq_ignore_ascii_case("Bearer") && valid_bearer_token(token)).then_some(token)
}

pub(crate) fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let all = headers.get_all(name);
    let mut values = all.iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

pub(crate) fn valid_bearer_token(token: &str) -> bool {
    let unpadded = token.trim_end_matches('=');
    !unpadded.is_empty()
        && unpadded.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
}

fn matches_enroll_or_bearer(headers: &HeaderMap, expected: &str) -> bool {
    if let Some(raw) = headers.get(ENROLL_HEADER).and_then(|v| v.to_str().ok())
        && constant_time_eq(raw.trim(), expected)
    {
        return true;
    }
    bearer_token(headers).is_some_and(|token| constant_time_eq(token, expected))
}

fn extract_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
            && !v.is_empty()
        {
            return Some(v.to_string());
        }
    }
    None
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
