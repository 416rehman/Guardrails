// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt;
use std::net::SocketAddr;
use std::ops::Deref;
use std::str::FromStr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use grdr_crypto::{AeadKey, sha256_hex};
use grdr_server_config::{AllowedOrigin, valid_bearer_token};
use zeroize::Zeroizing;

use crate::connect_codec::extract_request_id;
use crate::connect_error::{ApiError, WireEncoding, encode_connect_error};
use crate::store::AppState;

pub use crate::auth_context::{AuthContext, PrincipalKind};
use crate::auth_principals::{
    resolve_console_principal, resolve_operator_principal, with_step_up_proof,
};

pub const CONSOLE_ADMIN_ID: &str = "console-admin";
pub const OPERATOR_ADMIN_ID: &str = "operator-admin";
pub const DEVICE_ENROLLER_ID: &str = "device-enroller";
pub const DEFAULT_TENANT: &str = "org-default";
const CONSOLE_LIVE_PATH: &str = "/grdr.api.overview.v1alpha1.OverviewService/LiveEvents";
const OPERATOR_LIVE_PATH: &str = "/grdr.operator.v1alpha1.OperatorService/LiveEvents";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthPlane {
    Console,
    Operator,
    Device,
}

/// Verified presence evidence attached to a step-up proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalProofMeta {
    pub proof_ref: String,
    pub proven_grade: grdr_model::ApprovalGrade,
    pub backup_eligible: bool,
}

/// Server-verified confirmation evidence recorded when a nonce, typed phrase, or step-up proof passes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedConfirmEvidence {
    pub confirm_class: String,
    pub nonce_id: Option<String>,
    pub request_digest: String,
    pub typed_name: Option<String>,
    pub proof_ref: Option<String>,
    pub proof_meta: Option<ApprovalProofMeta>,
}

/// Per-request shared marker tracking whether a confirmed handler already emitted a tagged audit record.
#[derive(Debug, Clone, Default)]
pub(crate) struct ConfirmAuditFlag(pub(crate) std::sync::Arc<std::sync::atomic::AtomicBool>);

/// Explicit confirmation / proof assertion attached to a request context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmAssertion {
    None,
    /// Caller sent only a plain `X-Grdr-Confirm` header, which carries no weight.
    PlainHeaderOnly,
    /// Configured identity intent (carries no weight for server-checked confirmation classes).
    ConfirmedIntent,
    ApprovalKeyRegistered {
        confirmed: bool,
    },
    #[cfg(test)]
    StepUpVerified,
    StepUpProof {
        proof_ref: String,
        meta: ApprovalProofMeta,
    },
    /// Request carried `X-Grdr-Confirm-Nonce` in headers prior to server verification.
    NonceSubmitted {
        nonce: String,
        typed_name: Option<String>,
        step_up_ref: Option<String>,
        step_up_meta: Option<ApprovalProofMeta>,
        approval_key_registered: bool,
    },
    /// Confirmation verified and consumed by the server for this exact request.
    ServerConfirmed {
        evidence: VerifiedConfirmEvidence,
        approval_key_registered: bool,
        audit_recorded: ConfirmAuditFlag,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalIdentity {
    pub principal_id: String,
    pub tenant_id: String,
    pub plane: AuthPlane,
    pub kind: PrincipalKind,
    pub roles: Vec<String>,
    pub assurance: ConfirmAssertion,
}

/// Secret bearer credential cleared from memory on drop and hidden from debug logs.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretToken(Zeroizing<String>);

#[derive(Clone)]
pub struct ServerSecurityConfig {
    pub api_token: Option<SecretToken>,
    pub operator_token: Option<SecretToken>,
    pub bff: Option<Arc<crate::bff::Bff>>,
    pub console_launch: Option<Arc<crate::console_launch::ConsoleLaunch>>,
    pub enroll_token: Option<SecretToken>,
    pub allowed_origins: Vec<AllowedOrigin>,
    pub operator_cors_origins: Vec<AllowedOrigin>,
    pub trusted_proxies: Vec<String>,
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
    pub(crate) device_limiter: crate::routes::rest::rate_limit::TenantRateLimiter,
    pub(crate) device_unauth_limiter: crate::routes::rest::rate_limit::TenantRateLimiter,
    pub(crate) device_ip_limiter: crate::routes::rest::rate_limit::TenantRateLimiter,
    pub(crate) console_unauth_limiter: crate::routes::rest::rate_limit::TenantRateLimiter,
    pub(crate) trusted_proxies: Arc<Vec<crate::device_auth::TrustedProxyCidr>>,
}

impl SecretToken {
    pub fn from_zeroizing(value: Zeroizing<String>) -> Self {
        Self(value)
    }

    pub fn expose_for_boot(self) -> Zeroizing<String> {
        self.0
    }
}

impl Deref for SecretToken {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for SecretToken {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<&str> for SecretToken {
    fn from(value: &str) -> Self {
        Self(Zeroizing::new(value.to_owned()))
    }
}

impl From<String> for SecretToken {
    fn from(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
}

impl FromStr for SecretToken {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(Zeroizing::new(s.to_owned())))
    }
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for ConfirmAuditFlag {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for ConfirmAuditFlag {}

impl VerifiedConfirmEvidence {
    pub(crate) fn audit_note(&self) -> String {
        let short_dig: String = self.request_digest.chars().take(12).collect();
        let mut parts = vec![format!("class={}", self.confirm_class)];
        if let Some(nonce) = &self.nonce_id {
            parts.push(format!("nonce={nonce}"));
        }
        if let Some(typed) = &self.typed_name {
            parts.push(format!("typed={typed}"));
        }
        if let Some(proof) = &self.proof_ref {
            parts.push(format!("proof={proof}"));
        }
        parts.push(format!("digest={short_dig}"));
        parts.join(" ")
    }
}

impl ConfirmAssertion {
    pub fn is_server_confirmed(&self) -> bool {
        matches!(self, Self::ServerConfirmed { .. })
    }

    pub fn is_typed_confirmed(&self) -> bool {
        matches!(
            self,
            Self::ServerConfirmed { evidence, .. }
                if evidence.typed_name.as_deref().is_some_and(|t| !t.trim().is_empty())
        )
    }

    pub fn is_step_up(&self) -> bool {
        match self {
            #[cfg(test)]
            Self::StepUpVerified => true,
            Self::StepUpProof { .. } => true,
            Self::NonceSubmitted {
                step_up_ref: Some(_),
                ..
            } => true,
            Self::ServerConfirmed { evidence, .. } => evidence.proof_ref.is_some(),
            _ => false,
        }
    }
}

#[cfg(test)]
impl Default for ServerSecurityConfig {
    fn default() -> Self {
        Self {
            api_token: None,
            operator_token: None,
            bff: None,
            console_launch: None,
            enroll_token: None,
            allowed_origins: Vec::new(),
            operator_cors_origins: Vec::new(),
            trusted_proxies: Vec::new(),
            max_body_bytes: grdr_schema::limits::load_embedded_limits()
                .expect("embedded limits")
                .server
                .rest
                .max_body_bytes,
            principal_tokens: BTreeMap::new(),
            principal_token_hashes: BTreeMap::new(),
            step_up_public_keys: BTreeMap::new(),
        }
    }
}

impl AuthLayerState {
    pub(crate) fn new(security: ServerSecurityConfig, app: AppState) -> Self {
        let rest_limit_cfg =
            crate::routes::rest::rate_limit::RateLimitConfig::from_limits(&app.limits);
        let device_limiter =
            crate::routes::rest::rate_limit::TenantRateLimiter::new(rest_limit_cfg);
        let device_unauth_limiter =
            crate::routes::rest::rate_limit::TenantRateLimiter::new(rest_limit_cfg);
        let console_unauth_limiter =
            crate::routes::rest::rate_limit::TenantRateLimiter::new(rest_limit_cfg);
        let device_ip_limiter = crate::routes::rest::rate_limit::TenantRateLimiter::new(
            crate::routes::rest::rate_limit::RateLimitConfig {
                window_seconds: 3600,
                default_limit: app.limits.server.enrolment.default_rate_per_hour.max(1),
                max_buckets: app.limits.server.rest.rate_limit_buckets,
                bulk_shed_percent: 100,
                standard_shed_percent: 100,
            },
        );
        let trusted_proxies = Arc::new(
            crate::device_auth::parse_trusted_proxies(&security.trusted_proxies)
                .unwrap_or_default(),
        );
        Self {
            security,
            app,
            device_limiter,
            device_unauth_limiter,
            device_ip_limiter,
            console_unauth_limiter,
            trusted_proxies,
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

pub async fn require_console_auth(
    State(auth_state): State<AuthLayerState>,
    mut request: Request,
    next: Next,
) -> Response {
    if let Some(bff) = auth_state.security.bff.as_deref() {
        match bff.auth(&mut request, AuthPlane::Console).await {
            Ok(Some(ctx)) => {
                if request.uri().path() == CONSOLE_LIVE_PATH
                    || crate::rpc::contract::is_live_ticket_rpc(request.uri().path())
                {
                    return crate::bff::Error::Forbidden.into_response();
                }
                let extensions = request.extensions_mut();
                extensions.insert(ctx);
                extensions.insert(crate::bff::ConsoleBrowser);
                return crate::bff::private_response(next.run(request).await);
            }
            Ok(None) => {}
            Err(error) => return error.into_response(),
        }
    }
    let security = &auth_state.security;
    if request.uri().path() == CONSOLE_LIVE_PATH {
        return run_ticketed_stream(&auth_state, request, next, AuthPlane::Console).await;
    }

    let Some(token) = bearer_token(request.headers()) else {
        let req_id = extract_request_id(request.headers());
        return unauthorized_response(
            &req_id,
            "Console sign-in required.",
            "Open the launch link from server startup or provide your configured console bearer token.",
        );
    };

    if security
        .operator_token
        .as_deref()
        .is_some_and(|op| constant_time_eq(token, op))
    {
        let req_id = extract_request_id(request.headers());
        return unauthorized_response(
            &req_id,
            "Operator plane credentials are isolated and rejected on Console origin (D-70).",
            "Authenticate with the tenant console token instead.",
        );
    }

    let peer_ip = crate::device_auth::client_ip(
        request.headers(),
        request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|i| i.0),
        &auth_state.trusted_proxies,
    );
    let window_secs =
        i64::try_from(auth_state.app.limits.server.rest.rate_limit_window_secs).unwrap_or(i64::MAX);
    if let Some(decision) = auth_state
        .console_unauth_limiter
        .peek(
            "console-unauth",
            &peer_ip,
            crate::routes::rest::rate_limit::TrafficClass::Critical,
        )
        .await
    {
        return crate::routes::rest::rate_limit::rate_limited_response(&decision, window_secs);
    }

    if let Some(ctx) = resolve_console_principal(security, token, request.headers()) {
        let (ctx, mut request) = match with_step_up_proof(&auth_state, ctx, request).await {
            Ok(proved) => proved,
            Err(refusal) => return *refusal,
        };
        request.extensions_mut().insert(ctx);
        return next.run(request).await;
    }

    if let Some(ctx) =
        crate::access::authenticate_service_account(&auth_state.app.kv, token, request.headers())
    {
        request.extensions_mut().insert(ctx);
        return next.run(request).await;
    }

    let decision = auth_state
        .console_unauth_limiter
        .check(
            "console-unauth",
            &peer_ip,
            crate::routes::rest::rate_limit::TrafficClass::Critical,
        )
        .await;
    if !decision.allowed {
        return crate::routes::rest::rate_limit::rate_limited_response(&decision, window_secs);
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
    mut request: Request,
    next: Next,
) -> Response {
    if let Some(bff) = auth_state.security.bff.as_deref() {
        match bff.auth(&mut request, AuthPlane::Operator).await {
            Ok(Some(ctx)) => {
                if request.uri().path() == OPERATOR_LIVE_PATH
                    || crate::rpc::contract::is_live_ticket_rpc(request.uri().path())
                {
                    return crate::bff::Error::Forbidden.into_response();
                }
                let extensions = request.extensions_mut();
                extensions.insert(ctx);
                extensions.insert(crate::bff::OperatorBrowser);
                return crate::bff::private_response(next.run(request).await);
            }
            Ok(None) => {}
            Err(error) => return error.into_response(),
        }
    }
    if request.uri().path() == OPERATOR_LIVE_PATH {
        return run_ticketed_stream(&auth_state, request, next, AuthPlane::Operator).await;
    }
    let security = &auth_state.security;
    let Some(token) = bearer_token(request.headers()) else {
        let req_id = extract_request_id(request.headers());
        return unauthorized_response(
            &req_id,
            "Operator plane bearer token required (D-70).",
            "Provide Authorization: Bearer <operator-token> on the dedicated operator origin.",
        );
    };

    if security
        .api_token
        .as_deref()
        .is_some_and(|console| constant_time_eq(token, console))
    {
        let req_id = extract_request_id(request.headers());
        return unauthorized_response(
            &req_id,
            "Console tokens cannot access the isolated Operator Plane (D-70).",
            "Authenticate with a dedicated --operator-token credential.",
        );
    }

    if crate::auth_principals::shared_operator_token_retired(security, token) {
        let req_id = extract_request_id(request.headers());
        return unauthorized_response(
            &req_id,
            "The shared operator token stops working once an operator account is enrolled or signs in (design/21 section 17).",
            "Sign in to the Operator Plane with your own account, or use your own token from the principals file.",
        );
    }

    if let Some(ctx) = resolve_operator_principal(security, token, request.headers()) {
        let (ctx, mut request) = match with_step_up_proof(&auth_state, ctx, request).await {
            Ok(proved) => proved,
            Err(refusal) => return *refusal,
        };
        request.extensions_mut().insert(ctx);
        return next.run(request).await;
    }

    let req_id = extract_request_id(request.headers());
    unauthorized_response(
        &req_id,
        "Invalid or missing operator plane bearer token.",
        "Provide Authorization: Bearer <operator-token> matching --operator-token.",
    )
}

/// A live stream is opened with a single-use ticket in the URL, because `EventSource` cannot set
/// headers; a request without a valid ticket is refused before it can subscribe.
async fn run_ticketed_stream(
    auth_state: &AuthLayerState,
    mut request: Request,
    next: Next,
    plane: AuthPlane,
) -> Response {
    let grant = request
        .uri()
        .query()
        .and_then(|query| extract_query_param(query, "ticket"))
        .and_then(|ticket| auth_state.app.live.consume_ticket(&ticket, plane));
    let Some(grant) = grant else {
        let req_id = extract_request_id(request.headers());
        return unauthorized_response(
            &req_id,
            "A valid single-use live stream ticket is required.",
            "Request a new live ticket, then open the stream with it.",
        );
    };
    let extensions = request.extensions_mut();
    extensions.insert(grant.auth.clone());
    extensions.insert(grant);
    next.run(request).await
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

pub(crate) fn extract_query_param(query: &str, key: &str) -> Option<String> {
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
