// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt;
use std::ops::Deref;
use std::str::FromStr;
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{HeaderValue, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use grdr_crypto::{AeadKey, sha256_hex};
use grdr_wire::device_request::ENROL_TOKEN_HEADER;
use grdr_wire::enrolment_file::ENROLMENT_CREDENTIAL_HEADER;
use tower_http::cors::CorsLayer;
use zeroize::Zeroizing;

use crate::connect_codec::extract_request_id;
use crate::routes::rest::rate_limit::TenantRateLimiter;
use crate::store::kv::DurableKv;
use crate::store::{AppState, OperatorPlaneState};

use crate::auth_principals::{
    resolve_console_principal, resolve_operator_principal, with_step_up_proof,
};

#[path = "auth_helpers.rs"]
mod helpers;
#[path = "auth_tenant.rs"]
mod tenant;
pub use helpers::constant_time_eq;
pub(crate) use helpers::{
    bearer_token, is_operator_credential, live_ticket, single_header, verify_enrolment_credential,
};
use helpers::{run_console_request, unauthorized_response};
pub(crate) use tenant::{
    LifecycleAdmission, LifecycleClass, attempt_is_spine, check_device_request_admission,
    lifecycle_admission, with_lifecycle,
};
pub const CONSOLE_ADMIN_ID: &str = "console-admin";
pub const OPERATOR_ADMIN_ID: &str = "operator-admin";
pub(crate) use grdr_wire::device_request::{
    CHECKIN_PATH as DEVICE_CHECKIN, ENROL_TOKEN_HEADER as ENROLL_HEADER,
    INGEST_PATH as DEVICE_INGEST,
};
pub(crate) const LIVE_EVENTS: &str = "/grdr.api.overview.v1alpha1.OverviewService/LiveEvents";
pub const DEVICE_ENROLLER_ID: &str = "device-enroller";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthPlane {
    Console,
    Operator,
    Device,
}

/// Server-verified confirmation evidence recorded when a nonce, typed phrase, or step-up proof passes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedConfirmEvidence {
    pub confirm_class: String,
    pub nonce_id: Option<String>,
    pub request_digest: String,
    pub typed_name: Option<String>,
    pub proof_ref: Option<String>,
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
    },
    /// Request carried `X-Grdr-Confirm-Nonce` in headers prior to server verification.
    NonceSubmitted {
        nonce: String,
        typed_name: Option<String>,
        step_up_ref: Option<String>,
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
    pub cors_origins: Vec<String>,
    pub operator_cors_origins: Vec<String>,
    pub trusted_proxies: Vec<String>,
    pub max_body_bytes: usize,
    pub principal_tokens: BTreeMap<String, PrincipalIdentity>,
    /// Configured principals keyed by the SHA-256 digest of their bearer token.
    pub principal_token_hashes: BTreeMap<String, PrincipalIdentity>,
    /// Ed25519 public keys principals use to prove GitOps approvals, keyed by principal id.
    pub step_up_public_keys: BTreeMap<String, String>,
}

#[derive(Clone)]
pub struct EnrolmentVerifyState {
    pub expected: Option<SecretToken>,
    pub limiter: TenantRateLimiter,
    pub rate_per_min_per_ip: u32,
    pub window_secs: i64,
}

#[derive(Clone)]
pub struct AuthLayerState {
    pub security: ServerSecurityConfig,
    pub(crate) app: Option<AppState>,
    pub(crate) kv: DurableKv,
    pub(crate) limits: Arc<grdr_schema::limits::LimitsConfig>,
    pub(crate) device_limiter: crate::routes::rest::rate_limit::TenantRateLimiter,
    pub(crate) device_unauth_limiter: crate::routes::rest::rate_limit::TenantRateLimiter,
    pub(crate) device_ip_limiter: crate::routes::rest::rate_limit::TenantRateLimiter,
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

impl AuthContext {
    pub(crate) fn with_confirm_note(&self, summary: impl Into<String>) -> String {
        let mut out = summary.into();
        if let Some(note) = self.confirmation.audit_note()
            && !out.contains("[confirm:")
        {
            out.push_str(" [confirm: ");
            out.push_str(&note);
            out.push(']');
        }
        out
    }

    pub(crate) fn mark_confirm_audit_recorded(&self) {
        self.confirmation.mark_audit_recorded();
    }

    pub fn allows_scope(&self, required: &str) -> bool {
        if required.is_empty() {
            return true;
        }
        if required.starts_with("operator:") && self.plane != AuthPlane::Operator {
            return false;
        }
        let service_prefix = required
            .split_once(':')
            .map(|(ns, _)| format!("{ns}:*"))
            .unwrap_or_default();
        self.scopes.iter().any(|s| {
            let allow_star = s == "*" && !required.starts_with("operator:");
            allow_star || s == required || (!service_prefix.is_empty() && s == &service_prefix)
        })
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
            cors_origins: Vec::new(),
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
        let kv = app.kv.clone();
        let limits = app.limits.clone();
        Self::build(security, Some(app), kv, limits)
    }

    pub(crate) fn for_operator(security: ServerSecurityConfig, op: OperatorPlaneState) -> Self {
        Self::build(security, None, op.kv.clone(), op.limits.clone())
    }

    fn build(
        security: ServerSecurityConfig,
        app: Option<AppState>,
        kv: DurableKv,
        limits: Arc<grdr_schema::limits::LimitsConfig>,
    ) -> Self {
        let rest_limit_cfg = crate::routes::rest::rate_limit::RateLimitConfig::from_limits(&limits);
        let device_limiter =
            crate::routes::rest::rate_limit::TenantRateLimiter::new(rest_limit_cfg);
        let device_unauth_limiter =
            crate::routes::rest::rate_limit::TenantRateLimiter::new(rest_limit_cfg);
        let device_ip_limiter = crate::routes::rest::rate_limit::TenantRateLimiter::new(
            crate::routes::rest::rate_limit::RateLimitConfig {
                window_seconds: 3600,
                default_limit: limits.server.enrolment.default_rate_per_hour.max(1),
                max_buckets: limits.server.rest.rate_limit_buckets,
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
            kv,
            limits,
            device_limiter,
            device_unauth_limiter,
            device_ip_limiter,
            trusted_proxies,
        }
    }

    pub(crate) fn kv(&self) -> &DurableKv {
        &self.kv
    }

    pub(crate) fn console_app(&self) -> Option<&AppState> {
        self.app.as_ref()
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
            header::HeaderName::from_static(ENROLMENT_CREDENTIAL_HEADER),
            header::HeaderName::from_static(ENROL_TOKEN_HEADER),
            header::HeaderName::from_static("connect-protocol-version"),
            header::HeaderName::from_static("connect-timeout-ms"),
            header::HeaderName::from_static("grdr-request-id"),
            header::HeaderName::from_static(crate::confirm::CONFIRM_HEADER),
            header::HeaderName::from_static(crate::confirm::PREVIEW_HEADER),
            header::HeaderName::from_static(crate::confirm::NONCE_HEADER),
            header::HeaderName::from_static(crate::confirm::TYPED_HEADER),
            header::HeaderName::from_static("x-grdr-passkey-proof"),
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
    let Some(app) = auth_state.console_app().cloned() else {
        let req_id = extract_request_id(request.headers());
        return unauthorized_response(
            &req_id,
            "Console plane application state unavailable.",
            "Target the Console listener rather than the Operator Plane.",
        );
    };
    if let Some(bff) = auth_state.security.bff.as_deref() {
        match bff.auth(&mut request, AuthPlane::Console).await {
            Ok(Some(ctx)) => {
                if matches!(
                    request.uri().path(),
                    "/grdr.api.overview.v1alpha1.OverviewService/IssueLiveTicket"
                        | "/grdr.api.overview.v1alpha1.OverviewService/LiveEvents"
                ) {
                    return crate::bff::Error::Forbidden.into_response();
                }
                request.extensions_mut().insert(crate::bff::ConsoleBrowser);
                return crate::bff::private_response(
                    run_console_request(&app, ctx, request, next).await,
                );
            }
            Ok(None) => {}
            Err(error) => return error.into_response(),
        }
    }
    let security = &auth_state.security;
    if let Some(ticket) = live_ticket(&request)
        && let Some(ctx) = app.consume_live_ticket(&ticket)
        && ctx.plane == AuthPlane::Console
    {
        return run_console_request(&app, ctx, request, next).await;
    }

    let Some(token) = bearer_token(request.headers()) else {
        let req_id = extract_request_id(request.headers());
        return unauthorized_response(
            &req_id,
            "Console sign-in required.",
            "Open the launch link from server startup or provide your configured console bearer token.",
        );
    };

    if is_operator_credential(security, token) {
        let req_id = extract_request_id(request.headers());
        return unauthorized_response(
            &req_id,
            "Operator plane credentials are isolated and rejected on Console origin (D-70).",
            "Authenticate with the tenant console token instead.",
        );
    }

    if let Some(ctx) = resolve_console_principal(security, token, request.headers(), app.org_id()) {
        let (ctx, request) = match with_step_up_proof(&auth_state, ctx, request).await {
            Ok(proved) => proved,
            Err(refusal) => return *refusal,
        };
        return run_console_request(&app, ctx, request, next).await;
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
                let extensions = request.extensions_mut();
                extensions.insert(ctx);
                extensions.insert(crate::bff::OperatorBrowser);
                return crate::bff::private_response(next.run(request).await);
            }
            Ok(None) => {}
            Err(error) => return error.into_response(),
        }
    }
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

    if crate::auth_principals::shared_operator_token_retired(security, token) {
        let req_id = extract_request_id(request.headers());
        return Err(Box::new(unauthorized_response(
            &req_id,
            "The shared operator token stops working once an operator account is enrolled or signs in (design/21 section 17).",
            "Sign in to the Operator Plane with your own account, or use your own token from the principals file.",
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
