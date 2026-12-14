// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Authentication request helpers and credential verification utilities.

use axum::Extension;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use grdr_server_config::valid_bearer_token;
use grdr_wire::enrolment_file::ENROLMENT_CREDENTIAL_HEADER;

use crate::connect_codec::extract_request_id;
use crate::connect_error::{ApiError, WireEncoding, encode_connect_error};
use crate::routes::rest::rate_limit::{self, TrafficClass};
use crate::store::AppState;

use super::{
    AuthContext, AuthPlane, EnrolmentVerifyState, LIVE_EVENTS, ServerSecurityConfig, tenant,
};

pub(super) async fn run_console_request(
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
        || (path == LIVE_EVENTS
            && !crate::access::permits(app, &ctx, crate::access::perm::OVERVIEW_READ))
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
    if let Err(err) = tenant::check_console_admission(app, &request) {
        return encode_connect_error(
            WireEncoding::Json,
            &extract_request_id(request.headers()),
            &err,
        );
    }
    request
        .extensions_mut()
        .insert(grdr_ports::TenantCtx::single(app.org_id().clone()));
    request.extensions_mut().insert(ctx);
    next.run(request).await
}

pub(crate) fn is_operator_credential(security: &ServerSecurityConfig, token: &str) -> bool {
    security
        .operator_token
        .as_deref()
        .is_some_and(|expected| constant_time_eq(token, expected))
        || security
            .principal_for_token(token, AuthPlane::Operator)
            .is_some()
}

pub(crate) fn live_ticket(request: &Request) -> Option<String> {
    if request.uri().path() != LIVE_EVENTS || request.headers().contains_key(header::AUTHORIZATION)
    {
        return None;
    }
    extract_query_param(request.uri().query()?, "ticket")
}

pub async fn verify_enrolment_credential(
    State(verify): State<EnrolmentVerifyState>,
    https: Option<Extension<crate::tls_listener::HttpsRequest>>,
    connect_info: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    headers: HeaderMap,
) -> Response {
    if https.is_none() {
        return (StatusCode::NOT_FOUND, [(header::CACHE_CONTROL, "no-store")]).into_response();
    }
    let peer_ip = connect_info
        .map(|Extension(ConnectInfo(addr))| addr.ip().to_string())
        .unwrap_or_else(|| "unknown-peer".to_owned());
    let decision = verify
        .limiter
        .check_with_limit(
            "_enrolment_verify",
            &peer_ip,
            TrafficClass::Critical,
            verify.rate_per_min_per_ip,
        )
        .await;
    if !decision.allowed {
        return rate_limit::rate_limited_response(&decision, verify.window_secs);
    }
    let supplied = single_header(&headers, ENROLMENT_CREDENTIAL_HEADER);
    let status = match (supplied, verify.expected.as_deref()) {
        (Some(value), Some(expected)) if constant_time_eq(value, expected) => {
            StatusCode::NO_CONTENT
        }
        _ => StatusCode::UNAUTHORIZED,
    };
    (status, [(header::CACHE_CONTROL, "no-store")]).into_response()
}

pub(super) fn unauthorized_response(request_id: &str, message: &str, next_step: &str) -> Response {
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
