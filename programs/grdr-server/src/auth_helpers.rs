// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Authentication request helpers and credential verification utilities.

use axum::extract::Request;
use axum::http::{HeaderMap, Method, header};
use axum::middleware::Next;
use axum::response::Response;
use grdr_server_config::valid_bearer_token;

use crate::connect_codec::extract_request_id;
use crate::connect_error::{ApiError, WireEncoding, encode_connect_error};
use crate::store::AppState;

use super::{AuthContext, AuthPlane, LIVE_EVENTS, ServerSecurityConfig, tenant};

pub(super) async fn run_console_request(
    app: &AppState,
    ctx: AuthContext,
    mut request: Request,
    next: Next,
) -> Response {
    use grdr_schema::cedar::{TenantAction, TenantCaller, tenant_allows};

    let caller = match ctx.kind {
        super::PrincipalKind::AgentSession => TenantCaller::AgentSession,
        super::PrincipalKind::Person
        | super::PrincipalKind::ServiceAccount
        | super::PrincipalKind::Device => TenantCaller::Account,
    };
    let path = request
        .extensions()
        .get::<axum::extract::OriginalUri>()
        .map_or_else(|| request.uri().path(), |orig| orig.0.path());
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
