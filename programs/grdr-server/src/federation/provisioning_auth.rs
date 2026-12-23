// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The sign-in of the SCIM routes: only the provisioning credential of an identity provider
//! connection signs a request in. A console token, a browser session, a service account token or
//! an operator credential is refused with the same answer as a guess, so no refusal tells a
//! caller whether something else it holds is valid.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::Next;
use axum::response::Response;

use super::idp_credential;
use crate::auth::{AuthLayerState, bearer_token, unauthorized_response};
use crate::connect_codec::extract_request_id;
use crate::routes::rest::rate_limit::{TrafficClass, rate_limited_response};

const LIMITER_SCOPE: &str = "provisioning-unauth";

pub async fn require_provisioning_auth(
    State(auth_state): State<AuthLayerState>,
    mut request: Request,
    next: Next,
) -> Response {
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
    let limiter = &auth_state.console_unauth_limiter;
    if let Some(decision) = limiter
        .peek(LIMITER_SCOPE, &peer_ip, TrafficClass::Critical)
        .await
    {
        return rate_limited_response(&decision, window_secs);
    }
    let caller = bearer_token(request.headers())
        .and_then(|token| idp_credential::authenticate(&auth_state.app.kv, token));
    if let Some(ctx) = caller {
        idp_credential::record_use(&auth_state.app, &ctx);
        request.extensions_mut().insert(ctx);
        return next.run(request).await;
    }
    let decision = limiter
        .check(LIMITER_SCOPE, &peer_ip, TrafficClass::Critical)
        .await;
    if !decision.allowed {
        return rate_limited_response(&decision, window_secs);
    }
    unauthorized_response(
        &extract_request_id(request.headers()),
        "A provisioning credential is required.",
        "Send the identity provider connection's credential as a Bearer token; console and operator credentials are not accepted here.",
    )
}
