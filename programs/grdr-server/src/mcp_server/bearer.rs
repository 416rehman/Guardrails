// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `/mcp` accepts only OAuth access tokens issued by this server's authorization server.
//! Static console tokens never authenticate here, and the audience is the token's own `aud`.

use axum::Json;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::auth::{
    AuthContext, AuthPlane, ConfirmAssertion, LifecycleAdmission, PrincipalKind,
    ServerSecurityConfig, bearer_token, lifecycle_admission,
};
use crate::federation::FederationState;
use crate::http_routes::{RouteTableError, route_table_error_response};

use super::{
    canonical_mcp_origins, mcp_path, protected_resource_metadata_path, resolve_request_origin,
};

const AGENT_PRINCIPAL_PREFIX: &str = "agent:";

#[derive(Clone)]
pub struct McpAuthState {
    pub security: ServerSecurityConfig,
    pub federation: FederationState,
}

#[derive(Clone)]
pub(super) struct McpOrigin(pub String);

/// The organisation's lifecycle allows reads only, so proposal tools are refused.
#[derive(Clone, Copy)]
pub(super) struct McpReadOnly;

pub(super) fn canonical_resources(
    security: Option<&ServerSecurityConfig>,
    public_url: &str,
) -> Result<Vec<String>, RouteTableError> {
    let path = mcp_path()?;
    Ok(canonical_mcp_origins(security, public_url)
        .into_iter()
        .map(|origin| format!("{origin}{path}"))
        .collect())
}

pub(super) async fn require_mcp_bearer(
    State(state): State<McpAuthState>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    let public_url = state.federation.issuer_url().await;
    let origin = resolve_request_origin(request.headers(), Some(&state.security), &public_url);
    let Some(token) = bearer_token(request.headers()) else {
        return unauthorized_challenge(&origin, "A bearer access token is required.");
    };
    let resources = match canonical_resources(Some(&state.security), &public_url) {
        Ok(resources) => resources,
        Err(err) => return route_table_error_response(&err),
    };
    let verified = match state
        .federation
        .verify_resource_token(token, &resources)
        .await
    {
        Ok(verified) => verified,
        Err(err) => return unauthorized_challenge(&origin, err.message()),
    };
    if verified.tenant_id != state.federation.app.org_id().as_str() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "insufficient_scope"})),
        )
            .into_response();
    }
    match lifecycle_admission(&state.federation.app) {
        Ok(LifecycleAdmission::Full) => {}
        Ok(LifecycleAdmission::ReadOnly) => {
            request.extensions_mut().insert(McpReadOnly);
        }
        Ok(LifecycleAdmission::Closed) | Err(_) => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "organisation_unavailable",
                    "message": "This organisation is not available.",
                })),
            )
                .into_response();
        }
    }
    request.extensions_mut().insert(McpOrigin(origin));
    request
        .extensions_mut()
        .insert(grdr_ports::TenantCtx::single(
            state.federation.app.org_id().clone(),
        ));
    let roles = state
        .federation
        .app
        .role_bindings
        .roles(&verified.tenant_id, &verified.sponsor_id);
    request.extensions_mut().insert(AuthContext {
        principal_id: format!("{AGENT_PRINCIPAL_PREFIX}{}", verified.subject),
        tenant_id: verified.tenant_id,
        plane: AuthPlane::Console,
        kind: PrincipalKind::AgentSession,
        roles,
        token_scopes: Some(verified.scopes),
        sponsor: Some(verified.sponsor_id),
        confirmation: ConfirmAssertion::None,
    });
    next.run(request).await
}

pub(super) fn unauthorized_challenge(origin: &str, msg: &str) -> Response {
    let metadata_path = match protected_resource_metadata_path() {
        Ok(path) => path,
        Err(err) => return route_table_error_response(&err),
    };
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": "invalid_token",
            "message": msg,
        })),
    )
        .into_response();
    let challenge =
        format!(r#"Bearer error="invalid_token", resource_metadata="{origin}{metadata_path}""#,);
    if let Ok(hv) = HeaderValue::from_str(&challenge) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, hv);
    }
    resp
}
