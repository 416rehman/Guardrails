// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The catalogue permission each authenticated federation route needs, read from `routes.json`,
//! which the permission lint checks against the catalogue. A route the file does not declare is
//! refused.

use std::sync::OnceLock;

use axum::body::Body;
use axum::extract::{MatchedPath, State};
use axum::http::header::ALLOW;
use axum::http::{Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::auth::{AuthContext, PrincipalKind};

use super::runtime::{api_denied, require_console_permission};
use super::types::FederationState;

const ROUTES_JSON: &str = include_str!("routes.json");
const SCHEMA_VERSION: u32 = 1;

static ROUTES: OnceLock<Result<Vec<RouteSpec>, String>> = OnceLock::new();

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteManifest {
    schema_version: u32,
    routes: Vec<RouteSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteSpec {
    method: String,
    path: String,
    permission: String,
    /// Read by the permission lint: a POST that changes nothing may name a read permission.
    #[serde(default, rename = "read_only")]
    _read_only: bool,
}

fn parse(raw: &str) -> Result<Vec<RouteSpec>, String> {
    let manifest: RouteManifest = serde_json::from_str(raw).map_err(|e| e.to_string())?;
    if manifest.schema_version != SCHEMA_VERSION {
        return Err(format!(
            "unsupported schema_version {}",
            manifest.schema_version
        ));
    }
    Ok(manifest.routes)
}

/// The permission the route `path` (its template) needs for `method`.
fn permission_for(method: &str, path: &str) -> Option<&'static str> {
    ROUTES
        .get_or_init(|| parse(ROUTES_JSON))
        .as_ref()
        .ok()?
        .iter()
        .find(|r| r.path == path && r.method.eq_ignore_ascii_case(method))
        .map(|r| r.permission.as_str())
}

/// The methods `routes.json` declares for the route `path`, upper case and comma separated.
fn declared_methods(path: &str) -> Option<String> {
    let routes = ROUTES.get_or_init(|| parse(ROUTES_JSON)).as_ref().ok()?;
    let methods: Vec<String> = routes
        .iter()
        .filter(|r| r.path == path)
        .map(|r| r.method.to_ascii_uppercase())
        .collect();
    (!methods.is_empty()).then(|| methods.join(", "))
}

/// The permission a request's route needs, or the refusal when `routes.json` names none.
fn required_permission(
    matched: Option<&MatchedPath>,
    request: &Request<Body>,
) -> Result<&'static str, Response> {
    let path = matched.map(MatchedPath::as_str);
    let permission = path.and_then(|p| permission_for(request.method().as_str(), p));
    permission.ok_or_else(|| match path.and_then(declared_methods) {
        Some(allow) => (StatusCode::METHOD_NOT_ALLOWED, [(ALLOW, allow)]).into_response(),
        None => api_denied("this route names no permission, so it is refused").into_response(),
    })
}

/// Runs a federation route only for a console caller whose roles grant the route's permission.
pub(super) async fn require_route_permission(
    State(st): State<FederationState>,
    matched: Option<MatchedPath>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let permission = match required_permission(matched.as_ref(), &request) {
        Ok(permission) => permission,
        Err(refusal) => return refusal,
    };
    let auth = request.extensions().get::<AuthContext>();
    if let Err(err) = require_console_permission(&st.app, auth, permission) {
        return err.into_response();
    }
    next.run(request).await
}

/// Runs a federation route only for a provisioning credential whose scope names the route's
/// permission. A credential holds no role, so nothing but its scope can grant.
pub(super) async fn require_route_scope(
    matched: Option<MatchedPath>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let permission = match required_permission(matched.as_ref(), &request) {
        Ok(permission) => permission,
        Err(refusal) => return refusal,
    };
    let in_scope = request
        .extensions()
        .get::<AuthContext>()
        .is_some_and(|auth| {
            auth.kind == PrincipalKind::IdentityProvider && auth.has_token_scope(permission)
        });
    if !in_scope {
        return api_denied("this credential's scope does not include this route").into_response();
    }
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_declaration_parses_and_names_catalogue_permissions() {
        let routes = parse(ROUTES_JSON).unwrap();
        assert!(!routes.is_empty());
        for route in &routes {
            assert!(
                grdr_schema::access::catalogue()
                    .is_ok_and(|c| c.permission(&route.permission).is_some()),
                "{} {}",
                route.method,
                route.path
            );
        }
        assert_eq!(
            permission_for("PATCH", "/scim/v2/Users/{id}"),
            Some("idp.manage")
        );
        assert_eq!(
            permission_for("PUT", "/scim/v2/Users/{id}"),
            Some("idp.manage")
        );
        assert_eq!(permission_for("POST", "/scim/v2/Users/{id}"), None);
        assert!(parse(r#"{"schema_version":2,"routes":[]}"#).is_err());
    }

    /// Every declared route refuses a console caller whose roles grant nothing, before the handler
    /// reads the request; the SCIM routes refuse every console caller.
    #[tokio::test]
    async fn every_route_refuses_a_caller_without_its_permission() {
        use axum::http::StatusCode;
        use tower::ServiceExt as _;

        use crate::auth::{
            AuthPlane, ConfirmAssertion, PrincipalIdentity, PrincipalKind, ServerSecurityConfig,
        };
        use crate::store::{AppState, StorageBackend};

        let mut security = ServerSecurityConfig::default();
        security.principal_tokens.insert(
            "no-roles".into(),
            PrincipalIdentity {
                principal_id: "usr_none".into(),
                tenant_id: "org-default".into(),
                plane: AuthPlane::Console,
                kind: PrincipalKind::ServiceAccount,
                roles: Vec::new(),
                assurance: ConfirmAssertion::None,
            },
        );
        let state = AppState::init(StorageBackend::Memory, true).unwrap();
        let app = crate::routes::build_router_with_security(state, None, security);
        for route in parse(ROUTES_JSON).unwrap() {
            let request = Request::builder()
                .method(route.method.to_uppercase().as_str())
                .uri(route.path.replace("{id}", "x"))
                .header("authorization", "Bearer no-roles")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap();
            let status = app.clone().oneshot(request).await.unwrap().status();
            let expected = if route.path.starts_with("/scim/") {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::FORBIDDEN
            };
            assert_eq!(status, expected, "{} {}", route.method, route.path);
        }
    }
}
