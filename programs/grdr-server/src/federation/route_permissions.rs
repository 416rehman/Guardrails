// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The catalogue permission each authenticated federation route needs, read from `routes.json`,
//! which the permission lint checks against the catalogue. A route the file does not declare is
//! refused.

use std::sync::OnceLock;

use axum::body::Body;
use axum::extract::{MatchedPath, State};
use axum::http::Request;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::auth::AuthContext;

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

/// Runs a federation route only for a console caller whose roles grant the route's permission.
pub(super) async fn require_route_permission(
    State(st): State<FederationState>,
    matched: Option<MatchedPath>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let permission = matched.and_then(|m| permission_for(request.method().as_str(), m.as_str()));
    let Some(permission) = permission else {
        return api_denied("this route names no permission, so it is refused").into_response();
    };
    let auth = request.extensions().get::<AuthContext>();
    if let Err(err) = require_console_permission(&st.app, auth, permission) {
        return err.into_response();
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
        assert_eq!(permission_for("PUT", "/scim/v2/Users/{id}"), None);
        assert!(parse(r#"{"schema_version":2,"routes":[]}"#).is_err());
    }

    /// Every declared route refuses a console caller whose roles grant nothing, before the handler
    /// reads the request.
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
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{} {}",
                route.method,
                route.path
            );
        }
    }
}
