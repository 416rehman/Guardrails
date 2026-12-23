// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![cfg_attr(not(test), deny(clippy::arithmetic_side_effects))]

#[path = "http_routes_validate.rs"]
mod validate;

use std::fmt;
use std::sync::{Arc, OnceLock};

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request};
use axum::handler::Handler;
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, delete, get, post};
use serde::Deserialize;
use serde_json::json;

#[cfg(test)]
use validate::{live_catalog, validate_manifest_with_catalog};

pub const CODE_API_ROUTE_TABLE: &str = "GRDR-API-0023";
pub(super) const MANIFEST_SCHEMA: &str = "grdr.http-routes.v1";
const EMBEDDED_ROUTES_TOML: &str = include_str!("../../../contracts/http-routes.toml");

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RouteTableError {
    message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub(crate) enum HttpMethod {
    Get,
    Post,
    Patch,
    Delete,
    Put,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ListenerKind {
    Api,
    Operator,
    Management,
    Metrics,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RoutePlane {
    Console,
    Operator,
    Both,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RouteAuth {
    Public,
    ConsoleSession,
    Bearer,
    ClientAuth,
    VendorSignature,
    DeviceProof,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RouteCondition {
    Bff,
    Passkeys,
    Oidc,
    Saml,
    OperatorBootstrap,
    ConsoleLaunch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RouteReason {
    Standard,
    BrowserNavigation,
    VendorCallback,
    Probe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OwnerModule {
    Federation,
    Bff,
    Oidc,
    Saml,
    Passkeys,
    Bootstrap,
    McpServer,
    Vpa,
    Chat,
    ConsoleLaunch,
    Listeners,
    Metrics,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
pub(crate) enum OpenApiGroup {
    #[serde(rename = "scim")]
    Scim,
    #[serde(rename = "oauth-oidc")]
    OauthOidc,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HttpRouteSpec {
    pub(crate) id: String,
    pub(crate) path: String,
    pub(crate) methods: Vec<HttpMethod>,
    pub(crate) listener: ListenerKind,
    pub(crate) plane: RoutePlane,
    pub(crate) auth: RouteAuth,
    #[serde(default)]
    pub(crate) condition: Option<RouteCondition>,
    pub(crate) reason: RouteReason,
    #[serde(default)]
    pub(crate) standard: Option<String>,
    pub(crate) owner: OwnerModule,
    #[serde(default)]
    pub(crate) openapi: Option<OpenApiGroup>,
    pub(crate) handler: String,
}

#[derive(Debug, Clone)]
pub(crate) struct HttpRoutesManifest {
    routes: Vec<HttpRouteSpec>,
}

pub(crate) type RouteHandlerTable<S> = &'static [(&'static str, fn() -> RouteBinding<S>)];

pub(crate) struct RouteBinding<S> {
    pub(crate) methods: Vec<HttpMethod>,
    pub(crate) router: MethodRouter<S>,
}

impl RouteTableError {
    pub(super) fn new(message: impl Into<String>) -> Self {
        Self {
            message: format!("{CODE_API_ROUTE_TABLE}: {}", message.into()),
        }
    }
}

impl fmt::Display for RouteTableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RouteTableError {}

impl HttpMethod {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Put => "PUT",
        }
    }
}

impl OwnerModule {
    pub(crate) const ALL: [Self; 12] = [
        Self::Federation,
        Self::Bff,
        Self::Oidc,
        Self::Saml,
        Self::Passkeys,
        Self::Bootstrap,
        Self::McpServer,
        Self::Vpa,
        Self::Chat,
        Self::ConsoleLaunch,
        Self::Listeners,
        Self::Metrics,
    ];

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Federation => "federation",
            Self::Bff => "bff",
            Self::Oidc => "oidc",
            Self::Saml => "saml",
            Self::Passkeys => "passkeys",
            Self::Bootstrap => "bootstrap",
            Self::McpServer => "mcp_server",
            Self::Vpa => "vpa",
            Self::Chat => "chat",
            Self::ConsoleLaunch => "console_launch",
            Self::Listeners => "listeners",
            Self::Metrics => "metrics",
        }
    }
}

impl HttpRouteSpec {
    pub(crate) fn serves_plane(&self, plane: RoutePlane) -> bool {
        self.plane == RoutePlane::Both || self.plane == plane
    }
}

impl HttpRoutesManifest {
    pub(super) fn new(routes: Vec<HttpRouteSpec>) -> Self {
        Self { routes }
    }

    pub(crate) fn routes(&self) -> &[HttpRouteSpec] {
        &self.routes
    }

    pub(crate) fn path_for(&self, id: &str) -> Option<&str> {
        self.routes
            .iter()
            .find(|entry| entry.id == id)
            .map(|entry| entry.path.as_str())
    }
}

impl<S: Clone + Send + Sync + 'static> RouteBinding<S> {
    pub(crate) fn get<H, T>(handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        Self {
            methods: vec![HttpMethod::Get],
            router: get(handler),
        }
    }

    pub(crate) fn post<H, T>(handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        Self {
            methods: vec![HttpMethod::Post],
            router: post(handler),
        }
    }

    pub(crate) fn delete<H, T>(handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        Self {
            methods: vec![HttpMethod::Delete],
            router: delete(handler),
        }
    }

    pub(crate) fn and_get<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        if !self.methods.contains(&HttpMethod::Get) {
            self.router = self.router.get(handler);
        }
        self.methods.push(HttpMethod::Get);
        self
    }

    pub(crate) fn and_post<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        if !self.methods.contains(&HttpMethod::Post) {
            self.router = self.router.post(handler);
        }
        self.methods.push(HttpMethod::Post);
        self
    }

    pub(crate) fn and_put<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        if !self.methods.contains(&HttpMethod::Put) {
            self.router = self.router.put(handler);
        }
        self.methods.push(HttpMethod::Put);
        self
    }

    pub(crate) fn and_patch<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        if !self.methods.contains(&HttpMethod::Patch) {
            self.router = self.router.patch(handler);
        }
        self.methods.push(HttpMethod::Patch);
        self
    }

    pub(crate) fn and_delete<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        if !self.methods.contains(&HttpMethod::Delete) {
            self.router = self.router.delete(handler);
        }
        self.methods.push(HttpMethod::Delete);
        self
    }

    pub(crate) fn with_body_limit(mut self, max_bytes: usize) -> Self {
        self.router = self.router.layer(DefaultBodyLimit::max(max_bytes));
        self
    }
}

pub(crate) fn ids_from_table<S>(table: RouteHandlerTable<S>) -> impl Iterator<Item = &'static str> {
    table.iter().map(|(id, _)| *id)
}

pub(crate) fn binding_from_table<S>(
    table: RouteHandlerTable<S>,
    id: &str,
) -> Option<RouteBinding<S>> {
    table
        .iter()
        .find(|(key, _)| *key == id)
        .map(|(_, build)| build())
}

pub(crate) fn validate_boot_routes() -> Result<&'static HttpRoutesManifest, RouteTableError> {
    static MANIFEST: OnceLock<Result<HttpRoutesManifest, RouteTableError>> = OnceLock::new();
    match MANIFEST.get_or_init(|| {
        validate::validate_manifest_with_catalog(EMBEDDED_ROUTES_TOML, validate::live_catalog)
    }) {
        Ok(manifest) => Ok(manifest),
        Err(err) => Err(err.clone()),
    }
}

pub(crate) fn try_path_for(id: &str) -> Result<&'static str, RouteTableError> {
    let manifest = validate_boot_routes()?;
    manifest.path_for(id).ok_or_else(|| {
        RouteTableError::new(format!(
            "route id `{id}` not found in contracts/http-routes.toml"
        ))
    })
}

pub(crate) fn mount_owner_routes<S, P, F>(
    owner: OwnerModule,
    listener: ListenerKind,
    plane: RoutePlane,
    predicate: P,
    binding_for: F,
) -> Result<Router<S>, RouteTableError>
where
    S: Clone + Send + Sync + 'static,
    P: Fn(&HttpRouteSpec) -> bool,
    F: Fn(&str) -> Option<RouteBinding<S>>,
{
    let manifest = validate_boot_routes()?;
    mount_owner_routes_from(manifest, owner, listener, plane, predicate, binding_for)
}

pub(crate) fn mount_owner_routes_from<S, P, F>(
    manifest: &HttpRoutesManifest,
    owner: OwnerModule,
    listener: ListenerKind,
    plane: RoutePlane,
    predicate: P,
    binding_for: F,
) -> Result<Router<S>, RouteTableError>
where
    S: Clone + Send + Sync + 'static,
    P: Fn(&HttpRouteSpec) -> bool,
    F: Fn(&str) -> Option<RouteBinding<S>>,
{
    let mut router = Router::new();
    for entry in manifest.routes().iter().filter(|entry| {
        entry.owner == owner
            && entry.listener == listener
            && entry.serves_plane(plane)
            && predicate(entry)
    }) {
        let Some(binding) = binding_for(&entry.handler) else {
            return Err(RouteTableError::new(format!(
                "missing handler `{}` for `{}`",
                entry.handler, entry.id
            )));
        };
        router = router.route(&entry.path, binding.router);
    }
    Ok(router)
}

/// Answers 404 on the paths of the operational listeners, so a page served for unmatched
/// paths (the web Console) never stands in for `/livez`, `/readyz` or `/metrics`.
pub(crate) fn refuse_operational_paths(router: Router) -> Router {
    let paths: Arc<[String]> = validate_boot_routes()
        .map(|manifest| {
            manifest
                .routes()
                .iter()
                .filter(|entry| entry.reason == RouteReason::Probe)
                .map(|entry| entry.path.clone())
                .collect()
        })
        .unwrap_or_default();
    router.layer(middleware::from_fn(move |request: Request, next: Next| {
        let paths = Arc::clone(&paths);
        async move {
            let requested = request.uri().path();
            let operational = paths.iter().any(|path| {
                requested == path || requested.strip_suffix('/') == Some(path.as_str())
            });
            if operational {
                return StatusCode::NOT_FOUND.into_response();
            }
            next.run(request).await
        }
    }))
}

pub(crate) fn route_table_error_response(err: &RouteTableError) -> Response {
    let body = json!({
        "code": "internal",
        "reason": "HTTP_ROUTE_TABLE_INVALID",
        "message": err.to_string(),
    });
    (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(body)).into_response()
}

#[cfg(test)]
pub(crate) fn fail_closed_router(err: RouteTableError) -> Router {
    Router::new().fallback(move || {
        let err = err.clone();
        async move { route_table_error_response(&err) }
    })
}

#[cfg(test)]
#[path = "http_routes_tests.rs"]
mod tests;
