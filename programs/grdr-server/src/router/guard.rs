// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Extension;
use axum::Router;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use futures_util::future::BoxFuture;
use grdr_model::CodedError;
use grdr_ports::OrgId;
use grdr_proto::canonical::fleet::Route;
use grdr_proto::common::ErrorClass;
use tracing::warn;

use super::CODE_ROUTER_WRONG_CELL;
use super::service::ShardedLimiter;
use crate::auth::AuthContext;
use crate::connect_codec::{extract_request_id, negotiate_encoding};
use crate::connect_error::{
    ApiError, ApiErrorInner, ConnectCode, WireEncoding, encode_connect_error,
};
use crate::device_auth::TrustedProxyCidr;
use crate::routes::rest::rate_limit;
use crate::targets::{ListenerRole, TargetTable, Tier};

/// The header a client that resolved its cell through the router sends with each request, naming
/// the organisation it believes this cell hosts.
pub(crate) const ORGANISATION_HEADER: &str = "grdr-organisation";

/// Where a cell learns which cell hosts an organisation.
pub(crate) trait RouteSource: Send + Sync + 'static {
    /// The verified route of `organisation_id`, or none when the router does not know it.
    fn lookup<'a>(
        &'a self,
        organisation_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<Route>, CodedError>>;
}

/// Optional rate-limit and target-table checks wired onto `CellGuard` in production.
#[derive(Clone)]
pub(crate) struct CellGuardControls {
    pub(crate) table: Arc<TargetTable>,
    pub(crate) limiter: ShardedLimiter,
    pub(crate) trusted_proxies: Arc<Vec<TrustedProxyCidr>>,
}

/// Answers a request that names an organisation hosted by another cell with 421. Signed routing
/// metadata is returned only to authenticated callers whose tenant matches the header; Tier 0
/// paths and unowned paths skip outbound router lookups.
#[derive(Clone)]
pub(crate) struct CellGuard {
    cell_id: Arc<str>,
    source: Arc<dyn RouteSource>,
    controls: Option<CellGuardControls>,
}

impl CellGuard {
    #[cfg(test)]
    pub(crate) fn new(cell_id: &str, source: Arc<dyn RouteSource>) -> Self {
        Self {
            cell_id: Arc::from(cell_id),
            source,
            controls: None,
        }
    }

    pub(crate) fn with_controls(
        cell_id: &str,
        source: Arc<dyn RouteSource>,
        controls: CellGuardControls,
    ) -> Self {
        Self {
            cell_id: Arc::from(cell_id),
            source,
            controls: Some(controls),
        }
    }

    /// Attaches the guard inside `TargetLayers` or on a matched authenticated route group.
    #[cfg(test)]
    pub(crate) fn wrap(&self, router: Router) -> Router {
        router.layer(middleware::from_fn_with_state(self.clone(), check_cell))
    }

    pub(crate) fn wrap_route_layer<S>(&self, router: Router<S>) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        router.route_layer(middleware::from_fn_with_state(self.clone(), check_cell))
    }
}

async fn check_cell(State(guard): State<CellGuard>, request: Request, next: Next) -> Response {
    if let Some(controls) = &guard.controls {
        let Some(owner) = controls
            .table
            .owner_of(ListenerRole::Api, request.uri().path())
        else {
            return next.run(request).await;
        };
        if owner.tier == Tier::Zero {
            return next.run(request).await;
        }
    }
    let Some(organisation) = named_organisation(&request) else {
        return next.run(request).await;
    };
    let auth = request.extensions().get::<AuthContext>().cloned();
    if let Some(ctx) = &auth
        && organisation.as_str() != ctx.tenant_id
    {
        return organisation_mismatch(&request);
    }
    if let Some(controls) = &guard.controls {
        let peer = request
            .extensions()
            .get::<Extension<ConnectInfo<SocketAddr>>>()
            .map(|Extension(ConnectInfo(addr))| *addr)
            .or_else(|| {
                request
                    .extensions()
                    .get::<ConnectInfo<SocketAddr>>()
                    .map(|ConnectInfo(addr)| *addr)
            });
        let decision = controls
            .limiter
            .check(request.headers(), peer, &controls.trusted_proxies)
            .await;
        if !decision.allowed {
            return rate_limit::rate_limited_response(&decision, controls.limiter.window_secs());
        }
    }
    match guard.source.lookup(organisation.as_str()).await {
        Ok(Some(route)) if *route.cell_id != *guard.cell_id => {
            wrong_cell(&request, &route, auth.is_some())
        }
        Ok(_) => next.run(request).await,
        Err(err) => {
            warn!(code = %err.code, message = %err.message, "Could not check the organisation against the router");
            next.run(request).await
        }
    }
}

fn named_organisation(request: &Request) -> Option<OrgId> {
    let value = request.headers().get(ORGANISATION_HEADER)?.to_str().ok()?;
    OrgId::new(value.trim()).ok()
}

fn organisation_mismatch(request: &Request) -> Response {
    let err = ApiError::new(ApiErrorInner {
        code: ConnectCode::PermissionDenied,
        grdr_code: CODE_ROUTER_WRONG_CELL.into(),
        reason: "ORGANISATION_MISMATCH".into(),
        class: ErrorClass::Permission,
        message: "The organisation header does not match the authenticated tenant.".into(),
        fix: "Send requests with the organisation identifier belonging to your credentials.".into(),
        metadata: BTreeMap::new(),
    });
    encode_refusal(request, &err, None)
}

fn wrong_cell(request: &Request, route: &Route, authenticated: bool) -> Response {
    let metadata = if authenticated {
        BTreeMap::from([
            ("cell_id".to_owned(), route.cell_id.clone()),
            ("cell_origin".to_owned(), route.cell_origin.clone()),
            ("region".to_owned(), route.region.clone()),
            ("directory_rev".to_owned(), route.directory_rev.to_string()),
            ("ttl_s".to_owned(), route.ttl_s.to_string()),
            ("issued_at_s".to_owned(), route.issued_at_s.to_string()),
            ("key_id".to_owned(), route.key_id.clone()),
            ("signature".to_owned(), route.signature.clone()),
        ])
    } else {
        BTreeMap::new()
    };
    let err = ApiError::new(ApiErrorInner {
        code: ConnectCode::FailedPrecondition,
        grdr_code: CODE_ROUTER_WRONG_CELL.into(),
        reason: "WRONG_CELL".into(),
        class: ErrorClass::Conflict,
        message: "This cell does not host that organisation.".into(),
        fix: if authenticated {
            "Send the request to the cell named in the route and cache the route for its ttl."
        } else {
            "Authenticate and resolve your cell through the router."
        }
        .into(),
        metadata,
    });
    encode_refusal(request, &err, Some(StatusCode::MISDIRECTED_REQUEST))
}

fn encode_refusal(request: &Request, err: &ApiError, http_status: Option<StatusCode>) -> Response {
    let encoding = negotiate_encoding(request.method(), request.headers(), request.uri())
        .unwrap_or(WireEncoding::Json);
    let mut response = encode_connect_error(encoding, &extract_request_id(request.headers()), err);
    if !encoding.is_framed()
        && let Some(status) = http_status
    {
        *response.status_mut() = status;
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
