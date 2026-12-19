// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, header};
use axum::response::Response;
use axum::routing::get;
use axum::{Extension, Router};
use grdr_proto::canonical::fleet::{
    LookupOrganisationRouteRequest, LookupOrganisationRouteResponse, LookupProviderRoutesRequest,
    LookupProviderRoutesResponse, Route,
};
use grdr_proto::common::{
    AuditClass, ConfirmClass, ErrorClass, IdempotencyLevel, MethodDescriptor, RateClass,
};
use jiff::Timestamp;

use super::fanout::{FanOut, Gathered};
use super::route::RouteSigner;
use super::{CODE_ROUTER_UNAVAILABLE, CODE_ROUTER_UNKNOWN};
use crate::connect_codec::{decode_connect_request, encode_connect_response, extract_request_id};
use crate::connect_error::{
    ApiError, ApiErrorInner, CODE_API_BAD_REQUEST, ConnectCode, encode_connect_error,
};
use crate::routes::rest::rate_limit::{self, TenantRateLimiter, TrafficClass};

pub(crate) const LOOKUP_ORGANISATION_ROUTE_PATH: &str =
    "/grdr.fleet.v1alpha1.RouterService/LookupOrganisationRoute";
pub(crate) const LOOKUP_PROVIDER_ROUTES_PATH: &str =
    "/grdr.fleet.v1alpha1.RouterService/LookupProviderRoutes";
const ROUTER_SERVICE: &str = "grdr.fleet.v1alpha1.RouterService";
const RATE_LIMIT_SCOPE: &str = "_router_lookup";
const UNKNOWN_PEER: &str = "unknown-peer";

/// What the router's handlers share: the shards they read, the key that signs, and the bounds
/// of `[server.router]`.
#[derive(Clone)]
pub(crate) struct RouterState {
    pub(crate) fanout: Arc<FanOut>,
    pub(crate) signer: Arc<RouteSigner>,
    pub(crate) limiter: TenantRateLimiter,
    pub(crate) caching: Caching,
    pub(crate) lookup_rate_per_window: u32,
    pub(crate) window_secs: i64,
    pub(crate) max_body_bytes: usize,
}

/// The `Cache-Control` of an answer a CDN or any cache in front of the router may hold.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Caching {
    pub(crate) max_age_s: u32,
    pub(crate) stale_if_error_s: u32,
}

const fn descriptor(method: &'static str, path: &'static str) -> MethodDescriptor {
    MethodDescriptor {
        service: ROUTER_SERVICE,
        method,
        path,
        idempotency: IdempotencyLevel::NoSideEffects,
        permission: "",
        audit: AuditClass::None,
        rate_class: RateClass::Health,
        confirm: ConfirmClass::None,
        mcp_exposed: false,
        collection: None,
    }
}

const LOOKUP_ORGANISATION: MethodDescriptor =
    descriptor("LookupOrganisationRoute", LOOKUP_ORGANISATION_ROUTE_PATH);
const LOOKUP_PROVIDER: MethodDescriptor =
    descriptor("LookupProviderRoutes", LOOKUP_PROVIDER_ROUTES_PATH);

pub(crate) fn router_app(state: RouterState) -> Router {
    Router::new()
        .route(
            LOOKUP_ORGANISATION_ROUTE_PATH,
            get(lookup_organisation).post(lookup_organisation),
        )
        .route(
            LOOKUP_PROVIDER_ROUTES_PATH,
            get(lookup_provider).post(lookup_provider),
        )
        .with_state(state)
}

async fn lookup_organisation(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    request: Request,
) -> Response {
    answer(
        &state,
        peer,
        request,
        &LOOKUP_ORGANISATION,
        |req: LookupOrganisationRouteRequest| {
            let state = state.clone();
            async move {
                let gathered = state.fanout.organisation(&req.organisation_id).await;
                let route = first_route(gathered, "organisation")?;
                Ok(LookupOrganisationRouteResponse {
                    route: Some(state.sign(&route)),
                })
            }
        },
    )
    .await
}

async fn lookup_provider(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    request: Request,
) -> Response {
    answer(
        &state,
        peer,
        request,
        &LOOKUP_PROVIDER,
        |req: LookupProviderRoutesRequest| {
            let state = state.clone();
            async move {
                let Gathered {
                    routes,
                    unavailable,
                } = state.fanout.provider(&req.provider_id).await;
                Ok(LookupProviderRoutesResponse {
                    routes: routes.iter().map(|route| state.sign(route)).collect(),
                    unavailable_shards: unavailable,
                })
            }
        },
    )
    .await
}

/// Rate limits the caller's network, decodes the request, runs `handle` and encodes the answer
/// with the cache headers of its kind.
async fn answer<Req, Resp, F, Fut>(
    state: &RouterState,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    request: Request,
    desc: &MethodDescriptor,
    handle: F,
) -> Response
where
    Req: prost::Message + serde::de::DeserializeOwned + Default,
    Resp: prost::Message + serde::Serialize,
    F: FnOnce(Req) -> Fut,
    Fut: std::future::Future<Output = Result<Resp, ApiError>>,
{
    let (parts, body) = request.into_parts();
    let request_id = extract_request_id(&parts.headers);
    let peer_ip = peer.map_or_else(
        || UNKNOWN_PEER.to_owned(),
        |Extension(ConnectInfo(addr))| addr.ip().to_string(),
    );
    let decision = state
        .limiter
        .check_with_limit(
            RATE_LIMIT_SCOPE,
            &peer_ip,
            TrafficClass::Critical,
            state.lookup_rate_per_window,
        )
        .await;
    if !decision.allowed {
        return rate_limit::rate_limited_response(&decision, state.window_secs);
    }
    let bytes = match axum::body::to_bytes(body, state.max_body_bytes).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return refuse(&parts, &request_id, too_large());
        }
    };
    let (encoding, message) = match decode_connect_request::<Req>(
        desc,
        &parts.method,
        &parts.headers,
        &parts.uri,
        &bytes,
    ) {
        Ok(decoded) => decoded,
        Err(err) => return refuse(&parts, &request_id, err),
    };
    match handle(message).await {
        Ok(response) => {
            let mut response = encode_connect_response(
                encoding,
                &parts.method,
                &parts.headers,
                &request_id,
                None,
                &response,
            );
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, state.caching.header());
            response
        }
        Err(err) => refuse(&parts, &request_id, err),
    }
}

fn refuse(parts: &axum::http::request::Parts, request_id: &str, err: ApiError) -> Response {
    let encoding =
        crate::connect_codec::negotiate_encoding(&parts.method, &parts.headers, &parts.uri)
            .unwrap_or(crate::connect_error::WireEncoding::Json);
    let mut response = encode_connect_error(encoding, request_id, &err);
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn first_route(
    gathered: Gathered,
    what: &str,
) -> Result<super::directory::OrganisationRoute, ApiError> {
    let Gathered {
        routes,
        unavailable,
    } = gathered;
    if let Some(route) = routes.into_iter().next() {
        return Ok(route);
    }
    if unavailable.is_empty() {
        return Err(ApiError::new(ApiErrorInner {
            code: ConnectCode::NotFound,
            grdr_code: CODE_ROUTER_UNKNOWN.into(),
            reason: "ORGANISATION_NOT_ROUTED".into(),
            class: ErrorClass::NotFound,
            message: format!("No cell is registered for that {what}."),
            fix: "Check the organisation identifier.".into(),
            metadata: BTreeMap::new(),
        }));
    }
    Err(ApiError::new(ApiErrorInner {
        code: ConnectCode::Unavailable,
        grdr_code: CODE_ROUTER_UNAVAILABLE.into(),
        reason: "DIRECTORY_UNAVAILABLE".into(),
        class: ErrorClass::Internal,
        message: "The directory did not answer, so the route is unknown.".into(),
        fix: "Retry after a short delay.".into(),
        metadata: BTreeMap::from([("shards".to_owned(), unavailable.join(","))]),
    }))
}

fn too_large() -> ApiError {
    ApiError::invalid_argument(
        CODE_API_BAD_REQUEST,
        "REQUEST_TOO_LARGE",
        "The request body is larger than the router accepts.",
        "Send only the organisation or provider identifier.",
    )
}

impl RouterState {
    fn sign(&self, route: &super::directory::OrganisationRoute) -> Route {
        self.signer.sign(route, Timestamp::now().as_second())
    }
}

impl Caching {
    fn header(self) -> HeaderValue {
        let text = format!(
            "public, max-age={}, stale-if-error={}",
            self.max_age_s, self.stale_if_error_s
        );
        HeaderValue::from_str(&text).unwrap_or_else(|_| HeaderValue::from_static("no-store"))
    }
}
