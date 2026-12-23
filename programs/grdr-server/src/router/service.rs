// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::Response;
use axum::routing::get;
use axum::{Extension, Router};
use grdr_ports::OrgId;
use grdr_proto::canonical::fleet::{
    LookupOrganisationRouteRequest, LookupOrganisationRouteResponse, LookupProviderRoutesRequest,
    LookupProviderRoutesResponse,
};
use grdr_proto::common::{
    AuditClass, ConfirmClass, ErrorClass, IdempotencyLevel, MethodDescriptor, RateClass,
};
use jiff::Timestamp;

use super::fanout::{FanOut, Gathered};
use super::route::RouteSigner;
use super::{CODE_ROUTER_UNAVAILABLE, CODE_ROUTER_UNKNOWN};
use crate::auth::{SecretToken, bearer_token, constant_time_eq};
use crate::connect_codec::{
    decode_connect_prost_request, encode_connect_prost_response, extract_request_id,
};
use crate::connect_error::{
    ApiError, ApiErrorInner, CODE_API_BAD_REQUEST, ConnectCode, encode_connect_error,
};
use crate::device_auth::{TrustedProxyCidr, client_ip};
use crate::routes::rest::rate_limit::{
    self, RateDecision, RateLimitConfig, TenantRateLimiter, TrafficClass,
};

pub(crate) const LOOKUP_ORGANISATION_ROUTE_PATH: &str =
    "/grdr.fleet.v1alpha1.RouterService/LookupOrganisationRoute";
pub(crate) const LOOKUP_PROVIDER_ROUTES_PATH: &str =
    "/grdr.fleet.v1alpha1.RouterService/LookupProviderRoutes";
const ROUTER_SERVICE: &str = "grdr.fleet.v1alpha1.RouterService";
const LIMITER_SHARDS: usize = 16;
const PROVIDER_ID_MAX_BYTES: usize = 128;

/// Sharded rate limiter keyed by normalized network prefix (IPv4 `/24`, IPv6 `/64`) so one
/// abusive subnet or shard cannot lock out unrelated callers behind a single global table cap.
#[derive(Clone)]
pub(crate) struct ShardedLimiter {
    shards: Arc<[TenantRateLimiter]>,
    limit_per_window: u32,
    window_secs: i64,
    scope: &'static str,
}

/// What the router's handlers share: the shards they read, the key that signs, the provider
/// credential, and the bounds of `[server.router]`.
#[derive(Clone)]
pub(crate) struct RouterState {
    pub(crate) fanout: Arc<FanOut>,
    pub(crate) signer: Arc<RouteSigner>,
    pub(crate) limiter: ShardedLimiter,
    pub(crate) trusted_proxies: Arc<Vec<TrustedProxyCidr>>,
    pub(crate) provider_token: Option<SecretToken>,
    pub(crate) provider_routes_max: usize,
    pub(crate) caching: Caching,
    pub(crate) max_body_bytes: usize,
    pub(crate) max_json_depth: usize,
}

/// The `Cache-Control` of an answer a CDN or any cache in front of the router may hold.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Caching {
    pub(crate) max_age_s: u32,
    pub(crate) stale_if_error_s: u32,
}

struct HandlerOutcome<Resp> {
    body: Resp,
    cacheable: bool,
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
        no_store: false,
    }
}

const LOOKUP_ORGANISATION: MethodDescriptor =
    descriptor("LookupOrganisationRoute", LOOKUP_ORGANISATION_ROUTE_PATH);
const LOOKUP_PROVIDER: MethodDescriptor =
    descriptor("LookupProviderRoutes", LOOKUP_PROVIDER_ROUTES_PATH);

impl ShardedLimiter {
    pub(crate) fn new(
        scope: &'static str,
        limit_per_window: u32,
        window_secs: i64,
        total_buckets: usize,
        bulk_shed_percent: u32,
        standard_shed_percent: u32,
    ) -> Self {
        let per_shard = (total_buckets / LIMITER_SHARDS).max(1);
        let cfg = RateLimitConfig {
            window_seconds: window_secs,
            default_limit: limit_per_window,
            max_buckets: per_shard,
            bulk_shed_percent,
            standard_shed_percent,
        };
        let shards: Vec<TenantRateLimiter> = (0..LIMITER_SHARDS)
            .map(|_| TenantRateLimiter::new(cfg))
            .collect();
        Self {
            shards: Arc::from(shards),
            limit_per_window,
            window_secs,
            scope,
        }
    }

    pub(crate) fn window_secs(&self) -> i64 {
        self.window_secs
    }

    pub(crate) async fn check(
        &self,
        headers: &HeaderMap,
        peer: Option<SocketAddr>,
        trusted_proxies: &[TrustedProxyCidr],
    ) -> RateDecision {
        let raw_ip = client_ip(headers, peer, trusted_proxies);
        let network = normalize_network(&raw_ip);
        let idx = shard_index(&network, self.shards.len());
        match self.shards.get(idx) {
            Some(limiter) => {
                limiter
                    .check_with_limit_evicting(
                        self.scope,
                        &network,
                        TrafficClass::Critical,
                        self.limit_per_window,
                    )
                    .await
            }
            None => RateDecision {
                allowed: false,
                limit: self.limit_per_window,
                remaining: 0,
                reset_seconds: self.window_secs.max(1),
                reason: "RATE_LIMIT_EXCEEDED",
            },
        }
    }
}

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
        false,
        |req: LookupOrganisationRouteRequest| {
            let state = state.clone();
            async move {
                let org_id = OrgId::new(&req.organisation_id).map_err(|_| {
                    ApiError::invalid_argument(
                        CODE_API_BAD_REQUEST,
                        "INVALID_ORGANISATION_ID",
                        "The organisation identifier is invalid.",
                        "Provide a canonical organisation identifier.",
                    )
                })?;
                let gathered = state.fanout.organisation(org_id.as_str()).await;
                let partial = !gathered.unavailable.is_empty();
                let route = first_route(gathered, "organisation")?;
                let signed = sign_all(Arc::clone(&state.signer), vec![route]).await?;
                Ok(HandlerOutcome {
                    body: LookupOrganisationRouteResponse {
                        route: signed.into_iter().next(),
                    },
                    cacheable: !partial,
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
        true,
        |req: LookupProviderRoutesRequest| {
            let state = state.clone();
            async move {
                validate_provider_id(&req.provider_id)?;
                let Gathered {
                    routes,
                    unavailable,
                } = state
                    .fanout
                    .provider(&req.provider_id, state.provider_routes_max)
                    .await;
                if routes.len() > state.provider_routes_max {
                    return Err(ApiError::new(ApiErrorInner {
                        code: ConnectCode::ResourceExhausted,
                        grdr_code: CODE_ROUTER_UNAVAILABLE.into(),
                        reason: "PROVIDER_ROUTES_LIMIT_EXCEEDED".into(),
                        class: ErrorClass::RateLimit,
                        message: "This provider has more organisations than one lookup may return."
                            .into(),
                        fix: "Raise server.router.provider_routes_max or shard the provider."
                            .into(),
                        metadata: BTreeMap::new(),
                    }));
                }
                let signed = sign_all(Arc::clone(&state.signer), routes).await?;
                Ok(HandlerOutcome {
                    body: LookupProviderRoutesResponse {
                        routes: signed,
                        unavailable_shards: unavailable,
                    },
                    // Provider membership is private and never publicly cached.
                    cacheable: false,
                })
            }
        },
    )
    .await
}

/// Rate limits the caller's network, optionally enforces provider auth, decodes the request,
/// runs `handle`, and emits `no-store` for private or degraded responses.
async fn answer<Req, Resp, F, Fut>(
    state: &RouterState,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    request: Request,
    desc: &MethodDescriptor,
    requires_provider_auth: bool,
    handle: F,
) -> Response
where
    Req: prost::Message + serde::de::DeserializeOwned + Default,
    Resp: prost::Message + serde::Serialize,
    F: FnOnce(Req) -> Fut,
    Fut: std::future::Future<Output = Result<HandlerOutcome<Resp>, ApiError>>,
{
    let (parts, body) = request.into_parts();
    let request_id = extract_request_id(&parts.headers);
    let peer_addr = peer.map(|Extension(ConnectInfo(addr))| addr);
    let decision = state
        .limiter
        .check(&parts.headers, peer_addr, &state.trusted_proxies)
        .await;
    if !decision.allowed {
        return rate_limit::rate_limited_response(&decision, state.limiter.window_secs());
    }
    if requires_provider_auth
        && !authorized_provider(&parts.headers, state.provider_token.as_deref())
    {
        return refuse(
            &parts,
            &request_id,
            ApiError::unauthenticated(
                "Provider route lookup requires the router provider bearer token.",
                "Configure --router-provider-token-file and send Authorization: Bearer <token>.",
            ),
        );
    }
    let bytes = match axum::body::to_bytes(body, state.max_body_bytes).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return refuse(&parts, &request_id, too_large());
        }
    };
    let (encoding, message) = match decode_connect_prost_request::<Req>(
        desc,
        &parts.method,
        &parts.headers,
        &parts.uri,
        &bytes,
        state.max_json_depth,
        state.max_body_bytes,
    ) {
        Ok(decoded) => decoded,
        Err(err) => return refuse(&parts, &request_id, err),
    };
    match handle(message).await {
        Ok(outcome) => {
            let mut response = encode_connect_prost_response(
                encoding,
                &parts.method,
                &parts.headers,
                &request_id,
                None,
                &outcome.body,
            );
            let cache_control = if outcome.cacheable {
                state.caching.header()
            } else {
                HeaderValue::from_static("no-store")
            };
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, cache_control);
            response
        }
        Err(err) => refuse(&parts, &request_id, err),
    }
}

fn authorized_provider(headers: &HeaderMap, expected: Option<&str>) -> bool {
    let (Some(expected), Some(presented)) = (expected, bearer_token(headers)) else {
        return false;
    };
    constant_time_eq(presented, expected)
}

fn validate_provider_id(provider_id: &str) -> Result<(), ApiError> {
    let valid = !provider_id.is_empty()
        && provider_id.len() <= PROVIDER_ID_MAX_BYTES
        && provider_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'));
    if valid {
        return Ok(());
    }
    Err(ApiError::invalid_argument(
        CODE_API_BAD_REQUEST,
        "INVALID_PROVIDER_ID",
        "The provider identifier is invalid.",
        "Provide a non-empty provider identifier up to 128 ASCII characters.",
    ))
}

async fn sign_all(
    signer: Arc<RouteSigner>,
    routes: Vec<super::directory::OrganisationRoute>,
) -> Result<Vec<grdr_proto::canonical::fleet::Route>, ApiError> {
    tokio::task::spawn_blocking(move || {
        let now_s = Timestamp::now().as_second();
        routes
            .iter()
            .map(|route| signer.sign(route, now_s))
            .collect()
    })
    .await
    .map_err(|_| {
        ApiError::new(ApiErrorInner {
            code: ConnectCode::Internal,
            grdr_code: CODE_ROUTER_UNAVAILABLE.into(),
            reason: "SIGNING_FAILED".into(),
            class: ErrorClass::Internal,
            message: "Routes could not be signed.".into(),
            fix: "Retry the request; check the router signing key if it persists.".into(),
            metadata: BTreeMap::new(),
        })
    })
}

fn normalize_network(raw: &str) -> String {
    match raw.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        Ok(IpAddr::V6(v6)) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                let [a, b, c, _] = v4.octets();
                return format!("{a}.{b}.{c}.0/24");
            }
            let masked = Ipv6Addr::from(u128::from(v6) & (!0u128 << 64));
            format!("{masked}/64")
        }
        Err(_) => raw.to_owned(),
    }
}

fn shard_index(network: &str, shard_count: usize) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in network.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let count = u64::try_from(shard_count.max(1)).unwrap_or(1);
    usize::try_from(hash % count).unwrap_or(0)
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

impl Caching {
    fn header(self) -> HeaderValue {
        let text = format!(
            "public, max-age={}, stale-if-error={}",
            self.max_age_s, self.stale_if_error_s
        );
        HeaderValue::from_str(&text).unwrap_or_else(|_| HeaderValue::from_static("no-store"))
    }
}
