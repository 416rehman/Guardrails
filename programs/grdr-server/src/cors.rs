// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Cross-origin access to the API listener for browser clients: which pages may call, what the
//! preflight answers, and the refusal of every other origin before authentication.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::header::{self, HeaderValue, InvalidHeaderValue};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use grdr_proto::common::ErrorClass;
use grdr_schema::limits::ServerRestLimits;
use grdr_server_config::AllowedOrigin;
use tracing::warn;

use crate::bff::Bff;
use crate::connect_codec::extract_request_id;
use crate::connect_error::{
    ApiError, ApiErrorInner, ConnectCode, WireEncoding, encode_connect_error,
};
use crate::federation::FederationState;
use crate::http_routes::RouteTableError;
use crate::store::AppState;
use crate::wire_headers::{
    API_PROTOCOLS, ProtocolHeaders, allowed_request_headers, exposed_response_headers,
};

pub(crate) const CODE_API_ORIGIN_REFUSED: &str = "GRDR-API-0024";

const ALLOWED_METHODS: &str = "GET, POST, OPTIONS";
const PREFLIGHT_VARY: &str =
    "origin, access-control-request-method, access-control-request-headers";

/// Why the gate refused a request, as a bounded label for logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    NotAllowed,
    Malformed,
}

/// What the request's `Origin` header says about who is calling.
enum Caller<'s, 'h> {
    NoOrigin,
    Listed(&'s ListedOrigin),
    Other(&'h str),
    Malformed,
}

struct ListedOrigin {
    origin: AllowedOrigin,
    value: HeaderValue,
}

struct Policy {
    listed: Vec<ListedOrigin>,
    allow_headers: HeaderValue,
    expose_headers: HeaderValue,
    max_age: HeaderValue,
}

/// The origins an administrator listed, with the preflight answer built for them.
#[derive(Clone)]
pub(crate) struct BrowserOrigins(Arc<Policy>);

/// Refuses requests from origins that are neither listed nor the server's own.
#[derive(Clone)]
pub(crate) struct OriginGate {
    origins: BrowserOrigins,
    federation: FederationState,
    console: Option<Arc<Bff>>,
}

impl BrowserOrigins {
    pub(crate) fn new(
        listed: &[AllowedOrigin],
        limits: &ServerRestLimits,
    ) -> Result<Self, RouteTableError> {
        Self::for_protocols(listed, API_PROTOCOLS, limits.cors_preflight_max_age_secs)
    }

    fn for_protocols(
        listed: &[AllowedOrigin],
        protocols: &[ProtocolHeaders],
        max_age_secs: u64,
    ) -> Result<Self, RouteTableError> {
        let header_error = |err: InvalidHeaderValue| {
            RouteTableError::new(format!("cross-origin header declaration is invalid: {err}"))
        };
        let listed = listed
            .iter()
            .map(|origin| {
                Ok(ListedOrigin {
                    origin: origin.clone(),
                    value: HeaderValue::from_str(origin.as_str())?,
                })
            })
            .collect::<Result<_, InvalidHeaderValue>>()
            .map_err(header_error)?;
        Ok(Self(Arc::new(Policy {
            listed,
            allow_headers: HeaderValue::from_str(&allowed_request_headers(protocols).join(", "))
                .map_err(header_error)?,
            expose_headers: HeaderValue::from_str(&exposed_response_headers(protocols).join(", "))
                .map_err(header_error)?,
            max_age: HeaderValue::from(max_age_secs),
        })))
    }

    fn caller<'s, 'h>(&'s self, headers: &'h HeaderMap) -> Caller<'s, 'h> {
        let mut values = headers.get_all(header::ORIGIN).iter();
        let Some(first) = values.next() else {
            return Caller::NoOrigin;
        };
        let Some(origin) = first.to_str().ok().filter(|_| values.next().is_none()) else {
            return Caller::Malformed;
        };
        self.0
            .listed
            .iter()
            .find(|listed| listed.origin.as_str().eq_ignore_ascii_case(origin))
            .map_or(Caller::Other(origin), Caller::Listed)
    }

    fn preflight_answer(&self, listed: &ListedOrigin) -> Response {
        let mut response = StatusCode::NO_CONTENT.into_response();
        let headers = response.headers_mut();
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, listed.value.clone());
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static(ALLOWED_METHODS),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            self.0.allow_headers.clone(),
        );
        headers.insert(header::ACCESS_CONTROL_MAX_AGE, self.0.max_age.clone());
        headers.insert(header::VARY, HeaderValue::from_static(PREFLIGHT_VARY));
        response
    }

    fn expose(&self, listed: &ListedOrigin, response: &mut Response) {
        let headers = response.headers_mut();
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, listed.value.clone());
        headers.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            self.0.expose_headers.clone(),
        );
        headers.append(header::VARY, HeaderValue::from_static("origin"));
    }
}

impl Refusal {
    fn label(self) -> &'static str {
        match self {
            Self::NotAllowed => "origin_not_allowed",
            Self::Malformed => "origin_header_invalid",
        }
    }
}

impl OriginGate {
    pub(crate) fn new(
        origins: BrowserOrigins,
        federation: FederationState,
        console: Option<Arc<Bff>>,
    ) -> Self {
        Self {
            origins,
            federation,
            console,
        }
    }

    /// Wraps `routes` so each request clears the origin check before its own authentication.
    pub(crate) fn guard(self, routes: Router<AppState>) -> Router<AppState> {
        routes.route_layer(middleware::from_fn_with_state(self, require_known_origin))
    }

    async fn verdict(&self, headers: &HeaderMap) -> Result<(), Refusal> {
        match self.origins.caller(headers) {
            Caller::NoOrigin | Caller::Listed(_) => Ok(()),
            Caller::Malformed => Err(Refusal::Malformed),
            Caller::Other(origin) if self.is_own_origin(origin).await => Ok(()),
            Caller::Other(_) => Err(Refusal::NotAllowed),
        }
    }

    async fn is_own_origin(&self, origin: &str) -> bool {
        let bff_origin = self
            .console
            .as_ref()
            .map(|bff| bff.origin().origin().ascii_serialization());
        bff_origin.is_some_and(|own| own.eq_ignore_ascii_case(origin))
            || self
                .federation
                .issuer_url()
                .await
                .eq_ignore_ascii_case(origin)
    }
}

/// Answers a listed origin's preflight and adds the cross-origin headers to its responses. Any
/// other origin gets no cross-origin header at all.
pub(crate) async fn apply_cors(
    State(origins): State<BrowserOrigins>,
    request: Request,
    next: Next,
) -> Response {
    let Caller::Listed(listed) = origins.caller(request.headers()) else {
        return next.run(request).await;
    };
    let is_preflight = request.method() == Method::OPTIONS
        && request
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
    if is_preflight {
        return origins.preflight_answer(listed);
    }
    let mut response = next.run(request).await;
    origins.expose(listed, &mut response);
    response
}

/// Refuses a request whose `Origin` is neither listed nor the server's own, before it reaches
/// authentication. Requests without an `Origin` header pass.
async fn require_known_origin(
    State(gate): State<OriginGate>,
    request: Request,
    next: Next,
) -> Response {
    match gate.verdict(request.headers()).await {
        Ok(()) => next.run(request).await,
        Err(refusal) => refuse(refusal, request.headers()),
    }
}

fn refuse(refusal: Refusal, headers: &HeaderMap) -> Response {
    warn!(
        code = CODE_API_ORIGIN_REFUSED,
        reason = refusal.label(),
        "Refused a request from an origin that is not allowed"
    );
    let error = ApiError::new(ApiErrorInner {
        code: ConnectCode::PermissionDenied,
        grdr_code: CODE_API_ORIGIN_REFUSED.into(),
        reason: "ORIGIN_NOT_ALLOWED".into(),
        class: ErrorClass::Permission,
        message: "This page's origin is not allowed to call the API.".into(),
        fix: "Ask an administrator to add the page's origin to server.api.allowed_origins, or call the API outside a browser.".into(),
        metadata: BTreeMap::new(),
    });
    encode_connect_error(WireEncoding::Json, &extract_request_id(headers), &error)
}

#[cfg(test)]
#[path = "cors_tests.rs"]
mod tests;
