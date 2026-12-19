// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::Response;
use futures_util::future::BoxFuture;
use grdr_model::CodedError;
use grdr_ports::OrgId;
use grdr_proto::canonical::fleet::Route;
use grdr_proto::common::ErrorClass;
use tracing::warn;

use super::CODE_ROUTER_WRONG_CELL;
use crate::connect_codec::{extract_request_id, negotiate_encoding};
use crate::connect_error::{
    ApiError, ApiErrorInner, ConnectCode, WireEncoding, encode_connect_error,
};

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

/// Answers a request that names an organisation hosted by another cell with 421 and the
/// authoritative route, so the client re-resolves instead of this cell serving the wrong
/// organisation's name. It is a routing hint: the cell's own tenancy checks still decide access,
/// so a router that cannot be reached lets the request through.
#[derive(Clone)]
pub(crate) struct CellGuard {
    cell_id: Arc<str>,
    source: Arc<dyn RouteSource>,
}

impl CellGuard {
    pub(crate) fn new(cell_id: &str, source: Arc<dyn RouteSource>) -> Self {
        Self {
            cell_id: Arc::from(cell_id),
            source,
        }
    }

    pub(crate) fn wrap(&self, router: Router) -> Router {
        router.layer(middleware::from_fn_with_state(self.clone(), check_cell))
    }
}

async fn check_cell(State(guard): State<CellGuard>, request: Request, next: Next) -> Response {
    let Some(organisation) = named_organisation(&request) else {
        return next.run(request).await;
    };
    match guard.source.lookup(organisation.as_str()).await {
        Ok(Some(route)) if *route.cell_id != *guard.cell_id => wrong_cell(&request, &route),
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

fn wrong_cell(request: &Request, route: &Route) -> Response {
    let metadata = BTreeMap::from([
        ("cell_id".to_owned(), route.cell_id.clone()),
        ("cell_origin".to_owned(), route.cell_origin.clone()),
        ("region".to_owned(), route.region.clone()),
        ("directory_rev".to_owned(), route.directory_rev.to_string()),
        ("ttl_s".to_owned(), route.ttl_s.to_string()),
        ("issued_at_s".to_owned(), route.issued_at_s.to_string()),
        ("key_id".to_owned(), route.key_id.clone()),
        ("signature".to_owned(), route.signature.clone()),
    ]);
    let err = ApiError::new(ApiErrorInner {
        code: ConnectCode::FailedPrecondition,
        grdr_code: CODE_ROUTER_WRONG_CELL.into(),
        reason: "WRONG_CELL".into(),
        class: ErrorClass::Conflict,
        message: "This cell does not host that organisation.".into(),
        fix: "Send the request to the cell named in the route and cache the route for its ttl."
            .into(),
        metadata,
    });
    let encoding = negotiate_encoding(request.method(), request.headers(), request.uri())
        .unwrap_or(WireEncoding::Json);
    let mut response = encode_connect_error(encoding, &extract_request_id(request.headers()), &err);
    if !encoding.is_framed() {
        *response.status_mut() = StatusCode::MISDIRECTED_REQUEST;
    }
    response
}
