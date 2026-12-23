// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Records every request a listener's router answers: its class, outcome and duration.

use std::time::Instant;

use axum::Router;
use axum::extract::{MatchedPath, Request};
use axum::middleware::{self, Next};
use axum::response::Response;

use super::labels::Plane;
use super::registry::Registry;

/// Wraps `router` so each response is counted under `plane`. The class comes from the route
/// pattern that matched, so a request no route claims is "other" whatever its path says.
pub(crate) fn instrument(router: Router, plane: Plane, registry: &'static Registry) -> Router {
    router.layer(middleware::from_fn(move |request: Request, next: Next| {
        record(registry, plane, request, next)
    }))
}

async fn record(
    registry: &'static Registry,
    plane: Plane,
    request: Request,
    next: Next,
) -> Response {
    let class = registry.classes().classify(
        request
            .extensions()
            .get::<MatchedPath>()
            .map(MatchedPath::as_str),
    );
    let started = Instant::now();
    let response = next.run(request).await;
    registry.record_request(plane, class, response.status(), started.elapsed());
    response
}
