// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The metrics listener: `/metrics` in Prometheus text, and nothing else.

use std::future::Future;
use std::io;
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use tokio::net::TcpListener;

use super::render::{CONTENT_TYPE, prometheus_text};
use crate::http_routes::{
    ListenerKind, OwnerModule, RouteBinding, RouteHandlerTable, RoutePlane, RouteReason,
    RouteTableError, binding_from_table, ids_from_table, mount_owner_routes,
};
use crate::store::AppState;

const HANDLERS: RouteHandlerTable<AppState> = &[("scrape", || RouteBinding::get(scrape))];

pub(crate) fn handler_ids() -> impl Iterator<Item = &'static str> {
    ids_from_table(HANDLERS)
}

pub(crate) fn binding_for(id: &str) -> Option<RouteBinding<AppState>> {
    binding_from_table(HANDLERS, id)
}

pub(crate) fn try_metrics_router(state: AppState) -> Result<Router, RouteTableError> {
    Ok(mount_owner_routes(
        OwnerModule::Metrics,
        ListenerKind::Metrics,
        RoutePlane::Both,
        |spec| spec.reason == RouteReason::Probe,
        binding_for,
    )?
    .with_state(state))
}

/// Serves `/metrics` on `listener` until `stop`; with no listener it only waits for `stop`.
pub(crate) async fn serve(
    listener: Option<TcpListener>,
    state: AppState,
    stop: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    crate::listeners::serve_optional(listener, || try_metrics_router(state), stop).await
}

async fn scrape(State(state): State<AppState>) -> Response {
    let Some(registry) = super::get() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let deadline = Duration::from_millis(state.limits.server.watchdog.probe_timeout_ms);
    let store_answers = matches!(
        tokio::time::timeout(deadline, state.storage_mode()).await,
        Ok(Ok(_))
    );
    registry.set_storage_up(store_answers);
    (
        [(header::CONTENT_TYPE, CONTENT_TYPE)],
        prometheus_text(&registry.snapshot()),
    )
        .into_response()
}

#[cfg(test)]
pub(crate) fn metrics_router(state: AppState) -> Router {
    try_metrics_router(state).unwrap_or_else(crate::http_routes::fail_closed_router)
}
