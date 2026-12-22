// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::time::Duration;

use axum::Extension;
use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;
use axum::response::sse::{Event, KeepAlive, Sse};
use futures_util::Stream;
use jiff::Timestamp;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::BroadcastStream;

use grdr_model::error::CODE_STORE_CORRUPT;
use grdr_model::proto_conv::{
    health_to_proto, key_to_proto, live_event_to_proto, overview_to_proto,
};
use grdr_model::{CodedError, HealthResponse, ServerHealth};
use grdr_proto::api::overview::{
    ExportAuditJsonlRequest, ExportAuditJsonlResponse, ExportOcsfRequest, ExportOcsfResponse,
    GetHealthRequest, GetHealthResponse, GetOverviewRequest, IssueLiveTicketRequest,
    IssueLiveTicketResponse, ListKeysRequest, ListKeysResponse,
};
use grdr_proto::common::{CollectionKind, ErrorClass};

use crate::connect_error::{ApiError, ApiErrorInner, CODE_API_INTERNAL, ConnectCode};
use crate::device_auth::require_tenant_console;
use crate::rpc::activity_reads::tenant_ctx;
use crate::rpc::{revision_for_ctx, run_rpc_ctx};
use crate::store::AppState;

const LIVE_LIFECYCLE_RECHECK: Duration = Duration::from_millis(250);

pub async fn get_health(State(state): State<AppState>, request: Request<Body>) -> Response {
    let outbox_mode = state.outbox_mode().status();
    let mut response = run_rpc_ctx(
        "/grdr.api.overview.v1alpha1.OverviewService/GetHealth",
        state,
        request,
        |state, _auth, _req: GetHealthRequest| async move {
            let org_available = state
                .organisation_directory
                .current(state.org_id())
                .map_err(ApiError::from_coded)?
                .is_some_and(|org| {
                    matches!(
                        org.state,
                        crate::store::organisation::OrganisationState::Active
                            | crate::store::organisation::OrganisationState::Suspended
                    )
                });
            if !org_available {
                return Err(crate::rpc::permission_denied_err(
                    "This organisation is unavailable.",
                    "Check the organisation's lifecycle state.",
                ));
            }
            let storage_mode = state.storage_mode().await.map_err(|_| {
                ApiError::new(ApiErrorInner {
                    code: ConnectCode::Internal,
                    grdr_code: CODE_API_INTERNAL.into(),
                    reason: "SCHEMA_UNAVAILABLE".into(),
                    class: ErrorClass::Internal,
                    message: "The relational schema could not be verified.".into(),
                    fix: "Check database availability and run server preflight.".into(),
                    metadata: BTreeMap::new(),
                })
            })?;
            Ok((health_response_proto(storage_mode), None))
        },
    )
    .await;
    response.headers_mut().insert(
        "grdr-outbox-mode",
        axum::http::HeaderValue::from_static(outbox_mode),
    );
    response
}

fn health_response_proto(storage_mode: grdr_model::StorageMode) -> GetHealthResponse {
    health_to_proto(&HealthResponse {
        status: ServerHealth::Healthy,
        version: env!("CARGO_PKG_VERSION").into(),
        storage_mode,
        timestamp: Timestamp::now(),
    })
}

pub async fn get_overview(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.overview.v1alpha1.OverviewService/GetOverview",
        state,
        request,
        |state, auth, _req: GetOverviewRequest| async move {
            let rev = revision_for_ctx(&state, &auth, CollectionKind::Overview, "overview");
            let overview = state.overview(&auth.tenant_id).await;
            let proto = overview_to_proto(&overview, Some(rev.clone()));
            Ok((proto, Some(rev)))
        },
    )
    .await
}

pub async fn list_keys(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.overview.v1alpha1.OverviewService/ListKeys",
        state,
        request,
        |state, auth, _req: ListKeysRequest| async move {
            let rev = revision_for_ctx(&state, &auth, CollectionKind::Keys, "keys");
            let keys = state.trusted_keys().iter().map(key_to_proto).collect();
            Ok((
                ListKeysResponse {
                    keys,
                    revision: Some(rev.clone()),
                },
                Some(rev),
            ))
        },
    )
    .await
}

pub async fn export_ocsf(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.overview.v1alpha1.OverviewService/ExportOcsf",
        state,
        request,
        |state, auth, _req: ExportOcsfRequest| async move {
            require_tenant_console(&state, &auth)?;
            let tenant = tenant_ctx(&auth)?;
            let events = state.org_ocsf_events(&tenant, &auth.tenant_id).await?;
            let payload = serde_json::to_string_pretty(&events).map_err(|e| {
                CodedError::new(
                    CODE_STORE_CORRUPT,
                    format!("The OCSF export could not be encoded: {e}"),
                    "Retry the export.",
                )
            })?;
            Ok((
                ExportOcsfResponse {
                    filename: "guardrails-ocsf-1.9.json".into(),
                    content_type: "application/json".into(),
                    payload,
                },
                None,
            ))
        },
    )
    .await
}

pub async fn export_audit_jsonl(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.overview.v1alpha1.OverviewService/ExportAuditJsonl",
        state,
        request,
        |state, auth, _req: ExportAuditJsonlRequest| async move {
            require_tenant_console(&state, &auth)?;
            state.prune_support_retention().await;
            let tenant = tenant_ctx(&auth)?;
            let payload = state.org_audit_jsonl(&tenant, &auth.tenant_id).await?;
            Ok((
                ExportAuditJsonlResponse {
                    filename: "guardrails-audit.jsonl".into(),
                    content_type: "application/x-ndjson".into(),
                    payload,
                },
                None,
            ))
        },
    )
    .await
}

pub async fn issue_live_ticket(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.overview.v1alpha1.OverviewService/IssueLiveTicket",
        state,
        request,
        |state, auth, _req: IssueLiveTicketRequest| async move {
            let ticket = state.issue_live_ticket(auth)?;
            Ok((
                IssueLiveTicketResponse {
                    ticket,
                    expires_in_seconds: 30,
                },
                None,
            ))
        },
    )
    .await
}

pub async fn live_stream(
    State(state): State<AppState>,
    Extension(auth): Extension<crate::auth::AuthContext>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.live_tx.subscribe();
    let mut lifecycle_rx = state.operator_plane.org_lifecycle_tx.subscribe();
    let check_state = state.clone();
    let check_org = state.org_id().clone();
    let stream_state = state.clone();
    let events = BroadcastStream::new(rx).filter_map(move |msg| match msg {
        Ok(event)
            if event.tenant == auth.tenant_id
                && crate::access::permits(&stream_state, &auth, event.permission) =>
        {
            if !is_org_stream_open(&stream_state, stream_state.org_id()) {
                return None;
            }
            let event = event.event;
            let topic = event.topic.clone();
            let proto_ev = live_event_to_proto(&event);
            serde_json::to_string(&proto_ev)
                .ok()
                .map(|json| Ok(Event::default().event(topic).data(json)))
        }
        _ => None,
    });
    let stream = futures_util::StreamExt::take_until(events, async move {
        loop {
            if !is_org_stream_open(&check_state, &check_org) {
                break;
            }
            tokio::select! {
                changed = lifecycle_rx.recv() => {
                    if let Ok(org_id) = changed
                        && org_id == check_org
                        && !is_org_stream_open(&check_state, &check_org)
                    {
                        break;
                    }
                }
                _ = tokio::time::sleep(LIVE_LIFECYCLE_RECHECK) => {}
            }
        }
    });
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keepalive"),
    )
}

fn is_org_stream_open(state: &AppState, org_id: &grdr_ports::OrgId) -> bool {
    state
        .organisation_directory
        .current(org_id)
        .is_ok_and(|org| {
            org.is_some_and(|org| {
                matches!(
                    org.state,
                    crate::store::organisation::OrganisationState::Active
                        | crate::store::organisation::OrganisationState::Suspended
                )
            })
        })
}
