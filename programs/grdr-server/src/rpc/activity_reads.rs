// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `ActivityService`: every read runs the shared engine in `grdr_model::activity` over this
//! server's records.

use std::collections::BTreeMap;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;
use axum::routing::get;
use jiff::Timestamp;
use prost::Message;
use serde::Serialize;
use serde::de::DeserializeOwned;

use grdr_model::activity::{
    self, ActivityContext, ActivityError, ActivityErrorKind, CODE_ACTIVITY_BUSY,
};
use grdr_proto::common::ErrorClass;

use crate::connect_error::{ApiError, ApiErrorInner, ConnectCode};
use crate::rpc::run_rpc_ctx;
use crate::store::AppState;
use crate::store::activity_reads::ActivityReadPermit;

fn activity_error(err: ActivityError) -> ApiError {
    let (code, reason, class) = match err.kind {
        ActivityErrorKind::InvalidArgument => (
            ConnectCode::InvalidArgument,
            "INVALID_ARGUMENT",
            ErrorClass::Validation,
        ),
        ActivityErrorKind::NotFound => (
            ConnectCode::NotFound,
            "RESOURCE_NOT_FOUND",
            ErrorClass::NotFound,
        ),
        ActivityErrorKind::ResourceExhausted => (
            ConnectCode::ResourceExhausted,
            "RESOURCE_EXHAUSTED",
            ErrorClass::RateLimit,
        ),
        ActivityErrorKind::PermissionDenied => (
            ConnectCode::PermissionDenied,
            "PERMISSION_DENIED",
            ErrorClass::Permission,
        ),
        ActivityErrorKind::Unavailable => (
            ConnectCode::Unavailable,
            "UNAVAILABLE",
            ErrorClass::Internal,
        ),
        ActivityErrorKind::Internal => (ConnectCode::Internal, "INTERNAL", ErrorClass::Internal),
    };
    ApiError::new(ApiErrorInner {
        code,
        grdr_code: err.coded.code,
        reason: reason.into(),
        class,
        message: err.coded.message,
        fix: err.coded.next_step,
        metadata: BTreeMap::new(),
    })
}

fn admit_read(state: &AppState, tenant: &str) -> Result<ActivityReadPermit, ApiError> {
    state
        .activity_reads
        .admit(tenant, state.limits.activity.concurrent_reads_per_org)
        .ok_or_else(|| {
            activity_error(ActivityError::new(
                ActivityErrorKind::ResourceExhausted,
                CODE_ACTIVITY_BUSY,
                "This organisation already has the most Activity reads running at once.",
                "Retry when a running read finishes.",
            ))
        })
}

async fn serve<Req, Resp, F>(
    method: &'static str,
    state: AppState,
    request: Request<Body>,
    read: F,
) -> Response
where
    Req: Message + DeserializeOwned + Default,
    Resp: Message + Serialize,
    F: Fn(&ActivityContext<'_>, &Req) -> Result<Resp, ActivityError> + Send + 'static,
{
    run_rpc_ctx(method, state, request, |state, auth, req: Req| async move {
        let resp = read_activity(&state, &auth.tenant_id, |ctx| read(ctx, &req)).await?;
        Ok((resp, None))
    })
    .await
}

/// Runs `read` over a snapshot of this server's records, under the organisation's
/// concurrency limit.
pub(crate) async fn read_activity<T>(
    state: &AppState,
    tenant: &str,
    read: impl FnOnce(&ActivityContext<'_>) -> Result<T, ActivityError>,
) -> Result<T, ApiError> {
    let _permit = admit_read(state, tenant)?;
    let source = state.activity_snapshot().await;
    let ctx = ActivityContext {
        source: &source,
        limits: &state.limits.activity,
        now_ms: Timestamp::now().as_millisecond(),
    };
    read(&ctx).map_err(activity_error)
}

macro_rules! activity_rpc {
    ($($handler:ident => $method:literal, $read:expr;)*) => {
        $(
            pub async fn $handler(State(state): State<AppState>, request: Request<Body>) -> Response {
                serve(concat!("/grdr.api.activity.v1alpha1.ActivityService/", $method), state, request, $read).await
            }
        )*
    };
}

activity_rpc! {
    search_events => "SearchEvents", activity::search_events;
    aggregate_events => "AggregateEvents", activity::aggregate_events;
    get_facet_counts => "GetFacetCounts", activity::get_facet_counts;
    compare_events => "CompareEvents", activity::compare_events;
    list_event_patterns => "ListEventPatterns", activity::list_event_patterns;
    get_session_summary => "GetSessionSummary", activity::get_session_summary;
    list_session_events => "ListSessionEvents", activity::list_session_events;
    suggest_values => "SuggestValues", activity::suggest_values;
    tail_events => "TailEvents", activity::tail_events;
    // No content grant is issued on this path yet, so content is always refused.
    get_event => "GetEvent", |ctx: &ActivityContext<'_>, req: &grdr_proto::api::activity::GetEventRequest| {
        activity::get_event(ctx, req, false)
    };
}

pub async fn get_activity_schema(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.activity.v1alpha1.ActivityService/GetActivitySchema",
        state,
        request,
        |state, _auth, _req: grdr_proto::api::activity::GetActivitySchemaRequest| async move {
            let resp = activity::activity_schema(state.limits.activity.retention_secs)
                .map_err(activity_error)?;
            Ok((resp, None))
        },
    )
    .await
}

/// Routes of `ActivityService` and `SavedViewService`, mounted behind Console auth.
pub(crate) fn routes() -> Router<AppState> {
    use super::saved_views;
    const ACTIVITY: &str = "/grdr.api.activity.v1alpha1.ActivityService/";
    const VIEWS: &str = "/grdr.api.activity.v1alpha1.SavedViewService/";
    let mut router = Router::new();
    for (method, handler) in [
        (
            "GetActivitySchema",
            get(get_activity_schema).post(get_activity_schema),
        ),
        ("SearchEvents", get(search_events).post(search_events)),
        (
            "AggregateEvents",
            get(aggregate_events).post(aggregate_events),
        ),
        (
            "GetFacetCounts",
            get(get_facet_counts).post(get_facet_counts),
        ),
        ("CompareEvents", get(compare_events).post(compare_events)),
        (
            "ListEventPatterns",
            get(list_event_patterns).post(list_event_patterns),
        ),
        (
            "GetSessionSummary",
            get(get_session_summary).post(get_session_summary),
        ),
        (
            "ListSessionEvents",
            get(list_session_events).post(list_session_events),
        ),
        ("GetEvent", get(get_event).post(get_event)),
        ("SuggestValues", get(suggest_values).post(suggest_values)),
        ("TailEvents", get(tail_events).post(tail_events)),
    ] {
        router = router.route(&format!("{ACTIVITY}{method}"), handler);
    }
    for (method, handler) in [
        (
            "ListSavedViews",
            get(saved_views::list_saved_views).post(saved_views::list_saved_views),
        ),
        (
            "CreateSavedView",
            axum::routing::post(saved_views::create_saved_view),
        ),
        (
            "UpdateSavedView",
            axum::routing::post(saved_views::update_saved_view),
        ),
        (
            "DeleteSavedView",
            axum::routing::post(saved_views::delete_saved_view),
        ),
    ] {
        router = router.route(&format!("{VIEWS}{method}"), handler);
    }
    router
}

#[cfg(test)]
#[path = "activity_reads_tests.rs"]
mod tests;
