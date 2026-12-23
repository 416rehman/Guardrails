// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `ActivityService`: every read runs the shared engine in `grdr_model::activity` over this
//! server's records for the caller's organisation, on a blocking worker so a long scan never
//! stalls the async runtime.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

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

use grdr_model::CodedError;
use grdr_model::activity::{
    self, ActivityContext, ActivityError, ActivityErrorKind, CODE_ACTIVITY_BUSY,
    CODE_ACTIVITY_INVALID_LENS, CODE_ACTIVITY_SOURCE, ReadAudience, ReadPrivacy,
};
use grdr_ports::{OrgId, SingleCtx};
use grdr_proto::common::{AuditClass, ErrorClass, MethodDescriptor, find_method};

use crate::auth::AuthContext;
use crate::connect_error::{ApiError, ApiErrorInner, ConnectCode};
use crate::rpc::access::{SensitiveRead, record_sensitive_read_for, rollback_sensitive_read};
use crate::rpc::{AuditedResponse, run_rpc_ctx, run_rpc_scoped};
use crate::store::access_audit::AccessChannel;
use crate::store::activity_reads::ActivityReadPermit;
use crate::store::{AUDIT_ACCESS, AppState, AuditActor, CODE_STORE_WRITER_STANDBY};

const TAIL_METHOD: &str = "/grdr.api.activity.v1alpha1.ActivityService/TailEvents";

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

fn admit_read(state: &AppState, tenant: &SingleCtx) -> Result<ActivityReadPermit, ApiError> {
    state
        .activity_reads
        .admit(
            tenant.organisation_id().as_str(),
            state.limits.activity.concurrent_reads_per_org,
        )
        .ok_or_else(|| {
            activity_error(ActivityError::new(
                ActivityErrorKind::ResourceExhausted,
                CODE_ACTIVITY_BUSY,
                "This organisation already has the most Activity reads running at once.",
                "Retry when a running read finishes.",
            ))
        })
}

/// The caller's organisation, which every Activity read is scoped to.
pub(crate) fn tenant_ctx(auth: &AuthContext) -> Result<SingleCtx, ApiError> {
    OrgId::new(auth.tenant_id.as_str())
        .map(SingleCtx::new)
        .map_err(|_| {
            activity_error(ActivityError::invalid(
                CODE_ACTIVITY_INVALID_LENS,
                "The caller names no organisation.",
                "Sign in to an organisation before reading Activity.",
            ))
        })
}

/// Refuses a tail poll that comes sooner than `[activity] tail_min_interval_ms` after the
/// principal's previous one.
fn admit_tail(state: &AppState, auth: &AuthContext) -> Result<(), ApiError> {
    let interval = Duration::from_millis(u64::from(state.limits.activity.tail_min_interval_ms));
    if state.tail_polls.admit(
        &auth.tenant_id,
        &auth.principal_id,
        interval,
        Instant::now(),
    ) {
        return Ok(());
    }
    Err(activity_error(ActivityError::new(
        ActivityErrorKind::ResourceExhausted,
        CODE_ACTIVITY_BUSY,
        format!(
            "Tail polls come at most once every {} ms.",
            state.limits.activity.tail_min_interval_ms
        ),
        "Wait for the interval the last tail returned before polling again.",
    )))
}

pub(crate) fn is_activity_or_session_service(desc: &MethodDescriptor) -> bool {
    matches!(
        desc.service,
        "grdr.api.activity.v1alpha1.ActivityService" | "grdr.api.activity.v1alpha1.SessionService"
    )
}

/// Records who read events, sessions or people, for the methods the descriptor marks as
/// sensitive reads, in the caller's organisation. The filter is not recorded: it may name a
/// person.
pub(crate) async fn audit_access(
    state: &AppState,
    auth: &AuthContext,
    method: &str,
) -> Result<(), ApiError> {
    let Some(desc) = find_method(method) else {
        return Ok(());
    };
    if desc.audit != AuditClass::SensitiveRead {
        return Ok(());
    }
    match state
        .audit_org_endpoint(
            &auth.tenant_id,
            AUDIT_ACCESS,
            &AuditActor::from_auth(auth)?,
            desc.method,
            &format!("Read Activity with {}", desc.method),
        )
        .await
    {
        Ok(()) => Ok(()),
        // Standby replicas serve SensitiveRead after committing the durable KV AccessRecord
        // because only the writer lease mutates the CAS JSON audit array in state KV.
        Err(err) if err.code == CODE_STORE_WRITER_STANDBY => Ok(()),
        Err(err) => Err(ApiError::from_coded(err)),
    }
}

/// Records the durable `AccessRecord` first and, for Activity/Session reads, appends `AUDIT_ACCESS`;
/// rolls back the `AccessRecord` if appending `AUDIT_ACCESS` fails.
pub(crate) async fn record_sensitive_read_with_access_audit(
    state: &AppState,
    desc: &MethodDescriptor,
    auth: &AuthContext,
    request_id: Option<&str>,
    channel: AccessChannel,
    request: &serde_json::Value,
    response: &serde_json::Value,
) -> Result<(), ApiError> {
    let entry = record_sensitive_read_for(
        state,
        desc,
        auth,
        SensitiveRead {
            organisation: &auth.tenant_id,
            request_id,
            channel,
            request,
            response,
        },
    )?;
    if is_activity_or_session_service(desc)
        && let Err(err) = audit_access(state, auth, desc.path).await
    {
        rollback_sensitive_read(state, entry);
        return Err(err);
    }
    Ok(())
}

async fn serve<Req, Resp, F>(
    method: &'static str,
    state: AppState,
    request: Request<Body>,
    read: F,
) -> Response
where
    Req: Message + DeserializeOwned + Serialize + crate::confirm::ConfirmRequestTarget + Default,
    Resp: Message + Serialize + Default,
    Req: Send + 'static,
    Resp: Send + 'static,
    F: Fn(&ActivityContext<'_>, &Req) -> Result<Resp, ActivityError> + Send + 'static,
{
    run_rpc_scoped(
        method,
        state,
        request,
        move |state, auth, req: Req| async move {
            if method == TAIL_METHOD {
                admit_tail(&state, &auth)?;
            }
            let response = read_activity(&state, &auth, move |ctx| read(ctx, &req)).await?;
            let audit_state = state.clone();
            Ok(AuditedResponse {
                response,
                revision: None,
                accessed_organisation: None,
                on_audited: Some(Box::pin(async move {
                    audit_access(&audit_state, &auth, method).await
                })),
            })
        },
    )
    .await
}

/// Runs `read` over this server's records for the caller's organisation, under the
/// organisation's concurrency limit, on a blocking worker, and returns that organisation's
/// summarised sessions from the same snapshot alongside the read result.
pub(crate) async fn read_activity_with_sessions<T: Send + 'static>(
    state: &AppState,
    auth: &AuthContext,
    read: impl FnOnce(&ActivityContext<'_>) -> Result<T, ActivityError> + Send + 'static,
) -> Result<(Vec<grdr_model::SessionSummary>, T), ApiError> {
    let tenant = tenant_ctx(auth)?;
    let permit = admit_read(state, &tenant)?;
    let org = state.org_activity(&tenant).await;
    let sessions = org.sessions;
    let source = org.source;
    let identity_mode = org.identity_mode;
    let limits = Arc::clone(&state.limits);
    let now_ms = Timestamp::now().as_millisecond();
    // The permit is held by the scan, not the request, so a caller who hangs up cannot free
    // the slot while the scan still runs.
    let value = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let ctx = ActivityContext {
            source: &source,
            limits: &limits.activity,
            filter_limits: &limits.filter,
            privacy: ReadPrivacy {
                identity_mode,
                audience: ReadAudience::Organisation,
            },
            now_ms,
        };
        read(&ctx)
    })
    .await
    .map_err(|_| {
        ApiError::from_coded(CodedError::new(
            CODE_ACTIVITY_SOURCE,
            "The Activity read stopped before it finished.",
            "Retry the read.",
        ))
    })?
    .map_err(activity_error)?;
    Ok((sessions, value))
}

/// Runs `read` over this server's records for the caller's organisation, under the
/// organisation's concurrency limit, on a blocking worker.
pub(crate) async fn read_activity<T: Send + 'static>(
    state: &AppState,
    auth: &AuthContext,
    read: impl FnOnce(&ActivityContext<'_>) -> Result<T, ActivityError> + Send + 'static,
) -> Result<T, ApiError> {
    read_activity_with_sessions(state, auth, read)
        .await
        .map(|(_, value)| value)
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
        |state, auth, _req: grdr_proto::api::activity::GetActivitySchemaRequest| async move {
            let _tenant = tenant_ctx(&auth)?;
            let identity_mode = state
                .inner
                .read()
                .await
                .effective_privacy_for(&auth.tenant_id)
                .identity_mode;
            let resp =
                activity::activity_schema(state.limits.activity.retention_secs, identity_mode)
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

#[cfg(test)]
#[path = "activity_access_tests.rs"]
mod access_tests;

#[cfg(test)]
#[path = "host_trace_tests.rs"]
mod host_trace_tests;
