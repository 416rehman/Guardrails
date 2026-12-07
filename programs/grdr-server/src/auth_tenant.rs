// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Router;
use axum::extract::{OriginalUri, Request, State};
use axum::http::Method;
use axum::middleware::Next;
use axum::response::Response;

use grdr_model::{CodedError, SpanKind};
use grdr_proto::api::verdict::IngestBatchRequest;
use grdr_wire::device_request::ROTATE_DEVICE_KEY_PATH;

use crate::connect_codec::extract_request_id;
use crate::connect_error::{ApiError, WireEncoding, encode_connect_error};
use crate::store::AppState;
use crate::store::organisation::{CODE_ORGANISATION_DEFERRED, Organisation, OrganisationState};

use super::LIVE_EVENTS;

/// What an organisation's lifecycle admits on its tenant surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LifecycleAdmission {
    Full,
    /// Suspended, or deleting inside the cancel window: reads and exports only.
    ReadOnly,
    /// Deleting past the write fence, or deleted: nothing.
    Closed,
}

/// What a route needs from the organisation's lifecycle, declared where the route is built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LifecycleClass {
    /// Signing in, reading and exporting: admitted while suspended or deleting inside the
    /// cancel window.
    Read,
    /// Changes the organisation's credentials or data: admitted only while it is active.
    Change,
}

impl LifecycleClass {
    fn admits(self, admission: LifecycleAdmission) -> bool {
        match admission {
            LifecycleAdmission::Full => true,
            LifecycleAdmission::ReadOnly => self == Self::Read,
            LifecycleAdmission::Closed => false,
        }
    }
}

/// Refuses `router`'s routes whenever `app`'s lifecycle does not admit `class`.
pub(crate) fn with_lifecycle<S: Clone + Send + Sync + 'static>(
    router: Router<S>,
    app: AppState,
    class: LifecycleClass,
) -> Router<S> {
    router.route_layer(axum::middleware::from_fn_with_state(
        (app, class),
        admit_lifecycle,
    ))
}

async fn admit_lifecycle(
    State((app, class)): State<(AppState, LifecycleClass)>,
    request: Request,
    next: Next,
) -> Response {
    if request.method() == Method::OPTIONS {
        return next.run(request).await;
    }
    let refused = match lifecycle_admission(&app) {
        Ok(admission) if class.admits(admission) => return next.run(request).await,
        Ok(_) => unavailable(),
        Err(err) => ApiError::from_coded(err),
    };
    encode_connect_error(
        WireEncoding::Json,
        &extract_request_id(request.headers()),
        &refused,
    )
}

pub(crate) fn lifecycle_admission(app: &AppState) -> Result<LifecycleAdmission, CodedError> {
    let directory = &app.organisation_directory;
    Ok(match directory.current(app.org_id())? {
        Some(org) if org.state == OrganisationState::Active => LifecycleAdmission::Full,
        Some(org) if restricted(&org, directory.now()) => LifecycleAdmission::ReadOnly,
        _ => LifecycleAdmission::Closed,
    })
}

fn unavailable() -> ApiError {
    crate::rpc::permission_denied_err(
        "This operation is unavailable for the organisation's current state.",
        "Check the organisation's lifecycle state.",
    )
}

fn deferred_ingest() -> ApiError {
    ApiError::unavailable(
        CODE_ORGANISATION_DEFERRED,
        "ORGANISATION_INGEST_DEFERRED",
        "Bulk and evidence telemetry ingest is deferred while the organisation is suspended or pending deletion.",
        "Retain bulk and evidence records on the device and retry later.",
    )
}

pub(crate) fn attempt_is_spine(span_kind: SpanKind, secondary_actions_empty: bool) -> bool {
    secondary_actions_empty
        && matches!(
            span_kind,
            SpanKind::InvokeAgent | SpanKind::Chat | SpanKind::SubagentSpawn | SpanKind::Compaction
        )
}

fn proto_batch_is_decision_or_spine(batch: &IngestBatchRequest) -> bool {
    batch.attempts.iter().all(|attempt| {
        let span_kind = grdr_model::proto_conv::proto_to_span_kind(attempt.span_kind);
        attempt_is_spine(span_kind, attempt.secondary_actions.is_empty())
    })
}

pub(crate) fn check_console_admission(app: &AppState, request: &Request) -> Result<(), ApiError> {
    if request_path(request) == "/grdr.api.overview.v1alpha1.OverviewService/GetHealth"
        || request.method() == Method::OPTIONS
    {
        return Ok(());
    }
    match lifecycle_admission(app).map_err(ApiError::from_coded)? {
        LifecycleAdmission::Full => Ok(()),
        LifecycleAdmission::ReadOnly if suspended_route(request) => Ok(()),
        LifecycleAdmission::ReadOnly | LifecycleAdmission::Closed => Err(unavailable()),
    }
}

pub(crate) fn check_device_admission(
    app: &AppState,
    path: &str,
    has_enrol_token: bool,
) -> Result<(), ApiError> {
    check_device_request_admission(app, path, has_enrol_token, None)
}

pub(crate) fn check_device_request_admission(
    app: &AppState,
    path: &str,
    has_enrol_token: bool,
    ingest_payload: Option<(WireEncoding, &[u8])>,
) -> Result<(), ApiError> {
    match lifecycle_admission(app).map_err(ApiError::from_coded)? {
        LifecycleAdmission::Full => Ok(()),
        LifecycleAdmission::ReadOnly
            if !has_enrol_token
                && matches!(path, super::DEVICE_CHECKIN | ROTATE_DEVICE_KEY_PATH) =>
        {
            Ok(())
        }
        LifecycleAdmission::ReadOnly
            if !has_enrol_token && matches!(path, super::DEVICE_INGEST | "/v1/ingest") =>
        {
            let Some((encoding, body)) = ingest_payload else {
                return Err(deferred_ingest());
            };
            match crate::connect_codec::decode_body::<IngestBatchRequest>(encoding, body) {
                Ok(batch) if proto_batch_is_decision_or_spine(&batch) => Ok(()),
                Ok(_) => Err(deferred_ingest()),
                // Leave malformed payloads to reach validation (400 InvalidArgument).
                Err(_) => Ok(()),
            }
        }
        LifecycleAdmission::ReadOnly | LifecycleAdmission::Closed => Err(unavailable()),
    }
}

/// `deleting` behaves as `suspended` so the owner can still read and export (design 21 s13),
/// until the cancel window ends by the database clock: from then on nothing is admitted, so no
/// write lands after the shred purges the organisation.
fn restricted(org: &Organisation, now: jiff::Timestamp) -> bool {
    match org.state {
        OrganisationState::Suspended => true,
        OrganisationState::Deleting => !org.writes_fenced(now),
        _ => false,
    }
}

/// The path the client sent: nested routers strip their prefix from `uri()`.
fn request_path(request: &Request) -> &str {
    request
        .extensions()
        .get::<OriginalUri>()
        .map_or_else(|| request.uri().path(), |original| original.0.path())
}

fn suspended_route(request: &Request) -> bool {
    let path = request_path(request);
    if let Some(method) = grdr_proto::common::find_method(path) {
        return method.idempotency == grdr_proto::common::IdempotencyLevel::NoSideEffects
            || path == "/grdr.api.overview.v1alpha1.OverviewService/IssueLiveTicket";
    }
    match *request.method() {
        Method::GET => path.starts_with("/v1/") || path == LIVE_EVENTS,
        _ => false,
    }
}

pub(super) fn is_policy_proposal(request: &Request) -> bool {
    if request.method() != Method::POST {
        return false;
    }
    let path = request_path(request);
    path == "/v1/policy-changes"
        || path
            .strip_prefix("/v1/policy-changes/")
            .and_then(|operation| operation.split_once(':'))
            .is_some_and(|(id, action)| {
                !id.contains('/') && matches!(action, "check" | "simulate" | "apply")
            })
}
