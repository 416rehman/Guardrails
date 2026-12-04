// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::extract::{OriginalUri, Request, State};
use axum::http::Method;
use axum::middleware::Next;
use axum::response::Response;

use crate::connect_codec::extract_request_id;
use crate::connect_error::{ApiError, WireEncoding, encode_connect_error};
use crate::store::AppState;
use crate::store::organisation::OrganisationState;

use super::{DEVICE_INGEST, LIVE_EVENTS};

pub(crate) async fn admit_console_route(
    State(app): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    if path == "/grdr.api.overview.v1alpha1.OverviewService/GetHealth"
        || request.method() == Method::OPTIONS
    {
        return next.run(request).await;
    }
    let result = match app.organisation_directory.get(app.org_id()) {
        Ok(Some(org)) if org.state == OrganisationState::Active => return next.run(request).await,
        Ok(Some(org))
            if matches!(
                org.state,
                OrganisationState::Suspended | OrganisationState::Deleting
            ) && suspended_route(&request) =>
        {
            return next.run(request).await;
        }
        Ok(_) => crate::rpc::permission_denied_err(
            "This operation is unavailable for the organisation's current state.",
            "Check the organisation's lifecycle state.",
        ),
        Err(error) => ApiError::from_coded(error),
    };
    encode_connect_error(
        WireEncoding::Json,
        &extract_request_id(request.headers()),
        &result,
    )
}

fn suspended_route(request: &Request) -> bool {
    let path = request.uri().path();
    if let Some(method) = grdr_proto::common::find_method(path) {
        return method.idempotency == grdr_proto::common::IdempotencyLevel::NoSideEffects
            || matches!(
                path,
                "/grdr.api.overview.v1alpha1.OverviewService/IssueLiveTicket" | DEVICE_INGEST
            );
    }
    match *request.method() {
        Method::GET => {
            path.starts_with("/v1/")
                || matches!(
                    path,
                    LIVE_EVENTS
                        | crate::console_launch::LAUNCH_PATH
                        | "/bff/auth-methods"
                        | "/bff/session"
                        | "/bff/live"
                )
        }
        Method::POST => matches!(
            path,
            "/v1/ingest" | crate::console_launch::LAUNCH_PATH | "/auth/logout"
        ),
        _ => false,
    }
}

pub(super) fn is_policy_proposal(request: &Request) -> bool {
    if request.method() != Method::POST {
        return false;
    }
    let path = request
        .extensions()
        .get::<OriginalUri>()
        .map_or_else(|| request.uri().path(), |original| original.0.path());
    path == "/v1/policy-changes"
        || path
            .strip_prefix("/v1/policy-changes/")
            .and_then(|operation| operation.split_once(':'))
            .is_some_and(|(id, action)| {
                !id.contains('/') && matches!(action, "check" | "simulate" | "apply")
            })
}
