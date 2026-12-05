// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Support access RPCs. The organisation side (`SupportAccessService`) lists, approves, denies
//! and revokes grants; the operator side (`OperatorService`) asks for access, opens break-glass,
//! and reads organisation metadata only under an active grant it holds (design/21 section 8).

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;
use axum::routing::{get, post};

use grdr_model::proto_conv::{audit_to_proto, overview_to_proto};
use grdr_proto::api::operator_support::{
    ApproveBreakGlassRequest, ApproveBreakGlassResponse, EndSupportAccessRequest,
    EndSupportAccessResponse, GetOrganisationOverviewRequest, ListOrganisationAuditEventsRequest,
    ListOrganisationAuditEventsResponse, ListSupportGrantsRequest, RequestSupportAccessRequest,
    RequestSupportAccessResponse,
};
use grdr_proto::api::support_access::{
    ApproveSupportAccessRequest, ApproveSupportAccessResponse, DenySupportAccessRequest,
    DenySupportAccessResponse, ListSupportAccessRequest, RevokeSupportAccessRequest,
    RevokeSupportAccessResponse, SupportGrant, UpdateSupportAccessSettingsRequest,
    UpdateSupportAccessSettingsResponse,
};
use grdr_proto::common::CollectionKind;

use crate::aip::collections_ops::{AUDIT_DEFAULT_ORDER, AUDIT_FILTERS, AUDIT_SORT};
use crate::auth::AuthContext;
use crate::connect_error::ApiError;
use crate::device_auth::require_tenant_console;
use crate::rpc::{CollectionPageSpec, PageParams, page_collection_ctx, run_rpc_ctx};
use crate::store::AppState;
use crate::store::support_access_ops::OwnerDecision;

const SUPPORT_SVC: &str = "/grdr.api.tenancy.v1alpha1.SupportAccessService/";
const OPERATOR_SVC: &str = "/grdr.operator.v1alpha1.OperatorService/";

pub async fn list_support_access(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.SupportAccessService/ListSupportAccess",
        state,
        request,
        |state, auth, _req: ListSupportAccessRequest| async move {
            require_tenant_console(&auth)?;
            Ok((state.list_support_access(&auth).await, None))
        },
    )
    .await
}

async fn decide(
    state: &AppState,
    auth: &AuthContext,
    grant_id: &str,
    decision: OwnerDecision,
) -> Result<SupportGrant, ApiError> {
    require_tenant_console(auth)?;
    state.decide_support_access(auth, grant_id, decision).await
}

pub async fn approve_support_access(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.SupportAccessService/ApproveSupportAccess",
        state,
        request,
        |state, auth, req: ApproveSupportAccessRequest| async move {
            let grant = decide(&state, &auth, &req.grant_id, OwnerDecision::Approve).await?;
            Ok((ApproveSupportAccessResponse { grant: Some(grant) }, None))
        },
    )
    .await
}

pub async fn deny_support_access(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.SupportAccessService/DenySupportAccess",
        state,
        request,
        |state, auth, req: DenySupportAccessRequest| async move {
            let grant = decide(&state, &auth, &req.grant_id, OwnerDecision::Deny).await?;
            Ok((DenySupportAccessResponse { grant: Some(grant) }, None))
        },
    )
    .await
}

pub async fn revoke_support_access(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.SupportAccessService/RevokeSupportAccess",
        state,
        request,
        |state, auth, req: RevokeSupportAccessRequest| async move {
            let grant = decide(&state, &auth, &req.grant_id, OwnerDecision::Revoke).await?;
            Ok((RevokeSupportAccessResponse { grant: Some(grant) }, None))
        },
    )
    .await
}

pub async fn update_support_access_settings(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.SupportAccessService/UpdateSupportAccessSettings",
        state,
        request,
        |state, auth, req: UpdateSupportAccessSettingsRequest| async move {
            require_tenant_console(&auth)?;
            let break_glass_allowed = state
                .update_support_access_settings(&auth, req.break_glass_allowed)
                .await?;
            Ok((
                UpdateSupportAccessSettingsResponse {
                    break_glass_allowed,
                },
                None,
            ))
        },
    )
    .await
}

pub async fn request_support_access(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/RequestSupportAccess",
        state,
        request,
        |state, auth, req: RequestSupportAccessRequest| async move {
            let grant = state.request_support_access(&auth, &req).await?;
            Ok((RequestSupportAccessResponse { grant: Some(grant) }, None))
        },
    )
    .await
}

pub async fn approve_break_glass(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/ApproveBreakGlass",
        state,
        request,
        |state, auth, req: ApproveBreakGlassRequest| async move {
            let grant = state.approve_break_glass(&auth, &req.grant_id).await?;
            Ok((ApproveBreakGlassResponse { grant: Some(grant) }, None))
        },
    )
    .await
}

pub async fn end_support_access(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/EndSupportAccess",
        state,
        request,
        |state, auth, req: EndSupportAccessRequest| async move {
            let grant = state.end_support_access(&auth, &req.grant_id).await?;
            Ok((EndSupportAccessResponse { grant: Some(grant) }, None))
        },
    )
    .await
}

pub async fn list_support_grants(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/ListSupportGrants",
        state,
        request,
        |state, _auth, _req: ListSupportGrantsRequest| async move {
            Ok((state.list_support_grants().await, None))
        },
    )
    .await
}

pub async fn get_organisation_overview(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/GetOrganisationOverview",
        state,
        request,
        |state, auth, req: GetOrganisationOverviewRequest| async move {
            let org = state
                .use_support_grant(&auth, &req.grant_id, "the organisation overview")
                .await?;
            let rev = state
                .revisions
                .meta_for(CollectionKind::Overview, &org, "overview");
            let overview = state.overview().await;
            Ok((overview_to_proto(&overview, Some(rev.clone())), Some(rev)))
        },
    )
    .await
}

pub async fn list_organisation_audit_events(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/ListOrganisationAuditEvents",
        state,
        request,
        |state, auth, req: ListOrganisationAuditEventsRequest| async move {
            let org = state
                .use_support_grant(&auth, &req.grant_id, "the organisation audit log")
                .await?;
            let entries = {
                let data = state.inner.read().await;
                state.audit_snapshot(&data)?
            };
            let scoped = AuthContext {
                tenant_id: org,
                ..auth
            };
            let (paged, rev) = page_collection_ctx(
                &state,
                &scoped,
                entries,
                PageParams {
                    page_size: req.page_size,
                    page_token: &req.page_token,
                    filter: "",
                    order_by: "",
                },
                CollectionPageSpec {
                    collection: CollectionKind::AuditEvents,
                    method: "ListOrganisationAuditEvents",
                    allowed_filters: AUDIT_FILTERS,
                    allowed_sort: AUDIT_SORT,
                    default_order: AUDIT_DEFAULT_ORDER,
                },
            )?;
            Ok((
                ListOrganisationAuditEventsResponse {
                    entries: paged.items.iter().map(audit_to_proto).collect(),
                    page_info: Some(paged.page_info),
                },
                Some(rev),
            ))
        },
    )
    .await
}

/// Console RPC paths, mounted on the Console listener only.
pub(crate) fn console_routes() -> Router<AppState> {
    Router::new()
        .route(
            &format!("{SUPPORT_SVC}ListSupportAccess"),
            get(list_support_access).post(list_support_access),
        )
        .route(
            &format!("{SUPPORT_SVC}ApproveSupportAccess"),
            post(approve_support_access),
        )
        .route(
            &format!("{SUPPORT_SVC}DenySupportAccess"),
            post(deny_support_access),
        )
        .route(
            &format!("{SUPPORT_SVC}RevokeSupportAccess"),
            post(revoke_support_access),
        )
        .route(
            &format!("{SUPPORT_SVC}UpdateSupportAccessSettings"),
            post(update_support_access_settings),
        )
}

/// Operator RPC paths, mounted on the Operator listener only.
pub(crate) fn operator_routes() -> Router<AppState> {
    Router::new()
        .route(
            &format!("{OPERATOR_SVC}RequestSupportAccess"),
            post(request_support_access),
        )
        .route(
            &format!("{OPERATOR_SVC}ApproveBreakGlass"),
            post(approve_break_glass),
        )
        .route(
            &format!("{OPERATOR_SVC}EndSupportAccess"),
            post(end_support_access),
        )
        .route(
            &format!("{OPERATOR_SVC}ListSupportGrants"),
            get(list_support_grants).post(list_support_grants),
        )
        .route(
            &format!("{OPERATOR_SVC}GetOrganisationOverview"),
            post(get_organisation_overview),
        )
        .route(
            &format!("{OPERATOR_SVC}ListOrganisationAuditEvents"),
            post(list_organisation_audit_events),
        )
}
