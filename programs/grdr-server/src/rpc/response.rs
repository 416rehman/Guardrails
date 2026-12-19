// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;

use grdr_model::proto_conv::{
    approval_to_proto, audit_to_proto, containment_to_proto, finding_to_proto, incident_to_proto,
    proto_to_containment_action, proto_to_finding_lifecycle, proto_to_grant_scope,
    proto_to_kill_scope,
};
use grdr_model::{
    DecideApprovalInput, ReleaseContainmentInput, SetContainmentInput, UpdateFindingInput,
};
use grdr_proto::api::response::{
    DecideApprovalRequest, DecideApprovalResponse, ListApprovalsRequest, ListApprovalsResponse,
    ListAuditEventsRequest, ListAuditEventsResponse, ListContainmentsRequest,
    ListContainmentsResponse, ListFindingsRequest, ListFindingsResponse, ListIncidentsRequest,
    ListIncidentsResponse, ReleaseContainmentRequest, ReleaseContainmentResponse,
    SetContainmentRequest, SetContainmentResponse, UpdateFindingRequest, UpdateFindingResponse,
};
use grdr_proto::common::CollectionKind;

use crate::aip::collections_ops::{
    APPROVAL_DEFAULT_ORDER, APPROVAL_FILTERS, APPROVAL_SORT, AUDIT_DEFAULT_ORDER, AUDIT_FILTERS,
    AUDIT_SORT, CONTAINMENT_DEFAULT_ORDER, CONTAINMENT_FILTERS, CONTAINMENT_SORT,
    FINDING_DEFAULT_ORDER, FINDING_FILTERS, FINDING_SORT, INCIDENT_DEFAULT_ORDER, INCIDENT_FILTERS,
    INCIDENT_SORT,
};
use crate::connect_error::{ApiError, CODE_API_BAD_REQUEST};
use crate::device_auth::require_tenant_console;
use crate::rpc::{CollectionPageSpec, PageParams, page_collection_ctx, run_rpc_ctx};
use crate::store::AppState;

pub async fn list_approvals(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.response.v1alpha1.ResponseService/ListApprovals",
        state,
        request,
        |state, auth, req: ListApprovalsRequest| async move {
            let approvals = state.list_approvals_for(&auth.tenant_id).await;
            let (paged, rev) = page_collection_ctx(
                &state,
                &auth,
                approvals,
                PageParams {
                    page_size: req.page_size,
                    page_token: &req.page_token,
                    filter: &req.filter,
                    order_by: &req.order_by,
                },
                CollectionPageSpec {
                    collection: CollectionKind::Approvals,
                    method: "ListApprovals",
                    allowed_filters: APPROVAL_FILTERS,
                    allowed_sort: APPROVAL_SORT,
                    default_order: APPROVAL_DEFAULT_ORDER,
                },
            )?;
            Ok((
                ListApprovalsResponse {
                    approvals: paged.items.iter().map(approval_to_proto).collect(),
                    page_info: Some(paged.page_info),
                    revision: Some(rev.clone()),
                },
                Some(rev),
            ))
        },
    )
    .await
}

pub async fn decide_approval(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.response.v1alpha1.ResponseService/DecideApproval",
        state,
        request,
        |state, auth, req: DecideApprovalRequest| async move {
            state.require_approval_decider(&auth, &req.id).await?;
            let approval = state
                .decide_approval_as(
                    &req.id,
                    DecideApprovalInput {
                        approve: req.approve,
                        scope: req.scope.and_then(proto_to_grant_scope),
                        note: req.note,
                        actor: Some(auth.principal_id.clone()),
                    },
                    &auth,
                )
                .await?;
            state.bump_revision(CollectionKind::Approvals);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((
                DecideApprovalResponse {
                    approval: Some(approval_to_proto(&approval)),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn list_findings(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.response.v1alpha1.ResponseService/ListFindings",
        state,
        request,
        |state, auth, req: ListFindingsRequest| async move {
            let findings = state.findings_for(&auth.tenant_id).await;
            let (paged, rev) = page_collection_ctx(
                &state,
                &auth,
                findings,
                PageParams {
                    page_size: req.page_size,
                    page_token: &req.page_token,
                    filter: &req.filter,
                    order_by: &req.order_by,
                },
                CollectionPageSpec {
                    collection: CollectionKind::Findings,
                    method: "ListFindings",
                    allowed_filters: FINDING_FILTERS,
                    allowed_sort: FINDING_SORT,
                    default_order: FINDING_DEFAULT_ORDER,
                },
            )?;
            Ok((
                ListFindingsResponse {
                    findings: paged.items.iter().map(finding_to_proto).collect(),
                    page_info: Some(paged.page_info),
                    revision: Some(rev.clone()),
                },
                Some(rev),
            ))
        },
    )
    .await
}

pub async fn update_finding(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.response.v1alpha1.ResponseService/UpdateFinding",
        state,
        request,
        |state, auth, req: UpdateFindingRequest| async move {
            let lifecycle = proto_to_finding_lifecycle(req.lifecycle).ok_or_else(|| {
                ApiError::invalid_argument(
                    CODE_API_BAD_REQUEST,
                    "INVALID_LIFECYCLE",
                    "Missing or invalid finding lifecycle.",
                    "Supply Open, Acknowledged, Contained, or Resolved.",
                )
            })?;
            let finding = state
                .update_finding(
                    &auth.tenant_id,
                    &req.id,
                    UpdateFindingInput {
                        lifecycle,
                        note: req.note,
                    },
                )
                .await?;
            state.bump_revision(CollectionKind::Findings);
            state.bump_revision(CollectionKind::Incidents);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((
                UpdateFindingResponse {
                    finding: Some(finding_to_proto(&finding)),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn list_incidents(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.response.v1alpha1.ResponseService/ListIncidents",
        state,
        request,
        |state, auth, req: ListIncidentsRequest| async move {
            let incidents = state.incidents_for(&auth.tenant_id).await;
            let (paged, rev) = page_collection_ctx(
                &state,
                &auth,
                incidents,
                PageParams {
                    page_size: req.page_size,
                    page_token: &req.page_token,
                    filter: &req.filter,
                    order_by: &req.order_by,
                },
                CollectionPageSpec {
                    collection: CollectionKind::Incidents,
                    method: "ListIncidents",
                    allowed_filters: INCIDENT_FILTERS,
                    allowed_sort: INCIDENT_SORT,
                    default_order: INCIDENT_DEFAULT_ORDER,
                },
            )?;
            Ok((
                ListIncidentsResponse {
                    incidents: paged.items.iter().map(incident_to_proto).collect(),
                    page_info: Some(paged.page_info),
                    revision: Some(rev.clone()),
                },
                Some(rev),
            ))
        },
    )
    .await
}

pub async fn list_containments(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.response.v1alpha1.ResponseService/ListContainments",
        state,
        request,
        |state, auth, req: ListContainmentsRequest| async move {
            let records = state.list_containments_for(&auth.tenant_id).await;
            let (paged, rev) = page_collection_ctx(
                &state,
                &auth,
                records,
                PageParams {
                    page_size: req.page_size,
                    page_token: &req.page_token,
                    filter: &req.filter,
                    order_by: &req.order_by,
                },
                CollectionPageSpec {
                    collection: CollectionKind::Containments,
                    method: "ListContainments",
                    allowed_filters: CONTAINMENT_FILTERS,
                    allowed_sort: CONTAINMENT_SORT,
                    default_order: CONTAINMENT_DEFAULT_ORDER,
                },
            )?;
            Ok((
                ListContainmentsResponse {
                    containments: paged.items.iter().map(containment_to_proto).collect(),
                    page_info: Some(paged.page_info),
                    revision: Some(rev.clone()),
                },
                Some(rev),
            ))
        },
    )
    .await
}

pub async fn set_containment(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.response.v1alpha1.ResponseService/SetContainment",
        state,
        request,
        |state, auth, req: SetContainmentRequest| async move {
            let action = proto_to_containment_action(req.action).ok_or_else(|| {
                ApiError::invalid_argument(
                    CODE_API_BAD_REQUEST,
                    "INVALID_CONTAINMENT_ACTION",
                    "Missing or invalid containment action.",
                    "Supply Freeze or Kill.",
                )
            })?;
            let scope = proto_to_kill_scope(req.scope).ok_or_else(|| {
                ApiError::invalid_argument(
                    CODE_API_BAD_REQUEST,
                    "INVALID_KILL_SCOPE",
                    "Missing or invalid containment scope.",
                    "Supply Session, Device, or Organisation.",
                )
            })?;
            crate::access::require_kill_scope(&state, &auth, scope)?;
            let record = state
                .set_containment_as(
                    &auth,
                    SetContainmentInput {
                        action,
                        scope,
                        target_id: req.target_id,
                        reason: req.reason,
                        duration_minutes: req.duration_minutes,
                    },
                )
                .await?;
            Ok((
                SetContainmentResponse {
                    containment: Some(containment_to_proto(&record)),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn release_containment(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.response.v1alpha1.ResponseService/ReleaseContainment",
        state,
        request,
        |state, auth, req: ReleaseContainmentRequest| async move {
            let held = state
                .list_containments_for(&auth.tenant_id)
                .await
                .into_iter()
                .find(|record| record.id == req.id);
            if let Some(record) = &held {
                crate::access::require_kill_scope(&state, &auth, record.scope)?;
            }
            let record = state
                .release_containment_as(
                    &auth,
                    ReleaseContainmentInput {
                        id: req.id,
                        reason: req.reason,
                    },
                )
                .await?;
            Ok((
                ReleaseContainmentResponse {
                    containment: Some(containment_to_proto(&record)),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn list_audit_events(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.response.v1alpha1.ResponseService/ListAuditEvents",
        state,
        request,
        |state, auth, req: ListAuditEventsRequest| async move {
            require_tenant_console(&auth)?;
            state.prune_support_retention().await;
            let entries = {
                let data = state.inner.read().await;
                state.audit_snapshot_for(&data, &auth.tenant_id)?
            };
            let (paged, rev) = page_collection_ctx(
                &state,
                &auth,
                entries,
                PageParams {
                    page_size: req.page_size,
                    page_token: &req.page_token,
                    filter: &req.filter,
                    order_by: &req.order_by,
                },
                CollectionPageSpec {
                    collection: CollectionKind::AuditEvents,
                    method: "ListAuditEvents",
                    allowed_filters: AUDIT_FILTERS,
                    allowed_sort: AUDIT_SORT,
                    default_order: AUDIT_DEFAULT_ORDER,
                },
            )?;
            Ok((
                ListAuditEventsResponse {
                    entries: paged.items.iter().map(audit_to_proto).collect(),
                    page_info: Some(paged.page_info),
                    revision: Some(rev.clone()),
                },
                Some(rev),
            ))
        },
    )
    .await
}
