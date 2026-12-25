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

use grdr_model::proto_conv::{audit_to_proto, organisation_overview_to_proto};
use grdr_proto::api::tenancy::{
    ApproveSupportAccessRequest, ApproveSupportAccessResponse, DenySupportAccessRequest,
    DenySupportAccessResponse, ListActiveSupportAccessRequest, ListSupportAccessRequest,
    RevokeSupportAccessRequest, RevokeSupportAccessResponse, SupportGrant,
    UpdateSupportAccessSettingsRequest, UpdateSupportAccessSettingsResponse,
};
use grdr_proto::common::CollectionKind;
use grdr_proto::operator::{
    ApproveBreakGlassRequest, ApproveBreakGlassResponse, EndSupportAccessRequest,
    EndSupportAccessResponse, GetOrganisationOverviewRequest, ListOrganisationAuditEventsRequest,
    ListOrganisationAuditEventsResponse, ListSupportGrantsRequest, RequestSupportAccessRequest,
    RequestSupportAccessResponse, RevokeBreakGlassRequest, RevokeBreakGlassResponse,
};

use crate::aip::collections_ops::{AUDIT_DEFAULT_ORDER, AUDIT_FILTERS, AUDIT_SORT};
use crate::auth::AuthContext;
use crate::bff::{ConsoleBrowser, OperatorBrowser, PasskeyProof};
use crate::connect_error::ApiError;
use crate::device_auth::require_tenant_console;
use crate::rpc::{
    AuditedResponse, CollectionPageSpec, PageParams, page_collection_ctx, run_rpc_ctx,
    run_rpc_scoped,
};
use crate::store::AppState;
use crate::store::support_access_ops::OperatorCall;
use crate::store::support_access_owner::OwnerDecision;
use crate::store::support_policy::{Caller, CallerKind, SecondFactor};

const SUPPORT_SVC: &str = "/grdr.api.tenancy.v1alpha1.SupportAccessService/";
const OPERATOR_SVC: &str = "/grdr.operator.v1alpha1.OperatorService/";

/// How the caller proved who they are: a browser session is a person and may carry a passkey
/// proof; a bearer token is a service account and may carry an approval-key signature.
fn caller_of(request: &Request<Body>) -> Caller {
    let extensions = request.extensions();
    let browser = extensions.get::<OperatorBrowser>().is_some()
        || extensions.get::<ConsoleBrowser>().is_some();
    let passkey = extensions.get::<PasskeyProof>().map(|proof| proof.age_s);
    let signed = extensions
        .get::<AuthContext>()
        .is_some_and(|auth| auth.confirmation.is_step_up());
    Caller {
        kind: if browser {
            CallerKind::Person
        } else {
            CallerKind::Service
        },
        factor: match (browser, passkey) {
            (true, Some(age_s)) => SecondFactor::Passkey { age_s },
            (false, _) if signed => SecondFactor::ApprovalKey,
            _ => SecondFactor::None,
        },
    }
}

pub async fn list_active_support_access(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.SupportAccessService/ListActiveSupportAccess",
        state,
        request,
        |state, auth, _req: ListActiveSupportAccessRequest| async move {
            require_tenant_console(&auth)?;
            let response = state.list_active_support_access(&auth).await?;
            Ok((response, None))
        },
    )
    .await
}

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
            Ok((state.list_support_access(&auth).await?, None))
        },
    )
    .await
}

async fn decide(
    state: &AppState,
    auth: &AuthContext,
    caller: Caller,
    grant_id: &str,
    decision: OwnerDecision,
) -> Result<SupportGrant, ApiError> {
    require_tenant_console(auth)?;
    state
        .decide_support_access(auth, caller, grant_id, decision)
        .await
}

pub async fn approve_support_access(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    let caller = caller_of(&request);
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.SupportAccessService/ApproveSupportAccess",
        state,
        request,
        move |state, auth, req: ApproveSupportAccessRequest| async move {
            let grant =
                decide(&state, &auth, caller, &req.grant_id, OwnerDecision::Approve).await?;
            Ok((
                ApproveSupportAccessResponse {
                    grant: Some(grant).into(),
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn deny_support_access(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    let caller = caller_of(&request);
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.SupportAccessService/DenySupportAccess",
        state,
        request,
        move |state, auth, req: DenySupportAccessRequest| async move {
            let grant = decide(&state, &auth, caller, &req.grant_id, OwnerDecision::Deny).await?;
            Ok((
                DenySupportAccessResponse {
                    grant: Some(grant).into(),
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn revoke_support_access(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    let caller = caller_of(&request);
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.SupportAccessService/RevokeSupportAccess",
        state,
        request,
        move |state, auth, req: RevokeSupportAccessRequest| async move {
            let grant = decide(&state, &auth, caller, &req.grant_id, OwnerDecision::Revoke).await?;
            Ok((
                RevokeSupportAccessResponse {
                    grant: Some(grant).into(),
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn update_support_access_settings(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    let caller = caller_of(&request);
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.SupportAccessService/UpdateSupportAccessSettings",
        state,
        request,
        move |state, auth, req: UpdateSupportAccessSettingsRequest| async move {
            require_tenant_console(&auth)?;
            let break_glass_allowed = state
                .update_support_access_settings(&auth, caller, req.break_glass_allowed)
                .await?;
            Ok((
                UpdateSupportAccessSettingsResponse {
                    break_glass_allowed,
                    ..Default::default()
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
    let caller = caller_of(&request);
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/RequestSupportAccess",
        state,
        request,
        move |state, auth, req: RequestSupportAccessRequest| async move {
            let call = OperatorCall {
                auth: &auth,
                caller,
            };
            let grant = state.request_support_access(call, &req).await?;
            Ok((
                RequestSupportAccessResponse {
                    grant: Some(grant).into(),
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn approve_break_glass(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    let caller = caller_of(&request);
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/ApproveBreakGlass",
        state,
        request,
        move |state, auth, req: ApproveBreakGlassRequest| async move {
            let call = OperatorCall {
                auth: &auth,
                caller,
            };
            let grant = state.approve_break_glass(call, &req.grant_id).await?;
            Ok((
                ApproveBreakGlassResponse {
                    grant: Some(grant).into(),
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn end_support_access(State(state): State<AppState>, request: Request<Body>) -> Response {
    let caller = caller_of(&request);
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/EndSupportAccess",
        state,
        request,
        move |state, auth, req: EndSupportAccessRequest| async move {
            let call = OperatorCall {
                auth: &auth,
                caller,
            };
            let grant = state.end_support_access(call, &req.grant_id).await?;
            Ok((
                EndSupportAccessResponse {
                    grant: Some(grant).into(),
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn revoke_break_glass(State(state): State<AppState>, request: Request<Body>) -> Response {
    let caller = caller_of(&request);
    run_rpc_ctx(
        "/grdr.operator.v1alpha1.OperatorService/RevokeBreakGlass",
        state,
        request,
        move |state, auth, req: RevokeBreakGlassRequest| async move {
            let call = OperatorCall {
                auth: &auth,
                caller,
            };
            let grant = state.revoke_break_glass(call, &req.grant_id).await?;
            Ok((
                RevokeBreakGlassResponse {
                    grant: Some(grant).into(),
                    ..Default::default()
                },
                None,
            ))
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
        |state, auth, _req: ListSupportGrantsRequest| async move {
            Ok((state.list_support_grants(&auth).await?, None))
        },
    )
    .await
}

pub async fn get_organisation_overview(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    let caller = caller_of(&request);
    run_rpc_scoped(
        "/grdr.operator.v1alpha1.OperatorService/GetOrganisationOverview",
        state,
        request,
        move |state, auth, req: GetOrganisationOverviewRequest| async move {
            let call = OperatorCall {
                auth: &auth,
                caller,
            };
            let (org, prepared) = state.prepare_support_read(call, &req.grant_id)?;
            let scoped = AuthContext {
                tenant_id: org.clone(),
                ..auth.clone()
            };
            let rev =
                crate::rpc::revision_for_ctx(&state, &scoped, CollectionKind::Overview, "overview");
            let overview = state.overview(&org).await?;
            let audit_state = state.clone();
            Ok(AuditedResponse {
                response: organisation_overview_to_proto(&overview, Some(rev.clone())),
                revision: Some(rev),
                accessed_organisation: Some(org),
                on_audited: Some(Box::pin(async move {
                    audit_state
                        .commit_support_read(prepared, &auth.principal_id, "overview")
                        .await
                })),
            })
        },
    )
    .await
}

pub async fn list_organisation_audit_events(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    let caller = caller_of(&request);
    run_rpc_scoped(
        "/grdr.operator.v1alpha1.OperatorService/ListOrganisationAuditEvents",
        state,
        request,
        move |state, auth, req: ListOrganisationAuditEventsRequest| async move {
            let call = OperatorCall {
                auth: &auth,
                caller,
            };
            let (org, prepared) = state.prepare_support_read(call, &req.grant_id)?;
            state.prune_support_retention().await;
            let mut entries = {
                let data = state.inner.read().await;
                state.audit_snapshot_for(&data, &org)?
            };
            // Policy change snapshots carry Cedar rule text, which never crosses to the Operator Plane.
            for entry in &mut entries {
                entry.policy_change = None;
            }
            let scoped = AuthContext {
                tenant_id: org.clone(),
                ..auth.clone()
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
            let audit_state = state.clone();
            Ok(AuditedResponse {
                response: ListOrganisationAuditEventsResponse {
                    entries: paged.items.iter().map(audit_to_proto).collect(),
                    page_info: Some(paged.page_info).into(),
                    ..Default::default()
                },
                revision: Some(rev),
                accessed_organisation: Some(org),
                on_audited: Some(Box::pin(async move {
                    audit_state
                        .commit_support_read(prepared, &auth.principal_id, "audit_log")
                        .await
                })),
            })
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
            &format!("{SUPPORT_SVC}ListActiveSupportAccess"),
            get(list_active_support_access).post(list_active_support_access),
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
            &format!("{OPERATOR_SVC}RevokeBreakGlass"),
            post(revoke_break_glass),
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
