// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;

use grdr_proto::api::surfaces::{
    AdvanceProviderRingRequest, AdvanceProviderRingResponse, ApproveLegalHoldRequest,
    ApproveLegalHoldResponse, ApproveReidentificationRequest, ApproveReidentificationResponse,
    CompleteFirstRunRequest, CompleteFirstRunResponse, CreateLegalHoldRequest,
    CreateLegalHoldResponse, DecideReviewClusterRequest, DecideReviewClusterResponse,
    ExplainReceiptRequest, ExplainReceiptResponse, ExportComplianceArtifactRequest,
    GetComplianceWorkspaceRequest, GetProviderWorkspaceRequest, ListReviewQueueRequest,
    PushGrcEvidenceRequest, RequestReidentificationRequest, RequestReidentificationResponse,
    SwitchProviderOrgRequest, UpdateCompliancePolicyRequest, UpdateCompliancePolicyResponse,
};
use grdr_proto::common::CollectionKind;

use crate::rpc::{revision_for_ctx, run_rpc_ctx};
use crate::store::AppState;

pub async fn explain_receipt(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ExplainReceipt",
        state,
        request,
        |state, _auth, req: ExplainReceiptRequest| async move {
            let exp = state
                .explain_receipt(&req.reference)
                .await
                .map_err(crate::rpc::scoped_resource_error)?;
            Ok((
                ExplainReceiptResponse {
                    explanation: Some(exp),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn list_review_queue(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ListReviewQueue",
        state,
        request,
        |state, auth, req: ListReviewQueueRequest| async move {
            let rev = revision_for_ctx(&state, &auth, CollectionKind::ReviewQueue, &req.bucket);
            let mut out = state
                .list_review_queue(&auth.tenant_id, &req.bucket, &req.search)
                .await;
            out.revision = Some(rev.clone());
            Ok((out, Some(rev)))
        },
    )
    .await
}

pub async fn decide_review_cluster(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.surfaces.v1alpha1.SurfaceService/DecideReviewCluster",
        state,
        request,
        |state, auth, req: DecideReviewClusterRequest| async move {
            let cluster = state.decide_review_cluster(req, &auth).await?;
            state.bump_revision(CollectionKind::ReviewQueue);
            state.bump_revision(CollectionKind::Packs);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((
                DecideReviewClusterResponse {
                    cluster: Some(cluster),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn get_compliance_workspace(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.surfaces.v1alpha1.SurfaceService/GetComplianceWorkspace",
        state,
        request,
        |state, auth, _req: GetComplianceWorkspaceRequest| async move {
            let rev = revision_for_ctx(
                &state,
                &auth,
                CollectionKind::ComplianceWorkspace,
                "compliance",
            );
            let mut out = state.get_compliance_workspace(&auth.tenant_id).await;
            out.revision = Some(rev.clone());
            Ok((out, Some(rev)))
        },
    )
    .await
}

pub async fn update_compliance_policy(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.surfaces.v1alpha1.SurfaceService/UpdateCompliancePolicy",
        state,
        request,
        |state, auth, req: UpdateCompliancePolicyRequest| async move {
            let retention = state.update_compliance_policy(req, &auth).await?;
            state.bump_revision(CollectionKind::ComplianceWorkspace);
            state.bump_revision(CollectionKind::PrivacyConfig);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((
                UpdateCompliancePolicyResponse {
                    retention: Some(retention),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn create_legal_hold(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.surfaces.v1alpha1.SurfaceService/CreateLegalHold",
        state,
        request,
        |state, auth, req: CreateLegalHoldRequest| async move {
            let hold = state.create_legal_hold(req, &auth).await?;
            state.bump_revision(CollectionKind::ComplianceWorkspace);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((CreateLegalHoldResponse { hold: Some(hold) }, None))
        },
    )
    .await
}

pub async fn approve_legal_hold(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ApproveLegalHold",
        state,
        request,
        |state, auth, req: ApproveLegalHoldRequest| async move {
            let hold = state.approve_legal_hold(req, &auth).await?;
            state.bump_revision(CollectionKind::ComplianceWorkspace);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((ApproveLegalHoldResponse { hold: Some(hold) }, None))
        },
    )
    .await
}

pub async fn export_compliance_artifact(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ExportComplianceArtifact",
        state,
        request,
        |state, auth, req: ExportComplianceArtifactRequest| async move {
            let out = state.export_compliance_artifact(&req.format, &auth).await?;
            state.bump_revision(CollectionKind::ComplianceWorkspace);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((out, None))
        },
    )
    .await
}

pub async fn push_grc_evidence(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.surfaces.v1alpha1.SurfaceService/PushGrcEvidence",
        state,
        request,
        |state, auth, req: PushGrcEvidenceRequest| async move {
            let out = state.push_grc_evidence(&req.target, &auth).await?;
            state.bump_revision(CollectionKind::ComplianceWorkspace);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((out, None))
        },
    )
    .await
}

pub async fn request_reidentification(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.surfaces.v1alpha1.SurfaceService/RequestReidentification",
        state,
        request,
        |state, auth, req: RequestReidentificationRequest| async move {
            let out = state.request_reidentification(req, &auth).await?;
            state.bump_revision(CollectionKind::ComplianceWorkspace);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((RequestReidentificationResponse { request: Some(out) }, None))
        },
    )
    .await
}

pub async fn approve_reidentification(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ApproveReidentification",
        state,
        request,
        |state, auth, req: ApproveReidentificationRequest| async move {
            let out = state.approve_reidentification(req, &auth).await?;
            state.bump_revision(CollectionKind::ComplianceWorkspace);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((ApproveReidentificationResponse { request: Some(out) }, None))
        },
    )
    .await
}

pub async fn complete_first_run(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.surfaces.v1alpha1.SurfaceService/CompleteFirstRun",
        state,
        request,
        |state, auth, req: CompleteFirstRunRequest| async move {
            let out = state.complete_first_run(req, &auth).await?;
            state.bump_revision(CollectionKind::ComplianceWorkspace);
            state.bump_revision(CollectionKind::Devices);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((
                CompleteFirstRunResponse {
                    first_run: Some(out),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn get_provider_workspace(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.surfaces.v1alpha1.SurfaceService/GetProviderWorkspace",
        state,
        request,
        |state, auth, req: GetProviderWorkspaceRequest| async move {
            let rev =
                revision_for_ctx(&state, &auth, CollectionKind::ProviderWorkspace, "provider");
            let crate::store::organisation::OwnerOfRecord::Provider(provider_id) =
                &state.organisation.owner
            else {
                return Ok((
                    grdr_proto::api::surfaces::GetProviderWorkspaceResponse {
                        revision: Some(rev.clone()),
                        ..Default::default()
                    },
                    Some(rev),
                ));
            };
            if !auth.allows_scope("provider:read") {
                return Ok((
                    grdr_proto::api::surfaces::GetProviderWorkspaceResponse {
                        revision: Some(rev.clone()),
                        ..Default::default()
                    },
                    Some(rev),
                ));
            }
            let filter_set = req.org_set.as_deref().map(str::trim).unwrap_or("");
            let managed: Vec<_> = state
                .organisation_directory
                .list()?
                .into_iter()
                .filter(|org| {
                    matches!(
                        &org.owner,
                        crate::store::organisation::OwnerOfRecord::Provider(id) if id == provider_id
                    ) && org.state != crate::store::organisation::OrganisationState::Deleted
                })
                .filter(|org| filter_set.is_empty() || org.name.contains(filter_set))
                .collect();
            let floor_version = state
                .operator_plane
                .read_data()
                .map(|d| d.governance.target_upgrade_version.clone())
                .unwrap_or_else(|_| env!("CARGO_PKG_VERSION").to_owned());
            let orgs: Vec<grdr_proto::api::surfaces::ProviderOrgEntry> = managed
                .iter()
                .map(|org| grdr_proto::api::surfaces::ProviderOrgEntry {
                    org_id: org.id.to_string(),
                    name: org.name.clone(),
                    org_set: provider_id.clone(),
                    ring: "general".to_owned(),
                    devices_count: 0,
                    open_findings: 0,
                    pending_approvals: 0,
                    coverage_pct: 100,
                    floor_version: floor_version.clone(),
                    delegated_overrides: 0,
                    status: match org.state {
                        crate::store::organisation::OrganisationState::Active => {
                            grdr_proto::common::ProviderOrgStatus::Healthy as i32
                        }
                        crate::store::organisation::OrganisationState::Suspended => {
                            grdr_proto::common::ProviderOrgStatus::Attention as i32
                        }
                        _ => grdr_proto::common::ProviderOrgStatus::Offline as i32,
                    },
                })
                .collect();
            let org_count = u32::try_from(orgs.len()).unwrap_or(u32::MAX);
            let rings = if org_count > 0 {
                vec![grdr_proto::api::surfaces::ProviderRingSummary {
                    ring: "general".to_owned(),
                    org_count,
                    target_version: floor_version,
                    health_state: "healthy".to_owned(),
                    soak_hours: 24,
                }]
            } else {
                Vec::new()
            };
            Ok((
                grdr_proto::api::surfaces::GetProviderWorkspaceResponse {
                    acting_as_org_id: Some(state.org_id().to_string()),
                    acting_as_org_name: Some(state.organisation.name.clone()),
                    acting_as_reason: None,
                    orgs,
                    rings,
                    revision: Some(rev.clone()),
                },
                Some(rev),
            ))
        },
    )
    .await
}

pub async fn switch_provider_org(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.surfaces.v1alpha1.SurfaceService/SwitchProviderOrg",
        state,
        request,
        |state, auth, req: SwitchProviderOrgRequest| async move {
            let Some(target_raw) = req
                .org_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Ok((
                    grdr_proto::api::surfaces::SwitchProviderOrgResponse {
                        acting_as_org_id: Some(state.org_id().to_string()),
                        acting_as_org_name: Some(state.organisation.name.clone()),
                        acting_as_reason: req.reason,
                    },
                    None,
                ));
            };
            let crate::store::organisation::OwnerOfRecord::Provider(provider_id) =
                &state.organisation.owner
            else {
                return Err(provider_delegation_required());
            };
            if !auth.allows_scope("provider:switch") {
                return Err(provider_delegation_required());
            }
            let target_id = grdr_ports::OrgId::new(target_raw.to_owned())?;
            let target = state
                .organisation_directory
                .get(&target_id)?
                .filter(|org| {
                    matches!(
                        &org.owner,
                        crate::store::organisation::OwnerOfRecord::Provider(id) if id == provider_id
                    ) && org.state != crate::store::organisation::OrganisationState::Deleted
                })
                .ok_or_else(provider_delegation_required)?;
            Ok((
                grdr_proto::api::surfaces::SwitchProviderOrgResponse {
                    acting_as_org_id: Some(target.id.to_string()),
                    acting_as_org_name: Some(target.name),
                    acting_as_reason: req.reason,
                },
                None,
            ))
        },
    )
    .await
}

pub async fn advance_provider_ring(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.surfaces.v1alpha1.SurfaceService/AdvanceProviderRing",
        state,
        request,
        |state, auth, req: AdvanceProviderRingRequest| async move {
            let crate::store::organisation::OwnerOfRecord::Provider(provider_id) =
                &state.organisation.owner
            else {
                return Err(provider_delegation_required());
            };
            if !auth.allows_scope("provider:write") {
                return Err(provider_delegation_required());
            }
            let ring = req.ring.trim().to_ascii_lowercase();
            if !matches!(ring.as_str(), "canary" | "general" | "production") {
                return Err(crate::connect_error::ApiError::invalid_argument(
                    crate::connect_error::CODE_API_BAD_REQUEST,
                    "INVALID_PROVIDER_RING",
                    format!("Unsupported provider rollout ring `{}`.", req.ring),
                    "Specify `canary`, `general`, or `production`.",
                ));
            }
            grdr_compat::SemVer::parse(req.target_version.trim()).map_err(|err| {
                crate::connect_error::ApiError::invalid_argument(
                    crate::connect_error::CODE_API_BAD_REQUEST,
                    "INVALID_TARGET_VERSION",
                    err.to_string(),
                    "Provide a valid semantic version like 1.3.0.",
                )
            })?;
            let org_count = state
                .organisation_directory
                .list()?
                .into_iter()
                .filter(|org| {
                    matches!(
                        &org.owner,
                        crate::store::organisation::OwnerOfRecord::Provider(id) if id == provider_id
                    ) && org.state != crate::store::organisation::OrganisationState::Deleted
                })
                .count();
            Ok((
                AdvanceProviderRingResponse {
                    ring: Some(grdr_proto::api::surfaces::ProviderRingSummary {
                        ring,
                        org_count: u32::try_from(org_count).unwrap_or(u32::MAX),
                        target_version: req.target_version.trim().to_owned(),
                        health_state: "advancing".to_owned(),
                        soak_hours: 24,
                    }),
                },
                None,
            ))
        },
    )
    .await
}

fn provider_delegation_required() -> crate::connect_error::ApiError {
    crate::rpc::permission_denied_err(
        "This credential has no active provider delegation for the operation.",
        "Use a provider credential with a delegation for the organisation.",
    )
}
