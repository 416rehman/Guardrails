// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Request-type bindings for `ConfirmRequestTarget` so typed confirmation targets resolve from
//! each typed protobuf request without per-method branches in `rpc/mod.rs`.

use grdr_proto::api::activity::{
    AggregateEventsRequest, CompareEventsRequest, CreateSavedViewRequest, DeleteSavedViewRequest,
    GetActivitySchemaRequest, GetEventRequest, GetFacetCountsRequest, GetQueryEntitiesRequest,
    GetQuerySchemaRequest, GetQueryUserIntentRequest, GetSessionRequest, GetSessionSummaryRequest,
    ListEventPatternsRequest, ListSavedViewsRequest, ListSessionEventsRequest, ListSessionsRequest,
    SampleQueryRequest, SearchEventsRequest, SuggestValuesRequest, TailEventsRequest,
    UpdateSavedViewRequest,
};
use grdr_proto::api::inventory::{
    AllowDeviceReenrolmentRequest, ApproveDeviceAdmissionRequest, CheckIntegrationReadinessRequest,
    CreateDeploymentKeyRequest, DeleteSuppressedAddressRequest, DeviceCheckinRequest,
    EnrolDeviceRequest, GetConnectConfigRequest, GetInventorySummaryRequest, ListAgentsRequest,
    ListArtifactsRequest, ListDeviceAdmissionsRequest, ListDevicesRequest, ListIntegrationsRequest,
    ListMcpServersRequest, ListSuppressedAddressesRequest, ReleaseDeviceRequest,
    RenderMdmConfigRequest, RetireDeviceRequest, RevokeDeploymentKeyRequest, RevokeDeviceRequest,
    RotateDeviceKeyRequest,
};
use grdr_proto::api::operations::{
    CancelOperationRequest, GetOperationRequest, ListOperationsRequest, WaitOperationRequest,
};
use grdr_proto::api::operator::{
    ApplyConfigRevisionRequest, ApproveServerCertificateSwitchRequest, GetDeploymentHealthRequest,
    GetOperatorStateRequest, GetServerCertificateRotationRequest,
    IssueLiveTicketRequest as OperatorIssueLiveTicketRequest, ListDeploymentKeysRequest,
    ResetTargetBreakerRequest, RollbackConfigRevisionRequest, RunBackupDrillRequest,
    RunUpgradePreflightRequest, StageConfigRevisionRequest,
};
use grdr_proto::api::operator_support::{
    ApproveBreakGlassRequest, EndSupportAccessRequest, GetOrganisationOverviewRequest,
    ListOrganisationAuditEventsRequest, ListSupportGrantsRequest, RequestSupportAccessRequest,
    RevokeBreakGlassRequest,
};
use grdr_proto::api::overview::{
    ExportAuditJsonlRequest, ExportOcsfRequest, GetHealthRequest, GetOverviewRequest,
    IssueLiveTicketRequest, ListKeysRequest,
};
use grdr_proto::api::policy::{
    CreateRuleRequest, DeleteOrgIntelPackRequest, DeleteRuleRequest, ListBrowserPoliciesRequest,
    ListOrgIntelPacksRequest, ListPacksRequest, ListRuleTunablesRequest,
    RegisterOrgIntelKeyRequest, ReplayRuleRequest, UpdateBrowserPolicyRequest,
    UpdateRuleModeRequest, UpdateRuleRequest, UpsertOrgIntelPackRequest,
};
use grdr_proto::api::response::{
    DecideApprovalRequest, GetKillSwitchRequest, ListApprovalsRequest, ListAuditEventsRequest,
    ListFindingsRequest, ListIncidentsRequest, ListSuppressionsRequest, SetKillSwitchRequest,
    UpdateFindingRequest,
};
use grdr_proto::api::support_access::{
    ApproveSupportAccessRequest, DenySupportAccessRequest, ListActiveSupportAccessRequest,
    ListSupportAccessRequest, RevokeSupportAccessRequest, UpdateSupportAccessSettingsRequest,
};
use grdr_proto::api::surfaces::{
    AdvanceProviderRingRequest, ApproveLegalHoldRequest, ApproveReidentificationRequest,
    CompleteFirstRunRequest, CreateLegalHoldRequest, DecideReviewClusterRequest,
    ExportComplianceArtifactRequest, GetComplianceWorkspaceRequest, GetProviderWorkspaceRequest,
    ListReviewQueueRequest, PushGrcEvidenceRequest, RequestReidentificationRequest,
    SwitchProviderOrgRequest, UpdateCompliancePolicyRequest,
};
use grdr_proto::api::tenancy::{
    CreateRoleRequest, CreateServiceAccountRequest, DeleteRoleRequest, DeleteServiceAccountRequest,
    GetPrivacyConfigRequest, GetUserRequest, ListRolesRequest, ListServiceAccountsRequest,
    ListUsersRequest, RotateServiceAccountTokenRequest, UpdatePrivacyConfigRequest,
    UpdateRoleRequest, UpdateServiceAccountRequest,
};
use grdr_proto::api::verdict::{
    EvaluateBrowserRequest, EvaluateDryRunRequest, EvaluateRequest, IngestBatchRequest,
};
use grdr_proto::canonical::fleet::{PendingCommandsRequest, ReportUpdateRequest};
use grdr_proto::canonical::operator::ListOperatorAuditRequest;
use grdr_proto::common::{KillAction, MethodDescriptor};
use serde::{Deserialize, Serialize};

use crate::auth::AuthPlane;
use crate::confirm::ConfirmRequestTarget;
pub(crate) use crate::confirm_helpers::{
    canonicalize_json_bytes, confirm_class_wire, confirm_requirement,
};
use crate::store::AppState;
use crate::store::kv::DurableKv;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfirmGate {
    None,
    Nonce,
    TypedNonce,
    QuorumPasskey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConfirmRequirement {
    pub gate: ConfirmGate,
    pub grdr_code: &'static str,
    pub reason: &'static str,
    pub fix: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ConfirmNonceRecord {
    pub nonce: String,
    pub plane: String,
    pub tenant_id: String,
    pub principal_id: String,
    pub method: String,
    pub confirm_class: String,
    pub request_digest: String,
    pub expected_typed: Option<String>,
    pub summary: String,
    pub issued_at_sec: i64,
    pub expires_at_sec: i64,
    pub consumed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ConfirmPreviewOut {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    pub confirm_class: String,
    pub method: String,
    pub request_digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_typed_name: Option<String>,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in_secs: Option<u64>,
}

macro_rules! impl_non_typed_confirm_target {
    ($($ty:ty),* $(,)?) => {
        $(
            impl ConfirmRequestTarget for $ty {}
        )*
    };
}

impl_non_typed_confirm_target!(
    // Activity
    ListSessionsRequest,
    GetSessionRequest,
    GetQuerySchemaRequest,
    GetQueryEntitiesRequest,
    GetQueryUserIntentRequest,
    SampleQueryRequest,
    GetActivitySchemaRequest,
    SearchEventsRequest,
    AggregateEventsRequest,
    GetFacetCountsRequest,
    CompareEventsRequest,
    ListEventPatternsRequest,
    GetSessionSummaryRequest,
    ListSessionEventsRequest,
    GetEventRequest,
    SuggestValuesRequest,
    TailEventsRequest,
    ListSavedViewsRequest,
    CreateSavedViewRequest,
    UpdateSavedViewRequest,
    DeleteSavedViewRequest,
    // Inventory (non-typed)
    ListDevicesRequest,
    ListDeviceAdmissionsRequest,
    DeviceCheckinRequest,
    EnrolDeviceRequest,
    RotateDeviceKeyRequest,
    PendingCommandsRequest,
    ReportUpdateRequest,
    ListAgentsRequest,
    ListMcpServersRequest,
    ListArtifactsRequest,
    GetConnectConfigRequest,
    GetInventorySummaryRequest,
    CreateDeploymentKeyRequest,
    RenderMdmConfigRequest,
    ListIntegrationsRequest,
    CheckIntegrationReadinessRequest,
    ListSuppressedAddressesRequest,
    DeleteSuppressedAddressRequest,
    // Operations
    GetOperationRequest,
    ListOperationsRequest,
    CancelOperationRequest,
    WaitOperationRequest,
    // Operator
    GetDeploymentHealthRequest,
    GetOperatorStateRequest,
    OperatorIssueLiveTicketRequest,
    ListDeploymentKeysRequest,
    ListOperatorAuditRequest,
    StageConfigRevisionRequest,
    ApplyConfigRevisionRequest,
    RollbackConfigRevisionRequest,
    RunUpgradePreflightRequest,
    ResetTargetBreakerRequest,
    RunBackupDrillRequest,
    GetServerCertificateRotationRequest,
    ApproveServerCertificateSwitchRequest,
    RequestSupportAccessRequest,
    ApproveBreakGlassRequest,
    EndSupportAccessRequest,
    RevokeBreakGlassRequest,
    ListSupportGrantsRequest,
    GetOrganisationOverviewRequest,
    ListOrganisationAuditEventsRequest,
    // SupportAccess
    ListSupportAccessRequest,
    ListActiveSupportAccessRequest,
    ApproveSupportAccessRequest,
    DenySupportAccessRequest,
    RevokeSupportAccessRequest,
    UpdateSupportAccessSettingsRequest,
    // Overview
    GetHealthRequest,
    GetOverviewRequest,
    ListKeysRequest,
    ExportOcsfRequest,
    ExportAuditJsonlRequest,
    IssueLiveTicketRequest,
    // Policy (non-typed)
    ListPacksRequest,
    CreateRuleRequest,
    UpdateRuleRequest,
    UpdateRuleModeRequest,
    ReplayRuleRequest,
    ListBrowserPoliciesRequest,
    UpdateBrowserPolicyRequest,
    ListOrgIntelPacksRequest,
    UpsertOrgIntelPackRequest,
    // Response (non-typed)
    ListApprovalsRequest,
    DecideApprovalRequest,
    ListFindingsRequest,
    UpdateFindingRequest,
    ListIncidentsRequest,
    GetKillSwitchRequest,
    ListAuditEventsRequest,
    ListSuppressionsRequest,
    ListRuleTunablesRequest,
    // Surfaces
    grdr_proto::api::surfaces::ExplainReceiptRequest,
    ListReviewQueueRequest,
    DecideReviewClusterRequest,
    GetComplianceWorkspaceRequest,
    UpdateCompliancePolicyRequest,
    CreateLegalHoldRequest,
    ApproveLegalHoldRequest,
    ExportComplianceArtifactRequest,
    PushGrcEvidenceRequest,
    RequestReidentificationRequest,
    ApproveReidentificationRequest,
    CompleteFirstRunRequest,
    GetProviderWorkspaceRequest,
    SwitchProviderOrgRequest,
    AdvanceProviderRingRequest,
    // Tenancy
    ListUsersRequest,
    GetUserRequest,
    GetPrivacyConfigRequest,
    UpdatePrivacyConfigRequest,
    ListRolesRequest,
    CreateRoleRequest,
    UpdateRoleRequest,
    DeleteRoleRequest,
    ListServiceAccountsRequest,
    CreateServiceAccountRequest,
    UpdateServiceAccountRequest,
    RotateServiceAccountTokenRequest,
    DeleteServiceAccountRequest,
    // Verdict
    EvaluateRequest,
    EvaluateDryRunRequest,
    EvaluateBrowserRequest,
    IngestBatchRequest,
);

impl ConfirmRequestTarget for DeleteRuleRequest {
    fn preview_summary(&self, _desc: &MethodDescriptor) -> String {
        format!("Delete policy rule {}", self.id)
    }

    fn expected_typed_name(&self) -> Option<String> {
        Some(self.id.trim().to_owned()).filter(|s| !s.is_empty())
    }
}

impl ConfirmRequestTarget for DeleteOrgIntelPackRequest {
    fn preview_summary(&self, _desc: &MethodDescriptor) -> String {
        format!("Delete organisation intel pack {}", self.id)
    }

    fn expected_typed_name(&self) -> Option<String> {
        Some(self.id.trim().to_owned()).filter(|s| !s.is_empty())
    }
}

impl ConfirmRequestTarget for RegisterOrgIntelKeyRequest {
    fn preview_summary(&self, _desc: &MethodDescriptor) -> String {
        match &self.key {
            Some(key) if !key.key_id.trim().is_empty() => {
                format!(
                    "Register organisation intel signing key {}",
                    key.key_id.trim()
                )
            }
            _ => "Register organisation intel signing key".to_owned(),
        }
    }

    fn expected_typed_name(&self) -> Option<String> {
        self.key
            .as_ref()
            .map(|k| k.key_id.trim().to_owned())
            .filter(|s| !s.is_empty())
    }
}

impl ConfirmRequestTarget for RevokeDeviceRequest {
    fn preview_summary(&self, _desc: &MethodDescriptor) -> String {
        format!("Revoke enrolled device {}", self.device_id)
    }

    fn expected_typed_name(&self) -> Option<String> {
        Some(self.device_id.trim().to_owned()).filter(|s| !s.is_empty())
    }
}

impl ConfirmRequestTarget for RetireDeviceRequest {
    fn validate_target(
        &self,
        limits: &grdr_schema::limits::LimitsConfig,
    ) -> Result<(), grdr_model::CodedError> {
        crate::store::device_retirement::normalize_retire_device_ids(
            &self.device_ids,
            limits.server.enrolment.retire_batch_max,
        )
        .map(drop)
    }

    fn preview_summary(&self, _desc: &MethodDescriptor) -> String {
        let ids = crate::store::device_retirement::dedup_retire_device_ids(&self.device_ids);
        match ids.as_slice() {
            [only] => format!("Retire enrolled device {only}"),
            ids => format!("Retire {} enrolled devices", ids.len()),
        }
    }

    fn expected_typed_name(&self) -> Option<String> {
        let ids = crate::store::device_retirement::dedup_retire_device_ids(&self.device_ids);
        match ids.as_slice() {
            [] => None,
            [only] => Some(only.clone()),
            ids => Some(format!("{} devices", ids.len())),
        }
    }
}

impl ConfirmRequestTarget for ApproveDeviceAdmissionRequest {
    fn preview_summary(&self, _desc: &MethodDescriptor) -> String {
        format!("Approve admission for device {}", self.device_id)
    }
}

impl ConfirmRequestTarget for ReleaseDeviceRequest {
    fn preview_summary(&self, _desc: &MethodDescriptor) -> String {
        format!("Release device {} from organisation", self.device_id)
    }
}

impl ConfirmRequestTarget for AllowDeviceReenrolmentRequest {
    fn preview_summary(&self, _desc: &MethodDescriptor) -> String {
        format!("Allow replacement key re-enrolment for {}", self.device_id)
    }

    fn expected_typed_name(&self) -> Option<String> {
        Some(self.device_id.trim().to_owned()).filter(|s| !s.is_empty())
    }
}

impl ConfirmRequestTarget for RevokeDeploymentKeyRequest {
    fn preview_summary(&self, _desc: &MethodDescriptor) -> String {
        format!("Revoke deployment key {}", self.id)
    }

    fn expected_typed_name(&self) -> Option<String> {
        Some(self.id.trim().to_owned()).filter(|s| !s.is_empty())
    }
}

impl ConfirmRequestTarget for SetKillSwitchRequest {
    fn preview_summary(&self, _desc: &MethodDescriptor) -> String {
        let action = if self.action == KillAction::Release as i32 {
            "Release"
        } else if self.action == KillAction::Kill as i32 {
            "Kill"
        } else {
            "Freeze"
        };
        format!("{action} kill switch target {}", self.target_id)
    }

    fn expected_typed_name(&self) -> Option<String> {
        let phrase = if self.action == KillAction::Release as i32 {
            "release"
        } else {
            "fleet-kill"
        };
        Some(phrase.to_owned())
    }
}

impl ConfirmRequirement {
    pub(crate) const fn is_required(self) -> bool {
        !matches!(self.gate, ConfirmGate::None)
    }

    pub(crate) const fn requires_nonce(self) -> bool {
        matches!(self.gate, ConfirmGate::Nonce | ConfirmGate::TypedNonce)
    }

    pub(crate) const fn requires_typed_target(self) -> bool {
        matches!(self.gate, ConfirmGate::TypedNonce)
    }

    pub(crate) const fn requires_quorum_passkey(self) -> bool {
        matches!(self.gate, ConfirmGate::QuorumPasskey)
    }
}

pub(crate) fn preview_json_response(preview: &ConfirmPreviewOut) -> axum::response::Response {
    use axum::http::{HeaderValue, StatusCode, header};
    use axum::response::IntoResponse as _;

    let mut resp = (StatusCode::OK, axum::Json(preview)).into_response();
    let headers = resp.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(nonce) = &preview.nonce
        && let Ok(val) = HeaderValue::from_str(nonce)
    {
        headers.insert(crate::confirm::NONCE_HEADER, val);
    }
    resp
}

pub(crate) fn plane_kv(state: &AppState, plane: AuthPlane) -> &DurableKv {
    match plane {
        AuthPlane::Operator => &state.operator_kv,
        AuthPlane::Console | AuthPlane::Device => &state.kv,
    }
}

pub(crate) fn plane_label(plane: AuthPlane) -> &'static str {
    match plane {
        AuthPlane::Console => "console",
        AuthPlane::Operator => "operator",
        AuthPlane::Device => "device",
    }
}

pub(crate) fn confirm_kv_key(plane: AuthPlane, nonce: &str) -> String {
    format!("{}/{nonce}", plane_label(plane))
}
