// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use crate::common::{AuditClass, ConfirmClass, IdempotencyLevel, MethodDescriptor, RateClass};
use crate::proto_enum_codec;

pub const SERVICE: &str = "grdr.operator.v1alpha1.OrganisationService";
pub const CREATE: &str = "/grdr.operator.v1alpha1.OrganisationService/CreateOrganisation";
pub const GET: &str = "/grdr.operator.v1alpha1.OrganisationService/GetOrganisation";
pub const LIST: &str = "/grdr.operator.v1alpha1.OrganisationService/ListOrganisations";
pub const SUSPEND: &str = "/grdr.operator.v1alpha1.OrganisationService/SuspendOrganisation";
pub const DELETE: &str = "/grdr.operator.v1alpha1.OrganisationService/DeleteOrganisation";
pub const RESUME: &str = "/grdr.operator.v1alpha1.OrganisationService/ResumeOrganisation";
pub const CANCEL_DELETION: &str =
    "/grdr.operator.v1alpha1.OrganisationService/CancelOrganisationDeletion";

pub const METHODS: &[MethodDescriptor] = &[
    MethodDescriptor {
        service: SERVICE,
        method: "CreateOrganisation",
        path: CREATE,
        idempotency: IdempotencyLevel::Unknown,
        scope: "operator:organisation:write",
        alt_scope: None,
        audit: AuditClass::Mutation,
        rate_class: RateClass::Standard,
        confirm: ConfirmClass::Consequence,
        mcp_exposed: false,
        collection: None,
    },
    MethodDescriptor {
        service: SERVICE,
        method: "GetOrganisation",
        path: GET,
        idempotency: IdempotencyLevel::NoSideEffects,
        scope: "operator:organisation:read",
        alt_scope: None,
        audit: AuditClass::Read,
        rate_class: RateClass::Standard,
        confirm: ConfirmClass::None,
        mcp_exposed: false,
        collection: None,
    },
    MethodDescriptor {
        service: SERVICE,
        method: "ListOrganisations",
        path: LIST,
        idempotency: IdempotencyLevel::NoSideEffects,
        scope: "operator:organisation:read",
        alt_scope: None,
        audit: AuditClass::Read,
        rate_class: RateClass::Standard,
        confirm: ConfirmClass::None,
        mcp_exposed: false,
        collection: None,
    },
    MethodDescriptor {
        service: SERVICE,
        method: "SuspendOrganisation",
        path: SUSPEND,
        idempotency: IdempotencyLevel::Unknown,
        scope: "operator:organisation:write",
        alt_scope: None,
        audit: AuditClass::Mutation,
        rate_class: RateClass::Standard,
        confirm: ConfirmClass::Consequence,
        mcp_exposed: false,
        collection: None,
    },
    MethodDescriptor {
        service: SERVICE,
        method: "ResumeOrganisation",
        path: RESUME,
        idempotency: IdempotencyLevel::Unknown,
        scope: "operator:organisation:write",
        alt_scope: None,
        audit: AuditClass::Mutation,
        rate_class: RateClass::Standard,
        confirm: ConfirmClass::Consequence,
        mcp_exposed: false,
        collection: None,
    },
    MethodDescriptor {
        service: SERVICE,
        method: "DeleteOrganisation",
        path: DELETE,
        idempotency: IdempotencyLevel::Unknown,
        scope: "operator:organisation:write",
        alt_scope: None,
        audit: AuditClass::Mutation,
        rate_class: RateClass::Standard,
        confirm: ConfirmClass::Typed,
        mcp_exposed: false,
        collection: None,
    },
    MethodDescriptor {
        service: SERVICE,
        method: "CancelOrganisationDeletion",
        path: CANCEL_DELETION,
        idempotency: IdempotencyLevel::Unknown,
        scope: "operator:organisation:write",
        alt_scope: None,
        audit: AuditClass::Mutation,
        rate_class: RateClass::Standard,
        confirm: ConfirmClass::Consequence,
        mcp_exposed: false,
        collection: None,
    },
];

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, prost::Enumeration)]
#[repr(i32)]
#[serde(rename_all = "snake_case")]
pub enum OrganisationState {
    Unspecified = 0,
    Active = 1,
    Suspended = 2,
    Deleting = 3,
    Deleted = 4,
}

proto_enum_codec!(OrganisationState, organisation_state_serde, [
    OrganisationState::Unspecified => "ORGANISATION_STATE_UNSPECIFIED",
    OrganisationState::Active => "ORGANISATION_STATE_ACTIVE" | "active",
    OrganisationState::Suspended => "ORGANISATION_STATE_SUSPENDED" | "suspended",
    OrganisationState::Deleting => "ORGANISATION_STATE_DELETING" | "deleting",
    OrganisationState::Deleted => "ORGANISATION_STATE_DELETED" | "deleted",
]);

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
// grdr:allow-s4 Protobuf stores OrganisationState as an enum discriminant.
pub struct OrganisationRecord {
    #[prost(string, tag = "1")]
    #[serde(alias = "organisation_id")]
    pub organisation_id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(enumeration = "OrganisationState", tag = "3")]
    #[serde(with = "organisation_state_serde")]
    pub state: i32,
    #[prost(string, tag = "4")]
    #[serde(alias = "owner_of_record")]
    pub owner_of_record: String,
    #[prost(string, tag = "5")]
    #[serde(alias = "created_by")]
    pub created_by: String,
    #[prost(string, tag = "6")]
    #[serde(alias = "created_at")]
    pub created_at: String,
    #[prost(string, tag = "7")]
    #[serde(alias = "shred_after")]
    pub shred_after: String,
    #[prost(string, tag = "8")]
    #[serde(alias = "deletion_requested_by")]
    pub deletion_requested_by: String,
    #[prost(string, tag = "9")]
    #[serde(alias = "deletion_proposed_by")]
    pub deletion_proposed_by: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CreateOrganisationRequest {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "3")]
    #[serde(alias = "request_id")]
    pub request_id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetOrganisationRequest {
    #[prost(string, tag = "1")]
    #[serde(alias = "organisation_id")]
    pub organisation_id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SuspendOrganisationRequest {
    #[prost(string, tag = "1")]
    #[serde(alias = "organisation_id")]
    pub organisation_id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListOrganisationsRequest {
    #[prost(int32, tag = "1")]
    #[serde(alias = "page_size")]
    pub page_size: i32,
    #[prost(string, tag = "2")]
    #[serde(alias = "page_token")]
    pub page_token: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListOrganisationsResponse {
    #[prost(message, repeated, tag = "1")]
    pub organisations: Vec<OrganisationRecord>,
    #[prost(string, tag = "2")]
    #[serde(alias = "next_page_token")]
    pub next_page_token: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CreateOrganisationResponse {
    #[prost(message, optional, tag = "1")]
    pub organisation: Option<OrganisationRecord>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetOrganisationResponse {
    #[prost(message, optional, tag = "1")]
    pub organisation: Option<OrganisationRecord>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SuspendOrganisationResponse {
    #[prost(message, optional, tag = "1")]
    pub organisation: Option<OrganisationRecord>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeleteOrganisationRequest {
    #[prost(string, tag = "1")]
    #[serde(alias = "organisation_id")]
    pub organisation_id: String,
    #[prost(string, tag = "2")]
    pub confirmation: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ResumeOrganisationRequest {
    #[prost(string, tag = "1")]
    #[serde(alias = "organisation_id")]
    pub organisation_id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CancelOrganisationDeletionRequest {
    #[prost(string, tag = "1")]
    #[serde(alias = "organisation_id")]
    pub organisation_id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ResumeOrganisationResponse {
    #[prost(message, optional, tag = "1")]
    pub organisation: Option<OrganisationRecord>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CancelOrganisationDeletionResponse {
    #[prost(message, optional, tag = "1")]
    pub organisation: Option<OrganisationRecord>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeleteOrganisationResponse {
    #[prost(message, optional, tag = "1")]
    pub organisation: Option<OrganisationRecord>,
    #[prost(string, tag = "2")]
    pub retention_notice: String,
}
