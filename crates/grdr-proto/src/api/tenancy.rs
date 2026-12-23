// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use crate::canonical::finding::Finding;
use crate::common::{
    ActionAttempt, ArtifactEntry, DecisionReceipt, Device, OrgPrivacyConfig, PageInfo,
    RevisionMeta, SessionSummary, UserProfile, identity_mode_serde,
};

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListUsersRequest {
    #[prost(uint32, tag = "1")]
    #[serde(alias = "page_size")]
    pub page_size: u32,
    #[prost(string, tag = "2")]
    #[serde(alias = "page_token")]
    pub page_token: String,
    #[prost(string, tag = "3")]
    pub filter: String,
    #[prost(string, tag = "4")]
    #[serde(alias = "order_by")]
    pub order_by: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListUsersResponse {
    #[prost(message, repeated, tag = "1")]
    pub users: Vec<UserProfile>,
    #[prost(message, optional, tag = "2")]
    #[serde(alias = "page_info")]
    pub page_info: Option<PageInfo>,
    #[prost(message, optional, tag = "3")]
    pub revision: Option<RevisionMeta>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetUserRequest {
    #[prost(string, tag = "1")]
    pub id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetUserResponse {
    #[prost(message, optional, tag = "1")]
    pub user: Option<UserProfile>,
    #[prost(message, repeated, tag = "2")]
    pub devices: Vec<Device>,
    #[prost(message, repeated, tag = "3")]
    pub sessions: Vec<SessionSummary>,
    #[prost(message, repeated, tag = "4")]
    #[serde(alias = "recent_attempts")]
    pub recent_attempts: Vec<ActionAttempt>,
    #[prost(message, repeated, tag = "5")]
    pub receipts: Vec<DecisionReceipt>,
    #[prost(message, repeated, tag = "6")]
    pub findings: Vec<Finding>,
    #[prost(message, repeated, tag = "7")]
    pub artifacts: Vec<ArtifactEntry>,
    #[prost(enumeration = "crate::common::IdentityMode", tag = "8")]
    #[serde(with = "identity_mode_serde", alias = "identity_mode")]
    pub identity_mode: i32,
    #[prost(message, optional, tag = "9")]
    pub revision: Option<RevisionMeta>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetPrivacyConfigRequest {}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetPrivacyConfigResponse {
    #[prost(message, optional, tag = "1")]
    pub config: Option<OrgPrivacyConfig>,
    #[prost(message, optional, tag = "2")]
    pub revision: Option<RevisionMeta>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UpdatePrivacyConfigRequest {
    #[prost(enumeration = "crate::common::IdentityMode", optional, tag = "1")]
    #[serde(with = "identity_mode_serde::opt", alias = "identity_mode")]
    pub identity_mode: Option<i32>,
    #[prost(bool, optional, tag = "2")]
    #[serde(alias = "user_risk_scoring")]
    pub user_risk_scoring: Option<bool>,
    #[prost(string, optional, tag = "3")]
    pub actor: Option<String>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UpdatePrivacyConfigResponse {
    #[prost(message, optional, tag = "1")]
    pub config: Option<OrgPrivacyConfig>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CataloguePermission {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    #[serde(alias = "resource_type")]
    pub resource_type: String,
    #[prost(string, tag = "3")]
    pub kind: String,
    #[prost(bool, tag = "4")]
    pub widens: bool,
    #[prost(string, tag = "5")]
    pub summary: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Role {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    pub summary: String,
    #[prost(bool, tag = "4")]
    #[serde(alias = "built_in")]
    pub built_in: bool,
    #[prost(string, repeated, tag = "5")]
    pub permissions: Vec<String>,
    #[prost(uint64, tag = "6")]
    pub version: u64,
    #[prost(string, repeated, tag = "7")]
    #[serde(alias = "bound_principals")]
    pub bound_principals: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListRolesRequest {}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListRolesResponse {
    #[prost(message, repeated, tag = "1")]
    pub roles: Vec<Role>,
    #[prost(message, repeated, tag = "2")]
    pub permissions: Vec<CataloguePermission>,
    #[prost(message, optional, tag = "3")]
    pub revision: Option<RevisionMeta>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CreateRoleRequest {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    pub summary: String,
    #[prost(string, repeated, tag = "4")]
    pub permissions: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CreateRoleResponse {
    #[prost(message, optional, tag = "1")]
    pub role: Option<Role>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UpdateRoleRequest {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    pub summary: String,
    #[prost(string, repeated, tag = "4")]
    pub permissions: Vec<String>,
    #[prost(uint64, tag = "5")]
    pub version: u64,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UpdateRoleResponse {
    #[prost(message, optional, tag = "1")]
    pub role: Option<Role>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeleteRoleRequest {
    #[prost(string, tag = "1")]
    pub id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeleteRoleResponse {}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ServiceAccount {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, repeated, tag = "3")]
    pub roles: Vec<String>,
    #[prost(uint64, tag = "4")]
    pub version: u64,
    #[prost(string, tag = "5")]
    #[serde(alias = "token_preview")]
    pub token_preview: String,
    #[prost(string, tag = "6")]
    #[serde(alias = "token_expires_at")]
    pub token_expires_at: String,
    #[prost(string, tag = "7")]
    #[serde(alias = "created_by")]
    pub created_by: String,
    #[prost(string, tag = "8")]
    #[serde(alias = "created_at")]
    pub created_at: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListServiceAccountsRequest {}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListServiceAccountsResponse {
    #[prost(message, repeated, tag = "1")]
    pub accounts: Vec<ServiceAccount>,
    #[prost(message, optional, tag = "2")]
    pub revision: Option<RevisionMeta>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CreateServiceAccountRequest {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, repeated, tag = "2")]
    pub roles: Vec<String>,
    #[prost(uint32, tag = "3")]
    #[serde(alias = "token_ttl_days")]
    pub token_ttl_days: u32,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CreateServiceAccountResponse {
    #[prost(message, optional, tag = "1")]
    pub account: Option<ServiceAccount>,
    #[prost(string, tag = "2")]
    #[serde(alias = "plaintext_token")]
    pub plaintext_token: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UpdateServiceAccountRequest {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, repeated, tag = "3")]
    pub roles: Vec<String>,
    #[prost(uint64, tag = "4")]
    pub version: u64,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UpdateServiceAccountResponse {
    #[prost(message, optional, tag = "1")]
    pub account: Option<ServiceAccount>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RotateServiceAccountTokenRequest {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(uint32, tag = "2")]
    #[serde(alias = "token_ttl_days")]
    pub token_ttl_days: u32,
    #[prost(uint64, tag = "3")]
    pub version: u64,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RotateServiceAccountTokenResponse {
    #[prost(message, optional, tag = "1")]
    pub account: Option<ServiceAccount>,
    #[prost(string, tag = "2")]
    #[serde(alias = "plaintext_token")]
    pub plaintext_token: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeleteServiceAccountRequest {
    #[prost(string, tag = "1")]
    pub id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeleteServiceAccountResponse {}
