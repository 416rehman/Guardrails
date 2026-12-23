// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use crate::common::RevisionMeta;

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct IdentityProvider {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    pub kind: String,
    #[prost(string, tag = "4")]
    pub state: String,
    #[prost(string, tag = "5")]
    #[serde(alias = "credential_preview")]
    pub credential_preview: String,
    #[prost(string, tag = "6")]
    #[serde(alias = "credential_expires_at")]
    pub credential_expires_at: String,
    #[prost(string, tag = "7")]
    #[serde(alias = "previous_credential_expires_at")]
    pub previous_credential_expires_at: String,
    #[prost(string, tag = "8")]
    #[serde(alias = "created_by")]
    pub created_by: String,
    #[prost(string, tag = "9")]
    #[serde(alias = "created_at")]
    pub created_at: String,
    #[prost(string, tag = "10")]
    #[serde(alias = "last_used_at")]
    pub last_used_at: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListIdentityProvidersRequest {}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListIdentityProvidersResponse {
    #[prost(message, repeated, tag = "1")]
    pub providers: Vec<IdentityProvider>,
    #[prost(message, optional, tag = "2")]
    pub revision: Option<RevisionMeta>,
    #[prost(string, tag = "3")]
    #[serde(alias = "scim_base_path")]
    pub scim_base_path: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CreateIdentityProviderRequest {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub kind: String,
    #[prost(uint32, tag = "3")]
    #[serde(alias = "credential_ttl_days")]
    pub credential_ttl_days: u32,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CreateIdentityProviderResponse {
    #[prost(message, optional, tag = "1")]
    pub provider: Option<IdentityProvider>,
    #[prost(string, tag = "2")]
    #[serde(alias = "plaintext_credential")]
    pub plaintext_credential: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RotateIdentityProviderCredentialRequest {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(uint32, tag = "2")]
    #[serde(alias = "credential_ttl_days")]
    pub credential_ttl_days: u32,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RotateIdentityProviderCredentialResponse {
    #[prost(message, optional, tag = "1")]
    pub provider: Option<IdentityProvider>,
    #[prost(string, tag = "2")]
    #[serde(alias = "plaintext_credential")]
    pub plaintext_credential: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RevokeIdentityProviderRequest {
    #[prost(string, tag = "1")]
    pub id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RevokeIdentityProviderResponse {
    #[prost(message, optional, tag = "1")]
    pub provider: Option<IdentityProvider>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeleteIdentityProviderRequest {
    #[prost(string, tag = "1")]
    pub id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeleteIdentityProviderResponse {}
