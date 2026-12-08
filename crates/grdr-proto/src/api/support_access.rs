// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `grdr.api.tenancy.v1alpha1` support access messages (`support_access.proto`).

use serde::{Deserialize, Serialize};

// grdr:allow-s4 proto wire contract support_access.proto encodes state as string from GrantLifecycle
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SupportGrant {
    #[prost(string, tag = "1")]
    #[serde(alias = "grant_id")]
    pub grant_id: String,
    #[prost(string, tag = "2")]
    #[serde(alias = "org_id")]
    pub org_id: String,
    #[prost(string, tag = "3")]
    pub kind: String,
    #[prost(string, tag = "4")]
    pub state: String,
    #[prost(string, tag = "5")]
    #[serde(alias = "ticket_ref")]
    pub ticket_ref: String,
    #[prost(string, tag = "6")]
    pub reason: String,
    #[prost(string, tag = "7")]
    #[serde(alias = "requested_by")]
    pub requested_by: String,
    #[prost(string, tag = "8")]
    #[serde(alias = "requested_at")]
    pub requested_at: String,
    #[prost(string, tag = "9")]
    #[serde(alias = "approved_by")]
    pub approved_by: String,
    #[prost(string, tag = "10")]
    #[serde(alias = "approved_at")]
    pub approved_at: String,
    #[prost(string, tag = "11")]
    #[serde(alias = "expires_at")]
    pub expires_at: String,
    #[prost(string, tag = "12")]
    #[serde(alias = "ended_by")]
    pub ended_by: String,
    #[prost(string, tag = "13")]
    #[serde(alias = "ended_at")]
    pub ended_at: String,
    #[prost(uint32, tag = "14")]
    #[serde(alias = "duration_hours")]
    pub duration_hours: u32,
    #[prost(uint32, tag = "15")]
    #[serde(alias = "read_count")]
    pub read_count: u32,
    #[prost(string, tag = "16")]
    #[serde(alias = "last_read_at")]
    pub last_read_at: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
pub struct ListSupportAccessRequest {}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListSupportAccessResponse {
    #[prost(message, repeated, tag = "1")]
    pub grants: Vec<SupportGrant>,
    #[prost(bool, tag = "2")]
    #[serde(alias = "break_glass_allowed")]
    pub break_glass_allowed: bool,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
pub struct ListActiveSupportAccessRequest {}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListActiveSupportAccessResponse {
    #[prost(message, repeated, tag = "1")]
    pub grants: Vec<SupportGrant>,
    #[prost(uint32, tag = "2")]
    #[serde(alias = "pending_support_count")]
    pub pending_support_count: u32,
}

macro_rules! grant_messages {
    ($($request:ident => $response:ident),* $(,)?) => {
        $(
            #[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
            #[serde(rename_all = "camelCase", default)]
            pub struct $request {
                #[prost(string, tag = "1")]
                #[serde(alias = "grant_id")]
                pub grant_id: String,
            }

            #[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
            #[serde(default)]
            pub struct $response {
                #[prost(message, optional, tag = "1")]
                pub grant: Option<SupportGrant>,
            }
        )*
    };
}

grant_messages!(
    ApproveSupportAccessRequest => ApproveSupportAccessResponse,
    DenySupportAccessRequest => DenySupportAccessResponse,
    RevokeSupportAccessRequest => RevokeSupportAccessResponse,
);

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UpdateSupportAccessSettingsRequest {
    #[prost(bool, tag = "1")]
    #[serde(alias = "break_glass_allowed")]
    pub break_glass_allowed: bool,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UpdateSupportAccessSettingsResponse {
    #[prost(bool, tag = "1")]
    #[serde(alias = "break_glass_allowed")]
    pub break_glass_allowed: bool,
}
