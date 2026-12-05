// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `grdr.operator.v1alpha1` support access messages (`support.proto`).

use serde::{Deserialize, Serialize};

use super::support_access::SupportGrant;
use crate::common::{AuditEntry, PageInfo};
use crate::unknown_fields::KnownFieldTags;

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RequestSupportAccessRequest {
    #[prost(string, tag = "1")]
    #[serde(alias = "org_id")]
    pub org_id: String,
    #[prost(string, tag = "2")]
    pub kind: String,
    #[prost(string, tag = "3")]
    #[serde(alias = "ticket_ref")]
    pub ticket_ref: String,
    #[prost(string, tag = "4")]
    pub reason: String,
    #[prost(uint32, tag = "5")]
    #[serde(alias = "duration_hours")]
    pub duration_hours: u32,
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

            impl KnownFieldTags for $request {
                const KNOWN_TAGS: &'static [u32] = &[1];
            }

            impl KnownFieldTags for $response {
                const KNOWN_TAGS: &'static [u32] = &[1];
            }
        )*
    };
}

grant_messages!(
    ApproveBreakGlassRequest => ApproveBreakGlassResponse,
    EndSupportAccessRequest => EndSupportAccessResponse,
    RevokeBreakGlassRequest => RevokeBreakGlassResponse,
);

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(default)]
pub struct RequestSupportAccessResponse {
    #[prost(message, optional, tag = "1")]
    pub grant: Option<SupportGrant>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
pub struct ListSupportGrantsRequest {}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListSupportGrantsResponse {
    #[prost(message, repeated, tag = "1")]
    pub grants: Vec<SupportGrant>,
    #[prost(message, repeated, tag = "2")]
    pub activity: Vec<AuditEntry>,
    #[prost(string, tag = "3")]
    pub served_org_id: String,
    #[prost(uint32, tag = "4")]
    pub default_hours: u32,
    #[prost(uint32, tag = "5")]
    pub max_hours: u32,
    #[prost(uint32, tag = "6")]
    pub break_glass_hours: u32,
    #[prost(string, tag = "7")]
    pub caller_id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetOrganisationOverviewRequest {
    #[prost(string, tag = "1")]
    #[serde(alias = "grant_id")]
    pub grant_id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListOrganisationAuditEventsRequest {
    #[prost(string, tag = "1")]
    #[serde(alias = "grant_id")]
    pub grant_id: String,
    #[prost(uint32, tag = "2")]
    #[serde(alias = "page_size")]
    pub page_size: u32,
    #[prost(string, tag = "3")]
    #[serde(alias = "page_token")]
    pub page_token: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListOrganisationAuditEventsResponse {
    #[prost(message, repeated, tag = "1")]
    pub entries: Vec<AuditEntry>,
    #[prost(message, optional, tag = "2")]
    #[serde(alias = "page_info")]
    pub page_info: Option<PageInfo>,
}

impl KnownFieldTags for RequestSupportAccessRequest {
    const KNOWN_TAGS: &'static [u32] = &[1, 2, 3, 4, 5];
}

impl KnownFieldTags for RequestSupportAccessResponse {
    const KNOWN_TAGS: &'static [u32] = &[1];
}

impl KnownFieldTags for ListSupportGrantsRequest {
    const KNOWN_TAGS: &'static [u32] = &[];
}

impl KnownFieldTags for ListSupportGrantsResponse {
    const KNOWN_TAGS: &'static [u32] = &[1, 2, 3, 4, 5, 6, 7];
}

impl KnownFieldTags for GetOrganisationOverviewRequest {
    const KNOWN_TAGS: &'static [u32] = &[1];
}

impl KnownFieldTags for ListOrganisationAuditEventsRequest {
    const KNOWN_TAGS: &'static [u32] = &[1, 2, 3];
}

impl KnownFieldTags for ListOrganisationAuditEventsResponse {
    const KNOWN_TAGS: &'static [u32] = &[1, 2];
}
