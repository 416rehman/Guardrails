// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use crate::common::{PageInfo, RevisionMeta};
use crate::proto_enum_codec;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum SavedViewVisibility {
    Unspecified = 0,
    Private = 1,
    Organisation = 2,
}
proto_enum_codec!(SavedViewVisibility, saved_view_visibility_serde, [
    SavedViewVisibility::Unspecified => "SAVED_VIEW_VISIBILITY_UNSPECIFIED",
    SavedViewVisibility::Private => "SAVED_VIEW_VISIBILITY_PRIVATE" | "private",
    SavedViewVisibility::Organisation => "SAVED_VIEW_VISIBILITY_ORGANISATION" | "organisation",
]);

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SavedView {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    #[serde(alias = "route_id")]
    pub route_id: String,
    #[prost(string, tag = "4")]
    pub search: String,
    #[prost(string, tag = "5")]
    pub owner: String,
    #[prost(enumeration = "SavedViewVisibility", tag = "6")]
    #[serde(with = "saved_view_visibility_serde")]
    pub visibility: i32,
    #[prost(string, tag = "7")]
    #[serde(alias = "update_time")]
    pub update_time: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListSavedViewsRequest {
    #[prost(string, tag = "1")]
    #[serde(alias = "route_id")]
    pub route_id: String,
    #[prost(uint32, tag = "2")]
    #[serde(alias = "page_size")]
    pub page_size: u32,
    #[prost(string, tag = "3")]
    #[serde(alias = "page_token")]
    pub page_token: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListSavedViewsResponse {
    #[prost(message, repeated, tag = "1")]
    pub views: Vec<SavedView>,
    #[prost(message, optional, tag = "2")]
    pub revision: Option<RevisionMeta>,
    #[prost(message, optional, tag = "3")]
    #[serde(alias = "page_info")]
    pub page_info: Option<PageInfo>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CreateSavedViewRequest {
    #[prost(message, optional, tag = "1")]
    pub view: Option<SavedView>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CreateSavedViewResponse {
    #[prost(message, optional, tag = "1")]
    pub view: Option<SavedView>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UpdateSavedViewRequest {
    #[prost(message, optional, tag = "1")]
    pub view: Option<SavedView>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UpdateSavedViewResponse {
    #[prost(message, optional, tag = "1")]
    pub view: Option<SavedView>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeleteSavedViewRequest {
    #[prost(string, tag = "1")]
    pub id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeleteSavedViewResponse {}
