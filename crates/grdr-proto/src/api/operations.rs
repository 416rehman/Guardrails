// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use crate::common::PageInfo;
use crate::proto_enum_codec;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum OperationState {
    Unspecified = 0,
    Queued = 1,
    Running = 2,
    Succeeded = 3,
    Failed = 4,
    Cancelled = 5,
}
proto_enum_codec!(OperationState, operation_state_serde, [
    OperationState::Unspecified => "OPERATION_STATE_UNSPECIFIED",
    OperationState::Queued => "OPERATION_STATE_QUEUED" | "queued",
    OperationState::Running => "OPERATION_STATE_RUNNING" | "running",
    OperationState::Succeeded => "OPERATION_STATE_SUCCEEDED" | "succeeded",
    OperationState::Failed => "OPERATION_STATE_FAILED" | "failed",
    OperationState::Cancelled => "OPERATION_STATE_CANCELLED" | "cancelled",
]);

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct OperationError {
    #[prost(string, tag = "1")]
    pub code: String,
    #[prost(string, tag = "2")]
    pub message: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Operation {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub kind: String,
    #[prost(enumeration = "OperationState", tag = "3")]
    #[serde(with = "operation_state_serde")]
    pub state: i32,
    #[prost(bool, tag = "4")]
    pub done: bool,
    #[prost(message, optional, tag = "5")]
    pub error: Option<OperationError>,
    #[prost(int64, tag = "6")]
    #[serde(alias = "not_before_ms")]
    pub not_before_ms: i64,
    #[prost(int64, tag = "7")]
    #[serde(alias = "finished_at_ms")]
    pub finished_at_ms: i64,
    #[prost(uint32, tag = "8")]
    pub attempts: u32,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetOperationRequest {
    #[prost(string, tag = "1")]
    pub name: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetOperationResponse {
    #[prost(message, optional, tag = "1")]
    pub operation: Option<Operation>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListOperationsRequest {
    #[prost(uint32, tag = "1")]
    #[serde(alias = "page_size")]
    pub page_size: u32,
    #[prost(string, tag = "2")]
    #[serde(alias = "page_token")]
    pub page_token: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListOperationsResponse {
    #[prost(message, repeated, tag = "1")]
    pub operations: Vec<Operation>,
    #[prost(message, optional, tag = "2")]
    #[serde(alias = "page_info")]
    pub page_info: Option<PageInfo>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CancelOperationRequest {
    #[prost(string, tag = "1")]
    pub name: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CancelOperationResponse {
    #[prost(message, optional, tag = "1")]
    pub operation: Option<Operation>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WaitOperationRequest {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(uint32, tag = "2")]
    #[serde(alias = "timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WaitOperationResponse {
    #[prost(message, optional, tag = "1")]
    pub operation: Option<Operation>,
}
