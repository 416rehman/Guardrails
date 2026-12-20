// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Canonical `grdr.local.v1alpha1` policy revision and draft IPC message codecs.

use serde::{Deserialize, Serialize};

use crate::canonical::common_types::ProtoTimestamp;

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PolicyRevisionSummary {
    #[prost(uint64, tag = "1")]
    pub revision: u64,
    #[prost(string, tag = "2")]
    pub layer: String,
    #[prost(string, tag = "3")]
    pub effective_hash: String,
    #[prost(string, tag = "4")]
    pub summary: String,
    #[prost(string, tag = "5")]
    pub origin_kind: String,
    #[prost(message, optional, tag = "6")]
    pub created_at: Option<ProtoTimestamp>,
}

#[derive(Clone, Copy, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetPolicyStatusRequest {}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetPolicyStatusResponse {
    #[prost(string, tag = "1")]
    pub layer: String,
    #[prost(uint64, tag = "2")]
    pub current_revision: u64,
    #[prost(uint64, tag = "3")]
    pub baseline_revision: u64,
    #[prost(string, tag = "4")]
    pub effective_hash: String,
    #[prost(uint32, tag = "5")]
    pub pack_count: u32,
    #[prost(uint32, tag = "6")]
    pub rule_count: u32,
    #[prost(message, repeated, tag = "7")]
    pub revisions: Vec<PolicyRevisionSummary>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SetRuleModeRequest {
    #[prost(string, tag = "1")]
    pub rule_id: String,
    #[prost(string, tag = "2")]
    pub mode: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SetRuleModeResponse {
    #[prost(string, tag = "1")]
    pub rule_id: String,
    #[prost(string, tag = "2")]
    pub effective_mode: String,
    #[prost(uint64, tag = "3")]
    pub revision: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UndoPolicyRequest {
    #[prost(uint64, tag = "1")]
    pub to_revision: u64,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UndoPolicyResponse {
    #[prost(uint64, tag = "1")]
    pub revision: u64,
    #[prost(uint64, tag = "2")]
    pub restored_from_revision: u64,
    #[prost(string, tag = "3")]
    pub effective_hash: String,
    #[prost(string, tag = "4")]
    pub layer: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ApplyPolicyDraftRequest {
    #[prost(string, tag = "1")]
    pub reason: String,
    #[prost(bytes = "vec", tag = "2")]
    #[serde(with = "crate::serde_proto::bytes_b64_serde")]
    pub packs_json: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ApplyPolicyDraftResponse {
    #[prost(uint64, tag = "1")]
    pub revision: u64,
    #[prost(string, tag = "2")]
    pub effective_hash: String,
    #[prost(string, tag = "3")]
    pub layer: String,
    #[prost(string, repeated, tag = "4")]
    pub applied_pack_ids: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListPolicyRulesRequest {}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListPolicyRulesResponse {
    #[prost(string, tag = "1")]
    pub layer: String,
    #[prost(uint64, tag = "2")]
    pub revision: u64,
    #[prost(string, tag = "3")]
    pub effective_hash: String,
    #[prost(bytes = "vec", tag = "4")]
    #[serde(with = "crate::serde_proto::bytes_b64_serde")]
    pub packs_json: Vec<u8>,
}
