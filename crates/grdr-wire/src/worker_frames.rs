// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Messages exchanged with the daemon's engine and updater workers.

use std::collections::BTreeMap;

use crate::messages::{WireActionClass, WireControlPoint, WireVerdict};

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct EngineForwardFrame {
    #[prost(string, tag = "1")]
    pub request_id: String,
    #[prost(string, tag = "2")]
    pub attempt_id: String,
    #[prost(string, tag = "3")]
    pub agent: String,
    // grdr:allow-s4 prost enum wire representation backed by WireControlPoint
    #[prost(enumeration = "WireControlPoint", tag = "4")]
    pub control_point: i32,
    // grdr:allow-s4 prost enum wire representation backed by WireActionClass
    #[prost(enumeration = "WireActionClass", tag = "5")]
    pub action_class: i32,
    #[prost(string, tag = "6")]
    pub session_id: String,
    /// `Restricted`: untrusted target string.
    #[prost(string, tag = "7")]
    pub target: String,
    #[prost(string, tag = "8")]
    pub summary: String,
    /// `Restricted`: untrusted command line.
    #[prost(string, tag = "9")]
    pub command_line: String,
    #[prost(uint64, tag = "10")]
    pub received_mono_ms: u64,
    #[prost(uint64, tag = "11")]
    pub epoch: u64,
    #[prost(string, tag = "12")]
    pub tool_name: String,
    #[prost(string, tag = "13")]
    pub device_id: String,
    #[prost(string, repeated, tag = "14")]
    pub eligible_grant_ids: Vec<String>,
    #[prost(btree_map = "string, string", tag = "15")]
    pub attributes: BTreeMap<String, String>,
    /// `Restricted`: caller working directory, used to resolve relative targets.
    #[prost(string, tag = "16")]
    pub cwd: String,
    #[prost(string, tag = "17")]
    pub resolved_root_session: String,
    #[prost(string, tag = "18")]
    pub claimed_session_id: String,
    #[prost(string, tag = "19")]
    pub parent_session_id: String,
    #[prost(string, tag = "20")]
    pub caller_principal: String,
    #[prost(uint32, optional, tag = "21")]
    pub os_logon_session_id: Option<u32>,
    #[prost(uint32, optional, tag = "22")]
    pub peer_pid: Option<u32>,
    #[prost(uint64, optional, tag = "23")]
    pub peer_started_at_ticks: Option<u64>,
    #[prost(string, tag = "24")]
    pub peer_boot_id: String,
    #[prost(bool, tag = "25")]
    pub session_claim_mismatch: bool,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct EngineAuthoredRecord {
    #[prost(string, tag = "1")]
    pub lane: String,
    #[prost(string, tag = "2")]
    pub record_type: String,
    #[prost(string, tag = "3")]
    pub session_id: String,
    /// `Confidential` / `Restricted`: serialized telemetry event.
    #[prost(bytes = "vec", tag = "4")]
    pub payload: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct EngineResultFrame {
    #[prost(string, tag = "1")]
    pub request_id: String,
    #[prost(string, tag = "2")]
    pub attempt_id: String,
    // grdr:allow-s4 prost enum wire representation backed by WireVerdict
    #[prost(enumeration = "WireVerdict", tag = "3")]
    pub verdict: i32,
    #[prost(string, tag = "4")]
    pub rule_id: String,
    #[prost(string, tag = "5")]
    pub reason: String,
    #[prost(string, repeated, tag = "6")]
    pub labels: Vec<String>,
    #[prost(string, repeated, tag = "7")]
    pub obligations: Vec<String>,
    #[prost(message, repeated, tag = "8")]
    pub authored_records: Vec<EngineAuthoredRecord>,
    #[prost(uint64, tag = "9")]
    pub session_step: u64,
    #[prost(string, repeated, tag = "10")]
    pub consumed_grant_ids: Vec<String>,
    #[prost(uint64, tag = "11")]
    pub epoch: u64,
    #[prost(string, optional, tag = "12")]
    pub retry_token: Option<String>,
    #[prost(string, optional, tag = "13")]
    pub required_grade: Option<String>,
    #[prost(string, optional, tag = "14")]
    pub approval_context: Option<String>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct BundleLoadFrame {
    #[prost(uint64, tag = "1")]
    pub epoch: u64,
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub pack_blobs: Vec<Vec<u8>>,
    #[prost(bytes = "vec", repeated, tag = "3")]
    pub grant_blobs: Vec<Vec<u8>>,
    #[prost(bool, tag = "4")]
    pub kill_switch_active: bool,
    #[prost(string, tag = "5")]
    pub kill_switch_reason: String,
    // grdr:allow-s4 prost enum wire representation backed by ApprovalGrade
    #[prost(int32, tag = "6")]
    pub device_max_grade: i32,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct UpdaterCommandFrame {
    #[prost(string, tag = "1")]
    pub command_id: String,
    #[prost(string, tag = "2")]
    pub action: String,
    #[prost(uint64, tag = "3")]
    pub security_floor: u64,
    #[prost(bytes = "vec", tag = "4")]
    pub payload: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct UpdaterEventFrame {
    #[prost(string, tag = "1")]
    pub command_id: String,
    #[prost(string, tag = "2")]
    pub active_slot: String,
    #[prost(string, tag = "3")]
    pub active_version: String,
    #[prost(uint64, tag = "4")]
    pub security_floor: u64,
    #[prost(bool, tag = "5")]
    pub handover_active: bool,
    #[prost(bool, tag = "6")]
    pub ok: bool,
    #[prost(string, tag = "7")]
    pub error_code: String,
    #[prost(string, tag = "8")]
    pub detail: String,
}
