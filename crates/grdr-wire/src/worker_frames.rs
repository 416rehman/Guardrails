// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Messages exchanged with the daemon's engine and updater workers.

use std::collections::BTreeMap;

use grdr_model::ProvenanceSource;

use crate::messages::{WireActionClass, WireControlPoint, WireVerdict};

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum WireProvenanceSource {
    Unspecified = 0,
    Unverified = 1,
    Claimed = 2,
    Observed = 3,
    Mediated = 4,
    Reconciled = 5,
}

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
    // grdr:allow-s4 prost enum wire representation backed by WireProvenanceSource
    #[prost(enumeration = "WireProvenanceSource", tag = "17")]
    pub provenance: i32,
    #[prost(string, tag = "18")]
    pub resolved_root_session: String,
    #[prost(string, tag = "19")]
    pub claimed_session_id: String,
    #[prost(string, tag = "20")]
    pub parent_session_id: String,
    #[prost(string, tag = "21")]
    pub caller_principal: String,
    #[prost(uint32, optional, tag = "22")]
    pub os_logon_session_id: Option<u32>,
    #[prost(uint32, optional, tag = "23")]
    pub peer_pid: Option<u32>,
    #[prost(uint64, optional, tag = "24")]
    pub peer_started_at_ticks: Option<u64>,
    #[prost(string, tag = "25")]
    pub peer_boot_id: String,
    #[prost(bool, tag = "26")]
    pub session_claim_mismatch: bool,
    #[prost(string, repeated, tag = "27")]
    pub ancestor_session_ids: Vec<String>,
    #[prost(bool, tag = "28")]
    pub dry_run: bool,
    /// Host device name stamped by the daemon for built-in sensors.
    #[prost(string, tag = "29")]
    pub device_name: String,
    /// `Restricted`: bounded ordered search-tool glob/exclude rules (`"+"` include, `"-"` exclude).
    #[prost(string, repeated, tag = "30")]
    pub search_rules: Vec<String>,
    /// `LogSafe`: whether a search hidden flag (or rule overflow) was set.
    #[prost(bool, tag = "31")]
    pub search_hidden: bool,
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
    #[prost(bool, tag = "15")]
    pub approval_denied: bool,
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
    /// How the journal key that seals the updater's state is held (`KeyCustodyTier` label).
    #[prost(string, tag = "9")]
    pub journal_key_custody: String,
}

impl WireProvenanceSource {
    #[must_use]
    pub fn from_wire_i32(raw: i32) -> Option<Self> {
        Self::try_from(raw).ok().filter(|v| *v != Self::Unspecified)
    }

    #[must_use]
    pub const fn from_model(src: ProvenanceSource) -> Self {
        match src {
            ProvenanceSource::Unverified => Self::Unverified,
            ProvenanceSource::Claimed => Self::Claimed,
            ProvenanceSource::Observed => Self::Observed,
            ProvenanceSource::Mediated => Self::Mediated,
            ProvenanceSource::Reconciled => Self::Reconciled,
        }
    }

    #[must_use]
    pub const fn to_model(self) -> Option<ProvenanceSource> {
        match self {
            Self::Unspecified => None,
            Self::Unverified => Some(ProvenanceSource::Unverified),
            Self::Claimed => Some(ProvenanceSource::Claimed),
            Self::Observed => Some(ProvenanceSource::Observed),
            Self::Mediated => Some(ProvenanceSource::Mediated),
            Self::Reconciled => Some(ProvenanceSource::Reconciled),
        }
    }
}
