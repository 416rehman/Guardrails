// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Shared IPC JSON control payloads for endpoint update inspection and lifecycle operations.

use grdr_model::{UpdateAuthority, UpdateReport};
use serde::{Deserialize, Serialize};

/// Snapshot returned by `LocalCommandKind::UpdateStatus` (`grdr status` & `grdr update status`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateStatusSnapshot {
    pub installed_version: String,
    pub authority: UpdateAuthority,
    pub active_slot: Option<String>,
    pub active_version: Option<String>,
    pub active_generation: u64,
    #[serde(default)]
    pub active_sha256: Option<String>,
    #[serde(default)]
    pub active_binary_path: Option<String>,
    pub previous_slot: Option<String>,
    pub previous_version: Option<String>,
    pub channel: String,
    pub pinned_version: Option<String>,
    pub paused: bool,
    pub pause_reason: Option<String>,
    pub pending_commit: bool,
    pub pending_boot_id: Option<String>,
    pub accumulated_healthy_ms: u64,
    pub startup_failures: u32,
    pub last_check_at: Option<String>,
    pub last_result: Option<String>,
    pub available_version: Option<String>,
    pub project_root_present: bool,
    pub deployment_root_present: bool,
    pub missing_root_reason: Option<String>,
    pub slot_state: Option<String>,
    pub last_report: Option<UpdateReport>,
}

/// Request payload carried in `LocalRequestFrame.payload` for update actions.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateActionRequest {
    pub version: Option<String>,
    pub reason: Option<String>,
    pub source: Option<String>,
    pub dry_run: bool,
}

/// Outcome returned in `LocalResponseFrame.payload` for update actions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateActionResult {
    pub status: UpdateStatusSnapshot,
    pub report: Option<UpdateReport>,
    pub handover_scheduled: bool,
}
