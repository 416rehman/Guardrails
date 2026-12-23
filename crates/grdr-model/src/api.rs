// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub use crate::api_sessions::{summarize_session_turns, summarize_sessions};
use crate::artifacts::ArtifactEntry;
use crate::domain::{
    ActionClass, ApprovalGrade, AssuranceLevel, AssuranceRecord, ControlPoint, FindingLifecycle,
    GrantScope, InstallProfile, KillScope, KillSwitchState, Mode, SessionLabel, Verdict,
};
use crate::error::{CODE_INVALID_INPUT, CodedError};
use crate::identity::UserProfile;
use crate::inventory_delta::InventoryDelta;
use crate::key_purpose::KeyPurpose;
use crate::policy::{ActionAttempt, CompiledFloorTable, DecisionReceipt, PolicyPack, RuleMatch};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerEntry {
    pub name: String,
    pub transport: String,
    pub command: String,
    pub source_agent: String,
    #[serde(default)]
    pub source_agents: Vec<String>,
    pub config_path: String,
    pub pinned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredAgent {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub config_path: String,
    pub hook_installed: bool,
    pub mcp_count: usize,
    pub assurance: AssuranceRecord,
    pub assurance_level: AssuranceLevel,
    pub sponsor: Option<String>,
    pub detected_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryReport {
    pub device_name: String,
    pub os: String,
    pub arch: String,
    pub install_profile: InstallProfile,
    pub agents: Vec<DiscoveredAgent>,
    pub mcp_servers: Vec<McpServerEntry>,
    #[serde(default)]
    pub artifacts: Vec<ArtifactEntry>,
    pub scanned_paths: Vec<String>,
    pub warnings: Vec<String>,
    pub scanned_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub id: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub install_profile: InstallProfile,
    pub daemon_version: String,
    pub online: bool,
    pub hook_effective: bool,
    pub agents: Vec<DiscoveredAgent>,
    pub mcp_servers: Vec<McpServerEntry>,
    #[serde(default)]
    pub artifacts: Vec<ArtifactEntry>,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub user_display: Option<String>,
    pub last_seen: Timestamp,
    #[serde(default)]
    pub public_key: Option<TrustedKeyInfo>,
    #[serde(default)]
    pub last_refusal: Option<CheckinRefusal>,
}

/// The server's word on one machine's enrolment, carried in every signed check-in reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceEnrolment {
    pub org_id: String,
    pub admission: crate::enrolment::DeviceAdmission,
    pub readers: Vec<String>,
    pub locked_rules: Vec<String>,
}

/// The last check-in reply a device refused, with the code that says why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckinRefusal {
    pub code: String,
    pub refused_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnSummary {
    pub turn_index: u32,
    pub trace_id: String,
    pub span_count: usize,
    pub duration_ms: u64,
    pub blocked_count: usize,
    pub asked_count: usize,
    pub has_compaction: bool,
    pub has_subagent_handoff: bool,
    pub started_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub id: String,
    pub device_id: String,
    pub device_name: String,
    pub agent_name: String,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub user_display: Option<String>,
    #[serde(default)]
    pub turn_count: usize,
    #[serde(default)]
    pub parent_session_id: Option<String>,
    pub started_at: Timestamp,
    pub last_activity: Timestamp,
    pub total_actions: u64,
    pub blocked_count: u64,
    pub step_up_count: u64,
    pub watch_hits: u64,
    pub assurance_level: AssuranceLevel,
    #[serde(default)]
    pub labels: Vec<SessionLabel>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDetailResponse {
    pub session: SessionSummary,
    pub attempts: Vec<ActionAttempt>,
    pub receipts: Vec<DecisionReceipt>,
    #[serde(default)]
    pub turns: Vec<TurnSummary>,
    #[serde(default)]
    pub user: Option<UserProfile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsightTile {
    pub id: String,
    pub headline: String,
    pub metric: String,
    pub comparison: String,
    pub action_label: String,
    pub route: String,
    pub tone: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupStep {
    pub id: String,
    pub label: String,
    pub done: bool,
    pub detail: String,
    pub action: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerHealth {
    Ok,
    Healthy,
    Degraded,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StorageMode {
    Memory,
    Sqlite { path: String, schema_version: u32 },
    Postgres { schema_version: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewResponse {
    pub server_status: ServerHealth,
    pub total_devices: usize,
    pub online_devices: usize,
    pub total_agents: usize,
    pub total_mcp_servers: usize,
    pub active_sessions: usize,
    pub pending_approvals: usize,
    pub open_findings: usize,
    #[serde(default)]
    pub open_incidents: usize,
    pub kill_switch: KillSwitchState,
    pub tiles: Vec<InsightTile>,
    pub setup_steps: Vec<SetupStep>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: ServerHealth,
    pub version: String,
    pub storage_mode: StorageMode,
    pub timestamp: Timestamp,
    #[serde(default)]
    pub lake: Option<LakeHealthStatus>,
}

/// Trace lake store progress, aggregated over every organisation so the public health
/// probe never names one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LakeHealthStatus {
    pub memtable_bytes: u64,
    pub memtable_budget_bytes: u64,
    pub flush_lag_ms: u64,
    pub store_pending_messages: u64,
    pub last_flush_at: Option<Timestamp>,
    pub oldest_compaction_at: Option<Timestamp>,
    pub organisations_compacted: u32,
    pub last_error_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCheckinRequest {
    pub device_id: Option<String>,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub install_profile: InstallProfile,
    pub daemon_version: String,
    pub hook_effective: bool,
    pub agents: Vec<DiscoveredAgent>,
    pub mcp_servers: Vec<McpServerEntry>,
    #[serde(default)]
    pub artifacts: Vec<ArtifactEntry>,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub user_display: Option<String>,
    #[serde(default)]
    pub device_public_key: Option<TrustedKeyInfo>,
    #[serde(default)]
    pub last_refusal: Option<CheckinRefusal>,
    /// Whether this endpoint pins the server certificate, and which published keys it accepts.
    /// `None` only from endpoints that predate the report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_tls: Option<ServerTlsReport>,
    /// The machine is leaving: the server records it and its reply releases the machine.
    #[serde(default)]
    pub leaving: bool,
    /// Present when `agents`, `mcp_servers` and `artifacts` hold only what changed since the
    /// inventory the server last held for this device. Absent: they are the whole inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory_delta: Option<InventoryDelta>,
}

/// The server certificate keys an endpoint accepts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerTlsReport {
    /// The endpoint accepts only pinned server certificate keys.
    pub pinning: bool,
    /// The published keys (SHA-256 hex of each public key) the endpoint accepts.
    #[serde(default)]
    pub accepted_pins: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedKeyInfo {
    pub key_id: String,
    pub public_key_b64: String,
    /// What the key may verify. A key with none is trusted for nothing.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::key_purpose::lenient_purposes"
    )]
    pub purposes: Vec<KeyPurpose>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedFloorBundle {
    pub table: CompiledFloorTable,
    pub signer: TrustedKeyInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCheckinResponse {
    pub device: Device,
    pub packs: Vec<PolicyPack>,
    pub grants: Vec<crate::policy::Grant>,
    pub kill_switch: KillSwitchState,
    pub server_time: Timestamp,
    #[serde(default)]
    pub trusted_keys: Vec<TrustedKeyInfo>,
    /// SHA-256 hashes of the serving server certificate key, then the next one while it waits.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_pins: Vec<String>,
    #[serde(default)]
    pub enrolment: Option<DeviceEnrolment>,
    /// Signed organisation threat-intelligence packs distributed at check-in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub org_intel_packs: Vec<crate::org_intel::SignedOrgIntelPack>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecideInput {
    pub session_id: Option<String>,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub agent_name: String,
    pub action_class: ActionClass,
    pub control_point: Option<ControlPoint>,
    pub target: String,
    pub summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchEventsInput {
    pub device_id: String,
    pub attempts: Vec<ActionAttempt>,
    pub receipts: Vec<DecisionReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchEventsResponse {
    pub accepted: usize,
    pub findings_created: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRuleInput {
    pub pack_id: Option<String>,
    pub title: String,
    pub description: String,
    pub mode: Mode,
    pub min_grade: Option<ApprovalGrade>,
    pub matcher: RuleMatch,
    pub reason_template: String,
    #[serde(default)]
    pub cedar: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRuleModeInput {
    pub mode: Mode,
    pub replay_confirmed: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRuleInput {
    pub title: Option<String>,
    pub description: Option<String>,
    pub mode: Option<Mode>,
    pub min_grade: Option<ApprovalGrade>,
    pub matcher: Option<RuleMatch>,
    pub reason_template: Option<String>,
    #[serde(default)]
    pub cedar: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayRuleInput {
    pub candidate_mode: Mode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecideApprovalInput {
    pub approve: bool,
    pub scope: Option<GrantScope>,
    pub note: Option<String>,
    pub actor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateFindingInput {
    pub lifecycle: FindingLifecycle,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSwitchInput {
    pub action: KillAction,
    pub scope: KillScope,
    pub target_id: String,
    pub reason: String,
    pub duration_minutes: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillAction {
    Freeze,
    Kill,
    Release,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveEvent {
    pub id: String,
    pub topic: String,
    pub summary: String,
    pub verdict: Option<Verdict>,
    pub timestamp: Timestamp,
}

impl StorageMode {
    pub fn label(&self) -> String {
        match self {
            Self::Memory => "embedded:memory".into(),
            Self::Sqlite { path, .. } => format!("embedded:sqlite:{path}"),
            Self::Postgres { .. } => "postgres".into(),
        }
    }
}

fn non_blank(value: Option<String>) -> Option<String> {
    value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

impl DecideInput {
    /// Builds the attempt of a real control point, which must name its session and device: a
    /// record that belongs to no device cannot be attributed. A missing device name shows the
    /// device identifier. The `dry_` session prefix is reserved for dry-run evaluations.
    pub fn into_attempt(
        self,
        default_summary: &str,
        now: Timestamp,
    ) -> Result<ActionAttempt, CodedError> {
        let (Some(session_id), Some(device_id)) = (
            non_blank(self.session_id.clone()),
            non_blank(self.device_id.clone()),
        ) else {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "An action attempt needs its session and device.",
                "Send the session_id and device_id of the control point that saw the action.",
            ));
        };
        if session_id.starts_with("dry_") {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "The dry_ session prefix is reserved for dry-run evaluations.",
                "Send the real session_id of the control point that saw the action.",
            ));
        }
        let device_name = non_blank(self.device_name.clone()).unwrap_or_else(|| device_id.clone());
        Ok(self.build_attempt(session_id, device_id, device_name, default_summary, now))
    }

    /// Builds the attempt of a dry run: no device is needed, and a session that is not named gets
    /// a fresh identifier so no stored session state is read.
    pub fn into_dry_run_attempt(self, default_summary: &str, now: Timestamp) -> ActionAttempt {
        let session_id = non_blank(self.session_id.clone())
            .unwrap_or_else(|| format!("dry_{}", Uuid::now_v7().simple()));
        let device_id = non_blank(self.device_id.clone()).unwrap_or_default();
        self.build_attempt(session_id, device_id, String::new(), default_summary, now)
    }

    fn build_attempt(
        self,
        session_id: String,
        device_id: String,
        device_name: String,
        default_summary: &str,
        now: Timestamp,
    ) -> ActionAttempt {
        ActionAttempt {
            id: format!("att_{}", Uuid::now_v7().simple()),
            session_id,
            device_id,
            device_name,
            agent_name: if self.agent_name.trim().is_empty() {
                "claude-code".into()
            } else {
                self.agent_name
            },
            action_class: self.action_class,
            control_point: self.control_point.unwrap_or(ControlPoint::Hook),
            target: self.target,
            summary: self
                .summary
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| default_summary.into()),
            timestamp: now,
            provenance: match self.control_point {
                Some(ControlPoint::Hook | ControlPoint::Connector) => {
                    crate::ProvenanceSource::Claimed
                }
                _ => crate::ProvenanceSource::Unverified,
            },
            ..Default::default()
        }
    }
}

pub fn slugify_id(raw: &str, max_len: usize, fallback: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        fallback.into()
    } else {
        trimmed.chars().take(max_len).collect()
    }
}
