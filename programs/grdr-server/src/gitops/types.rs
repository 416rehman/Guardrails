// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::eval::FourBucketSummary;
use grdr_model::{ApprovalGrade, Mode, PolicyPack, RuleMatch, TrustedKeyInfo};
use serde::{Deserialize, Serialize};

pub use grdr_core::policy::ChangeEffect as DiffEffect;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyChangeState {
    Draft,
    Checked,
    Failed,
    AwaitingApproval,
    RollingOut,
    Halted,
    Applied,
    Denied,
    Superseded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GitopsSourceKind {
    #[default]
    None,
    Git,
    Terraform,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DriftStatus {
    #[default]
    InSync,
    Drifted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProposerKind {
    #[default]
    Human,
    Gitops,
    Terraform,
    AgentSession,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PolicyChangeOp {
    UpsertRule {
        pack_id: String,
        id: Option<String>,
        title: String,
        description: String,
        mode: Mode,
        min_grade: Option<ApprovalGrade>,
        matcher: RuleMatch,
        reason_template: String,
        cedar: Option<String>,
        enabled: Option<bool>,
    },
    UpdateRuleMode {
        rule_id: String,
        mode: Mode,
    },
    DeleteRule {
        rule_id: String,
    },
    ReplacePackRules {
        pack_id: String,
        packs: Vec<PolicyPack>,
    },
    /// Makes `packs` the organisation's packs: a pack missing from the list is removed.
    ReplaceAllPacks {
        packs: Vec<PolicyPack>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDiffEntry {
    pub pack_id: String,
    pub rule_id: String,
    pub change_kind: String,
    pub previous_mode: Option<Mode>,
    pub candidate_mode: Option<Mode>,
    pub effect: DiffEffect,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDiffSummary {
    pub is_widening: bool,
    pub promotes_enforcement: bool,
    pub effect: DiffEffect,
    pub entries: Vec<PolicyDiffEntry>,
    pub effective_hash_before: String,
    pub effective_hash_after: String,
    pub risk_reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyChangeRecord {
    pub id: String,
    #[serde(default)]
    pub version: u64,
    pub tenant_id: String,
    pub title: String,
    pub description: String,
    pub state: PolicyChangeState,
    pub proposer_id: String,
    pub proposer_kind: ProposerKind,
    /// The person the proposing agent session acts for, who may not approve the change either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposer_sponsor: Option<String>,
    pub source_ref: String,
    pub operations: Vec<PolicyChangeOp>,
    pub diff: Option<PolicyDiffSummary>,
    pub check_errors: Vec<String>,
    pub replay_summary: Option<FourBucketSummary>,
    pub simulation_job_id: Option<String>,
    pub rollout_ring: Option<u8>,
    pub requires_human_approval: bool,
    pub approved_by: Option<String>,
    pub denied_by: Option<String>,
    pub denied_reason: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GitopsBinding {
    #[serde(default)]
    pub version: u64,
    pub source: GitopsSourceKind,
    pub repo_url: String,
    pub branch: String,
    pub path: String,
    #[serde(default)]
    pub commit: String,
    #[serde(default)]
    pub signers: Vec<TrustedKeyInfo>,
    #[serde(default)]
    pub bundle_version: u64,
    pub drift_status: DriftStatus,
    pub expected_effective_hash: String,
    pub actual_effective_hash: String,
    pub locked_by: String,
    pub last_reconciled_at: Option<String>,
    pub updated_at: String,
    pub edit_anyway_approvers: Vec<String>,
}

/// Redacted lock status exposed to Console tenants (`D-70`): omits operator identities, keys, and repo details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsoleGitopsStatus {
    pub version: u64,
    pub source: GitopsSourceKind,
    pub drift_status: DriftStatus,
    pub expected_effective_hash: String,
    pub actual_effective_hash: String,
    pub bundle_version: u64,
    pub last_reconciled_at: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitopsBundle {
    pub schema: String,
    pub version: u64,
    pub repo_url: String,
    pub commit: String,
    pub effective_hash: String,
    pub source_ref: String,
    pub key_id: String,
    pub signature_b64: String,
    pub packs: Vec<PolicyPack>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatePolicyChangeRequest {
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub proposer_kind: Option<ProposerKind>,
    #[serde(default)]
    pub source_ref: String,
    pub operations: Vec<PolicyChangeOp>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ApproveChangeRequest {
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DenyChangeRequest {
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertGitopsBindingRequest {
    pub source: GitopsSourceKind,
    #[serde(default)]
    pub repo_url: String,
    #[serde(default)]
    pub branch: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub commit: String,
    #[serde(default)]
    pub signers: Vec<TrustedKeyInfo>,
    #[serde(default)]
    pub expected_effective_hash: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EditAnywayRequest {
    pub reason: String,
    pub operations: Vec<PolicyChangeOp>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BindingChangeRequest {
    pub reason: String,
    pub binding: UpsertGitopsBindingRequest,
}

/// What a two-person operation does once both operators have proved themselves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LockChange {
    EditPolicy { operations: Vec<PolicyChangeOp> },
    ReplaceBinding { binding: UpsertGitopsBindingRequest },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitopsOperationState {
    AwaitingAttestations,
    /// Both proofs are in and the change is being applied; it can no longer be attested.
    Applying,
    Applied,
    Expired,
    /// The operation was left `Applying` past its approval window: its outcome was never
    /// recorded, so the change may or may not have taken effect.
    OutcomeUnrecorded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedChallenge {
    pub principal_id: String,
    pub nonce: String,
    pub expires_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Attestation {
    pub principal_id: String,
    pub at_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitopsOperation {
    pub id: String,
    #[serde(default)]
    pub version: u64,
    pub requested_by: String,
    pub reason: String,
    pub change: LockChange,
    pub diff_hash: String,
    pub effective_hash_before: String,
    pub state: GitopsOperationState,
    pub challenges: Vec<IssuedChallenge>,
    pub attestations: Vec<Attestation>,
    pub created_unix: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttestRequest {
    pub diff_hash: String,
    pub challenge: String,
    pub proof: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReconcileBundleRequest {
    pub bundle: GitopsBundle,
}

impl ConsoleGitopsStatus {
    pub fn from_binding(binding: &GitopsBinding) -> Self {
        Self {
            version: binding.version,
            source: binding.source,
            drift_status: binding.drift_status,
            expected_effective_hash: binding.expected_effective_hash.clone(),
            actual_effective_hash: binding.actual_effective_hash.clone(),
            bundle_version: binding.bundle_version,
            last_reconciled_at: binding.last_reconciled_at.clone(),
            updated_at: binding.updated_at.clone(),
        }
    }
}
