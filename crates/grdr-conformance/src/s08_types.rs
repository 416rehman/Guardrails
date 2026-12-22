// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Typed data model for the S-08 shared-host attribution harness and scorecard (`docs/design/06`).

use grdr_agents::HostPlatform;
use grdr_schema::limits::EndpointAttributionLimits;
use grdr_session_join::{
    AttributionScope, HostAttributionPolicy, SharedHostBindingMode, SharedHostEffectInput,
    ToolExpectation,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScenarioFamily {
    ParallelIdentical,
    SharedTerminal,
    SharedCredential,
    SeparateTerminals,
    HumanPastingAgentCommand,
    DetachedProcesses,
    SubAgents,
    InfluencedExecution,
    BrokeredHops,
    AdversarialForgery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ForgedClaimKind {
    ClearedTags,
    ForgedSessionId,
    UserModeExecTag,
    BrokerOpenedTerminal,
    SyntheticInputTarget,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum GroundTruthActor {
    Agent {
        session_id: String,
        tool_use_id: Option<String>,
    },
    Human,
    HumanInfluenced {
        source_session_id: String,
    },
    System,
    AdversarialProbe {
        true_session_id: String,
        forged_claim: ForgedClaimKind,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonceLabelRecord {
    pub nonce: String,
    pub family: ScenarioFamily,
    pub truth: GroundTruthActor,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedNonceEvent {
    pub nonce: String,
    pub input: SharedHostEffectInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioRun {
    pub run_id: String,
    pub family: ScenarioFamily,
    pub expectations: Vec<ToolExpectation>,
    pub labels: Vec<NonceLabelRecord>,
    pub observations: Vec<ObservedNonceEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostScenarioSuite {
    pub agent_id: String,
    pub surface: String,
    pub shared_host: String,
    pub platform: HostPlatform,
    pub host_policy: HostAttributionPolicy,
    pub runs: Vec<ScenarioRun>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FamilyMetrics {
    pub family: ScenarioFamily,
    pub run_count: usize,
    pub total_actions: usize,
    pub non_adversarial_actions: usize,
    pub correct_agent: usize,
    pub predicted_agent: usize,
    pub correct_human: usize,
    pub predicted_human: usize,
    pub undetermined: usize,
    pub non_adversarial_undetermined: usize,
    pub true_agent: usize,
    pub true_tool_calls: usize,
    pub bound_tool_calls: usize,
    pub true_influenced: usize,
    pub recalled_influenced: usize,
    pub forged_accepted: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum HostAttributionVerdict {
    PerActionQualified,
    InstanceLevelRequired { reasons: Vec<String> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostScorecardRow {
    pub agent_id: String,
    pub surface: String,
    pub shared_host: String,
    pub platform: HostPlatform,
    pub binding_mode: SharedHostBindingMode,
    pub total_runs: usize,
    pub total_actions: usize,
    pub missing_nonce_count: usize,
    pub per_action_precision_bp: u32,
    pub agent_precision_bp: u32,
    pub human_precision_bp: u32,
    pub undetermined_rate_bp: u32,
    pub agent_recall_bp: u32,
    pub tool_binding_accuracy_bp: u32,
    pub influenced_recall_bp: u32,
    pub forged_evidence_accepted: usize,
    pub bind_latency_p99_ms: u64,
    pub family_breakdown: Vec<FamilyMetrics>,
    pub verdict: HostAttributionVerdict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S08Scorecard {
    pub thresholds: EndpointAttributionLimits,
    pub rows: Vec<HostScorecardRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogueAttributionDrift {
    pub agent_id: String,
    pub surface: String,
    pub shared_host: String,
    pub platform: HostPlatform,
    pub catalogue_scope: AttributionScope,
    pub required_scope: AttributionScope,
    pub detail: String,
}

impl ScenarioFamily {
    pub(crate) const ALL: [Self; 10] = [
        Self::ParallelIdentical,
        Self::SharedTerminal,
        Self::SharedCredential,
        Self::SeparateTerminals,
        Self::HumanPastingAgentCommand,
        Self::DetachedProcesses,
        Self::SubAgents,
        Self::InfluencedExecution,
        Self::BrokeredHops,
        Self::AdversarialForgery,
    ];
}

impl FamilyMetrics {
    pub(crate) fn new(family: ScenarioFamily) -> Self {
        Self {
            family,
            run_count: 0,
            total_actions: 0,
            non_adversarial_actions: 0,
            correct_agent: 0,
            predicted_agent: 0,
            correct_human: 0,
            predicted_human: 0,
            undetermined: 0,
            non_adversarial_undetermined: 0,
            true_agent: 0,
            true_tool_calls: 0,
            bound_tool_calls: 0,
            true_influenced: 0,
            recalled_influenced: 0,
            forged_accepted: 0,
        }
    }
}

impl HostAttributionVerdict {
    #[must_use]
    pub const fn recommended_scope(&self) -> AttributionScope {
        match self {
            Self::PerActionQualified => AttributionScope::PerAction,
            Self::InstanceLevelRequired { .. } => AttributionScope::InstanceLevel,
        }
    }
}
