// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::FindingSeverity;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactKind {
    Skill,
    Rule,
    Plugin,
    Command,
    Subagent,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactScope {
    User,
    Workspace,
    Managed,
}

/// One rule of the artifact-inspection pack that matched an artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRiskSignal {
    pub rule_id: String,
    pub severity: FindingSeverity,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactEntry {
    pub id: String,
    pub name: String,
    pub kind: ArtifactKind,
    #[serde(default)]
    pub kind_other: Option<String>,
    pub scope: ArtifactScope,
    pub source_agent: String,
    #[serde(default)]
    pub source_agents: Vec<String>,
    pub path: String,
    pub content_digest: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub usage_count: u32,
    pub pinned: bool,
    #[serde(default)]
    pub risk_signals: Vec<ArtifactRiskSignal>,
    pub device_id: String,
    pub device_name: String,
    #[serde(default)]
    pub user_id: Option<String>,
    pub detected_at: Timestamp,
}
