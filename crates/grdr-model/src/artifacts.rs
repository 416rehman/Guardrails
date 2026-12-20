// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactRiskFlag {
    HasScripts,
    RequestsBroadTools,
    BidiObfuscation,
    UnpinnedDigest,
    ScanIncomplete,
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
    pub risk_flags: Vec<ArtifactRiskFlag>,
    pub device_id: String,
    pub device_name: String,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub parent_id: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub source_marketplace: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub link_target: Option<String>,
    pub detected_at: Timestamp,
}

impl ArtifactEntry {
    /// Returns true only when the artifact is pinned and its scan completed cleanly.
    #[must_use]
    pub fn effective_digest_pinned(&self) -> bool {
        self.pinned
            && !self.risk_flags.iter().any(|f| {
                matches!(
                    f,
                    ArtifactRiskFlag::UnpinnedDigest | ArtifactRiskFlag::ScanIncomplete
                )
            })
    }
}
