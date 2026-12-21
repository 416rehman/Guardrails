// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{FindingSeverity, MAX_OTHER_LABEL_CHARS, redaction::is_bidi_or_invisible};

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

pub fn validate_risk_signal_id(id: &str) -> Result<(), String> {
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return Err("rule id must not be empty".into());
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(format!(
            "rule id `{id}` must start with a lower-case letter or digit"
        ));
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
        return Err(format!(
            "rule id `{id}` may hold only lower-case letters, digits and `-`"
        ));
    }
    if id.len() > MAX_OTHER_LABEL_CHARS {
        return Err(format!(
            "rule id `{id}` exceeds {MAX_OTHER_LABEL_CHARS} character limit"
        ));
    }
    Ok(())
}

pub fn validate_risk_signal_message(message: &str, max_chars: usize) -> Result<(), String> {
    if message.trim().is_empty() {
        return Err("rule message must not be empty".into());
    }
    if message
        .chars()
        .any(|c| c.is_control() || is_bidi_or_invisible(c))
    {
        return Err("rule message must not contain control, bidi, or invisible characters".into());
    }
    if message.chars().count() > max_chars {
        return Err(format!("rule message exceeds {max_chars} character limit"));
    }
    Ok(())
}
