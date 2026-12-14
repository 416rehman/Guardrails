// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use super::policy::PolicyRule;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAuditSource {
    Console,
    Api,
    Git,
    Terraform,
    Mcp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyAuditChange {
    pub change_id: String,
    pub source: PolicyAuditSource,
    pub source_ref: Option<String>,
    pub approver: Option<String>,
    pub pack_id: String,
    pub revision_digest: Option<String>,
    pub before: Option<PolicyRule>,
    pub after: Option<PolicyRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// The organisation the entry belongs to; `None` for server-wide entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organisation: Option<String>,
    pub id: String,
    pub timestamp: Timestamp,
    pub kind: String,
    pub actor: String,
    pub summary: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_change: Option<Box<PolicyAuditChange>>,
}

impl PolicyAuditSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Console => "console",
            Self::Api => "api",
            Self::Git => "git",
            Self::Terraform => "terraform",
            Self::Mcp => "mcp",
        }
    }
}
