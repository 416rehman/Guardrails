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

/// What kind of principal acted, so a reader can tell a person from a service account or a device.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditActorKind {
    Person,
    ServiceAccount,
    AgentSession,
    Device,
    /// Provider staff acting through the Operator Plane, never a member of the organisation.
    Operator,
    /// A caller that never authenticated, such as a device with a refused token.
    Anonymous,
    #[default]
    System,
}

impl AuditActorKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Person => "person",
            Self::ServiceAccount => "service_account",
            Self::AgentSession => "agent_session",
            Self::Device => "device",
            Self::Operator => "operator",
            Self::Anonymous => "anonymous",
            Self::System => "system",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: String,
    pub timestamp: Timestamp,
    pub kind: String,
    pub actor: String,
    #[serde(default)]
    pub actor_kind: AuditActorKind,
    /// The organisation a provider member was acting as when the entry was written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acting_as: Option<String>,
    /// How many identical routine events this entry stands for, when it merges repeats.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat_count: Option<u32>,
    pub summary: String,
    pub target: String,
    /// The organisation the entry belongs to; `None` for server-wide entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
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
