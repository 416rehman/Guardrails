// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The tools `/mcp` offers: each names the OAuth scope a token must carry and the catalogue
//! permission its sponsor's roles must grant.

use crate::access::perm;

pub const SCOPE_MCP_READ: &str = "mcp:read";
pub const SCOPE_MCP_PROPOSE: &str = "mcp:propose";
pub const SCOPE_MCP_API_READ: &str = "mcp:api-read";

#[derive(Debug, Clone, Copy)]
pub struct ToolDefinition {
    pub name: &'static str,
    pub required_scope: &'static str,
    /// The catalogue permission the sponsor's roles must grant. `None` where the tool decides per
    /// call: `call_read_method` needs the named method's permission and `get_proposal` returns
    /// only the caller's own proposals.
    pub permission: Option<&'static str>,
    pub description: &'static str,
}

pub const MCP_TOOLS: &[ToolDefinition] = &[
    ToolDefinition {
        name: "describe_schema",
        required_scope: SCOPE_MCP_READ,
        permission: Some(perm::SESSION_METADATA_READ),
        description: "Describe queryable telemetry entities and hidden privacy fields",
    },
    ToolDefinition {
        name: "describe_entities",
        required_scope: SCOPE_MCP_READ,
        permission: Some(perm::SESSION_METADATA_READ),
        description: "Summarize entities visible under current privacy settings",
    },
    ToolDefinition {
        name: "user_intent",
        required_scope: SCOPE_MCP_READ,
        permission: Some(perm::SESSION_METADATA_READ),
        description: "Explain identity mode and correlation guidance",
    },
    ToolDefinition {
        name: "sample",
        required_scope: SCOPE_MCP_READ,
        permission: Some(perm::SESSION_METADATA_READ),
        description: "Sample bounded rows from a queryable entity",
    },
    ToolDefinition {
        name: "search_findings",
        required_scope: SCOPE_MCP_READ,
        permission: Some(perm::FINDING_READ),
        description: "Search findings without exposing Cedar policy rules",
    },
    ToolDefinition {
        name: "get_finding",
        required_scope: SCOPE_MCP_READ,
        permission: Some(perm::FINDING_READ),
        description: "Fetch finding detail with untrusted text envelopes",
    },
    ToolDefinition {
        name: "get_incident",
        required_scope: SCOPE_MCP_READ,
        permission: Some(perm::FINDING_READ),
        description: "Fetch correlated incident detail",
    },
    ToolDefinition {
        name: "list_users",
        required_scope: SCOPE_MCP_READ,
        permission: Some(perm::ACCOUNT_READ),
        description: "List tenant users subject to org privacy mode",
    },
    ToolDefinition {
        name: "get_user_activity",
        required_scope: SCOPE_MCP_READ,
        permission: Some(perm::ACCOUNT_READ),
        description: "Summarize recent user sessions and activity counts",
    },
    ToolDefinition {
        name: "get_user_risk",
        required_scope: SCOPE_MCP_READ,
        permission: Some(perm::ACCOUNT_READ),
        description: "Inspect user risk signal summary",
    },
    ToolDefinition {
        name: "list_sessions",
        required_scope: SCOPE_MCP_READ,
        permission: Some(perm::SESSION_METADATA_READ),
        description: "List recent agent sessions",
    },
    ToolDefinition {
        name: "get_session_timeline",
        required_scope: SCOPE_MCP_READ,
        permission: Some(perm::SESSION_METADATA_READ),
        description: "Fetch ordered attempt timeline for a session",
    },
    ToolDefinition {
        name: "get_session_trace",
        required_scope: SCOPE_MCP_READ,
        permission: Some(perm::SESSION_METADATA_READ),
        description: "Fetch decision receipt trace for a session",
    },
    ToolDefinition {
        name: "get_session_tree",
        required_scope: SCOPE_MCP_READ,
        permission: Some(perm::SESSION_METADATA_READ),
        description: "Inspect turns and child-session tree",
    },
    ToolDefinition {
        name: "search_inventory",
        required_scope: SCOPE_MCP_READ,
        permission: Some(perm::INVENTORY_READ),
        description: "Search discovered devices, agents, MCP servers, and artifacts",
    },
    ToolDefinition {
        name: "get_coverage",
        required_scope: SCOPE_MCP_READ,
        permission: Some(perm::INVENTORY_READ),
        description: "Inspect control-plane coverage metrics",
    },
    ToolDefinition {
        name: "run_saved_hunt",
        required_scope: SCOPE_MCP_READ,
        permission: Some(perm::FINDING_READ),
        description: "Execute a named read-only hunting query",
    },
    ToolDefinition {
        name: "propose_policy_change",
        required_scope: SCOPE_MCP_PROPOSE,
        permission: Some(perm::POLICY_CHANGE_PROPOSE),
        description: "Propose a candidate PolicyChange (draft/awaiting human approval only)",
    },
    ToolDefinition {
        name: "propose_suppression",
        required_scope: SCOPE_MCP_PROPOSE,
        permission: Some(perm::FINDING_READ),
        description: "Propose a finding suppression for human review",
    },
    ToolDefinition {
        name: "propose_triage_decision",
        required_scope: SCOPE_MCP_PROPOSE,
        permission: Some(perm::FINDING_READ),
        description: "Propose a finding triage decision for human review",
    },
    ToolDefinition {
        name: "get_proposal",
        required_scope: SCOPE_MCP_PROPOSE,
        permission: None,
        description: "Fetch status of caller-owned MCP proposals or candidate PolicyChanges",
    },
    ToolDefinition {
        name: "call_read_method",
        required_scope: SCOPE_MCP_API_READ,
        permission: None,
        description: "Invoke a descriptor-allowlisted read-only non-policy Connect method",
    },
];
