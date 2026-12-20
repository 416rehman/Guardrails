// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! MCP request identity, local pin, and org approval resolution plus pack-derived approval rule IDs.

use std::collections::BTreeSet;
use std::str::FromStr;
use std::sync::OnceLock;

use cedar_policy::PolicySet;
use grdr_model::{
    ActionAttempt, ControlPoint, McpAttemptFacts, Mode, PolicyPack, ProvenanceSource,
};

use super::lint::compute_cedar_reads;
use super::render::parse_optional_mode;
use super::request::{ContextField, RequestBuildOptions};
use super::request_ctx::non_empty_or;

const SHIPPED_MCP_RULES_CEDAR: &str = include_str!("../../../../packs/mcp/rules/mcp.cedar");

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct McpRequestHints {
    pub server_pinned: Option<bool>,
    pub server_approved: Option<bool>,
    pub tool_pinned: Option<bool>,
    pub args_extracted: bool,
    pub read_only_hint: Option<bool>,
}

/// The MCP server behind an attempt as policy sees it: the broker's mediated facts when present,
/// otherwise the host's options. Local pin (`server_pinned`) and org approval (`server_approved`)
/// are kept distinct so rules never conflate them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EffectiveMcp {
    pub server_id: String,
    pub transport: String,
    pub server_pinned: Option<bool>,
    pub server_approved: Option<bool>,
    pub tool_approved: Option<bool>,
    pub manifest_hash: Option<String>,
}

impl RequestBuildOptions {
    /// Resolves MCP identity, transport, local pin, and org approval, trusting a
    /// broker-mediated attempt's facts over host defaults. Non-broker or unmediated callers
    /// cannot assert approval and fall back to host options.
    #[must_use]
    pub(crate) fn effective_mcp(&self, attempt: &ActionAttempt) -> EffectiveMcp {
        match mediated_mcp_facts(attempt) {
            Some(facts) => EffectiveMcp {
                server_id: facts.server_id,
                transport: facts.transport.as_str().to_owned(),
                server_pinned: Some(facts.server_pinned),
                server_approved: Some(facts.server_approved),
                tool_approved: Some(facts.tool_approved),
                manifest_hash: facts.manifest_hash,
            },
            None => EffectiveMcp {
                server_id: non_empty_or(&self.mcp_server_id, "default").to_owned(),
                transport: non_empty_or(&self.mcp_transport, "stdio").to_owned(),
                server_pinned: self.mcp_hints.server_pinned,
                server_approved: self.mcp_hints.server_approved,
                tool_approved: self.mcp_hints.tool_pinned,
                manifest_hash: None,
            },
        }
    }
}

/// Derives the IDs of Block-capable MCP approval rules from `pack`'s Cedar rules.
#[must_use]
pub fn mcp_approval_rule_ids(pack: &PolicyPack) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for rule in &pack.rules {
        if let Some(src) = rule.cedar.as_deref() {
            ids.extend(approval_rule_ids_from_cedar(src));
        }
    }
    ids
}

/// Derives the shipped `packs/mcp` approval rule IDs directly from `rules/mcp.cedar`.
#[must_use]
pub fn default_mcp_approval_rule_ids() -> &'static BTreeSet<String> {
    static IDS: OnceLock<BTreeSet<String>> = OnceLock::new();
    IDS.get_or_init(|| approval_rule_ids_from_cedar(SHIPPED_MCP_RULES_CEDAR))
}

fn approval_rule_ids_from_cedar(src: &str) -> BTreeSet<String> {
    let Ok(set) = PolicySet::from_str(src) else {
        return BTreeSet::new();
    };
    let mut ids = BTreeSet::new();
    for policy in set.policies() {
        let Some(id) = policy.annotation("id") else {
            continue;
        };
        let Ok(max_mode) = parse_optional_mode(id, policy.annotation("max_mode"), Mode::Block)
        else {
            continue;
        };
        if max_mode != Mode::Block {
            continue;
        }
        let reads = compute_cedar_reads(&policy.to_string());
        if reads.contains(&ContextField::McpServerApproval)
            || reads.contains(&ContextField::McpToolPin)
        {
            ids.insert(id.to_owned());
        }
    }
    ids
}

fn mediated_mcp_facts(attempt: &ActionAttempt) -> Option<McpAttemptFacts> {
    if attempt.control_point != ControlPoint::McpBroker
        || attempt.provenance != ProvenanceSource::Mediated
    {
        return None;
    }
    McpAttemptFacts::read(&attempt.attributes)
}
