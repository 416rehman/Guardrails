// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What the MCP broker tells policy about the server behind a call, carried in
//! `ActionAttempt::attributes` so policy decides by identity and approval.

use std::collections::BTreeMap;

use crate::{ActionAttempt, ProvenanceSource};

const KEY_SERVER_ID: &str = "mcp.server_id";
const KEY_TRANSPORT: &str = "mcp.transport";
const KEY_SERVER_APPROVED: &str = "mcp.server_approved";
const KEY_TOOL_APPROVED: &str = "mcp.tool_approved";

/// The rules of `packs/mcp` that deny by approval. A broker hides unapproved tools from
/// `tools/list` only when one of these denies the call.
pub const MCP_APPROVAL_RULE_IDS: [&str; 2] = ["mcp.server-allow-list", "mcp.tool-pin"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpTransport {
    Stdio,
    Http,
}

/// Approval facts come from one record in the broker; the identity is the server name it mediates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpAttemptFacts {
    pub server_id: String,
    pub transport: McpTransport,
    pub server_approved: bool,
    pub tool_approved: bool,
}

impl McpTransport {
    /// Values of the Cedar `McpServer.transport` attribute.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stdio => "stdio",
            Self::Http => "http",
        }
    }

    fn from_wire(raw: &str) -> Option<Self> {
        match raw {
            "stdio" => Some(Self::Stdio),
            "http" => Some(Self::Http),
            _ => None,
        }
    }
}

impl McpAttemptFacts {
    /// Every attribute key the facts occupy; a daemon forwards only these from the broker.
    pub const ATTRIBUTE_KEYS: [&'static str; 4] = [
        KEY_SERVER_ID,
        KEY_TRANSPORT,
        KEY_SERVER_APPROVED,
        KEY_TOOL_APPROVED,
    ];

    /// Marks the attempt as mediated by the broker and attaches the facts.
    pub fn stamp(&self, attempt: &mut ActionAttempt) {
        attempt.provenance = ProvenanceSource::Mediated;
        attempt
            .attributes
            .insert(KEY_SERVER_ID.into(), self.server_id.clone());
        attempt
            .attributes
            .insert(KEY_TRANSPORT.into(), self.transport.as_str().into());
        attempt
            .attributes
            .insert(KEY_SERVER_APPROVED.into(), self.server_approved.to_string());
        attempt
            .attributes
            .insert(KEY_TOOL_APPROVED.into(), self.tool_approved.to_string());
    }

    /// `None` unless all four facts are present and well formed.
    #[must_use]
    pub fn read(attributes: &BTreeMap<String, String>) -> Option<Self> {
        let server_id = attributes
            .get(KEY_SERVER_ID)
            .filter(|id| !id.trim().is_empty())?
            .clone();
        let transport = McpTransport::from_wire(attributes.get(KEY_TRANSPORT)?)?;
        Some(Self {
            server_id,
            transport,
            server_approved: attributes.get(KEY_SERVER_APPROVED)?.parse().ok()?,
            tool_approved: attributes.get(KEY_TOOL_APPROVED)?.parse().ok()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> McpAttemptFacts {
        McpAttemptFacts {
            server_id: "github".into(),
            transport: McpTransport::Http,
            server_approved: true,
            tool_approved: false,
        }
    }

    #[test]
    fn stamped_facts_read_back_and_mark_the_attempt_mediated() {
        let mut attempt = ActionAttempt::default();
        facts().stamp(&mut attempt);
        assert_eq!(attempt.provenance, ProvenanceSource::Mediated);
        assert_eq!(McpAttemptFacts::read(&attempt.attributes), Some(facts()));
        for key in McpAttemptFacts::ATTRIBUTE_KEYS {
            assert!(attempt.attributes.contains_key(key), "{key} not stamped");
        }
    }

    #[test]
    fn a_missing_or_malformed_fact_reads_as_unknown() {
        let mut attempt = ActionAttempt::default();
        facts().stamp(&mut attempt);
        for key in McpAttemptFacts::ATTRIBUTE_KEYS {
            let mut partial = attempt.attributes.clone();
            partial.remove(key);
            assert_eq!(McpAttemptFacts::read(&partial), None, "without {key}");
        }
        let mut bad_transport = attempt.attributes.clone();
        bad_transport.insert(KEY_TRANSPORT.into(), "carrier-pigeon".into());
        assert_eq!(McpAttemptFacts::read(&bad_transport), None);
        let mut bad_flag = attempt.attributes.clone();
        bad_flag.insert(KEY_SERVER_APPROVED.into(), "yes".into());
        assert_eq!(McpAttemptFacts::read(&bad_flag), None);
        let mut blank_id = attempt.attributes;
        blank_id.insert(KEY_SERVER_ID.into(), "  ".into());
        assert_eq!(McpAttemptFacts::read(&blank_id), None);
    }
}
