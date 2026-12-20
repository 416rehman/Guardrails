// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What the MCP broker tells policy about the server behind a call, carried in
//! `ActionAttempt::attributes` so policy decides by identity, local pin, and org approval.

use std::collections::BTreeMap;
use std::fmt;

use crate::{ActionAttempt, ProvenanceSource};

/// Maximum UTF-8 byte length allowed for any single MCP fact attribute value.
pub const MAX_MCP_ATTR_BYTES: usize = 256;

const KEY_SERVER_ID: &str = "mcp.server_id";
const KEY_TRANSPORT: &str = "mcp.transport";
const KEY_SERVER_PINNED: &str = "mcp.server_pinned";
const KEY_SERVER_APPROVED: &str = "mcp.server_approved";
const KEY_TOOL_APPROVED: &str = "mcp.tool_approved";
const KEY_MANIFEST_HASH: &str = "mcp.manifest_hash";
const MANIFEST_HASH_HEX_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpTransport {
    Stdio,
    Http,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpServerIdError {
    Empty,
    LeadingOrTrailingWhitespace,
    ControlChar,
    TooLong,
    UserInfoRejected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpFactsError {
    MissingKey(&'static str),
    Oversized(&'static str),
    InvalidServerId(McpServerIdError),
    InvalidTransport,
    InvalidBool(&'static str),
    InvalidManifestHash,
}

/// Separate local manifest pin (`server_pinned`) and org allow-list approval (`server_approved`)
/// reach Cedar as `identity_pinned` and `org.mcp-approved` respectively.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpAttemptFacts {
    pub server_id: String,
    pub transport: McpTransport,
    pub server_pinned: bool,
    pub server_approved: bool,
    pub tool_approved: bool,
    pub manifest_hash: Option<String>,
}

impl fmt::Display for McpServerIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("MCP server id must not be empty"),
            Self::LeadingOrTrailingWhitespace => {
                f.write_str("MCP server id must not have leading or trailing whitespace")
            }
            Self::ControlChar => f.write_str("MCP server id must not contain control characters"),
            Self::TooLong => {
                write!(f, "MCP server id exceeds {MAX_MCP_ATTR_BYTES}-byte limit")
            }
            Self::UserInfoRejected => f.write_str("MCP server id must not contain URL userinfo"),
        }
    }
}

impl std::error::Error for McpServerIdError {}

impl fmt::Display for McpFactsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingKey(key) => write!(f, "missing MCP fact attribute `{key}`"),
            Self::Oversized(key) => {
                write!(
                    f,
                    "MCP fact attribute `{key}` exceeds {MAX_MCP_ATTR_BYTES} bytes"
                )
            }
            Self::InvalidServerId(err) => err.fmt(f),
            Self::InvalidTransport => f.write_str("invalid MCP transport attribute"),
            Self::InvalidBool(key) => write!(f, "invalid boolean MCP fact attribute `{key}`"),
            Self::InvalidManifestHash => {
                f.write_str("MCP manifest hash must be 64 lowercase hex characters")
            }
        }
    }
}

impl std::error::Error for McpFactsError {}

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
    /// Required attribute keys that must all be present and valid together.
    pub const ATTRIBUTE_KEYS: [&'static str; 5] = [
        KEY_SERVER_ID,
        KEY_TRANSPORT,
        KEY_SERVER_PINNED,
        KEY_SERVER_APPROVED,
        KEY_TOOL_APPROVED,
    ];

    /// Every attribute key owned by `McpAttemptFacts`, including optional `mcp.manifest_hash`.
    pub const ALL_ATTRIBUTE_KEYS: [&'static str; 6] = [
        KEY_SERVER_ID,
        KEY_TRANSPORT,
        KEY_SERVER_PINNED,
        KEY_SERVER_APPROVED,
        KEY_TOOL_APPROVED,
        KEY_MANIFEST_HASH,
    ];

    /// Marks the attempt as mediated by the broker and attaches canonicalized facts.
    pub fn stamp(&self, attempt: &mut ActionAttempt) -> Result<(), McpServerIdError> {
        let server_id = canonicalize_mcp_server_id(&self.server_id)?;
        attempt.provenance = ProvenanceSource::Mediated;
        attempt.attributes.insert(KEY_SERVER_ID.into(), server_id);
        attempt
            .attributes
            .insert(KEY_TRANSPORT.into(), self.transport.as_str().into());
        attempt
            .attributes
            .insert(KEY_SERVER_PINNED.into(), self.server_pinned.to_string());
        attempt
            .attributes
            .insert(KEY_SERVER_APPROVED.into(), self.server_approved.to_string());
        attempt
            .attributes
            .insert(KEY_TOOL_APPROVED.into(), self.tool_approved.to_string());
        if let Some(hash) = &self.manifest_hash {
            attempt
                .attributes
                .insert(KEY_MANIFEST_HASH.into(), hash.clone());
        } else {
            attempt.attributes.remove(KEY_MANIFEST_HASH);
        }
        Ok(())
    }

    /// Returns `Ok(None)` when no MCP fact keys are present; otherwise validates every key
    /// atomically so partial, oversized, or malformed facts are rejected as a unit.
    pub fn read_strict(
        attributes: &BTreeMap<String, String>,
    ) -> Result<Option<Self>, McpFactsError> {
        let any_present = Self::ALL_ATTRIBUTE_KEYS
            .iter()
            .any(|key| attributes.contains_key(*key));
        if !any_present {
            return Ok(None);
        }
        let server_raw = required_attr(attributes, KEY_SERVER_ID)?;
        let server_id =
            canonicalize_mcp_server_id(server_raw).map_err(McpFactsError::InvalidServerId)?;
        let transport_raw = required_attr(attributes, KEY_TRANSPORT)?;
        let transport =
            McpTransport::from_wire(transport_raw).ok_or(McpFactsError::InvalidTransport)?;
        let server_pinned = parse_bool_attr(attributes, KEY_SERVER_PINNED)?;
        let server_approved = parse_bool_attr(attributes, KEY_SERVER_APPROVED)?;
        let tool_approved = parse_bool_attr(attributes, KEY_TOOL_APPROVED)?;
        let manifest_hash = match attributes.get(KEY_MANIFEST_HASH) {
            None => None,
            Some(raw) => {
                if raw.len() > MAX_MCP_ATTR_BYTES {
                    return Err(McpFactsError::Oversized(KEY_MANIFEST_HASH));
                }
                if !is_valid_manifest_hash(raw) {
                    return Err(McpFactsError::InvalidManifestHash);
                }
                Some(raw.clone())
            }
        };
        Ok(Some(Self {
            server_id,
            transport,
            server_pinned,
            server_approved,
            tool_approved,
            manifest_hash,
        }))
    }

    /// `None` unless all required facts are present and valid (and any optional digest is valid).
    #[must_use]
    pub fn read(attributes: &BTreeMap<String, String>) -> Option<Self> {
        Self::read_strict(attributes).ok().flatten()
    }
}

/// Validates and canonicalizes an MCP server identifier across broker, relay, daemon, and policy.
pub fn canonicalize_mcp_server_id(raw: &str) -> Result<String, McpServerIdError> {
    if raw.is_empty() {
        return Err(McpServerIdError::Empty);
    }
    if raw.trim().is_empty() {
        return Err(McpServerIdError::Empty);
    }
    if raw.trim() != raw {
        return Err(McpServerIdError::LeadingOrTrailingWhitespace);
    }
    if raw.len() > MAX_MCP_ATTR_BYTES {
        return Err(McpServerIdError::TooLong);
    }
    if raw.chars().any(char::is_control) {
        return Err(McpServerIdError::ControlChar);
    }
    if has_url_userinfo(raw) {
        return Err(McpServerIdError::UserInfoRejected);
    }
    let mut lower = raw.to_ascii_lowercase();
    while lower.len() > 1 && lower.ends_with('/') {
        lower.pop();
    }
    Ok(lower)
}

/// Checks whether `target` is scoped to `canonical_server_id` (either exact match or
/// `{canonical_server_id}/...`), rejecting mismatched or userinfo-bearing prefixes.
#[must_use]
pub fn target_matches_server_id(target: &str, canonical_server_id: &str) -> bool {
    let Some(prefix) = target.get(..canonical_server_id.len()) else {
        return false;
    };
    let Some(rest) = target.get(canonical_server_id.len()..) else {
        return false;
    };
    if !rest.is_empty() && !rest.starts_with('/') {
        return false;
    }
    canonicalize_mcp_server_id(prefix).ok().as_deref() == Some(canonical_server_id)
}

/// True when `raw` carries URL userinfo (`user:pass@host` or `user@host`) before the path.
/// Allows scoped path segments such as `https://host/@scope/pkg` and `@scope/server`.
#[must_use]
pub fn has_url_userinfo(raw: &str) -> bool {
    let authority = match raw.split_once("://") {
        Some((_, after_scheme)) => {
            let end = after_scheme
                .find(['/', '?', '#'])
                .unwrap_or(after_scheme.len());
            after_scheme.get(..end)
        }
        None => {
            let end = raw.find(['/', '?', '#']).unwrap_or(raw.len());
            raw.get(..end)
        }
    };
    authority
        .and_then(|segment| segment.split_once('@'))
        .is_some_and(|(before_at, _)| !before_at.is_empty())
}

fn required_attr<'a>(
    attributes: &'a BTreeMap<String, String>,
    key: &'static str,
) -> Result<&'a str, McpFactsError> {
    let value = attributes.get(key).ok_or(McpFactsError::MissingKey(key))?;
    if value.len() > MAX_MCP_ATTR_BYTES {
        return Err(McpFactsError::Oversized(key));
    }
    Ok(value.as_str())
}

fn parse_bool_attr(
    attributes: &BTreeMap<String, String>,
    key: &'static str,
) -> Result<bool, McpFactsError> {
    match required_attr(attributes, key)? {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(McpFactsError::InvalidBool(key)),
    }
}

fn is_valid_manifest_hash(raw: &str) -> bool {
    raw.len() == MANIFEST_HASH_HEX_LEN
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_hash() -> String {
        "a".repeat(64)
    }

    fn facts() -> McpAttemptFacts {
        McpAttemptFacts {
            server_id: "github".into(),
            transport: McpTransport::Http,
            server_pinned: true,
            server_approved: true,
            tool_approved: false,
            manifest_hash: Some(sample_hash()),
        }
    }

    #[test]
    fn stamped_facts_read_back_and_mark_the_attempt_mediated() {
        let mut attempt = ActionAttempt::default();
        facts().stamp(&mut attempt).unwrap();
        assert_eq!(attempt.provenance, ProvenanceSource::Mediated);
        assert_eq!(McpAttemptFacts::read(&attempt.attributes), Some(facts()));
        assert_eq!(
            McpAttemptFacts::read_strict(&attempt.attributes),
            Ok(Some(facts()))
        );
        for key in McpAttemptFacts::ALL_ATTRIBUTE_KEYS {
            assert!(attempt.attributes.contains_key(key), "{key} not stamped");
        }
    }

    #[test]
    fn absent_facts_read_as_ok_none_while_partial_or_oversized_fail_atomically() {
        assert_eq!(McpAttemptFacts::read_strict(&BTreeMap::new()), Ok(None));

        let mut attempt = ActionAttempt::default();
        facts().stamp(&mut attempt).unwrap();
        for key in McpAttemptFacts::ATTRIBUTE_KEYS {
            let mut partial = attempt.attributes.clone();
            partial.remove(key);
            assert!(
                McpAttemptFacts::read_strict(&partial).is_err(),
                "without {key}"
            );
            assert_eq!(McpAttemptFacts::read(&partial), None, "without {key}");
        }
        let mut only_hash = BTreeMap::new();
        only_hash.insert(KEY_MANIFEST_HASH.into(), sample_hash());
        assert!(McpAttemptFacts::read_strict(&only_hash).is_err());

        let mut oversized = attempt.attributes.clone();
        oversized.insert(KEY_SERVER_ID.into(), "x".repeat(MAX_MCP_ATTR_BYTES + 1));
        assert_eq!(
            McpAttemptFacts::read_strict(&oversized),
            Err(McpFactsError::Oversized(KEY_SERVER_ID))
        );
        let mut bad_hash = attempt.attributes.clone();
        bad_hash.insert(KEY_MANIFEST_HASH.into(), "not-hex".into());
        assert_eq!(
            McpAttemptFacts::read_strict(&bad_hash),
            Err(McpFactsError::InvalidManifestHash)
        );
        let mut bad_transport = attempt.attributes.clone();
        bad_transport.insert(KEY_TRANSPORT.into(), "carrier-pigeon".into());
        assert_eq!(
            McpAttemptFacts::read_strict(&bad_transport),
            Err(McpFactsError::InvalidTransport)
        );
        let mut bad_flag = attempt.attributes;
        bad_flag.insert(KEY_SERVER_APPROVED.into(), "yes".into());
        assert_eq!(
            McpAttemptFacts::read_strict(&bad_flag),
            Err(McpFactsError::InvalidBool(KEY_SERVER_APPROVED))
        );
    }

    #[test]
    fn canonicalize_rejects_userinfo_control_chars_whitespace_and_normalizes_case_and_slash() {
        assert_eq!(canonicalize_mcp_server_id("GitHub/"), Ok("github".into()));
        assert_eq!(
            canonicalize_mcp_server_id("HTTPS://Example.Test/mcp/"),
            Ok("https://example.test/mcp".into())
        );
        assert_eq!(canonicalize_mcp_server_id(""), Err(McpServerIdError::Empty));
        assert_eq!(
            canonicalize_mcp_server_id("   "),
            Err(McpServerIdError::Empty)
        );
        assert_eq!(
            canonicalize_mcp_server_id(" github"),
            Err(McpServerIdError::LeadingOrTrailingWhitespace)
        );
        assert_eq!(
            canonicalize_mcp_server_id("github "),
            Err(McpServerIdError::LeadingOrTrailingWhitespace)
        );
        assert_eq!(
            canonicalize_mcp_server_id("git\nhub"),
            Err(McpServerIdError::ControlChar)
        );
        assert_eq!(
            canonicalize_mcp_server_id("https://user:pass@example.test/mcp"),
            Err(McpServerIdError::UserInfoRejected)
        );
        assert_eq!(
            canonicalize_mcp_server_id("HTTPS://user:pass@example.test/mcp"),
            Err(McpServerIdError::UserInfoRejected)
        );
        assert_eq!(
            canonicalize_mcp_server_id("user:pass@host/mcp"),
            Err(McpServerIdError::UserInfoRejected)
        );
        assert_eq!(
            canonicalize_mcp_server_id("https://example.test/@scope/mcp"),
            Ok("https://example.test/@scope/mcp".into())
        );
        assert_eq!(
            canonicalize_mcp_server_id("@modelcontextprotocol/server-github"),
            Ok("@modelcontextprotocol/server-github".into())
        );
        assert!(has_url_userinfo("user:pass@host/mcp"));
        assert!(!has_url_userinfo("https://example.test/@scope/mcp"));
        assert!(!has_url_userinfo("@modelcontextprotocol/server-github"));
        let bad_facts = McpAttemptFacts {
            server_id: "user:pass@host/mcp".into(),
            ..facts()
        };
        assert_eq!(
            bad_facts.stamp(&mut ActionAttempt::default()),
            Err(McpServerIdError::UserInfoRejected)
        );
        assert_eq!(
            canonicalize_mcp_server_id(&"a".repeat(MAX_MCP_ATTR_BYTES + 1)),
            Err(McpServerIdError::TooLong)
        );
        assert!(target_matches_server_id("GitHub/read_doc", "github"));
        assert!(target_matches_server_id(
            "https://Example.Test/mcp/tools/call",
            "https://example.test/mcp"
        ));
        assert!(!target_matches_server_id("github-evil/read_doc", "github"));
        assert!(!target_matches_server_id("github /read_doc", "github"));
        assert!(!target_matches_server_id(
            "https://user@example.test/mcp/tool",
            "https://example.test/mcp"
        ));
    }
}
