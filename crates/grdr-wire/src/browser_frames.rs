// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Protobuf frames the browser native host sends the daemon over `EndpointServiceKind::Decide`
//! (`docs/design/17` section 4). Hostnames, tool names and rule ids are `Restricted`: the daemon
//! scrubs them before it records them.

const SESSION_ID_PREFIX: &str = "sess-browser-";
const AGENT_ID_PREFIX: &str = "browser-";
const SESSION_HASH_CHARS: usize = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum WireBrowser {
    Unspecified = 0,
    Chrome = 1,
    Edge = 2,
    Firefox = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum WireBrowserEventKind {
    Unspecified = 0,
    Upload = 1,
    Prompt = 2,
    McpCall = 3,
    ToolActivated = 4,
    ToolCancel = 5,
    DnrApplied = 6,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct BrowserHelloRequestFrame {
    #[prost(uint32, tag = "1")]
    pub protocol_version: u32,
    #[prost(string, tag = "2")]
    pub extension_version: String,
    #[prost(enumeration = "WireBrowser", tag = "3")]
    pub browser: i32,
    #[prost(string, tag = "4")]
    pub organization_id: String,
    #[prost(string, tag = "5")]
    pub caller_origin: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct BrowserHelloResponseFrame {
    #[prost(uint32, tag = "1")]
    pub protocol_version: u32,
    #[prost(string, tag = "2")]
    pub daemon_version: String,
    #[prost(string, tag = "3")]
    pub device_id: String,
    #[prost(string, tag = "4")]
    pub policy_revision: String,
    #[prost(uint64, tag = "5")]
    pub policy_epoch: u64,
    #[prost(string, tag = "6")]
    pub floor_digest: String,
    #[prost(string, tag = "7")]
    pub policy_digest: String,
    #[prost(string, tag = "8")]
    pub floor_signer_key_id: String,
    #[prost(string, tag = "9")]
    pub floor_signature_b64: String,
    #[prost(bool, tag = "10")]
    pub fail_closed_on_degraded: bool,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct BrowserEventFrame {
    #[prost(string, tag = "1")]
    pub event_id: String,
    #[prost(enumeration = "WireBrowserEventKind", tag = "2")]
    pub kind: i32,
    #[prost(string, tag = "3")]
    pub hostname: String,
    #[prost(string, tag = "4")]
    pub transport: String,
    #[prost(string, tag = "5")]
    pub tool_name: String,
    #[prost(string, tag = "6")]
    pub server_id: String,
    #[prost(string, repeated, tag = "7")]
    pub secret_rule_ids: Vec<String>,
    #[prost(string, repeated, tag = "8")]
    pub file_extensions: Vec<String>,
    #[prost(enumeration = "WireBrowser", tag = "9")]
    pub browser: i32,
    #[prost(string, tag = "10")]
    pub organization_id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct BrowserEventAckFrame {
    #[prost(string, tag = "1")]
    pub event_id: String,
    #[prost(bool, tag = "2")]
    pub accepted: bool,
    #[prost(string, tag = "3")]
    pub attempt_id: String,
}

impl WireBrowserEventKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unspecified => "event",
            Self::Upload => "upload",
            Self::Prompt => "prompt",
            Self::McpCall => "mcp call",
            Self::ToolActivated => "tool activated",
            Self::ToolCancel => "tool cancelled",
            Self::DnrApplied => "rules applied",
        }
    }
}

impl WireBrowser {
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Unspecified => "extension",
            Self::Chrome => "chrome",
            Self::Edge => "edge",
            Self::Firefox => "firefox",
        }
    }

    /// The agent name a browser's decisions and events carry, such as `browser-chrome`.
    #[must_use]
    pub fn agent_name(self) -> String {
        format!("{AGENT_ID_PREFIX}{}", self.slug())
    }

    /// One session per browser on one machine, so a fleet never shares a session id.
    #[must_use]
    pub fn session_id(self, device_id: &str) -> String {
        let digest =
            grdr_crypto::sha256_hex(format!("browser:{device_id}:{}", self.slug()).as_bytes());
        let short: String = digest.chars().take(SESSION_HASH_CHARS).collect();
        format!("{SESSION_ID_PREFIX}{}-{short}", self.slug())
    }
}

/// Validates browser host string and list fields against `contracts/limits.toml` bounds.
pub struct BrowserFieldCheck<'a> {
    pub hostname: &'a str,
    pub transport: &'a str,
    pub tool_name: &'a str,
    pub server_id: &'a str,
    pub organization_id: &'a str,
    pub secret_rule_ids: &'a [String],
    pub file_extensions: &'a [String],
    pub max_field_bytes: usize,
    pub max_list_items: usize,
}

pub fn validate_browser_fields(check: BrowserFieldCheck<'_>) -> Result<(), &'static str> {
    if check.hostname.trim().is_empty() {
        return Err("browser hostname cannot be empty");
    }
    for (value, label) in [
        (
            check.hostname,
            "browser hostname exceeds limit or contains control characters",
        ),
        (
            check.transport,
            "browser transport exceeds limit or contains control characters",
        ),
        (
            check.tool_name,
            "browser tool_name exceeds limit or contains control characters",
        ),
        (
            check.server_id,
            "browser server_id exceeds limit or contains control characters",
        ),
        (
            check.organization_id,
            "browser organization_id exceeds limit or contains control characters",
        ),
    ] {
        if value.len() > check.max_field_bytes || value.chars().any(char::is_control) {
            return Err(label);
        }
    }
    if check.secret_rule_ids.len() > check.max_list_items {
        return Err("browser secret_rule_ids exceeds list limit");
    }
    if check.file_extensions.len() > check.max_list_items {
        return Err("browser file_extensions exceeds list limit");
    }
    for item in check
        .secret_rule_ids
        .iter()
        .chain(check.file_extensions.iter())
    {
        if item.len() > check.max_field_bytes || item.chars().any(char::is_control) {
            return Err("browser list entry exceeds limit or contains control characters");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_id_differs_per_device_and_per_browser() {
        let a = WireBrowser::Chrome.session_id("dev-a");
        assert_eq!(a, WireBrowser::Chrome.session_id("dev-a"));
        assert_ne!(a, WireBrowser::Chrome.session_id("dev-b"));
        assert_ne!(a, WireBrowser::Edge.session_id("dev-a"));
        assert!(a.starts_with("sess-browser-chrome-"));
        assert_eq!(WireBrowser::Firefox.agent_name(), "browser-firefox");
    }
}
