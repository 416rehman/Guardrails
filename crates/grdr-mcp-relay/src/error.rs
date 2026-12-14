// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Error types and `GRDR-MCPRELAY-*` codes for `grdr-mcp-relay`.

use std::sync::OnceLock;

use grdr_model::CodedError;
use grdr_schema::limits::load_embedded_limits;
use grdr_strings::sanitize_untrusted_text;

pub const CODE_MCPRELAY_SSRF: &str = "GRDR-MCPRELAY-0001";
pub const CODE_MCPRELAY_FRAME_LIMIT: &str = "GRDR-MCPRELAY-0002";
pub const CODE_MCPRELAY_FRAMING: &str = "GRDR-MCPRELAY-0003";
pub const CODE_MCPRELAY_TRANSPORT: &str = "GRDR-MCPRELAY-0004";
pub const CODE_MCPRELAY_HOOK_REJECTED: &str = "GRDR-MCPRELAY-0005";

static EMBEDDED_DIAG_MAX_CHARS: OnceLock<usize> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum McpRelayError {
    #[error("GRDR-MCPRELAY-0001: MCP upstream URL or SSRF vetting failed: {0}")]
    InvalidUrlOrSsrf(String),
    #[error("GRDR-MCPRELAY-0002: MCP {kind} exceeded {max_bytes} byte limit")]
    FrameLimitExceeded {
        kind: &'static str,
        max_bytes: usize,
    },
    #[error("GRDR-MCPRELAY-0003: MCP framing or encoding error: {0}")]
    InvalidUtf8OrFraming(String),
    #[error("GRDR-MCPRELAY-0004: MCP relay transport failed: {0}")]
    Transport(String),
    #[error("GRDR-MCPRELAY-0005: MCP relay hook rejected frame: {0}")]
    HookRejected(String),
}

impl From<McpRelayError> for CodedError {
    fn from(err: McpRelayError) -> Self {
        let code = match &err {
            McpRelayError::InvalidUrlOrSsrf(_) => CODE_MCPRELAY_SSRF,
            McpRelayError::FrameLimitExceeded { .. } => CODE_MCPRELAY_FRAME_LIMIT,
            McpRelayError::InvalidUtf8OrFraming(_) => CODE_MCPRELAY_FRAMING,
            McpRelayError::Transport(_) => CODE_MCPRELAY_TRANSPORT,
            McpRelayError::HookRejected(_) => CODE_MCPRELAY_HOOK_REJECTED,
        };
        CodedError::new(
            code,
            err.to_string(),
            "Verify MCP transport limits, upstream URL vetting, and framing.",
        )
    }
}

pub(crate) fn embedded_diagnostic_max_chars() -> usize {
    *EMBEDDED_DIAG_MAX_CHARS.get_or_init(|| {
        load_embedded_limits().map_or(0, |cfg| cfg.endpoint.mcp.diagnostic_max_chars)
    })
}

/// Sanitizes untrusted diagnostic strings using the `[endpoint.mcp].diagnostic_max_chars` bound.
#[must_use]
pub fn sanitize_diagnostic(raw: &str) -> String {
    sanitize_diagnostic_with_limit(raw, embedded_diagnostic_max_chars())
}

/// Sanitizes untrusted diagnostic strings and truncates to `max_chars`.
#[must_use]
pub fn sanitize_diagnostic_with_limit(raw: &str, max_chars: usize) -> String {
    sanitize_untrusted_text(raw)
        .chars()
        .take(max_chars)
        .collect()
}
