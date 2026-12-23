// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Capture-only agent hook stdin parser, classifier, and native "no opinion" response table
//! (`docs/design/07`, `docs/design/26`). Emits typed observations and never links verdict,
//! fastpath, broker, or daemon crates.

pub mod classify;
pub mod dialect_pack;
mod json_fields;
pub mod json_lexer;
pub mod json_scan;
pub mod observation;

pub use classify::{
    AgentSelection, HookDialect, ToolPhase, classify_action, classify_tool_phase, infer_dialect,
    infer_dialect_with_session_key, is_search_tool, is_shell_tool, is_skill_tool, observe_response,
};
pub use dialect_pack::{
    AUTO_AGENT, BlockSignal, DialectRegistry, NativeResponse, ResponseEnvelope,
};
pub use json_scan::{
    MAX_HOOK_STDIN_BYTES, MAX_RAW_PAYLOAD_STORE_BYTES, capture_hook, max_hook_stdin_bytes,
};
pub use observation::{HookCodecError, HookObservation};
