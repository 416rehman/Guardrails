// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Thin fail-closed endpoint hook helpers exposed for differential fuzzing and CLI execution.

pub mod brand;
pub mod dialect;
pub mod dialect_pack;
pub mod floor_fallback;
mod handover;
pub mod ipc_client;
mod ipc_transport;
mod json_fields;
mod json_lexer;
pub mod json_scan;
mod native_allowlist;
mod native_ipc;
pub mod native_messaging;
pub mod offline_spool;
mod offline_spool_bucket;
mod offline_spool_rotate;
pub mod provider_exec;
pub mod provider_index;
mod provider_proc;
pub mod rehost;
pub mod respond;
pub mod watchdog;

pub use json_scan::{HookCodecError, MAX_HOOK_STDIN_BYTES, ScannedHookInput, scan_hook_json};
