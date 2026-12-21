// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Thin fail-closed endpoint hook helpers exposed for differential fuzzing and CLI execution.

pub mod brand;
pub mod dialect;
pub mod floor_fallback;
mod handover;
pub mod ipc_client;
mod ipc_transport;
mod native_allowlist;
mod native_ipc;
pub mod native_messaging;
mod native_messaging_io;
pub mod offline_spool;
mod offline_spool_bucket;
mod offline_spool_rotate;
pub mod provider_exec;
pub mod provider_index;
mod provider_proc;
pub mod rehost;
pub mod respond;
pub mod watchdog;

pub use dialect::{ScannedHookInput, scan_hook_json};
pub use grdr_hook_capture::{HookCodecError, MAX_HOOK_STDIN_BYTES, max_hook_stdin_bytes};
