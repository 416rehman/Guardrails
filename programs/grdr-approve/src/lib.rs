// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

pub mod assertion;
pub mod decision;
#[cfg(windows)]
mod dialog_tokens;
pub mod error;
pub mod grant_flow;
pub mod ipc;
mod ipc_transport;
pub mod mode_change;
pub mod os_presence;
pub mod os_surface;
pub mod prompt;
mod prompt_text;
#[cfg(windows)]
mod windows_dialog;
#[cfg(windows)]
mod windows_hello;
