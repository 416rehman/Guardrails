// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

pub mod error;
pub mod ipc;
mod ipc_transport;
pub mod os_presence;
pub mod os_surface;
pub mod prompt;
#[cfg(windows)]
mod windows_dialog;
