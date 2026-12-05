// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![cfg_attr(not(any(feature = "std", test)), no_std)]
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Wire formats and bounded `no_std` protocol helpers shared by the Windows host sensor,
//! user-mode native helpers and the optional Windows kernel driver.

#[cfg(feature = "std")]
pub mod amsi_frame;
pub mod driver_engine;
#[cfg(feature = "std")]
pub mod driver_inf;
pub mod driver_path;
pub mod driver_wire;
mod driver_wire_messages;
#[cfg(feature = "std")]
pub mod wsl_frame;
