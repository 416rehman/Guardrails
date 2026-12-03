// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Opt-in WSL2 plugin (`grdr_wsl.dll`), loaded by `wslservice` as LocalSystem.
//!
//! The plugin mounts the packaged Linux guest helper into the utility VM, starts it with
//! `ExecuteBinary` and hands it one single-use enrollment token on stdin. The token comes
//! from the daemon over a pipe whose server is proven to be the daemon service. Every hook
//! returns success: a sensor fault must never stop a distribution from booting.

#[cfg(windows)]
mod abi;
#[cfg(windows)]
mod enroll;
#[cfg(windows)]
mod host;
