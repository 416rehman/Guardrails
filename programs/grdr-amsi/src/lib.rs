// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Opt-in AMSI provider (`grdr_amsi.dll`).
//!
//! The provider loads into any process that uses AMSI. Processes outside the agent lineage
//! return at once. For agent processes it copies the scanned content through
//! `IAmsiStream::Read` and forwards it to the daemon pipe, whose server it first proves to
//! be the daemon service. Timeouts, a missing daemon or an untrusted pipe server never count
//! as provider faults and always fail open. Only a panic inside the provider counts: it is
//! recorded in the persistent crash ring, and three in 24 hours unregister the provider.

#[cfg(windows)]
mod com;
#[cfg(windows)]
mod config;
#[cfg(windows)]
mod faults;
#[cfg(windows)]
mod lineage;
#[cfg(windows)]
mod registration;
#[cfg(windows)]
mod registry;
#[cfg(windows)]
mod scan;
