// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]

//! Deterministic capacity benchmarks for the server: S-02 (lake), S-03 (bus) and S-24 (one
//! cell). Each suite reads its sizes and budgets from `contracts/limits.toml` and returns a
//! structured [`report::Report`].

pub mod bus;
pub mod cell;
pub mod error;
pub mod lake;
pub mod profile;
pub mod report;
pub mod server;
pub mod workload;
