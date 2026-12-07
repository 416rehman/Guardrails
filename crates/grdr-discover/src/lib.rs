// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Sans-IO 4-pass agent discovery and bounded pure-Rust YAML 1.2 subset parser.

pub mod discover;
pub mod yaml;
mod yaml_scalar;
