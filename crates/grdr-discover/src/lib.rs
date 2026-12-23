// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Sans-IO 4-pass agent discovery, agent catalogue, ABOM diffing, and bounded pure-Rust YAML 1.2 subset parser.

pub mod abom;
pub mod abom_decl;
pub mod attribution;
pub mod catalogue;
mod catalogue_artifacts;
mod catalogue_attribution;
pub mod catalogue_hook;
pub mod catalogue_keys;
pub mod catalogue_parse;
mod catalogue_parse_hook;
mod catalogue_routes;
pub mod discover;
pub mod route_probe;
pub mod yaml;

pub use catalogue_parse_hook::FORBIDDEN_OBSERVE_TOKENS;
