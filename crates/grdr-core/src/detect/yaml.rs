// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded YAML 1.2 subset parser for Sigma detection and session rules (`D-09`).

pub use grdr_model::yaml::YamlValue;

use crate::detect::types::DetectError;

/// Parses bounded indentation-structured YAML documents cleanly in pure Rust.
pub fn parse_yaml(raw: &str) -> Result<YamlValue, DetectError> {
    grdr_model::yaml::parse_yaml(raw).map_err(DetectError::InvalidRule)
}
