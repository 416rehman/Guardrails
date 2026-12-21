// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded YAML 1.2 subset parser with `GRDR-DETECT-0001` error mapping (`D-09`).

use std::fmt;

use grdr_model::CodedError;
pub use grdr_model::yaml::{
    YamlValue, split_map_key, strip_unquoted_comment, unescape_double_quoted_scalar,
    unescape_single_quoted_scalar,
};

pub const CODE_YAML_INVALID: &str = "GRDR-DETECT-0001";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YamlError(pub String);

impl fmt::Display for YamlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{CODE_YAML_INVALID}: invalid Sigma/YAML detection rule: {}",
            self.0
        )
    }
}

impl std::error::Error for YamlError {}

impl From<YamlError> for CodedError {
    fn from(err: YamlError) -> Self {
        Self::new(
            CODE_YAML_INVALID,
            err.to_string(),
            "Inspect YAML syntax, nesting depth, and key uniqueness.",
        )
    }
}

/// Parses bounded indentation-structured YAML documents cleanly in pure Rust.
pub fn parse_yaml(raw: &str) -> Result<YamlValue, YamlError> {
    grdr_model::yaml::parse_yaml(raw).map_err(YamlError)
}
