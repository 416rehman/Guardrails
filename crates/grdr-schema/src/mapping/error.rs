// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

/// Why a mapping manifest could not be loaded, or a kit event could not be mapped.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MappingError {
    /// The manifest is not well-formed YAML of the `grdr.export-mapping.v2` shape.
    #[error("GRDR-SCHEMA-0200: mapping manifest does not parse: {0}")]
    Parse(String),
    /// The manifest parses but breaks a rule the loader enforces.
    #[error("GRDR-SCHEMA-0201: mapping manifest is invalid: {0}")]
    Invalid(String),
    /// The event cannot be written through the manifest.
    #[error("GRDR-SCHEMA-0202: kit event cannot be mapped: {0}")]
    Event(String),
}

pub(crate) fn invalid(message: impl Into<String>) -> MappingError {
    MappingError::Invalid(message.into())
}
