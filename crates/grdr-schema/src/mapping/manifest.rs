// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::error::{MappingError, invalid};
use super::kit_types::KitMapping;
use super::kit_validate;
use super::ocsf_tables::OcsfTables;

pub const MANIFEST_SCHEMA: &str = "grdr.export-mapping.v2";
const OCSF_DIALECT: &str = "ocsf";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MappingSchemaRef {
    pub dialect: String,
    pub version: String,
    pub mapping_rev: String,
}

/// One versioned mapping file: a dialect and version of an output format, and what is written
/// into it. Receipts, findings and audit entries use the field bindings and the `ocsf` tables;
/// kit events use the `kit` section.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MappingManifest {
    pub schema: String,
    pub dialect: String,
    pub version: String,
    pub mapping_rev: String,
    #[serde(default)]
    pub default_sourcetype: String,
    #[serde(default)]
    pub severity_ids: BTreeMap<String, i64>,
    #[serde(default)]
    pub cef_severities: BTreeMap<String, u8>,
    #[serde(default)]
    pub field_bindings: BTreeMap<String, String>,
    /// Record fields that carry agent-written text and so are redacted before they leave.
    #[serde(default)]
    pub redacted_text_fields: Vec<String>,
    /// Free-text metadata fields withheld under `MetadataOnly` and secret-scrubbed otherwise.
    #[serde(default)]
    pub free_text_fields: Vec<String>,
    /// Exact JSON paths holding multi-line source text whose newlines and bounded length are kept.
    #[serde(default)]
    pub multiline_fields: Vec<String>,
    #[serde(default)]
    pub ocsf: OcsfTables,
    pub kit: Option<KitMapping>,
}

impl MappingManifest {
    /// Parses and validates one manifest. A file that is not `grdr.export-mapping.v2`, has an
    /// unknown key, or breaks a rule of the `ocsf` tables or the `kit` section does not load.
    pub fn from_yaml(raw: &str) -> Result<Self, MappingError> {
        let manifest: Self =
            yaml_serde::from_str(raw).map_err(|err| MappingError::Parse(err.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    #[must_use]
    pub fn schema_ref(&self) -> MappingSchemaRef {
        MappingSchemaRef {
            dialect: self.dialect.clone(),
            version: self.version.clone(),
            mapping_rev: self.mapping_rev.clone(),
        }
    }

    fn validate(&self) -> Result<(), MappingError> {
        if self.schema != MANIFEST_SCHEMA {
            return Err(invalid(format!(
                "schema `{}` is not `{MANIFEST_SCHEMA}`",
                self.schema
            )));
        }
        if self.dialect.is_empty() || self.version.is_empty() || self.mapping_rev.is_empty() {
            return Err(invalid("missing dialect, version, or mapping_rev"));
        }
        self.ocsf.check()?;
        if let Some(kit) = &self.kit {
            if !self.dialect.eq_ignore_ascii_case(OCSF_DIALECT) {
                return Err(invalid(format!(
                    "a kit section maps to OCSF classes, not to `{}`",
                    self.dialect
                )));
            }
            kit_validate::validate(kit)?;
        }
        Ok(())
    }
}
