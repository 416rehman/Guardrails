// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::Path;

use grdr_integrations::manifest::SecretRef;
use grdr_model::CodedError;
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_ports::OrgId;
use grdr_schema::limits::ServerIntegrationsLimits;
use serde::{Deserialize, Serialize};

use crate::auth::CONSOLE_TENANT_ID;
use crate::store::outbox::bootstrap::{read_trusted_file, resolve_org_id};
use crate::store::outbox::tuning::tuning;

const SOURCES_FILE_ENV: &str = "GRDR_POLLER_SOURCES_FILE";
const DEFAULT_CURSOR_PARAM: &str = "after_id";

/// What a source is, which decides how it is read and where its records land.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PollerKind {
    AnthropicCompliance,
    OpenAiCompliance,
    McpRegistry,
}

/// One feed an operator wants read on a schedule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PollerSourceSpec {
    pub organisation_id: String,
    pub source_id: String,
    pub kind: PollerKind,
    pub endpoint_url: String,
    #[serde(default)]
    pub secret_ref: Option<SecretRef>,
    #[serde(default = "default_cursor_param")]
    pub cursor_param: String,
    #[serde(default)]
    pub allow_private_ranges: bool,
    #[serde(default)]
    pub host_constraints: Vec<String>,
    pub interval_secs: u64,
    #[serde(default)]
    pub paused: bool,
}

impl PollerKind {
    pub(crate) const fn needs_credential(self) -> bool {
        matches!(self, Self::AnthropicCompliance | Self::OpenAiCompliance)
    }
}

impl PollerSourceSpec {
    pub fn org(&self) -> Result<OrgId, CodedError> {
        resolve_org_id(&self.organisation_id)
    }

    pub fn validate(&self, limits: &ServerIntegrationsLimits) -> Result<(), CodedError> {
        let problem = if self.organisation_id != CONSOLE_TENANT_ID {
            Some(
                "organisation_id must be the console tenant, the only organisation this server stores records for",
            )
        } else if self.source_id.is_empty()
            || self.source_id.chars().count() > limits.identifier_max_chars
            || !self
                .source_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            Some(
                "source_id is empty, too long or uses characters other than letters, digits, `-`, `_` and `.`",
            )
        } else if self.endpoint_url.trim().is_empty() {
            Some("endpoint_url must be set")
        } else if !(limits.poller_min_interval_secs..=limits.poller_max_interval_secs)
            .contains(&self.interval_secs)
        {
            Some("interval_secs is outside the allowed polling interval")
        } else if self.kind.needs_credential() != self.secret_ref.is_some() {
            Some("a compliance source needs a secret_ref and a registry source takes none")
        } else if self.cursor_param.trim().is_empty() {
            Some("cursor_param must not be empty")
        } else {
            None
        };
        match problem {
            Some(why) => Err(CodedError::new(
                CODE_INVALID_INPUT,
                format!("Poller source `{}` is not valid: {why}.", self.source_id),
                "Fix the poller sources file.",
            )),
            None => Ok(()),
        }
    }
}

fn default_cursor_param() -> String {
    DEFAULT_CURSOR_PARAM.to_owned()
}

/// Reads the sources the operator declared, or none when no file is named.
pub fn declared_sources() -> Result<Vec<PollerSourceSpec>, CodedError> {
    let Some(path) = std::env::var_os(SOURCES_FILE_ENV) else {
        return Ok(Vec::new());
    };
    let limits = &tuning()?.integrations;
    let text = read_trusted_file(Path::new(&path), limits.poller_sources_file_max_bytes)?;
    parse_sources(&text, limits)
}

pub(crate) fn parse_sources(
    text: &str,
    limits: &ServerIntegrationsLimits,
) -> Result<Vec<PollerSourceSpec>, CodedError> {
    let sources: Vec<PollerSourceSpec> = serde_json::from_str(text).map_err(|e| {
        CodedError::new(
            CODE_INVALID_INPUT,
            format!("The poller sources file is not valid: {e}"),
            "Fix the poller sources file.",
        )
    })?;
    for source in &sources {
        source.validate(limits)?;
        source.org()?;
    }
    Ok(sources)
}
