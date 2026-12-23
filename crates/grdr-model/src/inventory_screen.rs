// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Applies the inventory privacy list to a check-in. A field that breaks a rule is withheld and
//! counted, and the rest of the report goes through, so one bad field never stops the inventory.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::api::{DeviceCheckinRequest, DiscoveredAgent, McpServerEntry};
use crate::artifacts::ArtifactEntry;
use crate::inventory_privacy::InventoryPrivacy;
use crate::secret_markers::SecretSpans;

/// Report fields the screen reads, named as the proto registry names them.
pub(crate) mod fields {
    pub(crate) const REQUEST_USER_ID: &str =
        "grdr.api.inventory.v1alpha1.DeviceCheckinRequest.user_id";
    pub(crate) const REQUEST_USER_DISPLAY: &str =
        "grdr.api.inventory.v1alpha1.DeviceCheckinRequest.user_display";
    pub(crate) const ARTIFACT_ID: &str = "grdr.common.v1alpha1.ArtifactEntry.id";
    pub(crate) const ARTIFACT_NAME: &str = "grdr.common.v1alpha1.ArtifactEntry.name";
    pub(crate) const ARTIFACT_KIND_OTHER: &str = "grdr.common.v1alpha1.ArtifactEntry.kind_other";
    pub(crate) const ARTIFACT_SOURCE_AGENT: &str =
        "grdr.common.v1alpha1.ArtifactEntry.source_agent";
    pub(crate) const ARTIFACT_SOURCE_AGENTS: &str =
        "grdr.common.v1alpha1.ArtifactEntry.source_agents";
    pub(crate) const ARTIFACT_PATH: &str = "grdr.common.v1alpha1.ArtifactEntry.path";
    pub(crate) const ARTIFACT_DEVICE_ID: &str = "grdr.common.v1alpha1.ArtifactEntry.device_id";
    pub(crate) const ARTIFACT_DEVICE_NAME: &str = "grdr.common.v1alpha1.ArtifactEntry.device_name";
    pub(crate) const ARTIFACT_USER_ID: &str = "grdr.common.v1alpha1.ArtifactEntry.user_id";
    pub(crate) const AGENT_ID: &str = "grdr.common.v1alpha1.DiscoveredAgent.id";
    pub(crate) const AGENT_NAME: &str = "grdr.common.v1alpha1.DiscoveredAgent.name";
    pub(crate) const AGENT_KIND: &str = "grdr.common.v1alpha1.DiscoveredAgent.kind";
    pub(crate) const AGENT_CONFIG_PATH: &str = "grdr.common.v1alpha1.DiscoveredAgent.config_path";
    pub(crate) const AGENT_SPONSOR: &str = "grdr.common.v1alpha1.DiscoveredAgent.sponsor";
    pub(crate) const MCP_NAME: &str = "grdr.common.v1alpha1.McpServerEntry.name";
    pub(crate) const MCP_TRANSPORT: &str = "grdr.common.v1alpha1.McpServerEntry.transport";
    pub(crate) const MCP_COMMAND: &str = "grdr.common.v1alpha1.McpServerEntry.command";
    pub(crate) const MCP_SOURCE_AGENT: &str = "grdr.common.v1alpha1.McpServerEntry.source_agent";
    pub(crate) const MCP_SOURCE_AGENTS: &str = "grdr.common.v1alpha1.McpServerEntry.source_agents";
    pub(crate) const MCP_CONFIG_PATH: &str = "grdr.common.v1alpha1.McpServerEntry.config_path";
}

/// Why a field was left out of a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WithheldReason {
    NotALocation,
    SecretMaterial,
    PersonalIdentity,
    ControlCharacters,
    AccountPath,
}

/// How many values of one field were left out of a report, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithheldField {
    pub field: String,
    pub reason: WithheldReason,
    pub count: u32,
}

/// A check-in with the fields that broke a rule removed, and what was removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenedCheckin {
    pub request: DeviceCheckinRequest,
    pub withheld: Vec<WithheldField>,
}

#[derive(Default)]
struct Tally(BTreeMap<(&'static str, WithheldReason), u32>);

impl Tally {
    fn add(&mut self, field: &'static str, reason: WithheldReason) {
        let count = self.0.entry((field, reason)).or_default();
        *count = count.saturating_add(1);
    }

    fn into_fields(self) -> Vec<WithheldField> {
        self.0
            .into_iter()
            .map(|((field, reason), count)| WithheldField {
                field: field.to_owned(),
                reason,
                count,
            })
            .collect()
    }
}

impl InventoryPrivacy<'_> {
    #[must_use]
    pub fn screen_checkin(&self, mut request: DeviceCheckinRequest) -> ScreenedCheckin {
        let mut tally = Tally::default();
        self.check_option(&mut tally, fields::REQUEST_USER_ID, &mut request.user_id);
        self.check_option(
            &mut tally,
            fields::REQUEST_USER_DISPLAY,
            &mut request.user_display,
        );
        for agent in &mut request.agents {
            self.screen_agent(&mut tally, agent);
        }
        for server in &mut request.mcp_servers {
            self.screen_mcp_server(&mut tally, server);
        }
        for artifact in &mut request.artifacts {
            self.screen_artifact(&mut tally, artifact);
        }
        ScreenedCheckin {
            request,
            withheld: tally.into_fields(),
        }
    }

    /// Why `text` may not leave the machine as a plain label, if it may not.
    #[must_use]
    pub fn text_violation(&self, text: &str) -> Option<WithheldReason> {
        self.unsafe_content(text).or_else(|| {
            self.names_home_folder(text)
                .then_some(WithheldReason::AccountPath)
        })
    }

    fn unsafe_content(&self, text: &str) -> Option<WithheldReason> {
        if text.chars().any(char::is_control) {
            return Some(WithheldReason::ControlCharacters);
        }
        (self.secrets().find_secret_spans(text) != SecretSpans::None)
            .then_some(WithheldReason::SecretMaterial)
    }

    fn screen_agent(&self, tally: &mut Tally, agent: &mut DiscoveredAgent) {
        self.check(tally, fields::AGENT_ID, &mut agent.id);
        self.check(tally, fields::AGENT_NAME, &mut agent.name);
        self.check(tally, fields::AGENT_KIND, &mut agent.kind);
        self.check(tally, fields::AGENT_CONFIG_PATH, &mut agent.config_path);
        self.check_option(tally, fields::AGENT_SPONSOR, &mut agent.sponsor);
    }

    fn screen_mcp_server(&self, tally: &mut Tally, server: &mut McpServerEntry) {
        self.check(tally, fields::MCP_NAME, &mut server.name);
        self.check(tally, fields::MCP_TRANSPORT, &mut server.transport);
        self.check(tally, fields::MCP_COMMAND, &mut server.command);
        self.check(tally, fields::MCP_SOURCE_AGENT, &mut server.source_agent);
        self.check_list(tally, fields::MCP_SOURCE_AGENTS, &mut server.source_agents);
        self.check(tally, fields::MCP_CONFIG_PATH, &mut server.config_path);
    }

    fn screen_artifact(&self, tally: &mut Tally, artifact: &mut ArtifactEntry) {
        self.check(tally, fields::ARTIFACT_ID, &mut artifact.id);
        self.check(tally, fields::ARTIFACT_NAME, &mut artifact.name);
        self.check_option(tally, fields::ARTIFACT_KIND_OTHER, &mut artifact.kind_other);
        self.check(
            tally,
            fields::ARTIFACT_SOURCE_AGENT,
            &mut artifact.source_agent,
        );
        self.check_list(
            tally,
            fields::ARTIFACT_SOURCE_AGENTS,
            &mut artifact.source_agents,
        );
        self.check(tally, fields::ARTIFACT_PATH, &mut artifact.path);
        self.check(tally, fields::ARTIFACT_DEVICE_ID, &mut artifact.device_id);
        self.check(
            tally,
            fields::ARTIFACT_DEVICE_NAME,
            &mut artifact.device_name,
        );
        self.check_option(tally, fields::ARTIFACT_USER_ID, &mut artifact.user_id);
    }

    fn violation(&self, field: &str, value: &str) -> Option<WithheldReason> {
        if value.is_empty() {
            return None;
        }
        if self.is_person_field(field) {
            return Some(WithheldReason::PersonalIdentity);
        }
        if self.is_location_field(field) {
            return match self.locations().parse(value) {
                Some(_) => self.unsafe_content(value),
                None => Some(WithheldReason::NotALocation),
            };
        }
        self.text_violation(value)
    }

    fn check(&self, tally: &mut Tally, field: &'static str, value: &mut String) {
        if let Some(reason) = self.violation(field, value) {
            value.clear();
            tally.add(field, reason);
        }
    }

    fn check_list(&self, tally: &mut Tally, field: &'static str, values: &mut Vec<String>) {
        values.retain(|value| match self.violation(field, value) {
            Some(reason) => {
                tally.add(field, reason);
                false
            }
            None => true,
        });
    }

    fn check_option(&self, tally: &mut Tally, field: &'static str, value: &mut Option<String>) {
        let Some(reason) = value.as_deref().and_then(|v| self.violation(field, v)) else {
            return;
        };
        *value = None;
        tally.add(field, reason);
    }
}
