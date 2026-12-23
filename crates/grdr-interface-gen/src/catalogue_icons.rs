// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Agent harness icons, read from the catalogue agent entries (`packs/catalogue/agents`), so
//! an agent's name, vendor, aliases and icon are declared once.

use std::path::Path;

use grdr_agents::{AgentCatalogue, AgentKind};
use grdr_peer_os::OsLocalFs;

use crate::loader_extra::ensure_not_symlink;
use crate::model::{GenError, HarnessIconSpec};

const CATALOGUE_REL: &str = "packs/catalogue";

/// One harness icon per catalogue agent, in catalogue id order.
pub(crate) fn load_catalogue_harness_icons(
    repo_root: &Path,
) -> Result<Vec<HarnessIconSpec>, GenError> {
    let dir = repo_root.join(CATALOGUE_REL);
    ensure_not_symlink(&dir, CATALOGUE_REL)?;
    let catalogue =
        AgentCatalogue::load_from_dir(&dir, &OsLocalFs).map_err(|e| GenError::Validation {
            file: CATALOGUE_REL.to_owned(),
            detail: format!("{}: {}", e.code, e.message),
        })?;
    catalogue
        .agents()
        .iter()
        .map(|agent| {
            if agent.icon.lucide.is_empty() || agent.icon.tone.is_empty() {
                return Err(GenError::Validation {
                    file: format!("{CATALOGUE_REL}/agents/{}.yaml", agent.id),
                    detail: format!("agent '{}' needs an `icon` with lucide and tone", agent.id),
                });
            }
            Ok(HarnessIconSpec {
                id: agent.id.clone(),
                display_name: agent.name.clone(),
                vendor: agent.vendor.clone(),
                kind: agent.kind.as_str().to_owned(),
                aliases: agent.aliases.clone(),
                simple_icon: agent.icon.simple_icon.clone(),
                lucide: agent.icon.lucide.clone(),
                tone: agent.icon.tone.clone(),
            })
        })
        .collect()
}

/// Whether `kind` is one of the agent kinds the catalogue declares.
pub(crate) fn is_agent_kind(kind: &str) -> bool {
    AgentKind::parse(kind).is_some()
}
