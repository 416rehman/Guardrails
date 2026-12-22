// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Catalogue-versus-scorecard drift verification for S-08 (FR2: `docs/design/06` 06-27).

use std::collections::BTreeSet;

use grdr_agents::{AgentCatalogue, HostPlatform};
use grdr_session_join::{AttributionScope, HostExclusivity};

use crate::s08_types::{CatalogueAttributionDrift, HostAttributionVerdict, S08Scorecard};

pub fn verify_catalogue_against_scorecard(
    catalogue: &AgentCatalogue,
    scorecard: &S08Scorecard,
) -> Result<(), Vec<CatalogueAttributionDrift>> {
    let mut drifts = Vec::new();
    let mut qualified_cells: BTreeSet<(String, String, String, HostPlatform)> = BTreeSet::new();

    for row in &scorecard.rows {
        let Some(manifest) = catalogue.resolve(&row.agent_id) else {
            drifts.push(CatalogueAttributionDrift {
                agent_id: row.agent_id.clone(),
                surface: row.surface.clone(),
                shared_host: row.shared_host.clone(),
                platform: row.platform,
                catalogue_scope: AttributionScope::InstanceLevel,
                required_scope: row.verdict.recommended_scope(),
                detail: format!("agent `{}` missing from catalogue", row.agent_id),
            });
            continue;
        };

        let Some(host) = manifest.attribution.hosts.iter().find(|host| {
            host.exclusivity == HostExclusivity::SharedHost
                && host.surface.eq_ignore_ascii_case(&row.surface)
                && host.shared_host.eq_ignore_ascii_case(&row.shared_host)
        }) else {
            drifts.push(CatalogueAttributionDrift {
                agent_id: manifest.id.clone(),
                surface: row.surface.clone(),
                shared_host: row.shared_host.clone(),
                platform: row.platform,
                catalogue_scope: AttributionScope::InstanceLevel,
                required_scope: AttributionScope::InstanceLevel,
                detail: "shared host missing from catalogue".into(),
            });
            continue;
        };
        let catalogue_scope = host.scope_for(row.platform);
        match &row.verdict {
            HostAttributionVerdict::PerActionQualified if host.binding_mode == row.binding_mode => {
                qualified_cells.insert((
                    manifest.id.clone(),
                    row.surface.to_ascii_lowercase(),
                    row.shared_host.to_ascii_lowercase(),
                    row.platform,
                ));
            }
            HostAttributionVerdict::PerActionQualified => {}
            HostAttributionVerdict::InstanceLevelRequired { reasons } => {
                if catalogue_scope != AttributionScope::InstanceLevel {
                    drifts.push(CatalogueAttributionDrift {
                        agent_id: manifest.id.clone(),
                        surface: row.surface.clone(),
                        shared_host: row.shared_host.clone(),
                        platform: row.platform,
                        catalogue_scope,
                        required_scope: AttributionScope::InstanceLevel,
                        detail: format!(
                            "host missed S-08 ({}) and must be set to instance-level",
                            reasons.join("; ")
                        ),
                    });
                }
            }
        }
    }

    for (manifest, host) in catalogue.shared_host_entries() {
        for platform in HostPlatform::all() {
            if host.scope_for(platform) == AttributionScope::PerAction {
                let key = (
                    manifest.id.clone(),
                    host.surface.to_ascii_lowercase(),
                    host.shared_host.to_ascii_lowercase(),
                    platform,
                );
                if !qualified_cells.contains(&key) {
                    drifts.push(CatalogueAttributionDrift {
                        agent_id: manifest.id.clone(),
                        surface: host.surface.clone(),
                        shared_host: host.shared_host.clone(),
                        platform,
                        catalogue_scope: AttributionScope::PerAction,
                        required_scope: AttributionScope::InstanceLevel,
                        detail: "unmeasured or non-passing shared host cannot ship per-action"
                            .to_string(),
                    });
                }
            }
        }
    }

    if drifts.is_empty() {
        Ok(())
    } else {
        Err(drifts)
    }
}
