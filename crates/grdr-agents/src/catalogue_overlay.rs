// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Runtime catalogue entries layered over the build's catalogue, and the route plan the daemon
//! probes from (`docs/design/05` section 3).

use std::collections::BTreeSet;
use std::path::Path;

use grdr_model::CodedError;
use grdr_model::discovery_probe::{
    CataloguePackKind, CatalogueRoutePlan, ManagedHookRoute, ProbeKind, ProbeRoot, RouteProbe,
};

use crate::artifacts::build_routes_from_catalogue;
use crate::catalogue::{
    AdminConfigPaths, AgentCatalogue, AgentManifest, ArtifactRouteMode, cat_err,
};
use crate::install::HookTargetKind;
use crate::install_journal::state_dir_for_home;

const WORKSPACE_PREFIX: &str = "$WORKSPACE/";
const APPDATA_PREFIX: &str = "$APPDATA/";

impl AgentCatalogue {
    /// This catalogue with `entries` added. An entry with an id already present replaces it only
    /// for [`CataloguePackKind::Catalogue`]; an organisation entry that reuses an id is refused.
    pub fn with_entry(
        &self,
        entry: AgentManifest,
        kind: CataloguePackKind,
    ) -> Result<Self, CodedError> {
        let taken = self.agents().iter().any(|agent| agent.id == entry.id);
        if taken && kind == CataloguePackKind::OrgCatalogue {
            return Err(cat_err(
                "GRDR-AGENTS-0004",
                format!(
                    "organisation entry `{}` reuses the id of a catalogue agent",
                    entry.id
                ),
            ));
        }
        let mut agents: Vec<AgentManifest> = self
            .agents()
            .iter()
            .filter(|agent| agent.id != entry.id)
            .cloned()
            .collect();
        agents.push(entry);
        Self::from_agents(agents)
    }

    /// Every path and model host the catalogue makes worth looking at on a device.
    #[must_use]
    pub fn route_plan(&self) -> CatalogueRoutePlan {
        let mut probes = BTreeSet::new();
        let mut hosts = BTreeSet::new();
        let mut cmdline_markers = BTreeSet::new();
        let mut managed_hooks = BTreeSet::new();
        for agent in self.agents() {
            let routes = &agent.routes;
            for rel in &routes.state_dirs {
                probes.insert(home_probe(rel, ProbeKind::Dir));
            }
            let configs = routes
                .config_paths
                .iter()
                .chain(&routes.mcp_config_paths)
                .chain(std::iter::once(&agent.hook.config_rel))
                .filter(|rel| !rel.is_empty());
            for template in configs {
                if let Some(probe) = template_probe(template, ProbeKind::File) {
                    probes.insert(probe);
                }
            }
            if agent.hook.supported && !agent.hook.config_rel.is_empty() {
                let journal =
                    HookTargetKind::from_manifest(agent).journal_path(&state_dir_for_home(Path::new("")));
                probes.insert(home_probe(&journal.to_string_lossy().replace('\\', "/"), ProbeKind::File));
            }
            if agent.hook.managed_settings
                && let Some(path) = admin_path_here(&routes.admin_config_paths)
            {
                managed_hooks.insert(ManagedHookRoute {
                    agent_id: agent.id.clone(),
                    path: path.to_owned(),
                });
            }
            hosts.extend(
                routes
                    .net
                    .iter()
                    .map(|host| host.trim().to_ascii_lowercase()),
            );
            cmdline_markers.extend(
                routes
                    .cmdline_markers
                    .iter()
                    .map(|marker| marker.trim().to_ascii_lowercase())
                    .filter(|marker| !marker.is_empty()),
            );
        }
        let (home_routes, _) = build_routes_from_catalogue(self);
        for spec in home_routes {
            let kind = match spec.mode {
                ArtifactRouteMode::File => ProbeKind::File,
                _ => ProbeKind::Tree,
            };
            probes.insert(home_probe(&spec.relative_path, kind));
        }
        hosts.remove("");
        CatalogueRoutePlan {
            probes: probes.into_iter().collect(),
            managed_hooks: managed_hooks.into_iter().collect(),
            llm_hosts: hosts.into_iter().collect(),
            cmdline_markers: cmdline_markers.into_iter().collect(),
        }
    }
}

/// The managed-settings path declared for the operating system this build runs on.
fn admin_path_here(paths: &AdminConfigPaths) -> Option<&str> {
    let here = if cfg!(windows) {
        &paths.windows
    } else if cfg!(target_os = "macos") {
        &paths.macos
    } else {
        &paths.linux
    };
    here.as_deref()
}

fn home_probe(rel: &str, kind: ProbeKind) -> RouteProbe {
    RouteProbe {
        root: ProbeRoot::Home,
        rel_path: rel.to_owned(),
        kind,
    }
}

/// The probe for a catalogue path template. Workspace templates name a project directory, which a
/// service has no working directory to resolve, so they have no probe.
fn template_probe(template: &str, kind: ProbeKind) -> Option<RouteProbe> {
    if template.starts_with(WORKSPACE_PREFIX) {
        return None;
    }
    Some(match template.strip_prefix(APPDATA_PREFIX) {
        Some(rel) => RouteProbe {
            root: ProbeRoot::AppData,
            rel_path: rel.to_owned(),
            kind,
        },
        None => home_probe(template, kind),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZEPHYR: &str = include_str!("../tests/fixtures/zephyr-agent.yaml");

    fn zephyr() -> AgentManifest {
        AgentCatalogue::parse_agent_yaml(ZEPHYR).expect("fixture parses")
    }

    #[test]
    fn organisation_entry_adds_a_type_and_its_routes() {
        let base = AgentCatalogue::embedded().expect("embedded");
        let before = base.route_plan();
        assert!(!before.llm_hosts.iter().any(|h| h == "api.zephyr.test"));
        let layered = base
            .with_entry(zephyr(), CataloguePackKind::OrgCatalogue)
            .expect("layered");
        let plan = layered.route_plan();
        assert!(plan.llm_hosts.iter().any(|h| h == "api.zephyr.test"));
        assert!(plan.probes.contains(&RouteProbe {
            root: ProbeRoot::Home,
            rel_path: ".zephyr/skills".to_owned(),
            kind: ProbeKind::Tree,
        }));
        assert!(plan.probes.contains(&RouteProbe {
            root: ProbeRoot::Home,
            rel_path: ".zephyr/config.json".to_owned(),
            kind: ProbeKind::File,
        }));
        assert_eq!(layered.agents().len(), base.agents().len() + 1);
    }

    #[test]
    fn organisation_entry_cannot_replace_a_global_one() {
        let base = AgentCatalogue::embedded().expect("embedded");
        let mut clash = zephyr();
        clash.id = base.agents().first().expect("agent").id.clone();
        clash.aliases = vec!["zephyr-clash".to_owned()];
        clash.name = "Zephyr Clash".to_owned();
        assert!(
            base.with_entry(clash.clone(), CataloguePackKind::OrgCatalogue)
                .is_err()
        );
        assert!(base.with_entry(clash, CataloguePackKind::Catalogue).is_ok());
    }

    #[test]
    fn workspace_templates_have_no_probe() {
        let base = AgentCatalogue::embedded().expect("embedded");
        assert!(
            base.route_plan()
                .probes
                .iter()
                .all(|probe| !probe.rel_path.starts_with("$WORKSPACE"))
        );
    }
}
