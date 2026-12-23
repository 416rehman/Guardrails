// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Runtime catalogue entries layered over the build's catalogue, and the route plan the daemon
//! probes from (`docs/design/05` section 3).

use std::collections::BTreeSet;

use grdr_model::CodedError;
use grdr_model::discovery_probe::{
    CataloguePackKind, CatalogueRoutePlan, ProbeKind, ProbeRoot, RouteProbe,
};

use crate::artifacts::{ArtifactScanRoots, build_routes_from_catalogue};
use crate::catalogue::{AgentCatalogue, AgentManifest, ArtifactRouteMode, cat_err};

const WORKSPACE_PREFIX: &str = "$WORKSPACE/";
const APPDATA_PREFIX: &str = "$APPDATA/";

impl AgentCatalogue {
    /// This catalogue with `entry` added. An entry of the [`CataloguePackKind::Catalogue`] layer
    /// replaces the entry with its id; any other layer may only add a type: its id must be new and
    /// it may not claim an identity route of an entry already present.
    pub fn with_entry(
        &self,
        entry: AgentManifest,
        kind: CataloguePackKind,
    ) -> Result<Self, CodedError> {
        if !kind.may_replace() {
            self.check_adds_a_type(&entry, kind)?;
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

    fn check_adds_a_type(
        &self,
        entry: &AgentManifest,
        kind: CataloguePackKind,
    ) -> Result<(), CodedError> {
        let layer = kind.as_str();
        if self.agents().iter().any(|agent| agent.id == entry.id) {
            return Err(cat_err(
                "GRDR-AGENTS-0004",
                format!(
                    "{layer} entry `{}` reuses the id of a catalogue agent",
                    entry.id
                ),
            ));
        }
        let claimed = identity_claims(entry);
        for agent in self.agents() {
            if let Some(claim) = identity_claims(agent).intersection(&claimed).next() {
                return Err(cat_err(
                    "GRDR-AGENTS-0004",
                    format!(
                        "{layer} entry `{}` claims {claim}, which catalogue agent `{}` already routes",
                        entry.id, agent.id
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Every path and model host the catalogue makes worth looking at on a device.
    #[must_use]
    pub fn route_plan(&self) -> CatalogueRoutePlan {
        let mut probes = BTreeSet::new();
        let mut hosts = BTreeSet::new();
        let mut cmdline_markers = BTreeSet::new();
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
        let compiled = build_routes_from_catalogue(self, &ArtifactScanRoots::default());
        for spec in compiled.home {
            let kind = match spec.mode {
                ArtifactRouteMode::File => ProbeKind::File,
                _ => ProbeKind::Tree,
            };
            probes.insert(home_probe(&spec.relative_path, kind));
        }
        hosts.remove("");
        CatalogueRoutePlan {
            probes: probes.into_iter().collect(),
            llm_hosts: hosts.into_iter().collect(),
            cmdline_markers: cmdline_markers.into_iter().collect(),
        }
    }
}

/// What an entry says identifies its program: the names a process, package or state folder is
/// matched by. Two agents claiming one of these would fight over the same program.
fn identity_claims(agent: &AgentManifest) -> BTreeSet<String> {
    let routes = &agent.routes;
    let groups: [(&str, &[String]); 8] = [
        ("binary", &routes.binaries),
        ("executable", &routes.windows_exes),
        ("WSL harness", &routes.wsl_harnesses),
        ("command-line marker", &routes.cmdline_markers),
        ("npm package", &routes.npm),
        ("PyPI package", &routes.pypi),
        ("editor extension", &routes.vscode_extensions),
        ("state folder", &routes.state_dirs),
    ];
    groups
        .iter()
        .flat_map(|(label, values)| {
            values
                .iter()
                .map(|value| value.trim().to_ascii_lowercase())
                .filter(|value| !value.is_empty())
                .map(move |value| format!("{label} `{value}`"))
        })
        .collect()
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

    fn entry_with(id: &str, binary: &str, state_dir: &str) -> AgentManifest {
        let mut entry = zephyr();
        entry.id = id.to_owned();
        entry.aliases = vec![format!("{id}-alias")];
        entry.name = format!("{id} agent");
        entry.routes.binaries = vec![binary.to_owned()];
        entry.routes.windows_exes = Vec::new();
        entry.routes.wsl_harnesses = Vec::new();
        entry.routes.cmdline_markers = Vec::new();
        entry.routes.state_dirs = vec![state_dir.to_owned()];
        entry
    }

    #[test]
    fn a_layered_entry_cannot_claim_the_routes_of_a_global_one() {
        let base = AgentCatalogue::embedded().expect("embedded");
        let global = base.agents().first().expect("agent");
        let binary = global.routes.binaries.first().expect("binary").clone();
        let hijack = entry_with("acme-agent", &binary, ".acme");
        for kind in [
            CataloguePackKind::ProviderCatalogue,
            CataloguePackKind::OrgCatalogue,
        ] {
            let refused = base.with_entry(hijack.clone(), kind).expect_err("refused");
            assert!(refused.message.contains("already routes"), "{refused:?}");
        }
        let state_dir = global.routes.state_dirs.first().expect("state dir").clone();
        let by_folder = entry_with("acme-agent", "acme", &state_dir);
        assert!(
            base.with_entry(by_folder, CataloguePackKind::OrgCatalogue)
                .is_err()
        );
        assert!(
            base.with_entry(
                entry_with("acme-agent", "acme", ".acme"),
                CataloguePackKind::OrgCatalogue
            )
            .is_ok()
        );
    }

    #[test]
    fn an_organisation_entry_cannot_claim_the_routes_of_a_provider_entry() {
        let base = AgentCatalogue::embedded().expect("embedded");
        let provider = base
            .with_entry(
                entry_with("msp-agent", "msp", ".msp"),
                CataloguePackKind::ProviderCatalogue,
            )
            .expect("provider layer");
        assert!(
            provider
                .with_entry(
                    entry_with("acme-agent", "msp", ".acme"),
                    CataloguePackKind::OrgCatalogue
                )
                .is_err()
        );
        assert!(
            provider
                .with_entry(
                    entry_with("msp-agent", "acme", ".acme"),
                    CataloguePackKind::OrgCatalogue
                )
                .is_err()
        );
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
