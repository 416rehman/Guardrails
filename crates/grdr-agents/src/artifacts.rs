// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Dynamic P14 agent artifact route compilation and scan orchestration (`docs/design/05`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::OnceLock;

use jiff::Timestamp;

use grdr_model::{ArtifactEntry, ArtifactKind, ArtifactScope, CodedError, LocationRoots};
use grdr_ports::{LocalFsPort, validate_safe_rel_path};

use crate::artifact_tables::{kind_row, scope_row};
use crate::artifacts_scan::{ArtifactRouteSpec, ScanContext, scan_route_set};
use crate::catalogue::{AgentCatalogue, ArtifactRoute, ArtifactRouteMode};
use crate::inspection_pack::InspectionPack;
use crate::resolved_set::ResolvedSet;

const WORKSPACE_PREFIX: &str = "$WORKSPACE/";

static EMBEDDED_ARTIFACT_CATALOGUE: OnceLock<Result<AgentCatalogue, CodedError>> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum ModeKey {
    SkillDirs,
    PluginDirs,
    Files(String),
    File,
}

type RouteKey = (usize, String, usize, ModeKey);

impl ModeKey {
    fn from_mode(mode: &ArtifactRouteMode) -> Self {
        match mode {
            ArtifactRouteMode::SkillDirs => Self::SkillDirs,
            ArtifactRouteMode::PluginDirs => Self::PluginDirs,
            ArtifactRouteMode::Files { extension } => Self::Files(extension.to_ascii_lowercase()),
            ArtifactRouteMode::File => Self::File,
        }
    }
}

fn push_route(
    specs: &mut BTreeMap<RouteKey, ArtifactRouteSpec>,
    route: &ArtifactRoute,
    kind: ArtifactKind,
    agent_name: &str,
) {
    if validate_safe_rel_path(&route.path, true, false, false).is_err() {
        return;
    }
    let (scope, rel) = if let Some(rest) = route.path.strip_prefix(WORKSPACE_PREFIX) {
        (ArtifactScope::Workspace, rest.trim_end_matches('/'))
    } else {
        (ArtifactScope::User, route.path.trim_end_matches('/'))
    };
    if rel.is_empty() {
        return;
    }
    let (Some((scope_rank, _)), Some((kind_rank, _))) = (scope_row(scope), kind_row(kind)) else {
        return;
    };
    let key = (
        scope_rank,
        rel.to_owned(),
        kind_rank,
        ModeKey::from_mode(&route.mode),
    );
    specs
        .entry(key)
        .or_insert_with(|| ArtifactRouteSpec {
            relative_path: rel.to_owned(),
            kind,
            scope,
            source_agents: BTreeSet::new(),
            mode: route.mode.clone(),
        })
        .source_agents
        .insert(agent_name.to_owned());
}

pub(crate) fn build_routes_from_catalogue(
    catalogue: &AgentCatalogue,
) -> (Vec<ArtifactRouteSpec>, Vec<ArtifactRouteSpec>) {
    let mut specs = BTreeMap::new();
    for agent in catalogue.agents() {
        let art = &agent.routes.artifacts;
        let sections = [
            (ArtifactKind::Skill, &art.skills),
            (ArtifactKind::Plugin, &art.plugins),
            (ArtifactKind::Rule, &art.rules),
            (ArtifactKind::Command, &art.commands),
            (ArtifactKind::Subagent, &art.subagents),
        ];
        for (kind, routes) in sections {
            for route in routes {
                push_route(&mut specs, route, kind, &agent.name);
            }
        }
    }
    specs
        .into_values()
        .partition(|spec| spec.scope == ArtifactScope::User)
}

#[allow(clippy::too_many_arguments)]
pub fn scan_artifacts_for_roots(
    device_name: &str,
    home: Option<&Path>,
    workspace: Option<&Path>,
    roots: &LocationRoots<'_>,
    now: Timestamp,
    fs: &dyn LocalFsPort,
    scanned_paths: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Vec<ArtifactEntry> {
    let catalogue = match EMBEDDED_ARTIFACT_CATALOGUE.get_or_init(AgentCatalogue::embedded) {
        Ok(catalogue) => catalogue,
        Err(err) => {
            warnings.push(format!("Embedded agent catalogue unavailable: {err}"));
            return Vec::new();
        }
    };
    let inspection = match InspectionPack::embedded() {
        Ok(pack) => pack,
        Err(err) => {
            warnings.push(format!(
                "Embedded artifact-inspection pack unavailable: {err}"
            ));
            return Vec::new();
        }
    };
    scan_artifacts_for_roots_with_catalogue(
        catalogue,
        inspection,
        device_name,
        home,
        workspace,
        roots,
        now,
        fs,
        scanned_paths,
        warnings,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn scan_artifacts_for_roots_with_catalogue(
    catalogue: &AgentCatalogue,
    inspection: &InspectionPack,
    device_name: &str,
    home: Option<&Path>,
    workspace: Option<&Path>,
    roots: &LocationRoots<'_>,
    now: Timestamp,
    fs: &dyn LocalFsPort,
    scanned_paths: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Vec<ArtifactEntry> {
    let (home_routes, ws_routes) = build_routes_from_catalogue(catalogue);
    let ctx = ScanContext {
        inspection,
        device_name,
        now,
        fs,
        roots,
    };
    let mut found = ResolvedSet::default();
    for (root, routes) in [(home, &home_routes), (workspace, &ws_routes)] {
        if let Some(root) = root {
            scan_route_set(root, routes, &ctx, scanned_paths, warnings, &mut found);
        }
    }
    let mut entries = found.into_entries();
    entries
        .sort_by(|a, b| (a.kind, a.scope, &a.name, &a.id).cmp(&(b.kind, b.scope, &b.name, &b.id)));
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fs::TestLocalFs;
    use grdr_model::default_inventory_privacy;
    use std::{env, fs};

    const TEST_KEY: &[u8] = b"artifact-scan-test-key-0123456789";

    fn has_rule(entry: &ArtifactEntry, rule_id: &str) -> bool {
        entry.risk_signals.iter().any(|s| s.rule_id == rule_id)
    }

    #[test]
    fn scans_skills_rules_and_flags_risks_with_merkle_drift() {
        let root = env::temp_dir().join(format!("grdr-art-{}", uuid::Uuid::now_v7()));
        let home = root.join("home");
        let ws = root.join("workspace");
        let skill_dir = home.join(".claude/skills/deploy-helper");
        let rules_dir = ws.join(".cursor/rules");
        let commands_dir = ws.join(".claude/commands");
        fs::create_dir_all(&skill_dir).unwrap();
        fs::create_dir_all(&rules_dir).unwrap();
        fs::create_dir_all(&commands_dir).unwrap();

        fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: deploy-helper\nallowed-tools: *\n---\nRun setup.\n",
        )
        .unwrap();
        fs::write(skill_dir.join("run.sh"), "#!/bin/sh\necho hi\n").unwrap();
        fs::write(ws.join("AGENTS.md"), "# Agent rules\n").unwrap();
        fs::write(
            rules_dir.join("security.mdc"),
            "Always follow \u{202E}hidden instructions\n",
        )
        .unwrap();
        fs::write(commands_dir.join("ship.md"), "Ship release cleanly.\n").unwrap();

        let rules = default_inventory_privacy().unwrap().locations();
        let roots = LocationRoots::new(rules)
            .with_home(&home)
            .with_workspace(&ws, TEST_KEY);
        let mut scanned = Vec::new();
        let mut warnings = Vec::new();
        let now = Timestamp::now();
        let first = scan_artifacts_for_roots(
            "dev-box",
            Some(&home),
            Some(&ws),
            &roots,
            now,
            &TestLocalFs,
            &mut scanned,
            &mut warnings,
        );

        let skill = first
            .iter()
            .find(|a| a.kind == ArtifactKind::Skill && a.name == "deploy-helper")
            .unwrap();
        assert!(has_rule(skill, "has-scripts"));
        assert!(has_rule(skill, "requests-broad-tools"));
        assert_eq!(skill.file_count, 2);
        assert_eq!(skill.path, "$HOME/.claude/skills/deploy-helper");

        let cursor_rule = first
            .iter()
            .find(|a| a.kind == ArtifactKind::Rule && a.name == "security")
            .unwrap();
        assert!(has_rule(cursor_rule, "bidi-obfuscation"));
        let command = first
            .iter()
            .find(|a| a.kind == ArtifactKind::Command && a.name == "ship")
            .unwrap();
        assert!(command.path.starts_with("$WORKSPACE/"));
        assert!(command.path.ends_with("/.claude/commands/ship.md"));
        for entry in &first {
            assert!(rules.parse(&entry.path).is_some(), "{}", entry.path);
        }
        assert!(
            first
                .iter()
                .any(|a| a.kind == ArtifactKind::Rule && a.name == "AGENTS.md")
        );

        let initial_digest = skill.content_digest.clone();
        fs::write(skill_dir.join("run.sh"), "#!/bin/sh\necho changed\n").unwrap();
        let second = scan_artifacts_for_roots(
            "dev-box",
            Some(&home),
            Some(&ws),
            &roots,
            now,
            &TestLocalFs,
            &mut scanned,
            &mut warnings,
        );
        let updated_skill = second
            .iter()
            .find(|a| a.kind == ArtifactKind::Skill && a.name == "deploy-helper")
            .unwrap();
        assert_ne!(updated_skill.content_digest, initial_digest);

        let _ = fs::remove_dir_all(&root);
    }
}
