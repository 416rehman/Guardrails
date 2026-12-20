// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Dynamic P14 agent artifact route compilation and scan orchestration (`docs/design/05`).

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use jiff::Timestamp;

use grdr_model::{ArtifactEntry, ArtifactKind, ArtifactScope};
use grdr_ports::{LocalFsPort, validate_safe_rel_path};

pub use crate::artifacts_scan::ArtifactScanLimits;
use crate::artifacts_scan::{ArtifactRouteSpec, PluginLayoutEntry, RouteScanMode, scan_route_set};
use crate::catalogue::{AgentCatalogue, AgentManifest};
use crate::resolved_set::ResolvedSet;

static EMBEDDED_ARTIFACT_CATALOGUE: OnceLock<Option<AgentCatalogue>> = OnceLock::new();

#[derive(Debug, Clone, Default)]
pub struct ArtifactScanRoots<'a> {
    pub home: Option<&'a Path>,
    pub workspace: Option<&'a Path>,
    /// Explicit managed-directory overrides keyed by agent id (used by tests and custom layouts).
    pub managed_dirs_by_agent: BTreeMap<String, PathBuf>,
    /// When true, derives OS managed directories from each agent's `admin_config_paths`.
    pub discover_os_managed_dirs: bool,
}

#[derive(Default)]
struct CompiledRoutes {
    home: Vec<ArtifactRouteSpec>,
    workspace: Vec<ArtifactRouteSpec>,
    managed_by_agent: Vec<(PathBuf, Vec<ArtifactRouteSpec>)>,
}

fn push_template_route(
    specs: &mut BTreeMap<(u8, String, u8), ArtifactRouteSpec>,
    template: &str,
    kind: ArtifactKind,
    scope_override: Option<ArtifactScope>,
    agent: &AgentManifest,
    dir_mode: RouteScanMode,
) {
    let agent_name = agent.name.as_str();
    let plugin_layout = (kind == ArtifactKind::Plugin)
        .then_some(agent.routes.artifacts.plugin_layout.as_ref())
        .flatten();
    let rules_scan_mode = agent.routes.artifacts.rules_scan_mode.as_deref();
    if validate_safe_rel_path(template, true, false, false).is_err() {
        return;
    }
    let (scope, rel) = if let Some(forced) = scope_override {
        (forced, template.trim_end_matches('/'))
    } else if let Some(rest) = template.strip_prefix("$WORKSPACE/") {
        (ArtifactScope::Workspace, rest.trim_end_matches('/'))
    } else {
        (ArtifactScope::User, template.trim_end_matches('/'))
    };
    if rel.is_empty() {
        return;
    }
    let scope_rank = match scope {
        ArtifactScope::User => 0,
        ArtifactScope::Workspace => 1,
        ArtifactScope::Managed => 2,
    };
    let kind_rank = match kind {
        ArtifactKind::Skill => 0,
        ArtifactKind::Plugin => 1,
        ArtifactKind::Rule => 2,
        ArtifactKind::Command => 3,
        ArtifactKind::Subagent => 4,
        ArtifactKind::Other => 5,
    };
    let mode = if kind == ArtifactKind::Rule
        && (rel.ends_with(".md")
            || rel.ends_with(".yml")
            || rel.ends_with(".yaml")
            || rel.contains("rules") && rel.rsplit('/').next().is_some_and(|n| n.starts_with('.')))
    {
        RouteScanMode::SingleFile
    } else if kind == ArtifactKind::Rule && rules_scan_mode == Some("cursor-mdc") {
        RouteScanMode::CursorRuleFiles
    } else {
        dir_mode
    };
    let key = (scope_rank, rel.to_owned(), kind_rank);
    let entry = specs.entry(key).or_insert_with(|| ArtifactRouteSpec {
        relative_path: rel.to_owned(),
        kind,
        scope,
        source_agents: BTreeSet::new(),
        mode,
        plugin_layouts: Vec::new(),
    });
    entry.source_agents.insert(agent_name.to_owned());
    if let Some(layout) = plugin_layout
        && !entry
            .plugin_layouts
            .iter()
            .any(|existing| existing.agent_name == agent_name)
    {
        entry.plugin_layouts.push(PluginLayoutEntry {
            agent_name: agent_name.to_owned(),
            layout: layout.clone(),
        });
    }
}

fn build_routes_from_catalogue(
    catalogue: &AgentCatalogue,
    roots: &ArtifactScanRoots<'_>,
) -> CompiledRoutes {
    let mut specs = BTreeMap::new();
    let mut managed_by_agent = Vec::new();
    for agent in catalogue.agents() {
        let art = &agent.routes.artifacts;
        for tmpl in &art.skills {
            push_template_route(
                &mut specs,
                tmpl,
                ArtifactKind::Skill,
                None,
                agent,
                RouteScanMode::SkillDirs,
            );
        }
        for tmpl in &art.plugins {
            push_template_route(
                &mut specs,
                tmpl,
                ArtifactKind::Plugin,
                None,
                agent,
                RouteScanMode::PluginDirs,
            );
        }
        for tmpl in &art.rules {
            push_template_route(
                &mut specs,
                tmpl,
                ArtifactKind::Rule,
                None,
                agent,
                RouteScanMode::MarkdownFiles,
            );
        }
        for tmpl in &art.commands {
            push_template_route(
                &mut specs,
                tmpl,
                ArtifactKind::Command,
                None,
                agent,
                RouteScanMode::MarkdownFiles,
            );
        }
        for tmpl in &art.subagents {
            push_template_route(
                &mut specs,
                tmpl,
                ArtifactKind::Subagent,
                None,
                agent,
                RouteScanMode::MarkdownFiles,
            );
        }
        if let Some(managed_root) = resolve_managed_root(agent, roots) {
            let mut m_specs = BTreeMap::new();
            let ma = &art.managed_artifacts;
            for tmpl in &ma.skills {
                push_template_route(
                    &mut m_specs,
                    tmpl,
                    ArtifactKind::Skill,
                    Some(ArtifactScope::Managed),
                    agent,
                    RouteScanMode::SkillDirs,
                );
            }
            for tmpl in &ma.plugins {
                push_template_route(
                    &mut m_specs,
                    tmpl,
                    ArtifactKind::Plugin,
                    Some(ArtifactScope::Managed),
                    agent,
                    RouteScanMode::PluginDirs,
                );
            }
            for tmpl in &ma.rules {
                push_template_route(
                    &mut m_specs,
                    tmpl,
                    ArtifactKind::Rule,
                    Some(ArtifactScope::Managed),
                    agent,
                    RouteScanMode::MarkdownFiles,
                );
            }
            for tmpl in &ma.commands {
                push_template_route(
                    &mut m_specs,
                    tmpl,
                    ArtifactKind::Command,
                    Some(ArtifactScope::Managed),
                    agent,
                    RouteScanMode::MarkdownFiles,
                );
            }
            for tmpl in &ma.subagents {
                push_template_route(
                    &mut m_specs,
                    tmpl,
                    ArtifactKind::Subagent,
                    Some(ArtifactScope::Managed),
                    agent,
                    RouteScanMode::MarkdownFiles,
                );
            }
            if !m_specs.is_empty() {
                managed_by_agent.push((managed_root, m_specs.into_values().collect()));
            }
        }
    }
    let mut compiled = CompiledRoutes {
        managed_by_agent,
        ..CompiledRoutes::default()
    };
    for spec in specs.into_values() {
        if spec.scope == ArtifactScope::User {
            compiled.home.push(spec);
        } else {
            compiled.workspace.push(spec);
        }
    }
    compiled
}

fn resolve_managed_root(agent: &AgentManifest, roots: &ArtifactScanRoots<'_>) -> Option<PathBuf> {
    if let Some(override_dir) = roots.managed_dirs_by_agent.get(&agent.id) {
        return Some(override_dir.clone());
    }
    if !roots.discover_os_managed_dirs {
        return None;
    }
    let raw = match env::consts::OS {
        "macos" => agent.routes.admin_config_paths.macos.as_deref(),
        "windows" => agent.routes.admin_config_paths.windows.as_deref(),
        _ => agent.routes.admin_config_paths.linux.as_deref(),
    }?;
    let expanded = expand_managed_env_prefix(raw)?;
    let path = PathBuf::from(&expanded);
    if !grdr_ports::is_local_non_network_path(&path) || expanded.contains("..") {
        return None;
    }
    path.parent().map(Path::to_path_buf)
}

fn expand_managed_env_prefix(raw: &str) -> Option<String> {
    if let Some(rest) = raw
        .strip_prefix("%ProgramData%\\")
        .or_else(|| raw.strip_prefix("%ProgramData%/"))
    {
        if !cfg!(windows) {
            return None;
        }
        // Use OS-authoritative HKLM/SystemWindowsDirectory lookup, never mutable env vars.
        let base = grdr_peer_os::win_registry::os_program_data_dir()?;
        let base_str = base.to_string_lossy();
        let trimmed = base_str.trim_end_matches(['\\', '/']);
        return Some(format!("{trimmed}\\{rest}"));
    }
    if raw.contains('%') {
        return None;
    }
    Some(raw.to_owned())
}

#[allow(clippy::too_many_arguments)]
pub fn scan_artifacts_for_roots(
    device_name: &str,
    home: Option<&Path>,
    workspace: Option<&Path>,
    now: Timestamp,
    fs: &dyn LocalFsPort,
    scanned_paths: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Vec<ArtifactEntry> {
    let Some(catalogue) = EMBEDDED_ARTIFACT_CATALOGUE
        .get_or_init(|| AgentCatalogue::embedded().ok())
        .as_ref()
    else {
        return Vec::new();
    };
    scan_artifacts_for_roots_with_catalogue(
        catalogue,
        device_name,
        home,
        workspace,
        now,
        fs,
        scanned_paths,
        warnings,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn scan_artifacts_for_roots_with_catalogue(
    catalogue: &AgentCatalogue,
    device_name: &str,
    home: Option<&Path>,
    workspace: Option<&Path>,
    now: Timestamp,
    fs: &dyn LocalFsPort,
    scanned_paths: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Vec<ArtifactEntry> {
    let limits = match ArtifactScanLimits::from_embedded_limits() {
        Ok(l) => l,
        Err(err) => {
            warnings.push(format!("Discovery limits unavailable: {err}"));
            return Vec::new();
        }
    };
    let roots = ArtifactScanRoots {
        home,
        workspace,
        managed_dirs_by_agent: BTreeMap::new(),
        discover_os_managed_dirs: false,
    };
    scan_artifacts_with_options(
        catalogue,
        device_name,
        &roots,
        limits,
        now,
        fs,
        scanned_paths,
        warnings,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn scan_artifacts_with_options(
    catalogue: &AgentCatalogue,
    device_name: &str,
    roots: &ArtifactScanRoots<'_>,
    limits: ArtifactScanLimits,
    now: Timestamp,
    fs: &dyn LocalFsPort,
    scanned_paths: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Vec<ArtifactEntry> {
    let compiled = build_routes_from_catalogue(catalogue, roots);
    let mut found = ResolvedSet::default();
    if let Some(root) = roots.home {
        scan_route_set(
            root,
            roots.home,
            &compiled.home,
            device_name,
            now,
            limits,
            fs,
            scanned_paths,
            warnings,
            &mut found,
        );
    }
    if let Some(ws) = roots.workspace {
        scan_route_set(
            ws,
            roots.home,
            &compiled.workspace,
            device_name,
            now,
            limits,
            fs,
            scanned_paths,
            warnings,
            &mut found,
        );
    }
    for (managed_root, routes) in &compiled.managed_by_agent {
        scan_route_set(
            managed_root,
            roots.home,
            routes,
            device_name,
            now,
            limits,
            fs,
            scanned_paths,
            warnings,
            &mut found,
        );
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
    use grdr_model::ArtifactRiskFlag;
    use std::fs;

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

        let mut scanned = Vec::new();
        let mut warnings = Vec::new();
        let now = Timestamp::now();
        let first = scan_artifacts_for_roots(
            "dev-box",
            Some(&home),
            Some(&ws),
            now,
            &TestLocalFs,
            &mut scanned,
            &mut warnings,
        );

        let skill = first
            .iter()
            .find(|a| a.kind == ArtifactKind::Skill && a.name == "deploy-helper")
            .unwrap();
        assert!(skill.risk_flags.contains(&ArtifactRiskFlag::HasScripts));
        assert!(
            skill
                .risk_flags
                .contains(&ArtifactRiskFlag::RequestsBroadTools)
        );
        assert_eq!(skill.file_count, 2);

        let cursor_rule = first
            .iter()
            .find(|a| a.kind == ArtifactKind::Rule && a.name == "security")
            .unwrap();
        assert!(
            cursor_rule
                .risk_flags
                .contains(&ArtifactRiskFlag::BidiObfuscation)
        );
        assert!(
            first
                .iter()
                .any(|a| a.kind == ArtifactKind::Command && a.name == "ship")
        );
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
