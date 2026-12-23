// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Read-only filesystem probing helpers for agent manifests and signed vendor declarations.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::path::{Path, PathBuf};

use grdr_discover::abom::{ObservedAgentState, PresenceState};
use grdr_discover::catalogue::{AgentManifest, build_program_identity};
use grdr_discover::discover::ProgramIdentity;
use grdr_discover::route_probe::{
    RoutePathRoot, display_path, json_contains_hook_command_with_depth, resolve_route_template_path,
};
use grdr_kit_schema::{AgentDiscoveryKind, PathClass, PathRef};
use grdr_model::validate_safe_rel_path;
use grdr_ports::LocalFsPort;
use serde_json::Value;

use crate::config::DiscoveryRoots;
use crate::declaration::VerifiedDeclaration;

#[derive(Debug, Clone)]
pub(crate) struct SnapshotMeta {
    pub(crate) program_id: String,
    pub(crate) agent_version: Option<String>,
    pub(crate) discovery_kind: AgentDiscoveryKind,
    pub(crate) vendor_declared: bool,
    pub(crate) observed_signer: Option<String>,
    pub(crate) install_path: Option<PathRef>,
    pub(crate) executable_path: Option<String>,
    pub(crate) is_config_only: bool,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn probe_catalogue_agent(
    fs: &dyn LocalFsPort,
    roots: &DiscoveryRoots,
    hook_command: &str,
    max_config_bytes: u64,
    json_max_depth: usize,
    manifest: &AgentManifest,
    declared_ids: &BTreeSet<&str>,
) -> Option<(ObservedAgentState, SnapshotMeta)> {
    let mut matched = false;
    let mut hook_installed = false;
    let mut primary: Option<(PathBuf, String, PathClass, bool)> = None;

    if let Some(home_dir) = &roots.home {
        for rel in &manifest.routes.state_dirs {
            if validate_safe_rel_path(rel, false, false, false).is_err() {
                continue;
            }
            let candidate = home_dir.join(rel);
            if fs.is_regular_dir_nofollow(&candidate) {
                matched = true;
                if primary.is_none() {
                    primary = Some((candidate, format!("$HOME/{rel}"), PathClass::Home, false));
                }
            }
        }
    }

    for rel in &manifest.routes.config_paths {
        let Some((path, path_class)) = resolve_template_path(roots, rel) else {
            continue;
        };
        if fs.is_regular_file_nofollow(&path) {
            matched = true;
            primary = Some((path.clone(), rel.clone(), path_class, true));
            if check_hook_in_json(
                fs,
                &path,
                &manifest.hook.root_key,
                hook_command,
                max_config_bytes,
                json_max_depth,
            ) {
                hook_installed = true;
            }
        }
    }

    for rel in &manifest.routes.mcp_config_paths {
        if manifest.routes.config_paths.contains(rel) {
            continue;
        }
        let Some((path, path_class)) = resolve_template_path(roots, rel) else {
            continue;
        };
        if fs.is_regular_file_nofollow(&path) {
            matched = true;
            if primary.is_none() {
                primary = Some((path.clone(), rel.clone(), path_class, true));
            }
            if check_hook_in_json(
                fs,
                &path,
                &manifest.hook.root_key,
                hook_command,
                max_config_bytes,
                json_max_depth,
            ) {
                hook_installed = true;
            }
        }
    }

    if let Some(home_dir) = &roots.home
        && !manifest.hook.config_rel.is_empty()
        && !manifest
            .routes
            .config_paths
            .contains(&manifest.hook.config_rel)
        && validate_safe_rel_path(&manifest.hook.config_rel, false, false, false).is_ok()
    {
        let hook_cfg = home_dir.join(&manifest.hook.config_rel);
        if fs.is_regular_file_nofollow(&hook_cfg) {
            matched = true;
            if primary.is_none() {
                primary = Some((
                    hook_cfg.clone(),
                    format!("$HOME/{}", manifest.hook.config_rel),
                    PathClass::Home,
                    true,
                ));
            }
            if check_hook_in_json(
                fs,
                &hook_cfg,
                &manifest.hook.root_key,
                hook_command,
                max_config_bytes,
                json_max_depth,
            ) {
                hook_installed = true;
            }
        }
    }

    if !matched {
        return None;
    }

    // The identity hint is the path template (`$HOME/...`), never the resolved absolute path,
    // which carries the OS user name.
    let id_hint_template = primary
        .as_ref()
        .map(|(_, template, _, _)| template.clone())
        .unwrap_or_default();
    let (_, install_path, is_config_only) = build_path_ref(primary);
    let program_identity = build_program_identity(manifest, &id_hint_template);
    let program_id = program_identity.canonical_id();
    let vendor_declared = declared_ids.contains(manifest.id.as_str());
    let discovery_kind = if hook_installed {
        AgentDiscoveryKind::Hook
    } else {
        AgentDiscoveryKind::Config
    };

    let mut observed_artifacts = BTreeMap::new();
    observed_artifacts.insert("hook_installed".to_owned(), hook_installed.to_string());

    let obs = ObservedAgentState {
        agent_id: manifest.id.clone(),
        program_identity,
        presence: PresenceState::InstalledOnly,
        observed_signer: None,
        observed_hosts: BTreeSet::new(),
        observed_artifacts,
    };
    let meta = SnapshotMeta {
        program_id,
        agent_version: None,
        discovery_kind,
        vendor_declared,
        observed_signer: None,
        install_path,
        executable_path: None,
        is_config_only,
    };
    Some((obs, meta))
}

pub(crate) fn probe_vendor_declaration(
    fs: &dyn LocalFsPort,
    roots: &DiscoveryRoots,
    decl: &VerifiedDeclaration,
) -> Option<(ObservedAgentState, SnapshotMeta)> {
    let mut matched_path: Option<(PathBuf, String, PathClass, bool)> = None;
    if !decl.probe_paths.is_empty() {
        for rel in &decl.probe_paths {
            let Some((path, class)) = resolve_template_path(roots, rel) else {
                continue;
            };
            if fs.is_regular_file_nofollow(&path) {
                matched_path = Some((path, rel.clone(), class, true));
                break;
            }
            if fs.is_regular_dir_nofollow(&path) {
                matched_path = Some((path, rel.clone(), class, false));
                break;
            }
        }
        matched_path.as_ref()?;
    }

    let (_, install_path, is_config_only) = match matched_path {
        Some(entry) => build_path_ref(Some(entry)),
        None => (None, None, true),
    };

    let expected_id = decl
        .declaration
        .expected_program_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("declared:{}", decl.declaration.agent_id));
    let program_identity = ProgramIdentity::from_canonical_id(&expected_id);
    let program_id = program_identity.canonical_id();

    let obs = ObservedAgentState {
        agent_id: decl.declaration.agent_id.clone(),
        program_identity,
        presence: PresenceState::InstalledOnly,
        observed_signer: decl.declaration.expected_signer.clone(),
        observed_hosts: BTreeSet::new(),
        observed_artifacts: BTreeMap::new(),
    };
    let meta = SnapshotMeta {
        program_id,
        agent_version: None,
        discovery_kind: AgentDiscoveryKind::VendorDeclared,
        vendor_declared: true,
        observed_signer: decl.declaration.expected_signer.clone(),
        install_path,
        executable_path: None,
        is_config_only,
    };
    Some((obs, meta))
}

pub(crate) fn detect_default_roots() -> DiscoveryRoots {
    let home = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    let appdata = env::var_os("APPDATA").map(PathBuf::from);
    let workspace = env::current_dir().ok();
    DiscoveryRoots {
        home,
        appdata,
        workspace,
    }
}

fn build_path_ref(
    entry: Option<(PathBuf, String, PathClass, bool)>,
) -> (Option<String>, Option<PathRef>, bool) {
    match entry {
        Some((path, template, path_class, is_file)) => {
            let normalized = display_path(&path);
            // Keep raw path here; CaptureFilter HMACs path_digest below full_content so it is never double-HMACed.
            let ref_path = PathRef {
                path_class: path_class as i32,
                prefix_template: template,
                path_digest: normalized.clone(),
                display_path: Some(normalized.clone()),
            };
            (Some(normalized), Some(ref_path), is_file)
        }
        None => (None, None, false),
    }
}

fn resolve_template_path(roots: &DiscoveryRoots, rel: &str) -> Option<(PathBuf, PathClass)> {
    let (path, root) = resolve_route_template_path(
        roots.home.as_deref(),
        roots.appdata.as_deref(),
        roots.workspace.as_deref(),
        rel,
    )?;
    let class = match root {
        RoutePathRoot::Workspace => PathClass::Workspace,
        RoutePathRoot::Home | RoutePathRoot::AppData => PathClass::Home,
    };
    Some((path, class))
}

fn check_hook_in_json(
    fs: &dyn LocalFsPort,
    path: &Path,
    root_key: &str,
    hook_command: &str,
    max_bytes: u64,
    json_max_depth: usize,
) -> bool {
    let Ok(raw) = fs.read_bounded_regular_string(path, max_bytes) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    json_contains_hook_command_with_depth(&val, root_key, hook_command, json_max_depth)
}
