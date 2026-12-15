// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Read-only filesystem probing helpers for agent manifests and signed vendor declarations.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::path::{Path, PathBuf};

use grdr_discover::abom::{ObservedAgentState, PresenceState};
use grdr_discover::catalogue::{AgentManifest, build_program_identity};
use grdr_discover::discover::ProgramIdentity;
use grdr_kit_schema::{AgentDiscoveryKind, PathClass, PathRef};
use grdr_model::validate_safe_rel_path;
use grdr_ports::LocalFsPort;
use serde_json::Value;

use crate::config::DiscoveryRoots;
use crate::declaration::VerifiedDeclaration;

const MAX_JSON_INSPECT_DEPTH: usize = 64;

#[derive(Debug, Clone)]
pub(crate) struct SnapshotMeta {
    pub(crate) program_id: String,
    pub(crate) agent_version: Option<String>,
    pub(crate) discovery_kind: AgentDiscoveryKind,
    pub(crate) vendor_declared: bool,
    pub(crate) observed_signer: Option<String>,
    pub(crate) install_path: Option<PathRef>,
    pub(crate) raw_exe_path: Option<String>,
    pub(crate) is_config_only: bool,
}

pub(crate) fn probe_catalogue_agent(
    fs: &dyn LocalFsPort,
    roots: &DiscoveryRoots,
    hook_command: &str,
    max_config_bytes: u64,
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
            ) {
                hook_installed = true;
            }
        }
    }

    if !matched {
        return None;
    }

    let (raw_exe_path, install_path, is_config_only) = build_path_ref(primary);
    let exe_for_id = raw_exe_path.as_deref().unwrap_or("");
    let program_identity = build_program_identity(manifest, exe_for_id);
    let program_id = program_identity.canonical_id();
    let vendor_declared = declared_ids.contains(manifest.id.as_str());
    let discovery_kind = if hook_installed {
        AgentDiscoveryKind::Hook
    } else if vendor_declared {
        AgentDiscoveryKind::VendorDeclared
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
        raw_exe_path,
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

    let (raw_exe_path, install_path, is_config_only) = match matched_path {
        Some(entry) => build_path_ref(Some(entry)),
        None => (None, None, true),
    };

    let expected_id = decl
        .declaration
        .expected_program_id
        .clone()
        .unwrap_or_else(|| format!("declared:{}", decl.declaration.agent_id));
    let program_identity = ProgramIdentity::SourceTree {
        workspace: decl.declaration.agent_id.clone(),
        digest: expected_id,
    };
    let program_id = decl
        .declaration
        .expected_program_id
        .clone()
        .unwrap_or_else(|| program_identity.canonical_id());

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
        raw_exe_path,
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
            let normalized = normalize_path(&path);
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
    if validate_safe_rel_path(rel, true, true, false).is_err() {
        return None;
    }
    if let Some(ws_rel) = rel.strip_prefix("$WORKSPACE/") {
        return roots
            .workspace
            .as_ref()
            .map(|ws| (ws.join(ws_rel), PathClass::Workspace));
    }
    if let Some(app_rel) = rel.strip_prefix("$APPDATA/") {
        return roots
            .appdata
            .as_ref()
            .map(|app| (app.join(app_rel), PathClass::Home));
    }
    roots.home.as_ref().map(|h| (h.join(rel), PathClass::Home))
}

fn check_hook_in_json(
    fs: &dyn LocalFsPort,
    path: &Path,
    root_key: &str,
    hook_command: &str,
    max_bytes: u64,
) -> bool {
    let Ok(raw) = fs.read_bounded_regular_string(path, max_bytes) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    let key = if root_key.is_empty() {
        "hooks"
    } else {
        root_key
    };
    let Some(section) = val.get(key) else {
        return false;
    };
    let expected = command_basename_normalized(hook_command);
    if expected.is_empty() {
        return false;
    }
    let mut stack = vec![(section, 0usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_JSON_INSPECT_DEPTH {
            continue;
        }
        match node {
            Value::Array(items) => {
                for item in items {
                    stack.push((item, depth.saturating_add(1)));
                }
            }
            Value::Object(map) => {
                for (k, v) in map {
                    if matches!(k.as_str(), "command" | "cmd" | "script") {
                        if let Some(text) = v.as_str()
                            && !text.contains("://")
                            && command_basename_normalized(text) == expected
                        {
                            return true;
                        }
                        if k == "command"
                            && let Some(items) = v.as_array()
                            && let Some(text) = items.first().and_then(Value::as_str)
                            && !text.contains("://")
                            && command_basename_normalized(text) == expected
                        {
                            return true;
                        }
                    }
                    if v.is_object() || v.is_array() {
                        stack.push((v, depth.saturating_add(1)));
                    }
                }
            }
            _ => {}
        }
    }
    false
}

fn command_basename_normalized(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    let first = trimmed.split_whitespace().next().unwrap_or("");
    let base = first
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(first)
        .to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_owned()
}

fn normalize_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}
