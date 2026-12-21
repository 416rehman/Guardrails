// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Lightweight `$WORKSPACE/` route extraction for `grdr-daemon` (parser-free, `ARCH-004`).
//! Reads structured route entries (`{path, mode, extension}`) and string lists from embedded
//! agent catalogue YAML files without linking a YAML parser or `grdr-agents`.

use std::collections::{BTreeMap, BTreeSet};

use grdr_crypto::{Sha256Hasher, encode_lower_hex};
use grdr_model::{ArtifactKind, kind_tag};
use grdr_ports::validate_safe_rel_path;

use crate::catalogue_guard::embedded_agent_yamls;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum WsScanMode {
    SkillDirs,
    Files(String),
    SingleFile,
}

#[derive(Debug, Clone)]
pub(crate) struct WsRoute {
    pub(crate) rel_path: String,
    pub(crate) kind: ArtifactKind,
    pub(crate) mode: WsScanMode,
    pub(crate) source_agents: BTreeSet<String>,
}

pub(crate) struct WorkspaceRouteSet {
    pub(crate) digest_hex: String,
    pub(crate) routes: Vec<WsRoute>,
}

pub(crate) fn load_workspace_route_set() -> WorkspaceRouteSet {
    let mut specs: BTreeMap<(String, u8, WsScanMode), WsRoute> = BTreeMap::new();
    for (_, raw) in embedded_agent_yamls() {
        extract_agent_workspace_routes(raw, &mut specs);
    }
    let routes: Vec<WsRoute> = specs.into_values().collect();
    let mut hasher = Sha256Hasher::new();
    for route in &routes {
        hasher.update(kind_tag(route.kind).as_bytes());
        hasher.update(b"\0");
        hasher.update(route.rel_path.as_bytes());
        hasher.update(b"\n");
    }
    WorkspaceRouteSet {
        digest_hex: encode_lower_hex(&hasher.finalize_digest()),
        routes,
    }
}

fn extract_agent_workspace_routes(
    raw: &str,
    out: &mut BTreeMap<(String, u8, WsScanMode), WsRoute>,
) {
    let mut agent_name = String::new();
    let mut agent_id = String::new();
    let mut in_routes = false;
    let mut in_artifacts = false;
    let mut active_kind: Option<(ArtifactKind, WsScanMode)> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len().saturating_sub(line.trim_start().len());
        if indent == 0 {
            in_routes = trimmed == "routes:";
            in_artifacts = false;
            active_kind = None;
            if let Some(val) = trimmed.strip_prefix("name:") {
                agent_name = strip_quotes(val);
            } else if let Some(val) = trimmed.strip_prefix("id:") {
                agent_id = strip_quotes(val);
            }
            continue;
        }
        if !in_routes {
            continue;
        }
        if indent == 2 {
            in_artifacts = trimmed == "artifacts:";
            active_kind = None;
            continue;
        }
        if !in_artifacts {
            continue;
        }
        let label = if agent_name.is_empty() {
            agent_id.as_str()
        } else {
            agent_name.as_str()
        };
        if indent == 4 {
            active_kind = None;
            let Some((lhs, rhs)) = trimmed.split_once(':') else {
                continue;
            };
            let key = lhs.trim();
            let val = rhs.trim();
            let Some((kind, default_mode)) = artifact_kind_for_key(key) else {
                continue;
            };
            if val.is_empty() {
                active_kind = Some((kind, default_mode));
            } else {
                for item in parse_inline_list(val) {
                    push_entry(out, &item, kind, default_mode.clone(), label);
                }
            }
            continue;
        }
        if indent == 6
            && let Some((kind, default_mode)) = active_kind.as_ref()
            && let Some(item_raw) = trimmed.strip_prefix("- ")
        {
            push_entry(out, item_raw, *kind, default_mode.clone(), label);
        }
    }
}

fn artifact_kind_for_key(key: &str) -> Option<(ArtifactKind, WsScanMode)> {
    let md = || WsScanMode::Files("md".to_owned());
    match key {
        "skills" => Some((ArtifactKind::Skill, WsScanMode::SkillDirs)),
        "rules" => Some((ArtifactKind::Rule, md())),
        "commands" => Some((ArtifactKind::Command, md())),
        "subagents" => Some((ArtifactKind::Subagent, md())),
        _ => None,
    }
}

fn push_entry(
    out: &mut BTreeMap<(String, u8, WsScanMode), WsRoute>,
    raw_item: &str,
    kind: ArtifactKind,
    default_mode: WsScanMode,
    agent_label: &str,
) {
    let trimmed = raw_item.trim();
    if let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        let mut path = None;
        let mut mode_name = None;
        let mut extension = None;
        for part in inner.split(',') {
            let Some((k, v)) = part.split_once(':') else {
                continue;
            };
            let val = strip_quotes(v);
            match k.trim() {
                "path" => path = Some(val),
                "mode" => mode_name = Some(val),
                "extension" => extension = Some(val.to_ascii_lowercase()),
                _ => {}
            }
        }
        let Some(template) = path else {
            return;
        };
        let mode = match mode_name.as_deref() {
            Some("file") => WsScanMode::SingleFile,
            Some("skill-dirs") => WsScanMode::SkillDirs,
            Some("files") => WsScanMode::Files(extension.unwrap_or_else(|| "md".to_owned())),
            _ => default_mode,
        };
        push_ws_route(out, &template, kind, mode, agent_label);
        return;
    }
    let template = strip_quotes(trimmed);
    push_ws_route(out, &template, kind, default_mode, agent_label);
}

fn push_ws_route(
    out: &mut BTreeMap<(String, u8, WsScanMode), WsRoute>,
    template: &str,
    kind: ArtifactKind,
    mode: WsScanMode,
    agent_label: &str,
) {
    let Some(rest) = template.strip_prefix("$WORKSPACE/") else {
        return;
    };
    let rel = rest.trim_end_matches('/');
    if rel.is_empty() || validate_safe_rel_path(rel, false, false, false).is_err() {
        return;
    }
    let rank = match kind {
        ArtifactKind::Skill => 0,
        ArtifactKind::Plugin => 1,
        ArtifactKind::Rule => 2,
        ArtifactKind::Command => 3,
        ArtifactKind::Subagent => 4,
        ArtifactKind::Other => 5,
    };
    let entry = out
        .entry((rel.to_owned(), rank, mode.clone()))
        .or_insert_with(|| WsRoute {
            rel_path: rel.to_owned(),
            kind,
            mode,
            source_agents: BTreeSet::new(),
        });
    if !agent_label.is_empty() {
        entry.source_agents.insert(agent_label.to_owned());
    }
}

fn parse_inline_list(val: &str) -> Vec<String> {
    let Some(inner) = val.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    let mut current = String::new();
    let mut brace_depth = 0usize;
    for ch in inner.chars() {
        match ch {
            '{' => {
                brace_depth = brace_depth.saturating_add(1);
                current.push(ch);
            }
            '}' => {
                brace_depth = brace_depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if brace_depth == 0 => {
                let s = current.trim();
                if !s.is_empty() {
                    items.push(s.to_owned());
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    let s = current.trim();
    if !s.is_empty() {
        items.push(s.to_owned());
    }
    items
}

fn strip_quotes(raw: &str) -> String {
    let t = raw.trim();
    let unquoted = t
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(t);
    unquoted.trim().to_owned()
}
